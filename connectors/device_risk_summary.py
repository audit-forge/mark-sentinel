"""Read-only report projection, not a risk score or assurance of device safety."""
import json
import math
import time
from datetime import datetime


# Freshness policy, not a probability or a vulnerability remediation deadline.
TTL_SECONDS = 86400
SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')
STATUS_RANK = {'SKIP': 0, 'PASS': 1, 'WARN': 2, 'FAIL': 3}
MODEL_VERSION = 'device_report_findings_v1'
LIMITATIONS = [
    'Customer agent reports are not independently verified.',
    'NoIssuesReported is not an assurance that the device is safe.',
    'Coverage describes requested scan tasks, not all applicable device controls.',
    'Warnings are not substantiated vulnerabilities; unknown severity is not low severity.',
]


def _timestamp(value):
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace('Z', '+00:00'))
            if value.tzinfo is None:
                return None
            value = value.timestamp()
        except (ValueError, OverflowError):
            return None
    if (type(value) not in (int, float) or not 0 <= value <= 253402300799
            or not math.isfinite(value)):
        return None
    return int(value)


def _report_findings(report_json):
    """Normalize and deduplicate without trusting agent summary counts."""
    try:
        data = json.loads(report_json)
    except (ValueError, TypeError, RecursionError):
        return None, [], 1
    if not isinstance(data, dict):
        return None, [], 1
    records = data.get('findings', data.get('results'))
    if not isinstance(records, list):
        return data, [], 1
    unique = {}
    unknown = 0
    for record in records:
        if not isinstance(record, dict):
            unknown += 1
            continue
        check_id, status = record.get('check_id'), record.get('status')
        if (not isinstance(check_id, str) or not check_id.strip()
                or len(check_id) > 256 or not isinstance(status, str)
                or status not in STATUS_RANK):
            unknown += 1
            continue
        severity = record.get('severity')
        severity = severity if isinstance(severity, str) and severity in SEVERITIES else None
        if severity is None:
            unknown += 1
        item = {
            'check_id': check_id,
            'title': record.get('title', '')[:256] if isinstance(record.get('title', ''), str) else '',
            'status': status, 'severity': severity,
            'category': record.get('category', '')[:128] if isinstance(record.get('category', ''), str) else '',
            'evidence_count': len(record['evidence']) if isinstance(record.get('evidence'), list) else 0,
            'occurrence_count': len(record['occurrences']) if isinstance(record.get('occurrences'), list) else 1,
        }
        def rank(f):
            return (STATUS_RANK[f['status']],
                    -SEVERITIES.index(f['severity']) if f['severity'] else -99,
                    f['title'], f['category'], f['evidence_count'], f['occurrence_count'])
        if check_id not in unique or rank(item) > rank(unique[check_id]):
            unique[check_id] = item
    return data, [unique[key] for key in sorted(unique)], unknown


def _scope_matches(device, report):
    return (report.get('scope_bound') == 1
            and report.get('client_org_id') == device.get('client_org_id')
            and type(report.get('risk_scope_generation')) is int
            and report['risk_scope_generation'] == device.get('risk_scope_generation'))


def present_device_risk_summary(device, report_row=None, now=None):
    """Project server-owned device/report rows; never pass an agent object as a row."""
    device = dict(device)
    report = dict(report_row) if report_row is not None else None
    now = time.time() if now is None else now
    output = {key: device.get(key) for key in ('device_id', 'hostname', 'platform', 'client_org_id')}
    output.update({
        'report_id': None, 'received_at': None, 'observed_at': None,
        'expires_at': None, 'timestamp_basis': None,
        'status': 'NoReport', 'reason': 'no_report', 'highest_reported_severity': None,
        'counts': dict(fail=0, warn=0, pass_=0, skip=0, unknown=0),
        'coverage': dict(status='Unknown', evaluated=0, skipped=0, unknown=0,
                         expected_scans=None, completed_scans=None, failed_scans=None),
        'findings': [], 'source_assurance': 'authenticated_customer_agent_report',
        'model_version': MODEL_VERSION, 'limitations': list(LIMITATIONS),
    })
    counts = output['counts']
    counts['pass'] = counts.pop('pass_')
    counts['by_severity'] = dict.fromkeys(SEVERITIES, 0)
    if report is None:
        return output
    output.update(status='Unknown', reason='scope_unavailable')
    if not _scope_matches(device, report):
        return output
    output.update(report_id=report.get('id'), received_at=report.get('received_at'))
    data, findings, unknown = _report_findings(report.get('report_json'))
    receipt = _timestamp(report.get('received_at'))
    observed = _timestamp(data.get('observed_at')) if data else None
    output['observed_at'] = observed
    output['reason'] = 'invalid_timestamp'
    if receipt is None or receipt > now + 60:
        return output
    if data and 'observed_at' in data and (observed is None or observed > now + 60 or observed > receipt + 60):
        return output
    output['timestamp_basis'] = 'agent_observation' if observed is not None else 'server_receipt'
    output['expires_at'] = min(receipt, observed if observed is not None else receipt) + TTL_SECONDS
    if output['expires_at'] <= now:
        output.update(status='Stale', reason='stale')
        return output
    output['reason'] = 'invalid_report' if data is None else 'no_evaluated_checks'
    if data is None:
        counts['unknown'] = output['coverage']['unknown'] = unknown
        return output
    for finding in findings:
        counts[finding['status'].lower()] += 1
        if finding['status'] == 'FAIL' and finding['severity']:
            counts['by_severity'][finding['severity']] += 1
    counts['unknown'] = unknown
    summary = data.get('summary')
    # Some report formats omit SKIP rows; only accept an explicitly typed count.
    records = data.get('findings', data.get('results', []))
    has_skip_rows = isinstance(records, list) and any(
        isinstance(record, dict) and record.get('status') == 'SKIP' for record in records)
    meta = data.get('scan_coverage')
    aggregate = (isinstance(meta, dict) and meta.get('model_version') == 'scanner_coverage_v1'
                 and meta.get('aggregation_version') == 'worst_check_v1')
    if (not has_skip_rows or aggregate) and isinstance(summary, dict):
        skipped = summary.get('skip')
        if type(skipped) is int and 0 <= skipped <= 10000:
            counts['skip'] = max(counts['skip'], skipped)
    coverage = output['coverage']
    coverage.update(evaluated=sum(counts[key] for key in ('fail', 'warn', 'pass')),
                    skipped=counts['skip'], unknown=unknown)
    if (observed is not None and isinstance(meta, dict)
            and meta.get('model_version') == 'scanner_coverage_v1'
            and meta.get('aggregation_version') == 'worst_check_v1'):
        values = [meta.get(key) for key in ('expected_scans', 'completed_scans', 'failed_scans')]
        if (all(type(value) is int and 0 <= value <= 10000 for value in values)
                and values[0] >= 1 and values[1] >= 1 and values[0] == values[1] + values[2]):
            coverage.update(zip(('expected_scans', 'completed_scans', 'failed_scans'), values))
            coverage['status'] = 'Complete' if not values[2] and not unknown else 'Partial'
    output['findings'] = [{key: value for key, value in finding.items() if key != 'category'} for finding in findings]
    if counts['fail']:
        output.update(status='FindingsReported', reason='reported_failures')
        output['highest_reported_severity'] = next((s for s in SEVERITIES if counts['by_severity'][s]), None)
    elif counts['warn']:
        output.update(status='WarningsReported', reason='reported_warnings')
    elif unknown:
        output['reason'] = 'invalid_findings'
    elif counts['pass']:
        output.update(status='NoIssuesReported', reason='evaluated_passes')
    return output
