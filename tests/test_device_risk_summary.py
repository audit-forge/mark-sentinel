import json
import sqlite3
from copy import deepcopy

import pytest

from connectors.device_risk_summary import TTL_SECONDS, present_device_risk_summary
from storage import AgentStore


NOW = 1800000000


def finding(status='FAIL', severity='HIGH', check_id='C1', **extra):
    return dict(check_id=check_id, title='Reported check', status=status, severity=severity, **extra)


def payload(*findings, **extra):
    return dict(findings=list(findings), observed_at=NOW, scan_coverage={
        'model_version': 'scanner_coverage_v1', 'aggregation_version': 'worst_check_v1',
        'expected_scans': 1, 'completed_scans': 1, 'failed_scans': 0}, **extra)


def project(data, now=NOW, **row_extra):
    device = dict(device_id='d', hostname='host', platform='linux', client_org_id='a', risk_scope_generation=0)
    row = dict(id=1, received_at=NOW, client_org_id='a', scope_bound=1,
               risk_scope_generation=0, report_json=json.dumps(data))
    row.update(row_extra)
    return present_device_risk_summary(device, row, now)


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setattr('storage.time.time', lambda: NOW)
    return AgentStore(tmp_path / 'agents.db')


def test_projection_counts_dedup_and_reduced_evidence():
    data = payload(finding('PASS', 'CRITICAL'), finding('FAIL', 'LOW'),
                   finding('FAIL', 'HIGH', evidence=['secret-path'], config={'token': 'secret-token'},
                           occurrences=[{'target': 'private-target'}]),
                   finding('WARN', 'CRITICAL', 'C2'), finding('SKIP', 'INFO', 'C3'))
    original = deepcopy(data)
    result = project(data)
    assert data == original
    assert result['status'] == 'FindingsReported'
    assert result['highest_reported_severity'] == 'HIGH'
    assert result['counts'] == dict(fail=1, warn=1, **{'pass': 0}, skip=1, unknown=0,
                                    by_severity=dict(CRITICAL=0, HIGH=1, MEDIUM=0, LOW=0, INFO=0))
    assert result['coverage']['evaluated'] == 2
    assert result['coverage']['status'] == 'Complete'
    assert result['findings'][0]['evidence_count'] == 1
    assert result['findings'][0]['occurrence_count'] == 1
    assert not any(secret in json.dumps(result) for secret in ('secret-path', 'secret-token', 'private-target'))
    assert 'score' not in result


@pytest.mark.parametrize('data,status,reason', [
    (payload(finding('WARN')), 'WarningsReported', 'reported_warnings'),
    (payload(finding('PASS')), 'NoIssuesReported', 'evaluated_passes'),
    (payload(finding('SKIP')), 'Unknown', 'no_evaluated_checks'),
    (payload(), 'Unknown', 'no_evaluated_checks'),
    ({}, 'Unknown', 'invalid_findings'),
    ([], 'Unknown', 'invalid_report'),
    (payload(None, {'check_id': 'bad', 'status': []}), 'Unknown', 'invalid_findings'),
])
def test_statuses(data, status, reason):
    result = project(data)
    assert (result['status'], result['reason']) == (status, reason)
    assert result['highest_reported_severity'] is None


def test_unknown_severity_never_becomes_low():
    result = project(payload(finding(severity=['HIGH'])))
    assert result['counts']['fail'] == result['counts']['unknown'] == 1
    assert result['highest_reported_severity'] is None
    assert not any(result['counts']['by_severity'].values())
    assert result['coverage']['status'] == 'Partial'


@pytest.mark.parametrize('reverse', [False, True])
def test_register_never_invents_critical_failure_from_warning_and_low_failure(store, reverse):
    reports = [('a', finding('WARN', 'CRITICAL')), ('b', finding('FAIL', 'LOW'))]
    for device, record in reversed(reports) if reverse else reports:
        store.upsert_report(device, device, payload(record))
    result, = store.get_risk_register()
    assert (result['status'], result['severity']) == ('FAIL', 'LOW')
    assert result['affected_count'] == 2


def test_mixed_format_skip_outcomes_survive_agent_to_device_projection():
    import agent
    merged = agent._merge_reports([
        {'target': 'a', 'findings': [finding('PASS')], 'summary': {'skip': 3}, 'observed_at': NOW},
        {'target': 'b', 'findings': [finding('SKIP', 'INFO', 'C2')], 'observed_at': NOW},
    ])
    result = project(merged)
    assert merged['summary']['skip'] == result['counts']['skip'] == result['coverage']['skipped'] == 4
    assert result['coverage']['evaluated'] == 1


@pytest.mark.parametrize('timestamp', [10**1000, -1, True, 'not-a-timestamp'])
def test_unbounded_observation_is_unknown_not_a_projection_failure(timestamp):
    data = payload(finding('FAIL'))
    data['observed_at'] = timestamp
    result = project(data)
    assert result['status'] == 'Unknown' and result['reason'] == 'invalid_timestamp'
    assert result['highest_reported_severity'] is None


@pytest.mark.parametrize('change', [
    {'expected_scans': True}, {'completed_scans': 0}, {'failed_scans': -1},
    {'expected_scans': 2}, {'expected_scans': 10001}, {'aggregation_version': 'other'},
    {'model_version': 'other'},
])
def test_bad_coverage_is_unknown(change):
    data = payload(finding('PASS'))
    data['scan_coverage'].update(change)
    result = project(data)
    assert result['coverage']['status'] == 'Unknown'
    assert result['status'] == 'NoIssuesReported'


def test_partial_legacy_skip_and_missing_evidence_metadata():
    data = payload(finding('PASS'), summary={'fail': 999, 'skip': 3})
    data['scan_coverage'].update(expected_scans=2, failed_scans=1)
    assert project(data)['coverage']['status'] == 'Partial'
    del data['observed_at']
    result = project(data)
    assert result['timestamp_basis'] == 'server_receipt'
    assert result['coverage']['status'] == 'Unknown'
    assert result['counts']['skip'] == 3
    assert result['counts']['fail'] == 0
    assert result['findings'][0]['evidence_count'] == 0
    del data['scan_coverage']
    assert project(data)['coverage']['status'] == 'Unknown'


@pytest.mark.parametrize('observed', [NOW + 61, True, 'bad', -1])
def test_invalid_observation(observed):
    data = payload(finding())
    data['observed_at'] = observed
    result = project(data)
    assert result['reason'] == 'invalid_timestamp'
    assert result['findings'] == []


def test_freshness_replay_and_stale_redaction():
    data = payload(finding())
    data['observed_at'] = NOW - TTL_SECONDS
    result = project(data)
    assert result['status'] == 'Stale'
    assert result['expires_at'] == NOW
    assert result['counts']['fail'] == 0
    assert result['findings'] == []
    assert result['highest_reported_severity'] is None
    assert project(payload(finding()), now=NOW + TTL_SECONDS)['status'] == 'Stale'


def test_scoping_ties_same_hostname_and_injection(store):
    store.upsert_report('a', 'same', payload(finding('PASS')), client_org_id='org-a')
    store.upsert_report('a', 'same', payload(finding()), client_org_id='org-a')
    store.upsert_report('b', 'same', payload(finding(severity='CRITICAL')), client_org_id='org-b')
    store.upsert_report('c', 'same', payload(finding()))
    assert len(store.list_device_risk_summaries(now=NOW)) == 3
    scoped = store.list_device_risk_summaries('org-a', NOW)
    assert len(scoped) == 1 and scoped[0]['counts']['fail'] == 1
    assert scoped[0]['report_id'] == 2
    assert len(store.list_device_risk_summaries('', NOW)) == 1
    assert store.list_device_risk_summaries("' OR 1=1 --", NOW) == []
    assert store.get_risk_register("' OR 1=1 --") == []
    register = store.get_risk_register()
    assert register[0]['affected_count'] == 3
    assert register[0]['severity'] == 'CRITICAL'
    assert store.get_risk_register('org-a')[0]['trend'] == 'New'


def test_server_binding_preserves_assignment_and_move_back_invalidates(store):
    data = payload(finding(), client_org_id='forged', scope_bound=1, risk_scope_generation=999)
    store.upsert_report('d', 'host', data, client_org_id='a')
    store.upsert_report('d', 'host', data)
    assert store.list_device_risk_summaries('a', NOW)[0]['status'] == 'FindingsReported'
    with store._conn() as conn:
        original = [dict(row) for row in conn.execute('SELECT * FROM reports')]
    store.set_device_client_org('d', 'b')
    result = store.list_device_risk_summaries('b', NOW)[0]
    assert result['reason'] == 'scope_unavailable' and result['report_id'] is None
    assert result['findings'] == [] and result['counts']['fail'] == 0
    store.set_device_client_org('d', 'a')
    assert store.list_device_risk_summaries('a', NOW)[0]['reason'] == 'scope_unavailable'
    assert store.get_risk_register() == []
    with store._conn() as conn:
        assert [dict(row) for row in conn.execute('SELECT * FROM reports')] == original
    store.upsert_report('d', 'host', payload(finding()))
    assert store.list_device_risk_summaries('a', NOW)[0]['status'] == 'FindingsReported'
    assert store.get_risk_register()[0]['trend'] == 'New'


def test_latest_unbound_or_malformed_never_falls_back(store):
    store.upsert_report('a', 'host', payload(finding()))
    store.upsert_report('a', 'host', payload(finding()))
    store.upsert_report('b', 'host', payload(finding()))
    with store._conn() as conn:
        conn.execute("UPDATE reports SET report_json='{' WHERE id=2")
    results = store.list_device_risk_summaries(now=NOW)
    assert results[0]['reason'] == 'invalid_report'
    assert results[1]['status'] == 'FindingsReported'
    assert store.get_risk_register()[0]['affected_count'] == 1
    with store._conn() as conn:
        conn.execute('UPDATE reports SET scope_bound=NULL WHERE id=2')
    assert store.list_device_risk_summaries(now=NOW)[0]['reason'] == 'scope_unavailable'


def test_no_report_empty_string_scope_and_heartbeat(store):
    with store._conn() as conn:
        conn.execute("INSERT INTO devices(device_id,hostname,first_seen,last_seen,client_org_id) VALUES('empty','host',?,?, '')", (NOW, NOW))
    assert store.list_device_risk_summaries('', NOW)[0]['status'] == 'NoReport'
    store.upsert_report('d', 'host', payload(finding()))
    with store._conn() as conn:
        conn.execute('UPDATE devices SET last_seen=?', (NOW + TTL_SECONDS,))
    assert store.list_device_risk_summaries(now=NOW + TTL_SECONDS)[0]['status'] == 'Stale'


def test_register_dedup_comparability_and_overrides(store):
    first = payload(finding(), profile='a', mode='static', target='one')
    store.upsert_report('d', 'host', first)
    store.upsert_report('d', 'host', first)
    assert store.get_risk_register()[0]['trend'] == 'Recurring'
    data = payload(finding('PASS', 'CRITICAL'), finding(severity='LOW'), finding(severity='HIGH'),
                   profile='b', mode='static', target='one')
    store.upsert_report('d', 'host', data)
    entry = store.get_risk_register()[0]
    assert entry['trend'] == 'New' and entry['affected_count'] == 1 and entry['severity'] == 'HIGH'
    before = store.list_device_risk_summaries(now=NOW)
    for action in ('accepted', 'resolved'):
        store.upsert_risk_override('C1', action, '', '', None, 'operator')
        assert store.get_risk_register()[0]['status'] == 'FAIL'
        assert store.list_device_risk_summaries(now=NOW) == before
    store.upsert_risk_override('C1', 'accepted', '', '', NOW, 'operator')
    assert store.get_risk_register()[0]['override_action'] == ''


@pytest.mark.parametrize('key', ['profile', 'mode', 'target'])
def test_register_previous_is_immediate_tie_broken_and_comparable(store, key):
    data = payload(finding(), profile='a', mode='static', target='one')
    store.upsert_report('d', 'host', data)
    store.upsert_report('d', 'host', payload(finding('PASS'), profile='a', mode='static', target='one'))
    store.upsert_report('d', 'host', data)
    assert store.get_risk_register()[0]['trend'] == 'New'
    data[key] = 'different'
    store.upsert_report('d', 'host', data)
    assert store.get_risk_register()[0]['trend'] == 'New'


def test_report_binding_and_assignment_rollback_together(store):
    store.upsert_report('d', 'host', payload(finding()), client_org_id='a')
    with store._conn() as conn:
        conn.execute("""CREATE TRIGGER reject_report BEFORE INSERT ON reports
            BEGIN SELECT RAISE(ABORT, 'test failure'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        store.upsert_report('d', 'host', payload(finding()), client_org_id='b')
    result = store.list_device_risk_summaries('a', NOW)[0]
    assert result['status'] == 'FindingsReported' and result['report_id'] == 1
    assert store.list_device_risk_summaries('b', NOW) == []


def test_additive_migration_preserves_legacy_rows_and_is_idempotent(tmp_path, monkeypatch):
    monkeypatch.setattr('storage.time.time', lambda: NOW)
    path = tmp_path / 'legacy.db'
    with sqlite3.connect(path) as conn:
        conn.executescript('''CREATE TABLE devices(device_id TEXT PRIMARY KEY, hostname TEXT NOT NULL,
            platform TEXT NOT NULL DEFAULT '', agent_version TEXT NOT NULL DEFAULT '',
            ip_address TEXT NOT NULL DEFAULT '', first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);
            CREATE TABLE reports(id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT NOT NULL,
            received_at INTEGER NOT NULL, scan_date TEXT DEFAULT '', profile TEXT DEFAULT '',
            mode TEXT DEFAULT '', target TEXT DEFAULT '', fail_count INTEGER DEFAULT 0,
            warn_count INTEGER DEFAULT 0, pass_count INTEGER DEFAULT 0, report_json TEXT NOT NULL);''')
        conn.execute("INSERT INTO devices(device_id,hostname,first_seen,last_seen) VALUES('d','h',?,?)", (NOW, NOW))
        conn.execute("INSERT INTO reports(device_id,received_at,report_json) VALUES('d',?,?)", (NOW, json.dumps(payload(finding()))))
        old_device = conn.execute('SELECT * FROM devices').fetchone()
        old_report = conn.execute('SELECT * FROM reports').fetchone()
    for _ in range(2):
        store = AgentStore(path)
        assert store.list_device_risk_summaries(now=NOW)[0]['reason'] == 'scope_unavailable'
        assert store.get_risk_register() == []
        with store._conn() as conn:
            assert tuple(conn.execute('SELECT * FROM devices').fetchone())[:len(old_device)] == old_device
            report = conn.execute('SELECT * FROM reports').fetchone()
            assert tuple(report)[:len(old_report)] == old_report
            assert report['scope_bound'] is report['risk_scope_generation'] is report['client_org_id'] is None


def test_reads_do_not_modify_database(store, monkeypatch):
    store.upsert_report('d', 'host', payload(finding()))
    original_conn = store._conn
    statements = []

    def readonly_conn():
        conn = original_conn()
        conn.execute('PRAGMA query_only=ON')
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(store, '_conn', readonly_conn)
    assert store.list_device_risk_summaries(now=NOW)[0]['counts']['fail'] == 1
    assert store.get_risk_register()[0]['affected_count'] == 1
    assert not any(sql.lstrip().upper().startswith(('INSERT', 'UPDATE', 'DELETE', 'ALTER', 'CREATE')) for sql in statements)
