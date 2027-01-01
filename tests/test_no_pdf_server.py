import csv
import html
import io
import json
import re
import subprocess
import time
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

import alerts
import output.signing
import server
from scripts.check_server_js import _largest_script
from storage import AgentStore


@pytest.fixture
def handler(monkeypatch):
    monkeypatch.setattr(server, '_has_technical_reports', lambda: True)
    h = object.__new__(server._Handler)
    h.path = '/'
    h._session_user = lambda: {'role': 'admin', 'customer_id': 'customer'}
    h.wfile = io.BytesIO()
    h.headers_sent = {}
    h.send_response = lambda status: setattr(h, 'status', status)
    h.send_header = lambda key, value: h.headers_sent.update({key: value})
    h.end_headers = lambda: None
    h._send = lambda status, body, content_type: (setattr(h, 'status', status), h.wfile.write(body))
    h._json = lambda data, status=200: (setattr(h, 'status', status), h.wfile.write(json.dumps(data).encode()))
    return h


@pytest.mark.parametrize('method,path', [
    ('_api_fleet_report', '/api/fleet/report?fmt=PDF'),
    ('_api_fleet_mcp_report', '/api/fleet/mcp/report?fmt=pdf'),
    ('_api_eu_ai_act_report', '/api/fleet/eu-ai-act-report?fmt=pdf'),
])
def test_retired_format_never_loads_store(handler, method, path):
    handler.path = path
    handler._store = Mock(side_effect=AssertionError('must not load data'))
    getattr(handler, method)()
    assert handler.status == 410
    assert b'retired' in handler.wfile.getvalue()
    handler._store.assert_not_called()


def test_device_csv_uses_authorized_report(handler):
    handler._authorized_device_report = Mock(return_value={
        'target': 'host', 'findings': [{'check_id': 'A', 'details': 'one, two'}]})
    handler._serve_device_csv('device')
    assert handler.status == 200
    assert handler.headers_sent['Content-Type'].startswith('text/csv')
    rows = list(csv.DictReader(io.StringIO(handler.wfile.getvalue().decode())))
    assert rows[0]['check_id'] == 'A'
    assert rows[0]['details'] == 'one, two'
    handler._authorized_device_report.assert_called_once_with('device')


def test_device_csv_denies_missing_or_unauthorized_report(handler):
    handler._authorized_device_report = Mock(return_value=None)
    handler._serve_device_csv('other')
    assert handler.status == 404


def test_mcp_csv_and_technical_license(handler, monkeypatch):
    handler.path = '/api/fleet/mcp/report?fmt=csv'
    handler._store = lambda: SimpleNamespace(list_mcp_servers=lambda **kw: [{'host': 'host', 'port': 80}])
    handler._api_fleet_mcp_report()
    rows = list(csv.reader(io.StringIO(handler.wfile.getvalue().decode())))
    assert rows[1][0] == 'host'
    assert rows[1][1] == '80'
    assert rows[0][-1] == 'MCP discovery and report ingestion disabled; findings may be stale'
    assert rows[1][-1] == 'Disabled; findings may be stale and may not reflect current conditions'
    handler.path += '&tier=technical'
    monkeypatch.setattr(server, '_has_technical_reports', lambda: False)
    handler._api_fleet_mcp_report()
    assert handler.status == 402


def test_evidence_manifest_does_not_depend_on_pdf(handler, monkeypatch, tmp_path):
    monkeypatch.setattr(server, '_has_evidence_package', lambda: True)
    monkeypatch.setattr(output.signing, '_key_path', lambda: tmp_path / 'key')
    report = {'results': [{'check_id': 'A', 'status': 'FAIL'}]}
    store = SimpleNamespace(list_devices=lambda: [{'device_id': 'd', 'hostname': 'host'}],
                            get_latest_report=lambda _: report,
                            list_inventory=lambda: [], get_all_approval_events=lambda: [])
    handler._store = lambda: store
    handler._api_evidence_export()
    assert handler.status == 200
    with zipfile.ZipFile(io.BytesIO(handler.wfile.getvalue())) as bundle:
        assert not any(name.lower().endswith('.pdf') for name in bundle.namelist())
        manifest = json.loads(bundle.read('manifest.json'))
        signed = bundle.read(manifest['signed_file']).decode()
        assert json.loads(signed) == [{'device': 'host', 'findings': report['results']}]
        verifier = object.__new__(server._Handler)
        verifier.path = '/api/verify'
        verifier._json = Mock()
        verifier._require_dashboard_auth = lambda: True
        verifier._browser_origin_allowed = lambda: True
        verifier._session_user = lambda: {'role': 'viewer', 'client_org_id': None}
        for content, expected in [(signed, True), (signed.replace('FAIL', 'PASS'), False)]:
            data = json.dumps({'sig': manifest['signature'], 'content': content}).encode()
            verifier.headers = {'Content-Length': str(len(data))}
            verifier.rfile = io.BytesIO(data)
            verifier._do_POST_inner()
            assert verifier._json.call_args.args[0]['valid'] is expected
        assert 'Other ZIP files' in manifest['note']
        assert b'A' in bundle.read('findings.csv')
        assert b'PDF' not in bundle.read('cover_letter.txt')


def test_email_attaches_org_scoped_csv(monkeypatch):
    store = SimpleNamespace(list_devices=Mock(return_value=[{'device_id': 'd', 'hostname': 'host'}]),
                            list_device_risk_summaries=Mock(return_value=[{'device_id': 'd', 'report_id': 1, 'expires_at': time.time() + 3600}]),
                            get_device_risk_report=Mock(return_value={'results': [{'check_id': 'A', 'status': 'FAIL'}]}))
    monkeypatch.setattr(server, '_get_store', lambda customer: store)
    monkeypatch.setattr(alerts, 'load_alert_config', lambda _: {'email': {'smtp_host': 'host', 'smtp_user': 'user'}})
    send = Mock(return_value=True)
    monkeypatch.setattr(alerts, 'send_email_with_attachment', send)
    assert server.send_client_org_report('customer', 'org', 'Example', 'x@example.test')[0]
    store.list_devices.assert_called_once_with(client_org_id='org')
    store.get_device_risk_report.assert_called_once_with('d', 1, client_org_id='org')
    args = send.call_args.args
    assert args[-1].endswith('.csv')
    assert 'A' in args[-2].decode()


def test_server_has_no_pdf_generators_or_download_controls():
    source = (Path(server.__file__)).read_text()
    assert 'fpdf2' not in source
    assert 'generate_fleet_pdf' not in source
    assert 'generate_mcp_pdf' not in source
    assert 'generate_aibom_pdf' not in source
    assert 'generate_eu_ai_act_report_pdf' not in source
    assert 'Download PDF' not in source
    assert "'/api/fleet/aibom.pdf':        self._retired_pdf" in source


@pytest.mark.parametrize('value', ['=1+1', ' +cmd', '\t@cmd', '\rhello', '\x00  -42', '\nordinary', '\u2003=1', '\u200b=1', '\x85text'])
@pytest.mark.parametrize('export', ['device', 'mcp', 'fleet', 'email'])
def test_csv_formula_prefixes(handler, monkeypatch, value, export):
    finding = {'check_id': value, 'title': value, 'status': 'FAIL', 'severity': value,
               'details': value, 'remediation': value}
    if export == 'device':
        handler._authorized_device_report = lambda _: {'findings': [finding]}
        handler._serve_device_csv('d')
        data = handler.wfile.getvalue()
    elif export == 'mcp':
        handler.path = '/api/fleet/mcp/report?fmt=csv&tier=technical'
        handler._store = lambda: SimpleNamespace(list_mcp_servers=lambda **kw: [{'host': value, 'process_info': value}])
        monkeypatch.setattr(server, '_has_technical_reports', lambda: True)
        handler._api_fleet_mcp_report()
        data = handler.wfile.getvalue()
    elif export == 'fleet':
        handler.path = '/api/fleet/report?fmt=csv&csv_view=tiered&tier=technical'
        handler._scoped_client_org = lambda: None
        handler._store = lambda: SimpleNamespace(list_devices=lambda **_: [{'device_id': 'd', 'hostname': value}])
        handler._authorized_device_report = lambda *args: {'findings': [finding]}
        monkeypatch.setattr(server, '_has_technical_reports', lambda: True)
        handler._api_fleet_report()
        data = handler.wfile.getvalue()
    else:
        store = SimpleNamespace(list_devices=lambda **_: [{'device_id': 'd', 'hostname': value}],
                                list_device_risk_summaries=lambda **_: [{'device_id': 'd', 'report_id': 1, 'expires_at': time.time() + 3600}],
                                get_device_risk_report=lambda *a, **kw: {'findings': [finding]})
        monkeypatch.setattr(server, '_get_store', lambda _: store)
        monkeypatch.setattr(alerts, 'load_alert_config', lambda _: {'email': {'smtp_host': 'h', 'smtp_user': 'u'}})
        send = Mock(return_value=True)
        monkeypatch.setattr(alerts, 'send_email_with_attachment', send)
        assert server.send_client_org_report('c', 'org', 'Org', 'x')[0]
        data = send.call_args.args[-2]
    rows = list(csv.reader(io.StringIO(data.decode(), newline='')))
    assert "'" + value in rows[1]
    assert value not in rows[1]


@pytest.mark.parametrize('tier', ['executive', 'ciso', 'technical'])
def test_fleet_csv_tier_minimization(handler, monkeypatch, tier):
    monkeypatch.setattr(server, '_has_technical_reports', lambda: True)
    handler.path = '/api/fleet/report?fmt=csv&csv_view=tiered&tier=' + tier
    handler._scoped_client_org = lambda: None
    handler._store = lambda: SimpleNamespace(list_devices=lambda **_: [{'device_id': 'd', 'hostname': 'secret-host'}])
    handler._authorized_device_report = lambda *args: {'findings': [
        {'check_id': 'fail-id', 'status': 'FAIL', 'details': 'sensitive-details', 'remediation': 'sensitive-fix'},
        {'check_id': 'pass-id', 'status': 'PASS'}]}
    handler._api_fleet_report()
    text = handler.wfile.getvalue().decode()
    if tier == 'executive':
        assert 'secret-host' not in text and 'fail-id' not in text
        assert 'Devices,Fail,Warn,Pass' in text
    elif tier == 'ciso':
        assert 'fail-id' in text and 'pass-id' not in text
        assert 'sensitive-details' not in text and 'sensitive-fix' not in text
    else:
        assert all(s in text for s in ('fail-id', 'pass-id', 'sensitive-details', 'sensitive-fix'))


@pytest.mark.parametrize('tier', ['executive', 'ciso', 'technical'])
def test_mcp_csv_tier_minimization(handler, monkeypatch, tier):
    monkeypatch.setattr(server, '_has_technical_reports', lambda: True)
    handler.path = '/api/fleet/mcp/report?fmt=csv&tier=' + tier
    handler._store = lambda: SimpleNamespace(list_mcp_servers=lambda **kw: [
        {'host': 'secret-host', 'auth_status': 'required', 'process_info': 'secret-process'}])
    handler._api_fleet_mcp_report()
    text = handler.wfile.getvalue().decode()
    assert ('secret-host' in text) == (tier != 'executive')
    assert ('secret-process' in text) == (tier == 'technical')
    assert 'MCP discovery and report ingestion disabled' in text
    assert 'findings may be stale' in text
    if tier == 'executive':
        rows = list(csv.reader(io.StringIO(text)))
        assert [row[:4] for row in rows] == [
            ['Reported discovery findings', 'Reported initialize succeeded without authentication',
             'Reported probe HTTP 401 (MCP not confirmed)', 'Other or unknown auth status'],
            ['1', '0', '1', '0']]
        assert rows[0][-1] == 'MCP discovery and report ingestion disabled; findings may be stale'
        assert rows[1][-1] == 'Disabled; findings may be stale and may not reflect current conditions'


@pytest.mark.parametrize('statuses,counts', [([], ['0', '0', '0', '0']),
    (['none', 'none', 'required', 'unknown', 'process', None], ['6', '2', '1', '3'])])
def test_mcp_executive_csv_probe_counts(handler, statuses, counts):
    handler.path = '/api/fleet/mcp/report?fmt=csv&tier=executive'
    handler._store = lambda: SimpleNamespace(list_mcp_servers=lambda **kw: [
        {'auth_status': status} for status in statuses])
    handler._api_fleet_mcp_report()
    rows = list(csv.reader(io.StringIO(handler.wfile.getvalue().decode())))
    assert rows[0][:4] == ['Reported discovery findings', 'Reported initialize succeeded without authentication',
                       'Reported probe HTTP 401 (MCP not confirmed)', 'Other or unknown auth status']
    assert rows[1][:4] == counts
    assert rows[0][-1] == 'MCP discovery and report ingestion disabled; findings may be stale'
    assert rows[1][-1] == 'Disabled; findings may be stale and may not reflect current conditions'


@pytest.mark.parametrize('tier', ['executive', 'ciso', 'technical'])
def test_mcp_csv_empty_when_discovery_disabled(handler, tier):
    handler.path = '/api/fleet/mcp/report?fmt=csv&tier=' + tier
    handler._store = lambda: SimpleNamespace(list_mcp_servers=lambda **kw: [])
    handler._api_fleet_mcp_report()
    rows = list(csv.reader(io.StringIO(handler.wfile.getvalue().decode())))
    assert rows[0][-1] == 'MCP discovery and report ingestion disabled; findings may be stale'
    if tier == 'executive':
        assert rows[1] == ['0', '0', '0', '0', 'Disabled; findings may be stale and may not reflect current conditions']
    else:
        assert len(rows) == 1
        assert 'disabled' in rows[0][-1].lower() and 'stale' in rows[0][-1].lower()


@pytest.mark.parametrize('tier', ['executive', 'ciso', 'technical'])
@pytest.mark.parametrize('auth', [None, 'none', 'required', 'unknown'])
def test_mcp_report_limits_claims_to_reported_probe_evidence(tier, auth):
    records = [] if auth is None else [dict(host='<img src=x>', port=8080, source='network',
                                            auth_status=auth, tools=[])]
    report = server._build_mcp_report_html(records, tier)
    text = html.unescape(report)
    assert 'Runtime call visibility is unavailable, not zero' in text
    assert 'HTTP 401 does not confirm MCP' in text
    assert 'does not establish that no tools exist' in text
    assert 'All MCP servers require authentication' not in text
    assert 'can invoke exposed tools' not in text
    assert 'Compliant with' not in text and 'posture is consistent with' not in text
    if auth is None:
        assert 'authentication posture is not established' in text
        assert 'NOT ASSESSED' in text
    elif auth == 'none':
        assert 'initialize probe(s) succeeded without authentication' in text
        assert 'Tool invocation and other access were not established' in text
    elif auth == 'required':
        assert 'probe(s) received HTTP 401' in text
    else:
        assert 'unverified authentication' in text
    if auth and tier != 'executive':
        assert '&lt;img src=x&gt;' in report and '<img src=x>' not in report
        assert 'Not reported or enumeration empty' in text


def test_mcp_technical_report_tools_are_advertisements_not_proven_access():
    report = server._build_mcp_report_html([dict(host='host', port=1, source='network',
        auth_status='none', tools=['exec<img src=x>'])], 'technical')
    assert 'Reported advertised tools:' in report
    assert 'access not established' in report
    assert 'accessible with no auth' not in report
    assert 'exec&lt;img src=x&gt;' in report and '<img src=x>' not in report


def test_email_reassignment_excludes_old_report(monkeypatch, tmp_path):
    store = AgentStore(tmp_path / 'reports.db')
    store.upsert_report('d', 'host', {'findings': [{'check_id': 'old-secret', 'status': 'FAIL'}]}, client_org_id='old')
    store.set_device_client_org('d', 'new')
    monkeypatch.setattr(server, '_get_store', lambda _: store)
    monkeypatch.setattr(alerts, 'load_alert_config', lambda _: {'email': {'smtp_host': 'h', 'smtp_user': 'u'}})
    send = Mock(return_value=True)
    monkeypatch.setattr(alerts, 'send_email_with_attachment', send)
    assert server.send_client_org_report('c', 'new', 'New', 'x')[0]
    assert b'old-secret' not in send.call_args.args[-2]
    store.upsert_report('d', 'host', {'findings': [{'check_id': 'new-finding', 'status': 'WARN'}]}, client_org_id='new')
    assert server.send_client_org_report('c', 'new', 'New', 'x')[0]
    assert b'new-finding' in send.call_args.args[-2]


def test_device_csv_http_gate_and_org_binding(handler, monkeypatch, tmp_path):
    store = AgentStore(tmp_path / 'devices.db')
    store.upsert_report('a', 'host-a', {'findings': [{'check_id': 'own'}]}, client_org_id='org-a')
    store.upsert_report('b', 'host-b', {'findings': [{'check_id': 'other'}]}, client_org_id='org-b')
    handler._require_dashboard_auth = lambda: True
    handler._session_user = lambda: {'role': 'client_viewer', 'client_org_id': 'org-a', 'customer_id': 'c'}
    handler._store = lambda: store
    monkeypatch.setattr(server, '_get_registry', lambda: SimpleNamespace(get_client_org=lambda _: {'active': True, 'customer_id': 'c'}))
    handler.path = '/fleet/device/a/report.csv?client_org=org-b'
    handler._do_GET_inner()
    assert handler.status == 200 and b'own' in handler.wfile.getvalue()
    handler.wfile = io.BytesIO()
    handler.path = '/fleet/device/b/report.csv?client_org=org-b'
    handler._do_GET_inner()
    assert handler.status == 404 and b'other' not in handler.wfile.getvalue()
    handler.path = '/fleet/device/a/dashboard'
    handler._do_GET_inner()
    assert handler.status == 403


def test_device_csv_http_requires_dashboard_auth(handler):
    handler.path = '/fleet/device/a/report.csv'
    handler._require_dashboard_auth = Mock(return_value=False)
    handler._store = Mock(side_effect=AssertionError('unauthenticated store access'))
    handler._do_GET_inner()
    handler._require_dashboard_auth.assert_called_once()
    handler._store.assert_not_called()


def test_fleet_technical_csv_requires_license(handler, monkeypatch):
    handler.path = '/api/fleet/report?fmt=csv&tier=technical'
    handler._store = Mock(side_effect=AssertionError('unlicensed store access'))
    monkeypatch.setattr(server, '_has_technical_reports', lambda: False)
    handler._api_fleet_report()
    assert handler.status == 402
    handler._store.assert_not_called()


@pytest.mark.parametrize('tier', ['executive', 'ciso', 'technical'])
def test_legacy_fleet_csv_schema_and_all_statuses(handler, tier):
    handler.path = '/api/fleet/report?fmt=csv&tier=' + tier
    handler._scoped_client_org = lambda: None
    handler._store = lambda: SimpleNamespace(list_devices=lambda **_: [
        {'device_id': 'a', 'hostname': 'host', 'platform': 'linux'},
        {'device_id': 'b', 'hostname': 'empty', 'platform': 'linux'}])
    handler._authorized_device_report = lambda device_id, *_: (
        {'findings': [{'check_id': 'A', 'status': 'FAIL'}, {'check_id': 'B', 'status': 'PASS'}]}
        if device_id == 'a' else {})
    handler._api_fleet_report()
    rows = list(csv.reader(io.StringIO(handler.wfile.getvalue().decode())))
    assert rows[0] == ['Device', 'Platform', 'Last Seen', 'Check ID', 'Title', 'Status', 'Severity']
    assert [r[3] for r in rows[1:]] == ['A', 'B', '']


def test_dashboard_mcp_discovery_controls_disabled():
    page = server._build_fleet_html([], store=None)
    assert 'MCP discovery disabled' in page
    assert 'MCP discovery disabled: safe reassignment cannot be guaranteed' in page
    assert 'disabled' in re.search(r'<button[^>]*>MCP discovery disabled</button>', page)[0]


def test_tiered_csv_controls_are_opted_in():
    source = Path(server.__file__).read_text()
    assert "'csv_view': 'tiered'" in source
    assert '&fmt=csv&csv_view=tiered' in source


def test_device_csv_http_license_and_cross_org(handler, monkeypatch, tmp_path):
    store = AgentStore(tmp_path / 'license.db')
    store.upsert_report('own', 'host', {'findings': [{'details': 'private'}]}, client_org_id='org-a')
    store.upsert_report('other', 'other', {'findings': [{'details': 'secret'}]}, client_org_id='org-b')
    handler._require_dashboard_auth = lambda: True
    handler._session_user = lambda: {'role': 'client_viewer', 'client_org_id': 'org-a', 'customer_id': 'c'}
    handler._store = lambda: store
    monkeypatch.setattr(server, '_get_registry', lambda: SimpleNamespace(get_client_org=lambda _: {'active': True, 'customer_id': 'c'}))
    monkeypatch.setattr(server, '_has_technical_reports', lambda: False)
    handler.path = '/fleet/device/own/report.csv'
    handler._do_GET_inner()
    assert handler.status == 402 and b'private' not in handler.wfile.getvalue()
    monkeypatch.setattr(server, '_has_technical_reports', lambda: True)
    handler.wfile = io.BytesIO()
    handler.path = '/fleet/device/other/report.csv'
    handler._do_GET_inner()
    assert handler.status == 404 and b'secret' not in handler.wfile.getvalue()


def _post_verify(handler, payload, *, length=None):
    data = json.dumps(payload).encode()
    handler.path = '/api/verify'
    handler.headers = {'Content-Length': str(len(data) if length is None else length)}
    handler.rfile = io.BytesIO(data)
    handler.wfile = io.BytesIO()
    handler._do_POST_inner()
    return json.loads(handler.wfile.getvalue())


def test_verify_post_large_content_and_legacy_get(handler, monkeypatch, tmp_path):
    monkeypatch.setattr(output.signing, '_key_path', lambda: tmp_path / 'key')
    handler._require_dashboard_auth = lambda: True
    handler._browser_origin_allowed = lambda: True
    handler._session_user = lambda: {'role': 'viewer', 'client_org_id': None}
    content = ' \n' + ('private finding ' * 10000) + '\n '
    _, sig = output.signing.sign_content(content)
    result = _post_verify(handler, {'sig': sig, 'content': content})
    assert handler.status == 200 and result['valid'] is True
    result = _post_verify(handler, {'sig': '0' * 64, 'content': content})
    assert handler.status == 200 and result['valid'] is False
    result = _post_verify(handler, {'sig': 'not hex', 'content': content})
    assert handler.status == 400 and 'error' in result
    _, sig = output.signing.sign_content('legacy')
    handler.path = '/api/verify?' + urlencode({'sig': sig, 'content': 'legacy'})
    handler.wfile = io.BytesIO()
    handler._do_GET_inner()
    assert handler.status == 200 and json.loads(handler.wfile.getvalue())['valid']


def test_verify_post_auth_scope_origin_and_size(handler, monkeypatch):
    handler._session_user = lambda: {'role': 'viewer', 'client_org_id': None}
    handler._browser_origin_allowed = lambda: True
    handler._require_dashboard_auth = Mock(return_value=False)
    handler.path = '/api/verify'
    handler.rfile = Mock()
    handler._do_POST_inner()
    handler.rfile.read.assert_not_called()
    handler._require_dashboard_auth = lambda: True
    handler._browser_origin_allowed = lambda: False
    handler._do_POST_inner()
    assert handler.status == 403
    handler._browser_origin_allowed = lambda: True
    handler._session_user = lambda: {'role': 'client_viewer', 'client_org_id': 'org', 'customer_id': 'c'}
    monkeypatch.setattr(server, '_get_registry', lambda: SimpleNamespace(get_client_org=lambda _: {'active': True, 'customer_id': 'c'}))
    handler.wfile = io.BytesIO()
    handler._do_POST_inner()
    assert handler.status == 403
    handler._session_user = lambda: {'role': 'viewer', 'client_org_id': None}
    assert 'error' in _post_verify(handler, {'sig': '0' * 64, 'content': 'x'}, length=1024 * 1024 + 1)
    assert handler.status == 413 and handler.rfile.tell() == 0 and handler.close_connection
    assert 'error' in _post_verify(handler, {'sig': '0' * 64, 'content': 'x'}, length=-1)
    assert handler.status == 400
    assert 'error' in _post_verify(handler, {'sig': '0' * 64, 'content': 'x'}, length=1000)
    assert handler.status == 400
    handler.headers = {'Transfer-Encoding': 'chunked', 'Content-Length': '1'}
    handler.rfile = Mock()
    handler.wfile = io.BytesIO()
    handler._do_POST_inner()
    assert handler.status == 400 and handler.close_connection
    handler.rfile.read.assert_not_called()


@pytest.mark.parametrize('value', ['=1+1', ' +cmd', '\t@cmd', '\rhello', '\x00-1', '\u200b=1'])
def test_evidence_inventory_and_approval_csv_formula_safety(handler, monkeypatch, tmp_path, value):
    monkeypatch.setattr(server, '_has_evidence_package', lambda: True)
    monkeypatch.setattr(output.signing, '_key_path', lambda: tmp_path / 'key')
    item = {'id': value, 'host': value, 'port': value, 'service': value, 'models': [value],
            'source': value, 'approval_status': value, 'approved_by': value}
    event = {'id': value, 'shadow_id': value, 'host': value, 'port': value, 'service': value,
             'from_status': value, 'to_status': value, 'changed_by': value, 'ip_address': value}
    handler._store = lambda: SimpleNamespace(list_devices=lambda: [], list_inventory=lambda: [item],
                                              get_all_approval_events=lambda: [event])
    handler._api_evidence_export()
    assert handler.status == 200
    with zipfile.ZipFile(io.BytesIO(handler.wfile.getvalue())) as zf:
        for name in ('ai_asset_inventory.csv', 'ai_asset_approval_log.csv'):
            row = list(csv.reader(io.StringIO(zf.read(name).decode(), newline='')))[1]
            assert "'" + value in row
            assert value not in row


def test_email_coverage_counts_and_exclusion_warning(monkeypatch):
    devices = [{'device_id': 'a', 'hostname': 'covered'}, {'device_id': 'b', 'hostname': 'excluded'}]
    store = SimpleNamespace(list_devices=lambda **_: devices,
                            list_device_risk_summaries=lambda **_: [{'device_id': 'a', 'report_id': 1, 'expires_at': time.time() + 3600}],
                            get_device_risk_report=lambda *a, **kw: {'findings': []})
    monkeypatch.setattr(server, '_get_store', lambda _: store)
    monkeypatch.setattr(alerts, 'load_alert_config', lambda _: {'email': {'smtp_host': 'h', 'smtp_user': 'u'}})
    send = Mock(return_value=True)
    monkeypatch.setattr(alerts, 'send_email_with_attachment', send)
    assert server.send_client_org_report('c', 'org', 'Org', 'x')[0]
    body = send.call_args.args[3]
    assert '2 device(s)' in body and '1 covered' in body and '1 excluded' in body
    assert 'Review excluded devices' in body and 'no action needed' not in body
    assert len(list(csv.reader(io.StringIO(send.call_args.args[-2].decode())))) == 1
    store.list_device_risk_summaries = lambda **_: []
    assert server.send_client_org_report('c', 'org', 'Org', 'x')[0]
    body = send.call_args.args[3]
    assert '0 covered' in body and '2 excluded' in body and 'Review excluded devices' in body


@pytest.mark.parametrize('org', ['org-a', 'org &+/#?', '__unassigned__'])
def test_dashboard_downloads_carry_scope_and_server_limits_results(handler, monkeypatch, tmp_path, org):
    page = server._build_fleet_html([], store=None)
    js = _largest_script(page)
    functions = '\n'.join(re.search(r'(?:async )?function ' + name + r'\(.*?^}', js, re.S | re.M)[0]
                          for name in ('_rptProfileParam', '_rptOrgParam', '_rptFilterParam', 'rptDownloadCsv', 'downloadFleetReport'))
    script = ("const window={location:{search:" + json.dumps('?' + urlencode({'client_org': org})) + "}};"
              "const document={querySelectorAll:()=>[]};const urls=[];"
              "const fetch=async u=>{urls.push(u);return {ok:false,text:async()=>''}};"
              "const alert=()=>{};" + functions +
              "\n(async()=>{await rptDownloadCsv('technical',{textContent:''});"
              "await downloadFleetReport('technical',{textContent:''});console.log(JSON.stringify(urls))})()")
    urls = json.loads(subprocess.run(['node', '-e', script], capture_output=True, text=True, check=True).stdout)
    assert len(urls) == 2
    store = AgentStore(tmp_path / 'scope.db')
    db_org = '' if org == '__unassigned__' else org
    store.upsert_report('a', 'host-a', {'findings': [{'check_id': 'own', 'status': 'FAIL'}]}, client_org_id=db_org)
    store.upsert_report('b', 'host-b', {'findings': [{'check_id': 'other', 'status': 'FAIL'}]}, client_org_id='org-b')
    handler._require_dashboard_auth = lambda: True
    handler._session_user = lambda: {'role': 'admin', 'client_org_id': None, 'customer_id': 'c'}
    handler._store = lambda: store
    for url in urls:
        assert parse_qs(urlsplit(url).query)['client_org'] == [org]
        handler.path = url
        handler.wfile = io.BytesIO()
        handler._do_GET_inner()
        assert handler.status == 200
        assert b'own' in handler.wfile.getvalue() and b'other' not in handler.wfile.getvalue()


def test_evidence_size_boundary_and_worst_case_post(handler, monkeypatch, tmp_path):
    monkeypatch.setattr(server, '_has_evidence_package', lambda: True)
    monkeypatch.setattr(output.signing, '_key_path', lambda: tmp_path / 'key')
    findings = [{'details': ''}]
    payload = [{'device': 'host', 'findings': findings}]
    def body_for(content):
        return json.dumps({'sig': '0' * 64, 'content': content}, ensure_ascii=True, separators=(',', ':')).encode()
    def content_for(size):
        findings[0]['details'] = '\\"\n\u2603' * size
        return json.dumps(payload, sort_keys=True, ensure_ascii=True)
    low, high = 0, 1024 * 1024
    while low < high:
        mid = (low + high + 1) // 2
        if len(body_for(content_for(mid))) <= server._VERIFY_MAX_BODY:
            low = mid
        else:
            high = mid - 1
    content_for(low)
    store = SimpleNamespace(list_devices=lambda: [{'device_id': 'd', 'hostname': 'host', '_report': {'findings': findings}}],
                            list_inventory=lambda: [], get_all_approval_events=lambda: [])
    handler._store = lambda: store
    handler.path = '/api/fleet/evidence-export'
    handler._api_evidence_export()
    assert handler.status == 200
    with zipfile.ZipFile(io.BytesIO(handler.wfile.getvalue())) as bundle:
        manifest = json.loads(bundle.read('manifest.json'))
        content = bundle.read(manifest['signed_file']).decode()
    assert len(content) > 170 * 1024
    assert 'Origin or Referer' in manifest['note'] and '1 MiB' in manifest['note']
    body = json.dumps({'sig': manifest['signature'], 'content': content}, ensure_ascii=True, separators=(',', ':')).encode()
    assert len(body) <= 1024 * 1024
    assert len(body) > 1024 * 1024 - 64
    handler.path = '/api/verify'
    handler.headers = {'Content-Length': str(len(body))}
    handler.rfile = io.BytesIO(body)
    handler.wfile = io.BytesIO()
    handler._require_dashboard_auth = lambda: True
    handler._browser_origin_allowed = lambda: True
    handler._session_user = lambda: {'role': 'viewer', 'client_org_id': None}
    handler._do_POST_inner()
    assert handler.status == 200 and json.loads(handler.wfile.getvalue())['valid']
    content_for(low + 1)
    assert len(body_for(json.dumps(payload, sort_keys=True, ensure_ascii=True))) > server._VERIFY_MAX_BODY
    handler.path = '/api/fleet/evidence-export'
    handler.wfile = io.BytesIO()
    handler._api_evidence_export()
    assert handler.status == 413
    assert b'verifiable size limit' in handler.wfile.getvalue()
    assert not handler.wfile.getvalue().startswith(b'PK')


def test_email_excludes_actual_stale_bound_report(monkeypatch, tmp_path):
    store = AgentStore(tmp_path / 'stale.db')
    store.upsert_report('stale', 'old-host', {'findings': [{'check_id': 'old-finding', 'status': 'FAIL'}]}, client_org_id='org')
    store.upsert_report('fresh', 'new-host', {'findings': [{'check_id': 'new-finding', 'status': 'WARN'}]}, client_org_id='org')
    with store._conn() as conn:
        conn.execute('UPDATE reports SET received_at=? WHERE device_id=?', (int(time.time()) - 90000, 'stale'))
    assert next(s for s in store.list_device_risk_summaries(client_org_id='org') if s['device_id'] == 'stale')['status'] == 'Stale'
    monkeypatch.setattr(server, '_get_store', lambda _: store)
    monkeypatch.setattr(alerts, 'load_alert_config', lambda _: {'email': {'smtp_host': 'h', 'smtp_user': 'u'}})
    send = Mock(return_value=True)
    monkeypatch.setattr(alerts, 'send_email_with_attachment', send)
    assert server.send_client_org_report('c', 'org', 'Org', 'x')[0]
    body, attachment = send.call_args.args[3], send.call_args.args[-2]
    assert '2 device(s)' in body and '1 covered' in body and '1 excluded' in body and '1 with stale reports' in body
    assert 'Review excluded devices' in body
    assert b'new-finding' in attachment and b'old-finding' not in attachment


@pytest.mark.parametrize('tier', ['executive', 'ciso', 'technical'])
def test_tiered_fleet_csv_filters_status_and_severity_without_affecting_legacy(handler, tier):
    handler._scoped_client_org = lambda: None
    handler._store = lambda: SimpleNamespace(list_devices=lambda **_: [{'device_id': 'd', 'hostname': 'host'}])
    handler._authorized_device_report = lambda *args: {'findings': [
        {'check_id': 'chosen', 'status': 'FAIL', 'severity': 'HIGH', 'details': 'chosen-details'},
        {'check_id': 'wrong-severity', 'status': 'FAIL', 'severity': 'MEDIUM'},
        {'check_id': 'wrong-status', 'status': 'WARN', 'severity': 'CRITICAL'},
        {'check_id': 'pass', 'status': 'PASS', 'severity': 'HIGH'}]}
    handler.path = '/api/fleet/report?fmt=csv&csv_view=tiered&tier=' + tier + '&status=fail&sev=ch'
    handler._api_fleet_report()
    rows = list(csv.reader(io.StringIO(handler.wfile.getvalue().decode())))
    if tier == 'executive':
        assert rows[1] == ['1', '1', '0', '0', '0']
    else:
        assert len(rows) == 2 and 'chosen' in rows[1]
        if tier == 'technical':
            assert 'chosen-details' in rows[1]
    handler.wfile = io.BytesIO()
    handler.path = '/api/fleet/report?fmt=csv&tier=' + tier + '&status=fail&sev=ch'
    handler._api_fleet_report()
    text = handler.wfile.getvalue().decode()
    assert all(value in text for value in ('chosen', 'wrong-severity', 'wrong-status', 'pass'))


def test_report_csv_link_preserves_filters():
    page = server._build_fleet_report_html([], 'technical', status_filter='warn', sev_filter='med', client_org='org-a')
    link = html.unescape(re.search(r'href="([^"]+csv_view=tiered[^"]*)"', page)[1])
    query = parse_qs(urlsplit(link).query)
    assert query['client_org'] == ['org-a'] and query['status'] == ['warn'] and query['sev'] == ['med']


def test_ciso_explicit_pass_filter_and_severity_bucket(handler):
    handler._scoped_client_org = lambda: None
    handler._store = lambda: SimpleNamespace(list_devices=lambda **_: [{'device_id': 'd', 'hostname': 'host'}])
    handler._authorized_device_report = lambda *args: {'findings': [
        {'check_id': 'pass-low', 'status': 'PASS', 'severity': 'LOW'},
        {'check_id': 'pass-high', 'status': 'PASS', 'severity': 'HIGH'},
        {'check_id': 'warn-low', 'status': 'WARN', 'severity': 'LOW'}]}
    handler.path = '/api/fleet/report?fmt=csv&csv_view=tiered&tier=ciso&status=pass&sev=li'
    handler._api_fleet_report()
    rows = list(csv.DictReader(io.StringIO(handler.wfile.getvalue().decode())))
    assert [row['check_id'] for row in rows] == ['pass-low']


def test_scoped_device_mcp_and_evidence_generated_requests_fail_closed(handler, monkeypatch, tmp_path):
    org = 'org-a'
    store = AgentStore(tmp_path / 'scoped-exports.db')
    store.upsert_report('device', 'host', {'findings': [{'check_id': 'own', 'status': 'FAIL'}]}, client_org_id=org)
    store.upsert_report('other', 'other-host', {'findings': [{'check_id': 'secret', 'status': 'FAIL'}]}, client_org_id='org-b')
    monkeypatch.setattr(server, '_has_evidence_package', lambda: True)
    page = server._build_fleet_html([], store=None, client_org_id=org)
    assert 'Evidence Package (unavailable)' in page
    assert re.search(r'<button disabled title="Unavailable in an organization-scoped view" class="scan-btn" onclick="rptDownloadMcpCsv', page)
    js = _largest_script(page)
    functions = '\n'.join(re.search(r'(?:async )?function ' + name + r'\(.*?^}', js, re.S | re.M)[0]
                          for name in ('esc', '_rptProfileParam', '_rptOrgParam', 'selectDevice', 'rptDownloadMcpCsv', 'downloadEvidencePackage'))
    script = ("const window={location:{search:'?client_org=org-a'}};const panel={style:{},innerHTML:''};"
              "const document={querySelectorAll:()=>[],getElementById:id=>id==='detail-panel'?panel:null};"
              "const navTo=()=>{};const urls=[];const fetch=async u=>{urls.push(u);return {ok:false,text:async()=>''}};"
              "const alert=()=>{};" + functions + "\n(async()=>{await selectDevice('device');"
              "await rptDownloadMcpCsv('ciso',{textContent:''});await downloadEvidencePackage({textContent:''});"
              "console.log(JSON.stringify({urls,html:panel.innerHTML}))})()")
    result = json.loads(subprocess.run(['node', '-e', script], capture_output=True, text=True, check=True).stdout)
    device_url = html.unescape(re.search(r'href="([^"]+/report.csv[^"]*)"', result['html'])[1])
    urls = [device_url] + [u for u in result['urls'] if '/mcp/report' in u or '/evidence-export' in u]
    assert len(urls) == 3
    assert all(parse_qs(urlsplit(url).query)['client_org'] == [org] for url in urls)
    handler._require_dashboard_auth = lambda: True
    handler._session_user = lambda: {'role': 'admin', 'client_org_id': None, 'customer_id': 'c'}
    handler._store = lambda: store
    handler.path = device_url
    handler._do_GET_inner()
    assert handler.status == 200 and b'own' in handler.wfile.getvalue()
    store.set_device_client_org('device', 'org-b')
    store.upsert_report('device', 'host', {'findings': [{'check_id': 'reassigned-secret', 'status': 'FAIL'}]}, client_org_id='org-b')
    for url in urls:
        handler.path = url
        handler.wfile = io.BytesIO()
        handler._do_GET_inner()
        assert handler.status in (403, 404)
        assert b'secret' not in handler.wfile.getvalue()
