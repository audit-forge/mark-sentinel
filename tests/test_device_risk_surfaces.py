"""HTTP and rendered-JavaScript boundaries for report-derived device summaries."""

import html
import json
import re
import shutil
import subprocess
import time
from urllib.parse import parse_qs, quote, urlsplit

import pytest

import server
from connectors.device_risk_summary import TTL_SECONDS, present_device_risk_summary
from scripts.check_server_js import _largest_script
from storage import AgentStore
from .test_device_risk_summary import NOW, finding, payload, project
from .test_server_security_boundaries import dashboard


def report(*findings, **extra):
    data = payload(*findings, **extra)
    data['observed_at'] = int(time.time())
    return data


def register(dashboard, query='', role='admin'):
    response = dashboard.request('GET', '/api/fleet/risk-register' + query, role=role)
    assert response.status == 200, response.body
    data = json.loads(response.body)
    assert data['count'] == len(data['entries'])
    assert isinstance(data['device_summaries'], list)
    assert type(data['treatments_available']) is bool
    return data


@pytest.mark.parametrize('query,ids,scope', [
    ('', {'a', 'b', 'c'}, None),
    ('?client_org=all', {'a', 'b', 'c'}, None),
    ('?client_org=org-a', {'a'}, 'org-a'),
    ('?client_org=org-b', {'b'}, 'org-b'),
    ('?client_org=__unassigned__', {'c'}, ''),
    ('?client_org=org', set(), 'org'),
    ('?client_org=%27%20OR%201%3D1--', set(), "' OR 1=1--"),
])
def test_register_scope_applies_to_both_projections(dashboard, monkeypatch, query, ids, scope):
    store = dashboard.store
    for device, org in [('a', 'org-a'), ('b', 'org-b'), ('c', None)]:
        store.upsert_report(device, 'same hostname', report(finding(check_id=device)), client_org_id=org)
    calls = []
    for name in ('get_risk_register', 'list_device_risk_summaries'):
        original = getattr(store, name)

        def read(client_org_id=None, _name=name, _original=original):
            calls.append((_name, client_org_id))
            return _original(client_org_id=client_org_id)

        monkeypatch.setattr(store, name, read)
    data = register(dashboard, query)
    assert {d['device_id'] for d in data['device_summaries']} == ids
    assert {e['check_id'] for e in data['entries']} == ids
    assert all(d['hostname'] == 'same hostname' for d in data['device_summaries'])
    assert calls == [('get_risk_register', scope), ('list_device_risk_summaries', scope)]
    assert data['treatments_available'] is (scope is None)


@pytest.mark.parametrize('role', ['admin', 'customer_admin', 'super_admin', 'viewer'])
@pytest.mark.parametrize('query', ['', '?client_org=scope', '?client_org=__unassigned__'])
def test_treatments_require_admin_and_unfiltered_scope(dashboard, role, query):
    data = register(dashboard, query, role)
    assert data['treatments_available'] is (role != 'viewer' and not query)


def test_client_viewer_route_is_not_widened(dashboard):
    for query in ('', '?client_org=all', '?client_org=__unassigned__'):
        assert dashboard.request('GET', '/api/fleet/risk-register' + query, role='client_viewer').status == 403


def test_mobile_navigation_and_tables_keep_independent_scroll_containers(dashboard):
    response = dashboard.request('GET', '/', role='admin')
    assert response.status == 200
    page = response.body.decode()
    assert '@media(max-width:760px)' in page
    assert '#app{flex-direction:column}' in page
    assert '#sidebar{width:100%;height:auto;max-height:30vh}' in page
    assert '#sidebar .sb-nav>div:not(.sb-group-collapse){display:contents!important}' in page
    assert '#sidebar .sb-nav>div>span{white-space:nowrap;flex-shrink:0}' in page
    assert '#main{padding:16px;overflow-x:hidden}' in page
    assert 'id="rr-devices" style="overflow-x:auto;' in page
    assert 'id="rr-body" style="overflow-x:auto"' in page
    assert 'href="/logout"' in page


def test_customer_store_is_selected_by_authenticated_session(dashboard, monkeypatch, tmp_path):
    other = dashboard.registry.create_customer('Other synthetic tenant')
    user = dashboard.registry.create_user(other['id'], 'other@example.test', 'correct-password', role='admin')
    dashboard.cookies['other'] = 'sentinel_session=' + dashboard.registry.create_session(
        user['id'], other['id'], user['email'])
    stores = {dashboard.customer['id']: dashboard.store, other['id']: AgentStore(tmp_path / 'other.db')}
    for customer_id, store in stores.items():
        store.upsert_report('shared-id', 'shared-host', report(finding(check_id=customer_id)), client_org_id='scope')
    selected = []

    def get_store(customer_id='default'):
        selected.append(customer_id)
        return stores[customer_id]

    monkeypatch.setattr(server, '_get_store', get_store)
    # Bound process: the configured tenant's admin session reaches its own store.
    data = register(dashboard, '?client_org=scope', 'admin')
    customer_id = dashboard.customer['id']
    assert [e['check_id'] for e in data['entries']] == [customer_id]
    assert data['device_summaries'][0]['findings'][0]['check_id'] == customer_id
    assert selected[-1] == customer_id
    # A session for a different customer is rejected rather than routed to another store.
    assert dashboard.request('GET', '/api/fleet/risk-register?client_org=scope', role='other').status == 403


def test_empty_fleet_and_device_without_report_are_explicit(dashboard):
    assert register(dashboard)['device_summaries'] == []
    now = int(time.time())
    with dashboard.store._conn() as conn:
        conn.execute('INSERT INTO devices(device_id,hostname,first_seen,last_seen) VALUES(?,?,?,?)',
                     ('empty', 'Waiting host', now, now))
    data = register(dashboard)
    assert data['entries'] == []
    device, = data['device_summaries']
    assert (device['device_id'], device['status'], device['report_id']) == ('empty', 'NoReport', None)
    assert device['findings'] == []


def test_register_get_does_not_write_database(dashboard, monkeypatch):
    store = dashboard.store
    store.upsert_report('dev', 'host', report(finding()))
    original = store._conn
    statements = []

    def readonly():
        conn = original()
        conn.execute('PRAGMA query_only=ON')
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(store, '_conn', readonly)
    assert register(dashboard)['device_summaries'][0]['counts']['fail'] == 1
    assert statements
    assert not any(sql.lstrip().upper().startswith(
        ('INSERT', 'UPDATE', 'DELETE', 'REPLACE', 'CREATE', 'ALTER', 'DROP')) for sql in statements)


@pytest.mark.parametrize('method', ['get_risk_register', 'list_device_risk_summaries'])
def test_read_failure_is_generic_503(dashboard, monkeypatch, method):
    def fail(*args, **kwargs):
        raise RuntimeError('/private/database password=do-not-disclose')

    monkeypatch.setattr(dashboard.store, method, fail)
    response = dashboard.request('GET', '/api/fleet/risk-register')
    assert response.status == 503
    assert json.loads(response.body) == {'error': 'risk register unavailable'}
    assert b'private' not in response.body and b'Traceback' not in response.body


@pytest.fixture
def rendered_script(dashboard):
    response = dashboard.request('GET', '/')
    assert response.status == 200
    page = response.body.decode()
    assert 'Device Risk Summary' in page
    assert 'id="rr-devices"' in page
    script = _largest_script(page)
    load = script.split('async function loadRiskRegister()', 1)[1].split('\nfunction ', 1)[0]
    assert "fetch('/api/fleet/risk-register' + window.location.search)" in load
    assert re.search(r'if\s*\(!r\.ok\)', load)
    assert load.index('!r.ok') < load.index('r.json()')
    return script


@pytest.fixture
def render_summaries(rendered_script):
    node = shutil.which('node')
    if not node:
        pytest.skip('Node.js is required to execute the actual dashboard renderer')
    # Slice complete top-level declarations, not a copy of their implementation.
    functions = []
    for name in ('esc', 'renderDeviceRiskSummaries'):
        start = rendered_script.index('function ' + name + '(')
        end = rendered_script.index('\n}', start) + 2
        functions.append(rendered_script[start:end])

    def render(devices, search=''):
        harness = """
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const el = {innerHTML:'', textContent:''};
const document = {getElementById(id) {
  if (id !== 'rr-devices') throw new Error('Unexpected DOM access: ' + id);
  return el;
}};
const window = {location:{search:input.search}};
""" + '\n'.join(functions) + """
renderDeviceRiskSummaries(input.devices);
process.stdout.write(JSON.stringify(el));
"""
        result = subprocess.run([node, '-e', harness], input=json.dumps(dict(devices=devices, search=search)),
                                text=True, capture_output=True, timeout=10, check=True)
        output = json.loads(result.stdout)
        return output['innerHTML'] or output['textContent']

    return render


@pytest.mark.parametrize('partial', [False, True])
def test_render_coverage_severity_counts_and_findings(render_summaries, partial):
    data = payload(finding(), finding('WARN', 'CRITICAL', 'W'), finding('PASS', 'LOW', 'P'))
    if partial:
        data['scan_coverage'].update(expected_scans=2, failed_scans=1)
    output = render_summaries([project(data)])
    assert ('Incomplete scan coverage' if partial else 'Requested scans completed') in output
    assert ('1 of 2 requested scans completed; 1 failed' if partial else
            '1 of 1 requested scans completed; 0 failed') in output
    assert '1 failed, 1 warnings' in output and '1 high' in output
    assert 'Highest Reported Failure' in output
    assert 'HIGH failure' in output and ': Reported check - Warning' in output
    assert 'CRITICAL failure' not in output
    assert 'risk score' not in output.lower() and 'risk_score' not in output
    assert 'not independently attested' in output


def test_render_pass_only_is_not_safety_assurance(render_summaries):
    output = render_summaries([project(payload(finding('PASS')))])
    assert 'No failures or warnings in evaluated checks' in output
    assert '1 passed' in output
    assert 'not all applicable device controls' in output
    assert not re.search(r'\b(safe|secure|healthy|risk.free)\b', output, re.I)


def test_render_warning_is_not_failure_and_same_hostname_keeps_device_identity(render_summaries):
    warning = project(payload(finding('WARN', 'CRITICAL')))
    warning.update(device_id='warning-device', hostname='shared hostname')
    passing = project(payload(finding('PASS')))
    passing.update(device_id='passing-device', hostname='shared hostname')
    output = render_summaries([warning, passing])
    assert output.count('<strong>shared hostname</strong>') == 2
    assert 'warning-device' in output and 'passing-device' in output
    assert 'Warnings reported' in output and '0 failed, 1 warnings' in output
    assert ': Reported check - Warning' in output
    assert 'CRITICAL failure' not in output and 'Failures reported' not in output
    assert 'View source report' in output


def test_render_unknown_no_report_stale_and_empty_are_distinct(render_summaries):
    no_report = present_device_risk_summary(dict(device_id='empty', hostname='Empty'), now=NOW)
    cases = [(project(payload()), 'Unknown', 'No evaluated checks were supplied.'),
             (no_report, 'No report', 'Waiting for a scan report.'),
             (project(payload(finding()), now=NOW + TTL_SECONDS), 'Results expired',
              'Previous report expired; waiting for a fresh scan.')]
    for device, label, reason in cases:
        output = render_summaries([device])
        assert label in output and reason in output
        assert 'Unavailable' in output
        assert 'No failures or warnings in evaluated checks' not in output
    assert render_summaries([]) == 'No devices in the selected scope.'


def test_render_escapes_untrusted_fields_and_encodes_exact_source_link(render_summaries):
    malicious = '<img src=x onerror="alert(1)"><script>bad()</script>'
    device = project(payload(dict(finding(), title=malicious)))
    device.update(device_id='dev /?&' + malicious, hostname=malicious)
    output = render_summaries([device], '?client_org=scope%20%26%20one')
    assert '<script' not in output.lower() and '<img' not in output.lower()
    assert '&lt;img' in output and '&lt;script&gt;' in output
    assert '&quot;alert(1)&quot;' in output
    link, = re.findall(r'href="([^"]+)"', output)
    parsed = urlsplit(html.unescape(link))
    assert parsed.path == '/fleet/device/' + quote(device['device_id'], safe="~()*!.'-_") + '/dashboard'
    assert parse_qs(parsed.query) == {'client_org': ['scope & one'], 'report_id': ['1']}


def test_source_report_is_exact_scoped_snapshot_not_latest(dashboard, monkeypatch):
    store = dashboard.store
    store.upsert_report('dev', 'host', report(dict(finding(), title='ORIGINAL-SNAPSHOT')), client_org_id='scope')
    report_id = register(dashboard, '?client_org=scope')['device_summaries'][0]['report_id']
    store.upsert_report('dev', 'host', report(dict(finding(), title='NEWER-SNAPSHOT')))
    calls = []
    original = store.get_device_risk_report

    def exact(device_id, requested, client_org_id=None):
        calls.append((device_id, requested, client_org_id))
        return original(device_id, requested, client_org_id=client_org_id)

    monkeypatch.setattr(store, 'get_device_risk_report', exact)
    response = dashboard.request('GET', f'/fleet/device/dev/dashboard?report_id={report_id}&client_org=scope')
    assert response.status == 200, response.body
    assert calls == [('dev', report_id, 'scope')]
    assert b'ORIGINAL-SNAPSHOT' in response.body
    assert b'NEWER-SNAPSHOT' not in response.body


@pytest.mark.parametrize('report_id', ['0', '-1', 'nope', '1.5', '9223372036854775808', '999999'])
def test_invalid_source_report_id_is_404(dashboard, report_id):
    dashboard.store.upsert_report('dev', 'host', report(finding()), client_org_id='scope')
    assert dashboard.request('GET', f'/fleet/device/dev/dashboard?report_id={report_id}&client_org=scope').status == 404


def test_source_report_rejects_wrong_org_device_and_move_back(dashboard):
    store = dashboard.store
    store.upsert_report('dev', 'host', report(finding()), client_org_id='scope')
    report_id = register(dashboard)['device_summaries'][0]['report_id']
    store.upsert_report('other', 'host', report(finding()), client_org_id='scope')
    path = f'/fleet/device/dev/dashboard?report_id={report_id}&client_org='
    assert dashboard.request('GET', path + 'outside').status == 404
    assert dashboard.request('GET', f'/fleet/device/other/dashboard?report_id={report_id}&client_org=scope').status == 404
    for org in ('moved', 'scope'):
        store.set_device_client_org('dev', org)
        assert dashboard.request('GET', path + org).status == 404
    store.upsert_report('dev', 'host', report(dict(finding(), title='FRESH-SNAPSHOT')))
    fresh = next(d for d in register(dashboard)['device_summaries'] if d['device_id'] == 'dev')
    assert fresh['report_id'] != report_id
    assert dashboard.request('GET', path + 'scope').status == 404
    response = dashboard.request('GET', f"/fleet/device/dev/dashboard?report_id={fresh['report_id']}&client_org=scope")
    assert response.status == 200, response.body
    assert b'FRESH-SNAPSHOT' in response.body
