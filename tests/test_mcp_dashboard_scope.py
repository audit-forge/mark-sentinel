import io
import subprocess
from types import SimpleNamespace

import pytest

import server
from storage import AgentStore


@pytest.fixture
def env(tmp_path, monkeypatch):
    store = AgentStore(tmp_path / 'fleet.db')
    for device, org in [('a', 'a'), ('b', 'b'), ('u', '')]:
        store.upsert_report(device, device, {}, client_org_id=org)
        store.upsert_mcp_server(device, device, device, 1, '', [])
    store.upsert_mcp_server('orphan', 'orphan', 'orphan', 1, '', [])
    h = object.__new__(server._Handler)
    h.user = {'role': 'admin', 'customer_id': 'customer', 'client_org_id': None}
    h._session_user = lambda: h.user
    h._store = lambda: store
    h._agent_registry_store = lambda: store
    h._json = lambda data, code=200: setattr(h, 'response', (code, data))
    h.path = '/api/fleet/mcp'
    monkeypatch.setattr(server, '_get_registry', lambda: SimpleNamespace(
        get_client_org=lambda org: {'active': org in ('a', 'b'), 'customer_id': 'customer' if org != 'foreign' else 'other'}))
    return h, store


@pytest.mark.parametrize('scope,expected', [('a', ['a']), ('b', ['b']), ('__unassigned__', ['u']), ('all', ['a', 'b', 'u', 'orphan'])])
def test_list_scoped_through_existing_device(env, scope, expected):
    h, _ = env
    h.path += '?client_org=' + scope
    h._api_fleet_mcp()
    assert sorted(x['host'] for x in h.response[1]['servers']) == sorted(expected)


def test_dismiss_is_scoped_and_reassignment_removes_old_findings(env):
    h, store = env
    ids = {r['host']: r['id'] for r in store.list_mcp_servers()}
    h.path += '?client_org=a'
    h._api_fleet_mcp_dismiss(str(ids['b']))
    assert h.response[1]['status'] == 'not_found'
    h._api_fleet_mcp_dismiss('all')
    assert h.response[1]['count'] == 1
    assert {r['host'] for r in store.list_mcp_servers()} == {'b', 'u', 'orphan'}
    store.set_device_client_org('b', 'a')
    assert not store.list_mcp_servers(client_org_id='a')


def test_pinned_session_wins_and_discovery_disabled(env):
    h, store = env
    h.user['client_org_id'] = 'a'
    h.path += '?client_org=b'
    h._api_fleet_mcp_discover_all()
    assert h.response[0] == 503 and 'disabled' in h.response[1]['error']
    assert all(store.pending_command_count(device) == 0 for device in ('a', 'b', 'u'))
    h._api_fleet_mcp()
    assert [x['host'] for x in h.response[1]['servers']] == ['a']


@pytest.mark.parametrize('role', ['client_viewer', 'viewer', 'user', 'unknown'])
def test_mutations_deny_non_admin(env, role):
    h, store = env
    h.user['role'] = role
    h._api_fleet_mcp_dismiss('all')
    assert h.response[0] == 403
    h._api_fleet_mcp_discover_all()
    assert h.response[0] == 403
    assert len(store.list_mcp_servers()) == 4


@pytest.mark.parametrize('scope', ['foreign', 'missing'])
def test_invalid_query_scope_denied(env, scope):
    h, _ = env
    h.path += '?client_org=' + scope
    h._api_fleet_mcp()
    assert h.response[0] == 403


def test_client_viewer_read_denied(env):
    h, _ = env
    h.user.update(role='client_viewer', client_org_id='a')
    h._api_fleet_mcp()
    assert h.response[0] == 403
    assert not h._client_viewer_gate('/api/fleet/mcp')


def test_filtered_legacy_store_fails_closed(env, monkeypatch):
    h, _ = env
    h.path += '?client_org=a'
    h._agent_registry_store = lambda: (_ for _ in ()).throw(RuntimeError('ambiguous'))
    h._api_fleet_mcp()
    assert h.response[0] == 503


def test_report_tier_switch_retains_query():
    html = server._build_mcp_report_html([], 'ciso')
    assert "new URLSearchParams(location.search)" in html
    assert "p.set('tier',t)" in html


def test_dashboard_mcp_urls_keep_selected_org():
    import inspect
    text = inspect.getsource(server)
    for path in ('mcp/dismiss/all', "mcp/dismiss/' + id", "mcp' +"):
        line = next(line for line in text.splitlines() if path in line and 'fetch(' in line)
        assert '_rptOrgParam()' in line
    assert 'async function discoverMcp' not in text


@pytest.mark.parametrize('fmt', ['html', 'csv'])
def test_report_filters_before_rendering(env, monkeypatch, fmt):
    h, _ = env
    h.path = '/api/fleet/mcp/report?tier=technical&fmt=' + fmt + '&client_org=a'
    h.wfile = io.BytesIO()
    h.send_response = lambda status: None
    h.send_header = lambda key, value: None
    h.end_headers = lambda: None
    monkeypatch.setattr(server, '_has_technical_reports', lambda: True)
    h._api_fleet_mcp_report()
    data = h.wfile.getvalue().decode()
    assert ('>a<' in data if fmt == 'html' else '\na,1,' in data)
    assert 'orphan' not in data


def test_sql_scope_tracks_move_before_mutation(env):
    _, store = env
    target = next(r['id'] for r in store.list_mcp_servers() if r['host'] == 'b')
    assert not store.dismiss_mcp_server(target, client_org_id='a')
    assert store.dismiss_all_mcp_servers(client_org_id='a') == 1
    assert any(r['id'] == target for r in store.list_mcp_servers(client_org_id='b'))


def test_pending_legacy_discovery_is_removed_on_reassignment(env):
    _, store = env
    with store._conn() as conn:
        conn.execute("INSERT INTO commands (device_id, command, created_at) VALUES ('a', 'discover_mcp', 1)")
    store.enqueue_command('a', 'scan_now')
    store.set_device_client_org('a', 'b')
    with store._conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM commands WHERE device_id='a' AND command='discover_mcp'").fetchone()[0] == 0
    assert store.claim_command('a') == 'scan_now'


def test_report_tier_switch_executes_with_encoded_scope():
    html = server._build_mcp_report_html([], 'ciso')
    script = html.split('function switchTier(t)', 1)[1].split('\n', 1)[0]
    js = "globalThis.location={search:'?client_org=a%26b&fmt=csv',href:''};function switchTier(t)" + script + "\nswitchTier('technical');console.log(location.href);"
    result = subprocess.run(['node', '-e', js], capture_output=True, text=True, check=True)
    assert result.stdout.strip() == '/api/fleet/mcp/report?client_org=a%26b&tier=technical'
