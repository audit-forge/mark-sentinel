"""Dispatched MCP authorization against the real customer-store router."""
import io
import json
from types import SimpleNamespace

import pytest

import server
from storage import AgentStore


@pytest.fixture
def routing(tmp_path, monkeypatch):
    (tmp_path / 'data').mkdir()
    monkeypatch.setattr(server, 'ROOT', tmp_path)
    monkeypatch.setattr(server, '_store_cache', {})
    monkeypatch.delenv('SENTINEL_CUSTOMER_ID', raising=False)
    monkeypatch.setattr(server, '_has_technical_reports', lambda: True)
    monkeypatch.setattr(server, '_get_registry', lambda: SimpleNamespace(
        get_client_org=lambda org: {'active': org in ('org-a', 'org-b'),
                                    'customer_id': 'customer-a' if org == 'org-a' else 'customer-b'},
        get_by_id=lambda _: {}))

    def handler(customer='customer-a', role='admin', pin=None):
        h = object.__new__(server._Handler)
        h.user = {'customer_id': customer, 'role': role, 'client_org_id': pin, 'email': 'test@example.test'}
        h._session_user = lambda: h.user
        h._require_dashboard_auth = lambda: True
        h._browser_origin_allowed = lambda: True
        h.headers = {}
        h.rfile = io.BytesIO()
        h.wfile = io.BytesIO()
        h.send_response = lambda status: setattr(h, 'status', status)
        h.send_header = lambda *args: None
        h.end_headers = lambda: None
        h._send = lambda status, body, ct: (setattr(h, 'status', status), h.wfile.write(body))
        h._json = lambda data, status=200: (setattr(h, 'status', status), h.wfile.write(json.dumps(data).encode()))
        return h

    def request(h, method, path):
        h.path, h.command, h.wfile = path, method, io.BytesIO()
        getattr(h, '_do_' + method + '_inner')()
        return h.status, h.wfile.getvalue().decode()

    return tmp_path, handler, request


def seed(store, device, org, host):
    store.upsert_report(device, device, {}, client_org_id=org)
    store.upsert_mcp_server(device, device, host, 1, '', [])


@pytest.mark.parametrize('query', ['', '?client_org=org-a', '?client_org=__unassigned__'])
@pytest.mark.parametrize('method,path', [
    ('GET', '/api/fleet/mcp'), ('GET', '/api/fleet/mcp/report'),
    ('POST', '/api/fleet/mcp/dismiss/all'), ('POST', '/api/fleet/mcp/dismiss/1'),
    ('POST', '/api/fleet/mcp/discover/all')])
def test_ambiguous_legacy_denied_through_dispatch(routing, method, path, query):
    root, handler, request = routing
    legacy = AgentStore(root / 'data' / 'agents.db')
    seed(legacy, 'device', 'org-a', 'private-legacy-host')
    for customer in ('customer-a', 'customer-b'):
        h = handler(customer)
        # Unassigned is valid for both customers; org-a belongs only to A.
        status, body = request(h, method, path + query)
        assert status == (403 if customer == 'customer-b' and query == '?client_org=org-a' else 503)
        assert 'private-legacy-host' not in body
    assert len(legacy.list_mcp_servers()) == 1
    assert legacy.pending_command_count('device') == 0


def test_bound_dashboard_and_live_stats_read_mcp(routing, monkeypatch):
    root, handler, request = routing
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'customer-a')
    store = AgentStore(root / 'data' / 'agents.db')
    seed(store, 'device', 'org-a', 'dedicated-host')
    h = handler()
    captured = {}
    def build(*args, **kwargs):
        captured.update(mcp=args[2], unavailable=kwargs['mcp_unavailable'])
        return 'dashboard'
    monkeypatch.setattr(server, '_build_fleet_html', build)
    monkeypatch.setattr(server, '_trusted_proxy_token', lambda: '')
    assert request(h, 'GET', '/')[0] == 200
    assert len(captured['mcp']) == 1
    assert captured['unavailable'] is False
    status, body = request(h, 'GET', '/api/fleet/live-stats')
    assert status == 200
    data = json.loads(body)
    assert data['mcp'] == 1


def test_ambiguous_agent_ingestion_fails_closed(routing):
    root, handler, request = routing
    legacy = AgentStore(root / 'data' / 'agents.db')
    seed(legacy, 'device', 'org-a', 'existing')
    h = handler()
    payload = json.dumps({'device_id': 'device', 'hostname': 'host', 'results': [{'host': 'new'}]}).encode()
    h.headers = {'Content-Length': str(len(payload))}
    h.rfile = io.BytesIO(payload)
    h._require_agent_device = lambda _: {'id': 'customer-a', 'client_org_id': 'org-a', 'credential_generation': 0}
    status, _ = request(h, 'POST', '/api/agent/mcp')
    assert status == 503
    assert [r['host'] for r in legacy.list_mcp_servers()] == ['existing']


def test_bound_store_never_delivers_pending_mcp_command(routing, monkeypatch):
    root, handler, request = routing
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'customer-a')
    store = AgentStore(root / 'data' / 'agents.db')
    seed(store, 'device', 'org-a', 'existing')
    with store._conn() as conn:
        conn.execute("INSERT INTO commands (device_id, command, created_at) VALUES ('device', 'discover_mcp', 1)")
    store.enqueue_command('device', 'scan_now')
    h = handler()
    h._require_agent_device = lambda _: {'id': 'customer-a', 'client_org_id': 'org-a', 'credential_generation': 1}
    status, body = request(h, 'GET', '/api/agent/commands/device')
    assert status == 200 and json.loads(body)['command'] == 'scan_now'
    status, body = request(h, 'GET', '/api/agent/commands/device')
    assert status == 200 and json.loads(body)['command'] is None
    assert store.pending_command_count('device') == 1


def test_real_nested_stores_and_dispatched_roles(routing):
    _, handler, request = routing
    a, b = server._get_store('customer-a'), server._get_store('customer-b')
    seed(a, 'a', 'org-a', 'host-a')
    seed(b, 'b', 'org-b', 'host-b')
    h = handler()
    status, body = request(h, 'GET', '/api/fleet/mcp?client_org=org-a')
    assert status == 200 and 'host-a' in body and 'host-b' not in body
    assert request(h, 'GET', '/api/fleet/mcp?client_org=org-b')[0] == 403
    assert request(handler('customer-b'), 'GET', '/api/fleet/mcp')[1].count('host-b') == 1
    for method, path in [('GET', '/api/fleet/mcp'), ('GET', '/api/fleet/mcp/report'),
                         ('POST', '/api/fleet/mcp/dismiss/all'), ('POST', '/api/fleet/mcp/discover/all')]:
        assert request(handler(role='client_viewer', pin='org-a'), method, path)[0] == 403
    assert request(handler(role='viewer'), 'POST', '/api/fleet/mcp/dismiss/all')[0] == 403
    assert request(handler(pin='org-a'), 'GET', '/api/fleet/mcp?client_org=org-b')[0] == 200
    assert request(handler(), 'POST', '/api/fleet/mcp/dismiss/all?client_org=org-a')[0] == 200
    assert len(b.list_mcp_servers()) == 1


def test_dispatched_scope_origin_and_report_contract(routing):
    _, handler, request = routing
    a = server._get_store('customer-a')
    seed(a, 'a', 'org-a', 'org-a-only-host')
    seed(a, 'unassigned', '', 'unassigned-only-host')
    h = handler(pin='org-a')
    for fmt in ('html', 'csv'):
        status, body = request(h, 'GET', '/api/fleet/mcp/report?tier=technical&fmt=' + fmt + '&client_org=__unassigned__')
        assert status == 200 and 'org-a-only-host' in body and 'unassigned-only-host' not in body
    assert request(h, 'POST', '/api/fleet/mcp/dismiss/all?client_org=__unassigned__')[0] == 200
    assert [row['host'] for row in a.list_mcp_servers()] == ['unassigned-only-host']
    h._browser_origin_allowed = lambda: False
    assert request(h, 'POST', '/api/fleet/mcp/discover/all')[0] == 403
    assert a.pending_command_count('a') == 0


@pytest.mark.parametrize('method,path', [
    ('GET', '/api/fleet/mcp'), ('GET', '/api/fleet/mcp/report'),
    ('POST', '/api/fleet/mcp/dismiss/all'), ('POST', '/api/fleet/mcp/discover/all')])
def test_dispatched_mcp_requires_authenticated_session(routing, method, path):
    _, handler, request = routing
    h = handler()
    del h._require_dashboard_auth
    h._session_user = lambda: None
    status, body = request(h, method, path)
    assert status == 401 and 'unauthorized' in body


def test_claimed_discovery_cannot_be_recalled_by_reassignment(routing):
    _, _, _ = routing
    store = server._get_store('customer-a')
    seed(store, 'a', 'org-a', 'host')
    # Model a pre-cutoff delivery; the updated server cannot create or deliver it.
    delivered = 'discover_mcp'
    with store._conn() as conn:
        conn.execute("INSERT INTO commands (device_id, command, created_at, claimed_at) VALUES ('a', ?, 1, 2)", (delivered,))
    store.set_device_client_org('a', '')
    # A string already handed to the agent cannot be revoked by deleting a row.
    assert delivered == 'discover_mcp'
    with store._conn() as conn:
        assert conn.execute("SELECT claimed_at FROM commands WHERE device_id='a' AND command='discover_mcp'").fetchone()[0] == 2
    assert store.claim_command('a') is None


def test_explicit_dedicated_binding_allows_owner_only(routing, monkeypatch):
    root, handler, request = routing
    seed(AgentStore(root / 'data' / 'agents.db'), 'a', 'org-a', 'bound-host')
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'customer-a')
    assert 'bound-host' in request(handler(), 'GET', '/api/fleet/mcp')[1]
    status, body = request(handler('customer-b'), 'GET', '/api/fleet/mcp')
    assert status == 503 and 'bound-host' not in body
