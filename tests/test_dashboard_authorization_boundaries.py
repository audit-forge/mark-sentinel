"""Dashboard role, customer, device and report-origin authorization boundaries."""

import io
import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import server
from storage import AgentStore


@pytest.fixture
def store(tmp_path):
    store = AgentStore(tmp_path / 'dashboard.db')
    for device_id, org in [('a', 'org-a'), ('b', 'org-b'), ('unassigned', '')]:
        store.upsert_report(device_id, 'same-hostname', {
            'target': 'same-hostname', 'findings': [{'check_id': 'C1', 'status': 'FAIL', 'severity': 'HIGH'}],
            'secret': device_id,
        }, client_org_id=org)
    return store


@pytest.fixture
def handler(monkeypatch, store):
    h = object.__new__(server._Handler)
    h.path = '/'
    h.command = 'POST'
    h.headers = {}
    h.rfile = io.BytesIO(b'')
    h.user = dict(role='admin', customer_id='customer', email='admin@example.test', client_org_id=None)
    h._session_user = lambda: h.user
    h._store = Mock(return_value=store)
    h._require_dashboard_auth = lambda: True
    h._browser_origin_allowed = lambda: True
    h._json = lambda data, code=200: setattr(h, 'response', (code, data))
    h._send = lambda code, body, ct: setattr(h, 'response', (code, body))
    h._not_found = lambda: h._json({'error': 'not found'}, 404)
    monkeypatch.setattr(server, '_get_registry', lambda: SimpleNamespace(
        get_client_org=lambda org: {'id': org, 'active': True, 'customer_id': 'customer'}))
    monkeypatch.setattr(server, '_get_store_for_device', Mock(side_effect=AssertionError('global routing forbidden')))
    return h


def body(h, data):
    raw = json.dumps(data).encode()
    h.headers = {'Content-Length': str(len(raw))}
    h.rfile = io.BytesIO(raw)


@pytest.mark.parametrize('role', ['user', 'viewer', 'client_viewer', '', 'unknown'])
@pytest.mark.parametrize('path', ['/api/config', '/api/fleet/scan/a', '/api/fleet/risk-register/override', '/api/users/add'])
def test_mutations_deny_before_store(handler, role, path):
    handler.user.update(role=role, client_org_id='org-a' if role == 'client_viewer' else None)
    handler.path = path
    handler._do_POST_inner()
    assert handler.response[0] == 403
    handler._store.assert_not_called()


@pytest.mark.parametrize('role', ['admin', 'customer_admin', 'super_admin'])
def test_unscoped_admin_scan_uses_customer_store(handler, store, role):
    handler.user['role'] = role
    handler.path = '/api/fleet/scan/a'
    handler._do_POST_inner()
    assert handler.response[0] == 200
    assert store.claim_command('a') == 'scan_now'


@pytest.mark.parametrize('suffix', ['scan/b', 'update/b', 'discover/b', 'remove/b',
                                    'network-assets/discover/b', 'network-assets/active-discover/b'])
def test_pinned_admin_cannot_mutate_other_org(handler, store, suffix):
    handler.user['client_org_id'] = 'org-a'
    handler.path = '/api/fleet/' + suffix + '?client_org=all'
    body(handler, {'cidr': '10.0.0.0/24'})
    handler._do_POST_inner()
    assert handler.response[0] == 404
    assert store.get_device('b') is not None
    assert store.pending_command_count('b') == 0


@pytest.mark.parametrize('path', ['/api/config', '/api/baseline-profile', '/api/alerts/config',
                                  '/api/fleet/push-token', '/api/schedules', '/api/users/add',
                                  '/api/fleet/risk-register/override', '/api/clients/assign-devices'])
def test_pinned_admin_denied_customer_wide_mutations(handler, path):
    handler.user['client_org_id'] = 'org-a'
    handler.path = path + '?client_org=all'
    handler._do_POST_inner()
    assert handler.response[0] == 403
    handler._store.assert_not_called()


@pytest.mark.parametrize('method', ['_serve_device_dashboard', '_serve_device_csv', '_api_device_report', '_api_device_timeseries'])
@pytest.mark.parametrize('role', ['admin', 'viewer', 'client_viewer'])
def test_device_reads_reject_cross_org_before_report_access(handler, store, monkeypatch, method, role):
    handler.user.update(role=role, client_org_id='org-a')
    handler.path = '/api/devices/b?client_org=org-b&report_id=2'
    for name in ('get_latest_report', 'get_device_risk_report', 'get_device_timeseries'):
        monkeypatch.setattr(store, name, Mock(side_effect=AssertionError('unauthorized report read')))
    getattr(handler, method)('b')
    assert handler.response[0] == 404


def test_current_own_org_report_and_exact_id_binding(handler, store):
    handler.user['client_org_id'] = 'org-a'
    handler.path = '/api/devices/a?client_org=all'
    handler._api_device_report('a')
    assert handler.response[1]['secret'] == 'a'
    handler.path += '&report_id=2'
    handler._api_device_report('a')
    assert handler.response[0] == 404
    handler.path = '/api/devices/a?report_id=1'
    handler._api_device_report('a')
    assert handler.response[1]['secret'] == 'a'


def test_move_and_legacy_reports_not_exposed_to_new_org(handler, store):
    store.set_device_client_org('a', 'org-b')
    handler.user['client_org_id'] = 'org-b'
    for query in ('', '?report_id=1'):
        handler.path = '/api/devices/a' + query
        handler._api_device_report('a')
        assert handler.response[0] == 404
    with store._conn() as conn:
        conn.execute('UPDATE reports SET scope_bound=NULL WHERE device_id=?', ('b',))
    handler.path = '/api/devices/b'
    handler._api_device_report('b')
    assert handler.response[0] == 404
    store.upsert_report('a', 'same-hostname', {'secret': 'new-org'})
    handler.path = '/api/devices/a'
    handler._api_device_report('a')
    assert handler.response[1]['secret'] == 'new-org'


def test_unassigned_null_coalescing_and_invalid_scope_fail_closed(handler, monkeypatch):
    handler.path = '/api/devices/unassigned?client_org=__unassigned__'
    handler._api_device_report('unassigned')
    assert handler.response[1]['secret'] == 'unassigned'
    handler._api_device_report('a')
    assert handler.response[0] == 404
    handler.user['client_org_id'] = 'missing'
    monkeypatch.setattr(server, '_get_registry', lambda: SimpleNamespace(get_client_org=lambda _: None))
    handler._api_device_report('a')
    assert handler.response[0] == 403


@pytest.mark.parametrize('method', ['_api_fleet_update_all', '_api_fleet_discover_all',
                                    '_api_fleet_network_assets_discover_all', '_api_fleet_mcp_discover_all'])
def test_fleet_all_queues_only_scoped_customer_devices(handler, store, method):
    handler.user['client_org_id'] = 'org-a'
    getattr(handler, method)()
    if method == '_api_fleet_mcp_discover_all':
        assert handler.response[0] == 503 and 'disabled' in handler.response[1]['error']
        assert store.pending_command_count('a') == 0
    else:
        assert handler.response[0] == 200
        assert store.pending_command_count('a') == 1
    assert store.pending_command_count('b') == store.pending_command_count('unassigned') == 0


@pytest.mark.parametrize('method', ['_api_rr_overrides_list', '_api_rr_override_set', '_api_rr_override_delete'])
def test_treatment_metadata_requires_unfiltered_admin(handler, method):
    handler.path = '/?client_org=org-a'
    args = ('C1',) if method.endswith('delete') else ()
    getattr(handler, method)(*args)
    assert handler.response[0] == 403
    handler._store.assert_not_called()


def test_unsigned_reinstall_never_dispatches(handler):
    handler._api_fleet_reinstall_all()
    assert handler.response[0] == 410
    handler._store.assert_not_called()


@pytest.mark.parametrize('active,customer', [(False, 'customer'), (True, 'other')])
def test_assignment_rejects_inactive_or_foreign_org(handler, store, monkeypatch, active, customer):
    monkeypatch.setattr(server, '_get_registry', lambda: SimpleNamespace(
        get_client_org=lambda _: {'active': active, 'customer_id': customer}))
    body(handler, {'device_ids': ['a'], 'client_org_id': 'target'})
    handler._api_devices_assign_client_org()
    assert handler.response[0] == 404
    assert store.get_device('a')['client_org_id'] == 'org-a'


def test_pinned_global_reads_denied_and_origin_precedes_role(handler):
    handler.user['client_org_id'] = 'org-a'
    for path in ('/api/config', '/api/alerts/config', '/api/customers/me', '/api/clients'):
        handler.path = path
        assert not handler._client_viewer_gate(path)
    handler.path = '/api/config'
    handler.user['role'] = 'viewer'
    handler._browser_origin_allowed = lambda: False
    handler._do_POST_inner()
    assert handler.response == (403, {'error': 'untrusted_browser_origin'})
    handler._store.assert_not_called()


def test_foreign_customer_id_never_routes_outside_authenticated_store(handler, store, tmp_path, monkeypatch):
    foreign = AgentStore(tmp_path / 'foreign.db')
    foreign.upsert_report('foreign-only', 'same-hostname', {'secret': 'foreign'})
    get_store = Mock(side_effect=lambda customer: store if customer == 'customer' else foreign)
    monkeypatch.setattr(server, '_get_store', get_store)
    handler._store = server._Handler._store.__get__(handler)
    handler.path = '/api/devices/foreign-only'
    handler._api_device_report('foreign-only')
    assert handler.response[0] == 404
    handler.path = '/api/fleet/scan/foreign-only'
    handler._do_POST_inner()
    assert handler.response[0] == 404
    assert foreign.pending_command_count('foreign-only') == 0
    assert all(call.args == ('customer',) for call in get_store.call_args_list)


def test_unscoped_treatment_admin_continues_and_scoped_timeseries_is_empty(handler, store):
    body(handler, {'check_id': 'C1', 'action': 'accepted', 'note': 'customer-private'})
    handler._api_rr_override_set()
    assert handler.response == (200, {'ok': True})
    handler._api_rr_overrides_list()
    assert handler.response[1]['overrides'][0]['note'] == 'customer-private'
    handler._api_rr_override_delete('C1')
    assert handler.response == (200, {'ok': True})
    handler.user['client_org_id'] = 'org-a'
    handler._api_device_timeseries('a')
    assert handler.response == (200, {'points': []})


def test_scoped_scan_all_uses_only_customer_queue(handler, store, monkeypatch):
    handler.user['client_org_id'] = 'org-a'
    monkeypatch.setattr(server.threading, 'Thread', lambda target, **kwargs: SimpleNamespace(start=target))
    body(handler, {'stagger': 'instant'})
    handler._api_fleet_scan_all()
    assert handler.response[0] == 200
    assert store.claim_command('a') == 'scan_now'
    assert store.pending_command_count('b') == store.pending_command_count('unassigned') == 0
