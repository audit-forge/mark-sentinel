"""Authorization and input boundaries for the agent identity registry."""

import io
import json
from unittest.mock import Mock

import pytest

import server
from .test_server_security_boundaries import dashboard


@pytest.mark.parametrize('role', ['viewer', 'client_viewer', 'user'])
def test_registry_update_denies_non_admin_before_reading_body(role):
    handler = object.__new__(server._Handler)
    handler._session_user = Mock(return_value={'role': role})
    handler._json = Mock()
    handler._store = Mock()
    handler.rfile = io.BytesIO(b'{}')
    handler._api_update_agent_identity_registry('1')
    handler._json.assert_called_once_with({'error': 'forbidden'}, 403)
    handler._store.assert_not_called()
    assert handler.rfile.tell() == 0


def test_registry_update_rejects_id_outside_sqlite_integer_range():
    handler = object.__new__(server._Handler)
    handler._session_user = Mock(return_value={'role': 'admin'})
    handler._json = Mock()
    handler._store = Mock()
    handler._api_update_agent_identity_registry(str(2**63))
    handler._json.assert_called_once_with({'error': 'invalid registry update'}, 400)
    handler._store.assert_not_called()


def test_registry_update_passes_scoped_actor():
    handler = object.__new__(server._Handler)
    handler._session_user = Mock(return_value={'role': 'admin', 'email': 'admin@example.test'})
    handler._scoped_client_org = Mock(return_value='org-a')
    store = Mock()
    store.update_agent_identity_registry.return_value = True
    handler._store = Mock(return_value=store)
    handler._json = Mock()
    body = json.dumps({'owner': 'owner', 'purpose': 'analysis', 'approval_status': 'under_review',
                       'observation_revision': 3}).encode()
    handler.headers = {'Content-Length': str(len(body))}
    handler.rfile = io.BytesIO(body)
    handler._api_update_agent_identity_registry('7')
    store.update_agent_identity_registry.assert_called_once_with(
        7, owner='owner', purpose='analysis', approval_status='under_review',
        changed_by='admin@example.test', client_org_id='org-a', expected_revision=3)


def test_registry_list_returns_next_page_and_preserves_scope():
    handler = object.__new__(server._Handler)
    handler._session_user = Mock(return_value={'role': 'admin'})
    handler.path = '/api/fleet/agent-registry?limit=2&offset=2'
    handler._scoped_client_org = Mock(return_value='org-a')
    store = Mock()
    store.list_agent_identity_registry.return_value = [{'id': 3}, {'id': 4}, {'id': 5}]
    handler._store = Mock(return_value=store)
    handler._json = Mock()
    handler._api_agent_identity_registry()
    store.list_agent_identity_registry.assert_called_once_with(client_org_id='org-a', limit=3, offset=2)
    handler._json.assert_called_once_with({'items': [{'id': 3}, {'id': 4}], 'next_offset': 4,
                                           'coverage': 'reported_observations_only'})


@pytest.mark.parametrize('query', ['?limit=0', '?limit=201', '?offset=-1', '?limit=invalid'])
def test_registry_list_rejects_invalid_pagination(query):
    handler = object.__new__(server._Handler)
    handler._session_user = Mock(return_value={'role': 'admin'})
    handler.path = '/api/fleet/agent-registry' + query
    handler._json = Mock()
    handler._store = Mock()
    handler._api_agent_identity_registry()
    handler._json.assert_called_once_with({'error': 'invalid pagination'}, 400)
    handler._store.assert_not_called()


@pytest.mark.parametrize(('role', 'can_edit'), [
    ('admin', True), ('customer_admin', True), ('super_admin', True), ('viewer', False),
])
def test_registry_dashboard_renders_role_gate_and_text_only_data(role, can_edit):
    page = server._build_fleet_html([], current_user_role=role)
    assert 'id="nav-agent-registry"' in page
    assert f'data-can-edit="{int(can_edit)}"' in page
    assert "td.textContent = String(value ?? 'Unknown')" in page
    assert "[item.record_kind, 'reported category: ' + item.agent_type" in page
    assert "if (org !== null) url.searchParams.set('client_org', org)" in page


def test_audit_hold_requires_admin_before_reading_body():
    handler = object.__new__(server._Handler)
    handler._session_user = Mock(return_value={'role': 'viewer'})
    handler._json = Mock()
    handler.rfile = io.BytesIO(b'{"enabled":true}')
    handler._api_agent_registry_audit_hold()
    handler._json.assert_called_once_with({'error': 'forbidden or explicit scope required'}, 403)
    assert handler.rfile.tell() == 0


def test_audit_hold_uses_explicit_scope_and_session_actor(monkeypatch):
    handler = object.__new__(server._Handler)
    handler._session_user = Mock(return_value={'role': 'customer_admin', 'email': 'a@example.test',
                                                'customer_id': 'customer-a'})
    handler._scoped_client_org = Mock(return_value='org-a')
    registry = Mock()
    registry.get_client_org.return_value = {'active': True, 'customer_id': 'customer-a'}
    monkeypatch.setattr(server, '_get_registry', Mock(return_value=registry))
    store = Mock()
    store.set_agent_registry_audit_hold.return_value = True
    handler._store = Mock(return_value=store)
    handler._json = Mock()
    raw = b'{"enabled":true}'
    handler.headers = {'Content-Length': str(len(raw))}
    handler.rfile = io.BytesIO(raw)
    handler._api_agent_registry_audit_hold()
    store.set_agent_registry_audit_hold.assert_called_once_with('org-a', True, 'a@example.test')
    handler._json.assert_called_once_with({'ok': True, 'changed': True})


@pytest.mark.parametrize(('customer', 'allowed'), [('customer-a', True), ('other', False)])
def test_inactive_org_audit_remains_customer_scoped(monkeypatch, customer, allowed):
    handler = object.__new__(server._Handler)
    handler._session_user = Mock(return_value={'role': 'admin', 'customer_id': 'customer-a'})
    handler._scoped_client_org = Mock(return_value='org-a')
    registry = Mock()
    registry.get_client_org.return_value = {'active': False, 'customer_id': customer}
    monkeypatch.setattr(server, '_get_registry', Mock(return_value=registry))
    if allowed:
        assert handler._agent_registry_audit_scope()[1] == 'org-a'
    else:
        with pytest.raises(server._TenantScopeError):
            handler._agent_registry_audit_scope()


def test_real_http_registry_isolation_and_origin_gate(dashboard):  # noqa: F811
    org_a = dashboard.registry.create_client_org(dashboard.customer['id'], 'A')['id']
    org_b = dashboard.registry.create_client_org(dashboard.customer['id'], 'B')['id']
    for device, org in [('a', org_a), ('b', org_b)]:
        dashboard.store.upsert_report(device, device, {}, client_org_id=org)
        dashboard.store.upsert_endpoint_ai_inventory(device, device,
            [{'tool_name': 'Tool', 'risk_score': 0}], record_snapshot=True)
    rows = dashboard.store.list_agent_identity_registry(org_b)
    target = rows[0]['id']
    path = '/api/fleet/agent-registry?client_org=' + org_a
    assert dashboard.request('GET', path, role=None).status == 401
    assert dashboard.request('GET', path, role='viewer').status == 403
    response = dashboard.request('GET', path)
    assert response.status == 200
    assert [row['device_id'] for row in json.loads(response.body)['items']] == ['a']
    body = {'owner': 'attacker', 'purpose': 'test', 'approval_status': 'approved',
            'observation_revision': rows[0]['observation_revision']}
    update = f'/api/fleet/agent-registry/{target}?client_org={org_a}'
    assert dashboard.request('POST', update, body, {'Origin': 'https://evil.test'}).status == 403
    assert dashboard.request('POST', update, body, {'Origin': dashboard.origin}).status == 409
    assert dashboard.store.list_agent_identity_registry(org_b)[0]['owner'] == ''


def test_real_http_review_date(dashboard):  # noqa: F811
    org = dashboard.registry.create_client_org(dashboard.customer['id'], 'A')['id']
    dashboard.store.upsert_report('a', 'a', {}, client_org_id=org)
    dashboard.store.upsert_endpoint_ai_inventory('a', 'a', [{'tool_name': 'Tool', 'risk_score': 0}], record_snapshot=True)
    row = dashboard.store.list_agent_identity_registry(org)[0]
    path = f"/api/fleet/agent-registry/{row['id']}?client_org={org}"
    body = {'owner': '', 'purpose': '', 'approval_status': 'unapproved',
            'observation_revision': row['observation_revision'], 'next_review_due_date': '2027-02-29'}
    headers = {'Origin': dashboard.origin}
    assert dashboard.request('POST', path, body, headers).status == 400
    body['next_review_due_date'] = '2028-02-29'
    response = dashboard.request('POST', path, body, headers)
    assert response.status == 200
    assert json.loads(response.body) == {'ok': True, 'review_date_updated': True}
    assert dashboard.request('POST', path, body, headers).status == 409
    row = json.loads(dashboard.request('GET', '/api/fleet/agent-registry?client_org=' + org).body)['items'][0]
    assert row['next_review_due_date'] == '2028-02-29'
    body['observation_revision'] = row['observation_revision']
    del body['next_review_due_date']
    response = dashboard.request('POST', path, body, headers)
    assert response.status == 200
    assert json.loads(response.body) == {'ok': True}
    row = dashboard.store.list_agent_identity_registry(org)[0]
    assert row['next_review_due_date'] == '2028-02-29'
    body.update(observation_revision=row['observation_revision'], next_review_due_date=None)
    response = dashboard.request('POST', path, body, headers)
    assert response.status == 200
    assert json.loads(response.body) == {'ok': True, 'review_date_updated': True}
    assert dashboard.store.list_agent_identity_registry(org)[0]['next_review_due_date'] is None


def test_registry_rejects_ambiguous_legacy_top_level_store(tmp_path, monkeypatch):
    monkeypatch.setattr(server, 'ROOT', tmp_path)
    monkeypatch.delenv('SENTINEL_CUSTOMER_ID', raising=False)
    (tmp_path / 'data').mkdir()
    (tmp_path / 'data' / 'agents.db').touch()
    handler = object.__new__(server._Handler)
    handler._session_user = Mock(return_value={'role': 'admin', 'customer_id': 'customer-b'})
    handler._scoped_client_org = Mock(return_value=None)
    handler._store = Mock()
    handler._json = Mock()
    handler.path = '/api/fleet/agent-registry'
    handler._api_agent_identity_registry()
    handler._json.assert_called_once_with({'error': 'agent registry unavailable'}, 503)
    handler._store.assert_not_called()


def test_real_http_rejects_ambiguous_legacy_store(dashboard, monkeypatch):  # noqa: F811
    dashboard.store.upsert_report('a', 'a', {}, client_org_id='org-a')
    dashboard.store.upsert_endpoint_ai_inventory('a', 'a', [{'tool_name': 'Tool', 'risk_score': 0}],
                                                   record_snapshot=True)
    row = dashboard.store.list_agent_identity_registry('org-a')[0]
    monkeypatch.delenv('SENTINEL_CUSTOMER_ID', raising=False)
    assert dashboard.request('GET', '/api/fleet/agent-registry').status == 503
    response = dashboard.request('POST', f"/api/fleet/agent-registry/{row['id']}",
        {'owner': 'attacker', 'purpose': 'work', 'approval_status': 'approved',
         'observation_revision': row['observation_revision']}, {'Origin': dashboard.origin})
    assert response.status == 503
    assert dashboard.store.list_agent_identity_registry('org-a')[0]['owner'] == ''
