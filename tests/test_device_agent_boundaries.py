"""Exercise real handler authorization and SQLite stores via an HTTP authority."""

import io
import json
import sqlite3
import threading
from http.client import HTTPMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlparse

import pytest

import server
from storage import AgentStore, CustomerRegistry


TOKEN = 'D' * 43
REAL_GET_STORE = server._get_store
ROUTES = ('report', 'commands', 'discovery', 'network-assets', 'mcp',
          'access-events', 'ai-sessions', 'ai-inventory')


@pytest.fixture
def authority():
    state = SimpleNamespace(status=204, headers={}, calls=[], bootstrap_tokens={},
                            bootstrap_status=200, bootstrap_headers=None,
                            revoke_status=204, revocations=[])

    class Authority(BaseHTTPRequestHandler):
        def do_GET(self):
            state.calls.append((self.path, dict(self.headers)))
            submitted = self.headers.get('Authorization', '').removeprefix('Bearer ')
            headers = state.headers
            if self.path == '/auth/agent-lookup':
                status = state.bootstrap_status if submitted in state.bootstrap_tokens else 401
                headers = state.bootstrap_headers if state.bootstrap_headers is not None else {
                    'X-Sentinel-Customer-ID': state.bootstrap_tokens.get(submitted, ''),
                    'X-Sentinel-Credential-Kind': 'bootstrap'}
            else:
                status = state.status if submitted == TOKEN else 401
            self.send_response(status)
            if status == 302:
                self.send_header('Location', '/redirect-target')
            if status in (200, 204):
                for key, value in headers.items():
                    for item in value if isinstance(value, list) else [value]:
                        self.send_header(key, item)
            self.end_headers()

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get('Content-Length', '0')))
            state.revocations.append((self.path, dict(self.headers), raw))
            status = state.revoke_status if self.headers.get('Cookie') == 'token=managed.jwt.session' else 401
            if (status == 204 and parse_qs(urlparse(self.path).query).get('customer_id')
                    != [state.headers['X-Customer-Id']]):
                status = 403
            if status == 204:
                state.status = 401
            self.send_response(status)
            if status == 204:
                self.send_header('X-Device-Credential-Generation', '2')
            if status == 302:
                self.send_header('Location', '/redirect-target')
            self.end_headers()

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(('127.0.0.1', 0), Authority)
    thread = threading.Thread(target=lambda: httpd.serve_forever(poll_interval=0.01), daemon=True)
    thread.start()
    state.url = 'http://127.0.0.1:' + str(httpd.server_port)
    yield state
    httpd.shutdown()
    httpd.server_close()
    thread.join()


@pytest.fixture
def env(tmp_path, monkeypatch, authority):
    registry = CustomerRegistry(tmp_path / 'customers.db')
    customer = registry.create_customer('Local Customer')
    other = registry.create_customer('Other Customer')
    authority.bootstrap_tokens = {customer['agent_token']: customer['id'], other['agent_token']: other['id']}
    stores = {cid: AgentStore(tmp_path / (cid + '.db')) for cid in (customer['id'], other['id'])}
    for store in stores.values():
        for did in ('a', 'b'):
            store.upsert_report(did, 'host', {'findings': []}, client_org_id='org-a')
    authority.headers = {
        'X-Customer-Id': customer['id'], 'X-Device-Id': 'a',
        'X-Client-Org-Id': 'org-a', 'X-Device-Credential-Generation': '1',
    }
    monkeypatch.setenv('SENTINEL_ADMIN_URL', authority.url)
    monkeypatch.delenv('SENTINEL_AGENT_TOKEN', raising=False)
    monkeypatch.delenv('SENTINEL_AGENT_TOKEN_FILE', raising=False)
    monkeypatch.delenv('SENTINEL_TOKEN_STORE', raising=False)
    monkeypatch.delenv('SENTINEL_CUSTOMER_ID', raising=False)
    monkeypatch.setattr(server, 'ROOT', tmp_path)
    monkeypatch.setattr(server, '_get_registry', lambda: registry)
    get_store = Mock(side_effect=lambda cid: stores[cid])
    monkeypatch.setattr(server, '_get_store', get_store)
    monkeypatch.setattr(server, '_get_store_for_device', Mock(side_effect=AssertionError('global lookup')))
    monkeypatch.setattr(server, '_report_last_seen', {})
    h = object.__new__(server._Handler)
    h.client_address = ('127.0.0.1', 1234)
    h._store = Mock(side_effect=AssertionError('browser/default routing'))
    h._json = lambda data, code=200: setattr(h, 'response', (code, data))
    h._send = lambda code, data, ct: setattr(h, 'response', (code, data))
    return SimpleNamespace(h=h, registry=registry, customer=customer, other=other,
                           stores=stores, store=stores[customer['id']], authority=authority,
                           get_store=get_store)


def request(env, route, did='a', token=TOKEN, payload=None):
    h = env.h
    h.path = '/api/agent/' + route + ('/' + did if route == 'commands' else '')
    h.command = 'GET' if route == 'commands' else 'POST'
    data = {'device_id': did, 'hostname': 'host', 'report': {'findings': []},
            'results': [], 'entries': [],
            'events': [{'device_id': did, 'path': '/tmp/file', 'process': 'test'}],
            'sessions': [{'device_id': did, 'session_id': 's', 'tool_name': 'tool'}]}
    raw = json.dumps(data if payload is None else payload).encode()
    h.headers = HTTPMessage()
    h.headers['Content-Length'] = str(len(raw))
    if token is not None:
        h.headers['Authorization'] = 'Bearer ' + token
    h.rfile = io.BytesIO(raw)
    h.response = None
    if route == 'commands':
        h._do_GET_inner()
    else:
        h._do_POST_inner()
    return h.response


def counts(store):
    with store._conn() as conn:
        tables = [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        return {table: conn.execute('SELECT COUNT(*) FROM "' + table + '"').fetchone()[0]
                for table in tables}


@pytest.mark.parametrize('route', ROUTES)
@pytest.mark.parametrize('did', ['b', ' a', 'a '])
def test_all_routes_bind_exact_device_before_side_effects(env, route, did):
    before = counts(env.store)
    assert request(env, route, did)[0] == 403
    assert counts(env.store) == before
    assert server._report_last_seen == {}
    assert all(call.args == (env.customer['id'],) for call in env.get_store.call_args_list)


@pytest.mark.parametrize('route', ROUTES)
@pytest.mark.parametrize('token', [None, 'unknown', 'U' * 43, 'R' * 43])
def test_invalid_unknown_revoked_and_anonymous_denied(env, route, token):
    before = counts(env.store)
    assert request(env, route, token=token)[0] == 401
    assert counts(env.store) == before
    env.get_store.assert_not_called()


@pytest.mark.parametrize('route,key', [('access-events', 'events'), ('ai-sessions', 'sessions'),
                                      ('discovery', 'results'), ('network-assets', 'results'),
                                      ('mcp', 'results'), ('ai-inventory', 'entries')])
@pytest.mark.parametrize('bad', [{'device_id': 'b'}, {'device_id': ' a'}, None])
def test_mixed_batches_rejected_atomically(env, route, key, bad):
    before = counts(env.store)
    payload = {'device_id': 'a', 'hostname': 'host', key: [{'device_id': 'a'}, bad]}
    status, response = request(env, route, payload=payload)
    if route == 'mcp':
        assert status == 503 and 'disabled' in response['error']
    else:
        assert status == 403
    assert counts(env.store) == before


@pytest.mark.parametrize('route', [r for r in ROUTES if r != 'commands'])
@pytest.mark.parametrize('payload', [[], None, 'string', 42])
def test_non_object_bodies_are_rejected(env, route, payload):
    # None is encoded explicitly rather than request()'s default payload.
    request(env, route, payload=[])
    raw = json.dumps(payload).encode()
    env.h.headers.replace_header('Content-Length', str(len(raw)))
    env.h.rfile = io.BytesIO(raw)
    getattr(env.h, '_api_agent_' + route.replace('-', '_'))()
    assert env.h.response[0] == 400


def test_no_customers_does_not_enable_anonymous_agent(env, tmp_path, monkeypatch):
    empty = CustomerRegistry(tmp_path / 'empty.db')
    monkeypatch.setattr(server, '_get_registry', lambda: empty)
    assert not empty.has_customers()
    assert request(env, 'report', token=None)[0] == 401


@pytest.mark.parametrize('route', ROUTES)
def test_copied_tenant_token_cannot_impersonate_enrolled_device(env, route):
    assert request(env, route, token=env.customer['agent_token'])[0] == 401
    env.get_store.assert_not_called()


@pytest.mark.parametrize('path', ['/releases/manifest.json', *server._Handler._AGENT_INTEGRATION_PATHS])
def test_legacy_customer_token_only_on_explicit_paths(env, path):
    request(env, 'commands', token=env.customer['agent_token'])
    env.h.path = path
    assert env.h._check_agent_bearer()
    principal = env.h._get_agent_customer()
    assert principal == {'id': env.customer['id'], 'name': 'Local Customer', 'credential_kind': 'integration'}


@pytest.mark.parametrize('path', [*server._Handler._AGENT_INTEGRATION_PATHS, '', '/api/unlisted'])
def test_device_credential_never_inherits_integration_capability(env, path):
    request(env, 'commands')
    env.h.path = path
    # A new HTTP request always supplies a new headers object.
    env.h.headers = HTTPMessage()
    env.h.headers['Authorization'] = 'Bearer ' + TOKEN
    assert not env.h._check_agent_bearer()
    assert env.h._get_agent_customer() is None


@pytest.mark.parametrize('route', ROUTES)
def test_org_move_requires_reenrollment_without_reassignment(env, route):
    env.store.set_device_client_org('a', 'org-b')
    before = counts(env.store)
    assert request(env, route)[0] == 403
    assert env.store.get_device('a')['client_org_id'] == 'org-b'
    assert counts(env.store) == before


def test_report_uses_trusted_org_and_never_delivers_tenant_token(env):
    env.authority.headers['X-Device-Id'] = 'new'
    payload = {'device_id': 'new', 'hostname': 'new-host', 'report': {'findings': []},
               'client_org_token': 'body-token-cannot-assign-org'}
    status, response = request(env, 'report', did='new', payload=payload)
    assert status == 200
    assert env.store.get_device('new')['client_org_id'] == 'org-a'
    assert 'token_update' not in response
    assert (env.customer['id'], 'new') in server._report_last_seen
    assert all(call.args == (env.customer['id'],) for call in env.get_store.call_args_list)


def test_poll_cannot_consume_other_devices_command(env):
    env.store.enqueue_command('b', 'scan_now')
    assert request(env, 'commands', 'b')[0] == 403
    assert env.store.claim_command('b') == 'scan_now'
    env.store.enqueue_command('a', 'scan_now')
    assert request(env, 'commands') == (200, {'command': 'scan_now'})


def test_backend_direct_rejects_central_customer_not_in_local_registry(env):
    env.authority.headers['X-Customer-Id'] = 'central-only-customer'
    assert request(env, 'commands')[0] == 401
    env.get_store.assert_not_called()


@pytest.mark.parametrize('status', [302, 503, 500, 200])
def test_authority_failure_is_closed_without_redirect_or_legacy_fallback(env, status):
    env.authority.status = status
    assert request(env, 'report')[0] == 503
    assert len(env.authority.calls) == 1
    env.get_store.assert_not_called()


@pytest.mark.parametrize('key,value', [
    ('X-Customer-Id', '../escape'), ('X-Customer-Id', 'x' * 256),
    ('X-Device-Id', 'a '), ('X-Device-Id', 'a' * 256),
    ('X-Device-Id', ['a', 'b']), ('X-Client-Org-Id', 'bad org'),
    ('X-Device-Credential-Generation', '0'), ('X-Device-Credential-Generation', '-1'),
    ('X-Device-Credential-Generation', '1.0'), ('X-Device-Credential-Generation', '9' * 100),
    ('X-Device-Credential-Generation', None),
])
def test_malformed_authority_headers_fail_closed(env, key, value):
    if value is None:
        del env.authority.headers[key]
    else:
        env.authority.headers[key] = value
    assert request(env, 'report')[0] == 503
    env.get_store.assert_not_called()


def test_request_cache_uses_header_identity_and_authorization(env):
    assert request(env, 'commands')[0] == 200
    assert env.h._get_agent_customer()['credential_generation'] == 1
    assert len(env.authority.calls) == 1
    env.h.headers.replace_header('Authorization', 'Bearer ' + 'R' * 43)
    assert env.h._get_agent_customer() is None
    assert len(env.authority.calls) == 2
    assert request(env, 'commands')[0] == 200
    assert len(env.authority.calls) == 3
    env.authority.status = 401
    assert request(env, 'commands')[0] == 401


def test_lookup_forwards_no_browser_or_proxy_headers(env):
    request(env, 'commands')
    env.h.headers = HTTPMessage()
    for key, value in {'Authorization': 'Bearer ' + TOKEN, 'Cookie': 'session=secret',
                       'X-Sentinel-Customer-ID': env.other['id'], 'Origin': 'https://browser.test',
                       'X-Arckon-Proxy-Auth': 'secret'}.items():
        env.h.headers[key] = value
    principal = env.h._get_agent_customer()
    assert set(principal) == {'id', 'name', 'device_id', 'client_org_id', 'credential_kind',
                              'credential_generation'}
    path, headers = env.authority.calls[-1]
    assert path == '/auth/device-lookup'
    assert headers['Authorization'] == 'Bearer ' + TOKEN
    assert not any(key.lower() in ('cookie', 'origin') or key.lower().startswith('x-') for key in headers)


def test_invalid_inventory_evidence_never_writes_any_entries(env):
    before = counts(env.store)
    payload = {'device_id': 'a', 'hostname': 'host', 'entries': [
        {'tool_name': 'valid-tool'}, {'tool_name': 'invalid', 'technical_assessment': {'trusted': True}}]}
    assert request(env, 'ai-inventory', payload=payload)[0] == 400
    assert counts(env.store) == before


def test_local_registry_failure_is_503(env, monkeypatch):
    monkeypatch.setattr(env.registry, 'get_by_id', Mock(side_effect=sqlite3.OperationalError('private detail')))
    response = request(env, 'commands')
    assert response == (503, {'error': 'authentication unavailable'})
    env.get_store.assert_not_called()


@pytest.mark.parametrize('route', ROUTES)
def test_authority_outage_prevents_all_agent_mutations(env, route):
    env.authority.status = 503
    before = counts(env.store)
    assert request(env, route)[0] == 503
    assert counts(env.store) == before
    env.get_store.assert_not_called()


def test_authority_outage_never_falls_back_to_legacy(env):
    with env.registry._conn() as conn:
        conn.execute('UPDATE customers SET agent_token=? WHERE id=?', (TOKEN, env.customer['id']))
    request(env, 'commands')
    env.authority.status = 503
    env.h.path = '/releases/manifest.json'
    assert not env.h._check_agent_bearer()
    assert env.h._agent_auth_status == 503


def test_reports_cannot_use_body_token_to_reassign_existing_device(env):
    payload = {'device_id': 'a', 'hostname': 'host', 'report': {'findings': []},
               'client_org_token': {'not': 'even a string'}}
    assert request(env, 'report', payload=payload)[0] == 200
    assert env.store.get_device('a')['client_org_id'] == 'org-a'


def test_report_throttle_is_customer_and_device_scoped(env):
    assert request(env, 'report')[0] == 200
    assert request(env, 'report')[0] == 429
    env.authority.headers['X-Customer-Id'] = env.other['id']
    assert request(env, 'report')[0] == 200
    assert set(server._report_last_seen) == {(env.customer['id'], 'a'), (env.other['id'], 'a')}


@pytest.mark.parametrize('route', ROUTES)
def test_unknown_local_device_can_only_register_via_report(env, route):
    env.authority.headers['X-Device-Id'] = 'new-device'
    before = counts(env.store)
    assert request(env, route, did='new-device')[0] == (200 if route == 'report' else 403)
    if route != 'report':
        assert counts(env.store) == before


def test_duplicate_authorization_is_rejected(env):
    request(env, 'commands')
    env.h.headers['Authorization'] = 'Bearer ' + 'R' * 43
    # Duplicate headers cannot reuse a cached successful lookup.
    assert env.h._get_agent_customer() is None


def test_lookup_has_bounded_timeout(env, monkeypatch):
    import urllib.request
    import urllib.error

    def unavailable(self, req, *, timeout):
        assert timeout == 5
        assert req.full_url == env.authority.url + '/auth/device-lookup'
        raise urllib.error.URLError('private connection details')

    monkeypatch.setattr(urllib.request.OpenerDirector, 'open', unavailable)
    assert request(env, 'commands') == (503, {'error': 'authentication unavailable'})


@pytest.mark.parametrize('configured', ['', 'UPPER', '../tenant', 'tenant_id', '-tenant', 'a' * 64])
def test_invalid_configured_tenant_is_503(env, monkeypatch, configured):
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', configured)
    assert request(env, 'commands')[0] == 503
    env.get_store.assert_not_called()
    assert env.authority.calls == []


def test_dedicated_db_requires_explicit_canonical_tenant(env):
    (server.ROOT / 'data').mkdir()
    AgentStore(server.ROOT / 'data' / 'agents.db')
    assert request(env, 'commands')[0] == 503
    env.get_store.assert_not_called()


def test_configured_dedicated_tenant_needs_no_local_registry(env, monkeypatch):
    (server.ROOT / 'data').mkdir()
    physical = AgentStore(server.ROOT / 'data' / 'agents.db')
    physical.upsert_report('a', 'host', {'findings': []}, client_org_id='org-a')
    monkeypatch.setattr(server, '_get_store', REAL_GET_STORE)
    monkeypatch.setattr(server, '_store_cache', {})
    monkeypatch.setattr(server, '_get_registry', Mock(side_effect=AssertionError('no local registry required')))
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'configured-tenant')
    env.authority.headers['X-Customer-Id'] = 'configured-tenant'
    assert request(env, 'commands')[0] == 200
    env.authority.headers['X-Customer-Id'] = 'other-central-tenant'
    before = counts(physical)
    assert request(env, 'report')[0] == 401
    assert counts(physical) == before
    assert set(server._store_cache) == {'configured-tenant'}


def test_configured_tenant_always_rejects_other_local_customer(env, monkeypatch):
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', env.other['id'])
    assert request(env, 'report')[0] == 401
    env.get_store.assert_not_called()


@pytest.mark.parametrize('path', ['/releases/manifest.json', *server._Handler._AGENT_INTEGRATION_PATHS])
@pytest.mark.parametrize('reason', ['disabled', 'rotated'])
def test_local_legacy_secret_cannot_override_central_rejection(env, path, reason, monkeypatch):
    token = env.customer['agent_token']
    monkeypatch.setenv('SENTINEL_AGENT_TOKEN', token)
    # The local registry and shared token still accept this old secret.
    assert env.registry.get_by_agent_token(token)
    del env.authority.bootstrap_tokens[token]
    request(env, 'commands', token=token)
    env.h.path = path
    assert not env.h._check_agent_bearer()
    assert env.h._agent_auth_status == 401
    assert env.authority.calls[-1][0] == '/auth/agent-lookup'
    env.get_store.assert_not_called()


@pytest.mark.parametrize('status', [302, 503, 204])
def test_bootstrap_lookup_status_fails_closed(env, status):
    env.authority.bootstrap_status = status
    request(env, 'commands', token=env.customer['agent_token'])
    env.h.path = '/releases/manifest.json'
    assert not env.h._check_agent_bearer()
    assert env.h._agent_auth_status == 503
    assert all(path != '/redirect-target' for path, _ in env.authority.calls)


@pytest.mark.parametrize('headers', [
    {}, {'X-Sentinel-Customer-ID': 'tenant'},
    {'X-Sentinel-Customer-ID': 'tenant', 'X-Sentinel-Credential-Kind': 'device'},
    {'X-Sentinel-Customer-ID': ['tenant', 'other'], 'X-Sentinel-Credential-Kind': 'bootstrap'},
    {'X-Sentinel-Customer-ID': '../tenant', 'X-Sentinel-Credential-Kind': 'bootstrap'},
    {'X-Sentinel-Customer-ID': 'tenant', 'X-Sentinel-Credential-Kind': ['bootstrap', 'device']},
])
def test_bootstrap_lookup_requires_exact_typed_headers(env, headers):
    env.authority.bootstrap_headers = headers
    request(env, 'commands', token=env.customer['agent_token'])
    env.h.path = '/api/etmf/events'
    assert not env.h._check_agent_bearer()
    assert env.h._agent_auth_status == 503


def test_central_bootstrap_configured_tenant_without_local_registry(env, monkeypatch):
    token = env.customer['agent_token']
    env.authority.bootstrap_tokens[token] = 'configured-tenant'
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'configured-tenant')
    monkeypatch.setattr(server, '_get_registry', Mock(side_effect=AssertionError('no local registry')))
    request(env, 'commands', token=token)
    env.h.path = '/api/etmf/events'
    env.h.headers['Cookie'] = 'token=browser-secret'
    assert env.h._check_agent_bearer()
    assert env.h._get_agent_customer()['id'] == 'configured-tenant'
    for _, headers in env.authority.calls:
        assert 'Cookie' not in headers
        assert headers['Authorization'] == 'Bearer ' + token
    env.authority.bootstrap_tokens[token] = 'other-tenant'
    env.h.headers = HTTPMessage()
    env.h.headers['Authorization'] = 'Bearer ' + token
    assert not env.h._check_agent_bearer()


@pytest.fixture
def removal(env, monkeypatch):
    h = env.h
    h.user = {'role': 'admin', 'customer_id': env.customer['id'], 'email': 'admin@example.test'}
    h._session_user = lambda: h.user
    h._store = lambda: env.store
    h.headers = HTTPMessage()
    h.headers['Cookie'] = 'token=managed.jwt.session'
    h.headers['Origin'] = 'https://admin.riskraven.ai'
    h.command = 'POST'
    h.path = '/api/fleet/remove/a'
    monkeypatch.setenv('SENTINEL_TRUSTED_PROXY_TOKEN', 'configured-proxy-secret')
    monkeypatch.setenv('PUBLIC_ADMIN_URL', 'https://admin.riskraven.ai')
    return env


def test_removal_revokes_before_deletion_and_prevents_resurrection(removal, monkeypatch):
    env = removal
    original_delete = env.store.delete_device

    def delete_after_revoke(did, *, revoked_generation):
        assert env.authority.status == 401
        assert len(env.authority.revocations) == 1
        assert revoked_generation == 2
        return original_delete(did, revoked_generation=revoked_generation)

    monkeypatch.setattr(env.store, 'delete_device', delete_after_revoke)
    env.h._api_fleet_remove('a')
    assert env.h.response == (200, {'status': 'removed', 'device_id': 'a'})
    assert env.store.get_device('a') is None
    assert request(env, 'report')[0] == 401
    assert env.store.get_device('a') is None
    path, headers, raw = env.authority.revocations[0]
    assert urlparse(path).path == '/api/device-credentials/a/revoke'
    assert parse_qs(urlparse(path).query) == {'customer_id': [env.customer['id']]}
    assert headers['Cookie'] == 'token=managed.jwt.session'
    assert headers['Origin'] == 'https://admin.riskraven.ai'
    assert raw == b''
    assert not any(k.lower().startswith('x-') or k.lower() == 'authorization' for k in headers)


@pytest.mark.parametrize('status,expected', [(401, 403), (403, 403), (503, 503), (500, 503),
                                           (302, 503), (200, 503)])
def test_revocation_failure_leaves_all_local_rows(removal, status, expected):
    env = removal
    env.authority.revoke_status = status
    before = counts(env.store)
    env.h._api_fleet_remove('a')
    assert env.h.response[0] == expected
    assert env.store.get_device('a') is not None
    assert counts(env.store) == before
    assert len(env.authority.revocations) == 1


@pytest.mark.parametrize('cookie,expected', [('', 401), ('sentinel_session=opaque', 401),
                                          ('token=standalone-opaque', 403)])
def test_removal_requires_managed_authority_session(removal, cookie, expected):
    env = removal
    env.h.headers.replace_header('Cookie', cookie)
    env.h._api_fleet_remove('a')
    assert env.h.response[0] == expected
    assert env.store.get_device('a') is not None


def test_removal_untrusted_origin_never_calls_authority(removal):
    env = removal
    env.h.headers.replace_header('Origin', 'https://attacker.test')
    env.h._api_fleet_remove('a')
    assert env.h.response[0] == 403
    assert env.authority.revocations == []
    assert env.store.get_device('a') is not None


def test_removal_cookie_cannot_revoke_a_different_customer_then_delete_locally(removal):
    env = removal
    env.h.user['customer_id'] = env.other['id']
    before = counts(env.store)
    env.h._api_fleet_remove('a')
    assert env.h.response[0] == 403
    assert counts(env.store) == before
    assert env.authority.status == 204


def test_removal_org_gate_precedes_central_revocation(removal):
    env = removal
    org = env.registry.create_client_org(env.customer['id'], 'Different Org')
    env.h.user['client_org_id'] = org['id']
    env.h._api_fleet_remove('a')
    assert env.h.response[0] == 404
    assert env.authority.revocations == []
    assert env.store.get_device('a') is not None


def test_removal_validated_referer_is_forwarded(removal):
    env = removal
    del env.h.headers['Origin']
    env.h.headers['Referer'] = 'https://admin.riskraven.ai/customer/devices'
    env.h._api_fleet_remove('a')
    assert env.h.response[0] == 200
    assert env.authority.revocations[0][1]['Referer'] == 'https://admin.riskraven.ai/customer/devices'


def test_removal_requires_origin_or_referer(removal):
    env = removal
    del env.h.headers['Origin']
    env.h._api_fleet_remove('a')
    assert env.h.response[0] == 403
    assert env.authority.revocations == []
    assert env.store.get_device('a') is not None


@pytest.mark.parametrize('role', ['viewer', 'client_viewer', 'user'])
def test_removal_role_gate_precedes_revocation(removal, role):
    env = removal
    env.h.user['role'] = role
    env.h._api_fleet_remove('a')
    assert env.h.response[0] == 403
    assert env.authority.revocations == []


def test_removal_local_failure_does_not_undo_revocation(removal, monkeypatch):
    env = removal
    monkeypatch.setattr(env.store, 'delete_device', Mock(side_effect=sqlite3.OperationalError('private detail')))
    env.h._api_fleet_remove('a')
    assert env.h.response == (503, {'error': 'device removal unavailable'})
    assert env.store.get_device('a') is not None
    assert request(env, 'report')[0] == 401


def test_removal_unreachable_authority_and_timeout_are_closed(removal, monkeypatch):
    import urllib.request
    import urllib.error
    env = removal

    def unavailable(self, req, *, timeout):
        assert timeout == 5
        assert req.method == 'POST'
        raise urllib.error.URLError('private detail')

    monkeypatch.setattr(urllib.request.OpenerDirector, 'open', unavailable)
    before = counts(env.store)
    env.h._api_fleet_remove('a')
    assert env.h.response == (503, {'error': 'device removal unavailable'})
    assert counts(env.store) == before
