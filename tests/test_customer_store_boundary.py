import io
import json
import time
from urllib.parse import urlencode

import pytest

import server
from storage import AgentStore, CustomerRegistry


@pytest.fixture
def isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(server, 'ROOT', tmp_path)
    monkeypatch.setattr(server, '_store_cache', {})
    monkeypatch.delenv('SENTINEL_CUSTOMER_ID', raising=False)
    monkeypatch.setenv('SENTINEL_TRUSTED_PROXY_TOKEN', 'proxy-secret')
    monkeypatch.delenv('SENTINEL_TRUSTED_PROXY_TOKEN_FILE', raising=False)
    return tmp_path


def dashboard_request(customer, path='/api/config', method='GET', body=b'{}'):
    headers = {'Host': 'localhost', 'X-Sentinel-Proxy-Token': 'proxy-secret',
               'X-Sentinel-User-Email': 'admin@example.test',
               'X-Sentinel-User-Role': 'admin',
               'Origin': 'https://arckon.riskraven.ai',
               'Content-Length': str(len(body)), 'Connection': 'close'}
    if customer is not None:
        headers['X-Sentinel-Customer-ID'] = customer
    raw = f'{method} {path} HTTP/1.1\r\n' + ''.join(f'{k}: {v}\r\n' for k, v in headers.items()) + '\r\n'
    handler = server._Handler.__new__(server._Handler)
    handler.rfile = io.BytesIO(raw.encode() + body)
    handler.wfile = io.BytesIO()
    handler.client_address = ('127.0.0.1', 0)
    handler.server = None
    handler.connection = None
    handler.handle_one_request()
    head, _, content = handler.wfile.getvalue().partition(b'\r\n\r\n')
    return int(head.split(b' ')[1]), content


def cloud_request(token, path='/api/cloud-assets/events', body=b'{}'):
    headers = {'Host': 'localhost', 'Authorization': f'Bearer {token}',
               'Content-Length': str(len(body)), 'Connection': 'close'}
    raw = f'POST {path} HTTP/1.1\r\n' + ''.join(f'{k}: {v}\r\n' for k, v in headers.items()) + '\r\n'
    handler = server._Handler.__new__(server._Handler)
    handler.rfile = io.BytesIO(raw.encode() + body)
    handler.wfile = io.BytesIO()
    handler.client_address = ('127.0.0.1', 0)
    handler.server = None
    handler.connection = None
    handler.handle_one_request()
    head, _, content = handler.wfile.getvalue().partition(b'\r\n\r\n')
    return int(head.split(b' ')[1]), content


def health(tmp_path):
    responses = []
    handler = server._Handler.__new__(server._Handler)
    handler._json = lambda body, status=200: responses.append((status, body))
    handler._api_health()
    return responses[0]


def test_unbound_legacy_store_cannot_be_claimed_by_any_customer(isolated):
    legacy = AgentStore(isolated / 'data' / 'agents.db')
    legacy.upsert_report('legacy-device', 'legacy-host', {'summary': {}})
    # No-arg startup also fails closed when an unbound legacy DB exists.
    with pytest.raises(RuntimeError):
        server._get_store()
    for customer in ('customer-a', 'customer-b', 'default'):
        with pytest.raises(RuntimeError):
            server._get_store(customer)
        for path, method in [('/api/devices', 'GET'), ('/api/config', 'GET'),
                             ('/api/config', 'POST'), ('/api/scan', 'POST')]:
            status, content = dashboard_request(customer, path, method)
            assert status == 503
            assert b'legacy-device' not in content


def test_unbound_nested_stores_are_distinct_but_dashboard_is_unavailable(isolated):
    a = server._get_store('customer-a')
    b = server._get_store('customer-b')
    a.upsert_report('device-a', 'host-a', {'summary': {}})
    b.upsert_report('device-b', 'host-b', {'summary': {}})
    assert {d['device_id'] for d in a.list_devices()} == {'device-a'}
    assert {d['device_id'] for d in b.list_devices()} == {'device-b'}
    for customer in ('customer-a', 'customer-b'):
        assert dashboard_request(customer, '/api/devices')[0] == 503
        assert dashboard_request(customer, '/api/config', 'POST')[0] == 503


def test_bound_dispatch_requires_exact_customer_including_default(isolated, monkeypatch):
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'customer-a')
    store = server._get_store()
    store.upsert_report('device-a', 'host-a', {'summary': {}})
    assert server._get_store('customer-a') is store
    for customer in ('customer-b', 'default'):
        with pytest.raises(ValueError):
            server._get_store(customer)
        assert dashboard_request(customer, '/api/devices')[0] == 403
        assert dashboard_request(customer, '/api/config')[0] == 403
        assert dashboard_request(customer, '/api/scan', 'POST')[0] == 403
    status, body = dashboard_request('customer-a', '/api/devices')
    assert status == 200
    assert {d['device_id'] for d in json.loads(body)['devices']} == {'device-a'}
    assert dashboard_request(None, '/api/config')[0] == 401


def test_default_is_valid_only_when_explicitly_bound(isolated, monkeypatch):
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'default')
    assert server._get_store('default') is server._get_store()
    assert dashboard_request('default', '/api/config')[0] == 200
    assert dashboard_request('customer-a', '/api/config')[0] == 403


def test_startup_no_arg_fails_closed_on_unbound_legacy(isolated):
    AgentStore(isolated / 'data' / 'agents.db').upsert_report('d', 'h', {'summary': {}})
    with pytest.raises(RuntimeError, match='lacks dedicated customer binding'):
        server._get_store()


def test_startup_no_arg_uses_bound_store(isolated, monkeypatch):
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'bound-tenant')
    store = server._get_store()
    assert store._path == isolated / 'data' / 'agents.db'
    assert server._get_store() is store


def _write_cloud_token(root: server.Path, token: str) -> None:
    import hashlib
    token_file = root / 'data' / 'cloud_ingest_token.txt'
    token_file.parent.mkdir(parents=True, exist_ok=True)
    token_file.write_text(token + '\n')
    fingerprint = root / 'data' / 'cloud_ingest_token.sha256'
    fingerprint.write_bytes(hashlib.sha256(token.encode()).hexdigest().encode() + b'\n')


def _cloud_event(bucket='mybucket', key='file.txt') -> bytes:
    return json.dumps({'detail': {'eventSource': 's3.amazonaws.com', 'eventName': 'GetObject',
                       'eventID': 'ev-1', 'eventTime': '2026-01-01T00:00:00Z',
                       'awsRegion': 'us-east-1', 'sourceIPAddress': '1.2.3.4',
                       'recipientAccountId': '123456789012',
                       'userIdentity': {'type': 'IAMUser', 'arn': 'arn:aws:iam::123456789012:user/x'},
                       'requestParameters': {'bucketName': bucket, 'key': key}},
                       'arckonDeviceName': 'host'}).encode()


def test_cloud_ingest_uses_configured_binding(isolated, monkeypatch):
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'cloud-tenant')
    _write_cloud_token(isolated, 'cloud-token')
    store = server._get_store()
    # Pre-seed a protected asset policy so the event is actually stored.
    store.add_protected_cloud_asset('aws', 's3_object', '123456789012', 's3://mybucket/')
    status, body = cloud_request('cloud-token', '/api/cloud-assets/events', _cloud_event())
    assert status == 200
    assert json.loads(body)['stored'] == 1


def test_cloud_ingest_fails_closed_unbound_legacy(isolated, monkeypatch):
    AgentStore(isolated / 'data' / 'agents.db').upsert_report('d', 'h', {'summary': {}})
    _write_cloud_token(isolated, 'cloud-token')
    status, body = cloud_request('cloud-token', '/api/cloud-assets/events', _cloud_event())
    assert status == 503
    assert b'binding unavailable' in body


def test_readiness_reflects_bound_and_unbound_modes(isolated, monkeypatch):
    # Fresh unbound install: available for /setup
    assert health(isolated)[0] == 200
    # Unbound legacy exists: authenticated access would fail closed
    AgentStore(isolated / 'data' / 'agents.db').upsert_report('d', 'h', {'summary': {}})
    assert health(isolated)[0] == 503
    # Bound but not initialized
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'bound-tenant')
    assert health(isolated)[0] == 503
    server._get_store()
    assert health(isolated)[0] == 200


def test_setup_binds_env_to_created_customer(isolated, monkeypatch):
    registry = CustomerRegistry(isolated / 'data' / 'customers.db')
    monkeypatch.setattr(server, '_get_registry', lambda: registry)
    monkeypatch.setattr(server, '_store_cache', {})
    monkeypatch.setenv('SENTINEL_TRUSTED_PROXY_TOKEN', '')
    body = urlencode({'company': 'Acme', 'email': 'admin@acme.test',
                      'password': 'password123', 'confirm': 'password123'}).encode()
    raw = f'POST /setup HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'
    handler = server._Handler.__new__(server._Handler)
    handler.rfile = io.BytesIO(raw.encode() + body)
    handler.wfile = io.BytesIO()
    handler.client_address = ('127.0.0.1', 0)
    handler.server = None
    handler.connection = None
    handler.handle_one_request()
    head = handler.wfile.getvalue().split(b'\r\n\r\n')[0]
    status = int(head.split(b' ')[1])
    assert status == 302
    configured = server.os.environ.get('SENTINEL_CUSTOMER_ID')
    assert configured
    assert configured in {c['id'] for c in registry.list_customers()}
    assert server._get_store()._path == isolated / 'data' / 'agents.db'


def test_scheduler_uses_bound_store_and_validates_devices(isolated, monkeypatch):
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'sched-tenant')
    store = server._get_store()
    store.upsert_report('dev-1', 'host-1', {'summary': {}})
    store.upsert_report('dev-2', 'host-2', {'summary': {}})
    store.add_schedule('all', 'hourly', 0, 'default', 'all-devices')
    store.add_schedule('dev-1', 'hourly', 0, 'default', 'one-device')
    store.add_schedule('dev-3', 'hourly', 0, 'default', 'missing-device')
    prune_days = {}
    server._process_customer_schedules('sched-tenant', prune_days)
    with store._conn() as conn:
        commands = {row['device_id'] for row in conn.execute("SELECT device_id FROM commands WHERE command='scan_now'")}
        labels = {row['label'] for row in conn.execute("SELECT label FROM scan_schedules")}
    assert commands == {'dev-1', 'dev-2'}
    # Missing-device schedule still exists but produced no command.
    assert 'missing-device' in labels


def test_scheduler_respects_binding_and_does_not_cross_customers(isolated, monkeypatch):
    monkeypatch.delenv('SENTINEL_CUSTOMER_ID', raising=False)
    a = server._get_store('customer-a')
    b = server._get_store('customer-b')
    a.upsert_report('dev-a', 'host-a', {'summary': {}})
    b.upsert_report('dev-b', 'host-b', {'summary': {}})
    a.add_schedule('all', 'hourly', 0, 'default', 'a-sched')
    prune_days = {}
    server._process_customer_schedules('customer-a', prune_days)
    with a._conn() as conn:
        a_commands = {row['device_id'] for row in conn.execute("SELECT device_id FROM commands WHERE command='scan_now'")}
    with b._conn() as conn:
        b_commands = {row['device_id'] for row in conn.execute("SELECT device_id FROM commands WHERE command='scan_now'")}
    assert a_commands == {'dev-a'}
    assert b_commands == set()
