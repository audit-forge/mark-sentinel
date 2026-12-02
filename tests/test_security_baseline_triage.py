"""Focused regression coverage for the security baseline triage fixes.

Covers the CodeQL alerts owned by the server.py hardening pass:
  - path-injection (server.py release-file resolution + spend/customer paths)
  - http-response-splitting (Content-Disposition filenames + redirect Location)
  - cookie-injection (relay Set-Cookie values)
  - insecure-protocol (TLS minimum version)
  - inventory observability (inventory_receipts + agent delivery propagation)
"""
import http.client
import json
import ssl
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

import server
from storage import AgentStore, CustomerRegistry


@pytest.fixture(autouse=True)
def _isolate_server_globals(monkeypatch):
    """Reset server.py module-level caches/registry/device-map around every test
    so no test ordering can leak agent-store or registry state into another test.

    These globals persist across the whole session and are lazily populated by
    `_get_store` / `_get_registry`; without a per-test reset a prior test (in this
    file or another) can leave a stale AgentStore pointing at a deleted tmp_path,
    or a registry pinned to a cleaned-up ROOT. monkeypatch restores originals on
    teardown so production state is untouched."""
    monkeypatch.setattr(server, '_store_cache', {})
    monkeypatch.setattr(server, '_registry', None)
    monkeypatch.setattr(server, '_device_store_map', {})
    monkeypatch.delenv('SENTINEL_DATA_ROOT', raising=False)
    monkeypatch.delenv('SENTINEL_CONFIG_ROOT', raising=False)
    yield


# ── path-injection: identifier validation ────────────────────────────────────

@pytest.mark.parametrize('bad', ['../x', '..', '.', 'a/b', 'a\\b', 'a\nb', '', 'a b', 'a' * 129])
def test_validate_path_identifier_rejects_traversal_and_separators(bad):
    with pytest.raises(ValueError):
        server._validate_path_identifier(bad, 'customer_id')


@pytest.mark.parametrize('good', ['tenant', 'default', '550e8400-e29b-41d4-a716-446655440000',
                                  'acme-corp.io', 'node_1'])
def test_validate_path_identifier_accepts_safe_ids(good):
    assert server._validate_path_identifier(good, 'customer_id') == good


def test_spend_customer_dir_rejects_tainted_customer_id(tmp_path, monkeypatch):
    monkeypatch.setattr(server, 'ROOT', tmp_path)
    with pytest.raises(ValueError):
        server._spend_customer_dir('../../etc')


def test_get_store_rejects_tainted_customer_id(tmp_path, monkeypatch):
    monkeypatch.setattr(server, 'ROOT', tmp_path)
    server._store_cache.clear()
    with pytest.raises(ValueError):
        server._get_store('../../etc')


# ── path-injection: _release_file traversal protection (alerts #23-27) ───────

def test_release_file_rejects_traversal(tmp_path, monkeypatch):
    monkeypatch.setattr(server, 'ROOT', tmp_path)
    monkeypatch.setattr(server, 'RELEASE_DIR', tmp_path / 'releases' / 'current')
    root = tmp_path / 'releases' / 'current'
    root.mkdir(parents=True)
    (root / 'agent.bin').write_bytes(b'real')
    # A traversal payload must never escape the release root.
    assert server._release_file('/releases/current/../../etc/passwd') is None
    assert server._release_file('/releases/current/%2e%2e%2f%2e%2e%2fetc/passwd') is None
    # Legitimate file resolves and is served.
    resolved = server._release_file('/releases/current/agent.bin')
    assert resolved is not None and resolved.name == 'agent.bin'


def test_release_file_platform_dir_rejects_traversal(tmp_path, monkeypatch):
    monkeypatch.setattr(server, 'ROOT', tmp_path)
    plat = tmp_path / 'releases' / 'linux'
    plat.mkdir(parents=True)
    (plat / 'agent').write_bytes(b'real')
    assert server._release_file('/releases/linux/..%2f..%2fetc/passwd') is None
    assert server._release_file('/releases/linux/../../../../etc/passwd') is None
    resolved = server._release_file('/releases/linux/agent')
    assert resolved is not None and resolved.is_relative_to(plat.resolve())


# ── http-response-splitting: filename sanitization (alerts #46-50) ───────────

@pytest.mark.parametrize('payload,expected', [
    ('Acme Corp', 'Acme_Corp'),
    ('a/b', 'a_b'),
    ('a\r\nSet-Cookie: x=y', 'a__Set-Cookie__x_y'),
    ('a"b\\c', 'abc'),
    ('', 'report'),
    ('   ', 'report'),
])
def test_safe_filename_component_strips_crlf_and_quotes(payload, expected):
    assert server._safe_filename_component(payload, fallback='report') == expected


def test_safe_filename_component_truncates_long_values():
    out = server._safe_filename_component('A' * 500, fallback='report', max_len=120)
    assert len(out) <= 120 and out == 'A' * 120


# ── http-response-splitting: generic header guard (alert #69) ────────────────

def test_assert_no_crlf_rejects_newlines():
    for bad in ('a\nb', 'a\rb', 'a\r\nb'):
        with pytest.raises(ValueError):
            server._assert_no_crlf(bad, 'Content-Type')
    assert server._assert_no_crlf('text/plain', 'Content-Type') == 'text/plain'


# ── cookie-injection: cookie value guard (alerts #6, #7) ─────────────────────

@pytest.mark.parametrize('bad', ['a\nb', 'a\rb', 'a;b', 'a"b', 'a\\b', 'a,b', 'a\x00b'])
def test_safe_cookie_value_rejects_delimiters_and_control(bad):
    with pytest.raises(ValueError):
        server._safe_cookie_value(bad)


def test_safe_cookie_value_rejects_overlong_and_accepts_jwt():
    jwt_like = 'eyJhbGci.payload.signature'
    assert server._safe_cookie_value(jwt_like) == jwt_like
    with pytest.raises(ValueError):
        server._safe_cookie_value('x' * 4097)
    assert server._safe_cookie_value('') == ''
    assert server._safe_cookie_value(None) == ''


# ── insecure-protocol: TLS minimum version (alert #35) ───────────────────────

def test_tls_context_enforces_tls12_floor(monkeypatch):
    # Drive the real server.py TLS builder with a stub ssl module so we verify
    # the production code path actually sets minimum_version on the context it
    # constructs (not just that the stdlib constant exists).
    captured = {}

    class FakeSSLContext:
        def __init__(self, protocol):
            captured['protocol'] = protocol
            object.__setattr__(self, 'minimum_version', None)

        def __setattr__(self, name, value):
            if name == 'minimum_version':
                object.__setattr__(self, name, value)
                captured['minimum_version'] = value

        def load_cert_chain(self, cert, key):
            captured['cert'] = cert
            captured['key'] = key

        def wrap_socket(self, sock, server_side=False):
            captured['wrap_server_side'] = server_side
            return sock

    fake_ssl = SimpleNamespace(
        SSLContext=FakeSSLContext,
        PROTOCOL_TLS_SERVER=ssl.PROTOCOL_TLS_SERVER,
        TLSVersion=ssl.TLSVersion,
    )

    ctx = server._build_tls_context('/tmp/cert.pem', '/tmp/key.pem', ssl_module=fake_ssl)
    assert isinstance(ctx, FakeSSLContext)
    assert captured['protocol'] == ssl.PROTOCOL_TLS_SERVER
    assert captured['minimum_version'] == ssl.TLSVersion.TLSv1_2
    # The instance itself must carry the floor, not just the capture dict.
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert captured['cert'] == '/tmp/cert.pem' and captured['key'] == '/tmp/key.pem'

    # Empty paths disable TLS (no context built).
    assert server._build_tls_context('', '', ssl_module=fake_ssl) is None

    # And the constant is genuinely a TLSv1.2 floor on this interpreter.
    assert ssl.TLSVersion.TLSv1_2.value >= 0x0303


# ── HTTP-level response-splitting regression via real listener ───────────────

@pytest.fixture
def dashboard(monkeypatch, tmp_path):
    for name in ('SENTINEL_TRUSTED_PROXY', 'SENTINEL_TRUSTED_PROXY_TOKEN',
                 'SENTINEL_TRUSTED_PROXY_TOKEN_FILE', 'SENTINEL_AGENT_TOKEN',
                 'SENTINEL_AGENT_TOKEN_FILE', 'PUBLIC_ADMIN_URL', 'PUBLIC_DASHBOARD_URL'):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv('ARCKON_MASTER_KEY', 'ab' * 32)
    monkeypatch.delenv('ARCKON_MASTER_KEY_FILE', raising=False)
    monkeypatch.setattr(server, 'ROOT', tmp_path)
    registry = CustomerRegistry(tmp_path / 'data' / 'customers.db')
    customer = registry.create_customer('Boundary Tenant')
    store = AgentStore(tmp_path / 'data' / 'agents.db')
    monkeypatch.setattr(server, '_get_registry', lambda: registry)
    monkeypatch.setattr(server, '_get_store', lambda *a: store)
    cookies = {}
    for role in ('admin', 'customer_admin', 'super_admin', 'viewer', 'client_viewer'):
        user = registry.create_user(customer['id'], role + '@example.test', 'correct-password', role=role)
        cookies[role] = 'sentinel_session=' + registry.create_session(user['id'], customer['id'], user['email'])
    httpd = server.http.server.ThreadingHTTPServer(('127.0.0.1', 0), server._Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    def request(method, path, body=None, headers=(), role='admin'):
        pairs = list(headers.items()) if isinstance(headers, dict) else list(headers)
        if role is not None:
            pairs.append(('Cookie', cookies[role]))
        if isinstance(body, dict):
            body = json.dumps(body).encode()
            pairs.append(('Content-Type', 'application/json'))
        if isinstance(body, str):
            body = body.encode()
        conn = http.client.HTTPConnection('127.0.0.1', httpd.server_port, timeout=10)
        conn.putrequest(method, path)
        for key, value in pairs:
            conn.putheader(key, value)
        conn.putheader('Content-Length', str(len(body or b'')))
        conn.endheaders(body)
        response = conn.getresponse()
        result = SimpleNamespace(status=response.status,
                                 headers=dict(response.getheaders()),
                                 body=response.read())
        conn.close()
        return result

    yield SimpleNamespace(request=request, origin=f'http://localhost:{httpd.server_port}',
                          root=tmp_path, registry=registry, customer=customer,
                          cookies=cookies, store=store)
    httpd.shutdown()
    httpd.server_close()
    thread.join()


def test_content_disposition_rejects_crlf_in_org_query(dashboard):
    # eu-ai-act-report pdf: org name with CR/LF must not split the header.
    payload = 'acme%0D%0ASet-Cookie:%20evil=1'
    response = dashboard.request('GET', f'/api/fleet/eu-ai-act-report?org={payload}&fmt=pdf')
    cd = response.headers.get('Content-Disposition', '')
    # The safety property: no raw CR/LF means the value cannot split the header.
    assert '\r' not in cd and '\n' not in cd
    # The whole tainted value is confined inside the quoted filename token.
    assert cd.startswith('attachment; filename="') and cd.endswith('.pdf"')


def test_aibom_json_content_disposition_rejects_crlf(dashboard):
    payload = 'fleet%0D%0AX-Injected:%20yes'
    response = dashboard.request('GET', f'/api/fleet/aibom.json?org={payload}')
    cd = response.headers.get('Content-Disposition', '')
    assert '\r' not in cd and '\n' not in cd
    assert cd.startswith('attachment; filename="') and cd.endswith('.json"')


def test_aibom_csv_content_disposition_rejects_crlf(dashboard):
    payload = 'fleet%0D%0AX-Injected:%20yes'
    response = dashboard.request('GET', f'/api/fleet/aibom.csv?org={payload}')
    cd = response.headers.get('Content-Disposition', '')
    assert '\r' not in cd and '\n' not in cd


def test_aibom_pdf_content_disposition_rejects_crlf(dashboard):
    payload = 'fleet%0D%0AX-Injected:%20yes'
    response = dashboard.request('GET', f'/api/fleet/aibom.pdf?org={payload}')
    cd = response.headers.get('Content-Disposition', '')
    assert '\r' not in cd and '\n' not in cd


def test_login_next_redirect_rejects_crlf(dashboard):
    # safe_return_url rejects control chars before the Location header is built.
    payload = '/clients%0D%0ASet-Cookie:%20evil=1'
    response = dashboard.request('POST', '/login',
                                 'email=admin%40example.test&password=wrong&next=' + payload,
                                 {}, role=None)
    # Failed auth still redirects to /login?next=... but the CRLF must be encoded.
    loc = response.headers.get('Location', '')
    assert '\r' not in loc and '\n' not in loc
    assert 'Set-Cookie' not in loc


def test_device_pdf_content_disposition_rejects_crlf(dashboard):
    # The device PDF filename is regex-sanitized; a CRLF in the report target
    # must never reach Content-Disposition.
    dashboard.store.upsert_report('dev1', 'evil\r\nX-Inject: yes', {'summary': {'fail': 0, 'warn': 0, 'pass': 1}})
    response = dashboard.request('GET', '/fleet/device/dev1/report.pdf')
    assert response.status == 200
    cd = response.headers.get('Content-Disposition', '')
    assert '\r' not in cd and '\n' not in cd
    assert 'X-Inject' not in cd


def test_fleet_report_pdf_content_disposition_rejects_crlf(dashboard):
    # tier/profile are allowlisted so CRLF cannot reach the filename.
    response = dashboard.request('GET', '/api/fleet/report?tier=ciso%0D%0AX:y&fmt=pdf')
    assert response.status == 200
    cd = response.headers.get('Content-Disposition', '')
    assert '\r' not in cd and '\n' not in cd


# ── cookie-injection: reseller impersonate relay Set-Cookie sink ──────────────

def _fake_admin_response(payload: dict):
    """Build a context manager mimicking urllib.request.urlopen's return."""
    class _Resp:
        def __init__(self):
            self._buf = json.dumps(payload).encode()
            self.status = 200
        def read(self):
            return self._buf
        def __enter__(self):
            return self
        def __exit__(self, *_):
            return False
    return _Resp()


def test_reseller_impersonate_rejects_crlf_in_relayed_cookie_values(dashboard, monkeypatch):
    # The upstream admin JSON is untrusted: a CRLF in return_url/token must be
    # rejected by _safe_cookie_value BEFORE any Set-Cookie is emitted, so the
    # relay can never split the response with an injected header.
    import urllib.request
    tainted = {
        'dashboard_url': '/clients',
        'return_url': '/clients\r\nSet-Cookie: evil=1',
        'token': 'eyJhbGci.payload.sig',
    }
    monkeypatch.setattr(urllib.request, 'urlopen', lambda req, timeout=5: _fake_admin_response(tainted))
    response = dashboard.request('POST', '/api/reseller/impersonate', {},
                                 {'Origin': dashboard.origin})
    # Validation must fail before the 200 status line is written.
    assert response.status == 400
    body = json.loads(response.body)
    assert body.get('error') == 'invalid session token'
    # No Set-Cookie header may carry the tainted payload.
    set_cookies = [v for k, v in response.headers.items() if k.lower() == 'set-cookie']
    for sc in set_cookies:
        assert '\r' not in sc and '\n' not in sc
        assert 'evil=1' not in sc


def test_reseller_impersonate_crlf_in_token_cookie_is_rejected(dashboard, monkeypatch):
    import urllib.request
    tainted = {
        'dashboard_url': '/clients',
        'return_url': '/clients',
        'token': 'abc\r\nSet-Cookie: pwn=1',
    }
    monkeypatch.setattr(urllib.request, 'urlopen', lambda req, timeout=5: _fake_admin_response(tainted))
    response = dashboard.request('POST', '/api/reseller/impersonate', {},
                                 {'Origin': dashboard.origin})
    assert response.status == 400
    set_cookies = [v for k, v in response.headers.items() if k.lower() == 'set-cookie']
    for sc in set_cookies:
        assert '\r' not in sc and '\n' not in sc
        assert 'pwn=1' not in sc


def test_reseller_impersonate_clean_relay_emits_safe_cookies(dashboard, monkeypatch):
    # Positive control: clean upstream values flow through to well-formed
    # Set-Cookie headers with no CRLF and no attribute injection.
    import urllib.request
    clean = {
        'dashboard_url': '/clients',
        'return_url': '/clients',
        'token': 'eyJhbGci.payload.signature',
    }
    monkeypatch.setattr(urllib.request, 'urlopen', lambda req, timeout=5: _fake_admin_response(clean))
    response = dashboard.request('POST', '/api/reseller/impersonate', {},
                                 {'Origin': dashboard.origin})
    assert response.status == 200
    set_cookies = [v for k, v in response.headers.items() if k.lower() == 'set-cookie']
    # token cookie is always set; return_url cookie only when original token exists.
    assert any(sc.startswith('token=eyJhbGci.payload.signature') for sc in set_cookies)
    for sc in set_cookies:
        assert '\r' not in sc and '\n' not in sc


# ── cookie-injection: impersonate/end double-status regression ────────────────

def test_reseller_impersonate_end_invalid_return_token_returns_clean_400(dashboard, monkeypatch):
    # A stashed return token that fails _safe_cookie_value must yield a single,
    # well-formed 400 response — not a malformed double-status reply where the
    # 200 status line was already flushed before the ValueError.
    import urllib.request
    # The support token must pass the JWT-syntax gate; the admin revoke call
    # must succeed. The stashed return token is overlong so _safe_cookie_value
    # raises ValueError after the relay.
    monkeypatch.setattr(urllib.request, 'urlopen', lambda req, timeout=5: _fake_admin_response({'ok': True}))
    support_token = 'eyJhbGci.payload.signature'
    overlong_return = 'x' * 4097
    # Combine the admin session cookie with the impersonation cookies so the
    # request passes _require_dashboard_auth and still reaches the end handler.
    cookie = (f'{dashboard.cookies["admin"]}; token={support_token}; '
              f'sentinel_return_token={overlong_return}; sentinel_return_url=/clients')
    response = dashboard.request('POST', '/api/reseller/impersonate/end', {},
                                 {'Cookie': cookie, 'Origin': dashboard.origin}, role=None)
    # Exactly one status line: the 400 from the validation error.
    assert response.status == 400
    body = json.loads(response.body)
    assert body.get('error') == 'invalid return token'
    # No restore Set-Cookie should be emitted on the error path.
    set_cookies = [v for k, v in response.headers.items() if k.lower() == 'set-cookie']
    assert not any('token=' + overlong_return in sc for sc in set_cookies)


# ── inventory_receipts observability ─────────────────────────────────────────

def test_inventory_receipts_table_records_accepted_push(tmp_path):
    store = AgentStore(tmp_path / 'a.db')
    store.upsert_endpoint_ai_inventory('dev1', 'host1', [{
        'tool_name': 'Claude Code', 'governance_status': 'shadow',
        'running': True, 'risk_score': 81, 'risk_band': 'CRITICAL',
        'risk_dimensions': {'data_sensitivity': 15},
    }])
    store.record_inventory_receipt('dev1', 1, delivery_status='ok', empty_snapshot=False)
    store.record_inventory_receipt('dev1', 0, delivery_status='ok', empty_snapshot=True)
    rows = store.list_inventory_receipts('dev1')
    assert len(rows) == 2
    assert rows[0]['tool_count'] == 0 and rows[0]['empty_snapshot'] == 1
    assert rows[1]['tool_count'] == 1 and rows[1]['empty_snapshot'] == 0
    assert rows[0]['device_id'] == 'dev1'
    assert rows[0]['delivery_status'] == 'ok'


def test_record_inventory_receipt_validates_inputs(tmp_path):
    store = AgentStore(tmp_path / 'a.db')
    with pytest.raises(ValueError):
        store.record_inventory_receipt('', 0)
    with pytest.raises(ValueError):
        store.record_inventory_receipt('dev1', -1)


def test_ai_inventory_accept_writes_receipt(dashboard):
    token = dashboard.customer['agent_token']
    payload = {
        'device_id': 'receipt-dev', 'hostname': 'host',
        'platform': 'darwin', 'entries': [{
            'tool_name': 'Claude Code', 'tool_category': 'IDE',
            'governance_status': 'shadow', 'install_path': '/a',
            'source': 'process', 'running': True, 'risk_score': 70,
            'risk_band': 'HIGH', 'risk_dimensions': {},
        }],
    }
    response = dashboard.request('POST', '/api/agent/ai-inventory', payload,
                                 {'Authorization': 'Bearer ' + token}, role=None)
    assert response.status == 200
    rows = dashboard.store.list_inventory_receipts('receipt-dev')
    assert rows and rows[0]['tool_count'] == 1 and rows[0]['empty_snapshot'] == 0


def test_ai_inventory_accept_empty_snapshot_receipt(dashboard):
    token = dashboard.customer['agent_token']
    payload = {'device_id': 'empty-dev', 'hostname': 'host',
               'platform': 'darwin', 'entries': []}
    response = dashboard.request('POST', '/api/agent/ai-inventory', payload,
                                 {'Authorization': 'Bearer ' + token}, role=None)
    assert response.status == 200
    rows = dashboard.store.list_inventory_receipts('empty-dev')
    assert rows and rows[0]['tool_count'] == 0 and rows[0]['empty_snapshot'] == 1


# ── agent delivery failure propagation ───────────────────────────────────────

def test_inventory_cycle_returns_false_when_delivery_fails(monkeypatch):
    import agent
    import shadow_ai_inventory as inventory
    from connectors import endpoint_technical_evidence
    monkeypatch.setattr(endpoint_technical_evidence, 'collect_endpoint_technical_evidence',
                        lambda *args, **kwargs: {})
    monkeypatch.setattr(agent, '_device_id', lambda: 'dev-fail')
    monkeypatch.setenv('SENTINEL_HOSTNAME', 'host-fail')
    monkeypatch.setattr(agent, '_report_ai_inventory', lambda *a, **k: False)
    monkeypatch.setattr(inventory, 'build_inventory_snapshot',
                        lambda config: [{'tool_name': 'Claude Code'}])
    assert agent.run_endpoint_inventory_cycle({}) is False


def test_inventory_cycle_returns_false_when_empty_delivery_fails(monkeypatch):
    import agent
    import shadow_ai_inventory as inventory
    monkeypatch.setattr(agent, '_device_id', lambda: 'dev-empty-fail')
    monkeypatch.setenv('SENTINEL_HOSTNAME', 'host-fail')
    monkeypatch.setattr(agent, '_report_ai_inventory', lambda *a, **k: False)
    monkeypatch.setattr(inventory, 'build_inventory_snapshot', lambda config: [])
    assert agent.run_endpoint_inventory_cycle({}) is False


def test_inventory_cycle_returns_true_when_delivery_succeeds(monkeypatch):
    import agent
    import shadow_ai_inventory as inventory
    from connectors import endpoint_technical_evidence
    monkeypatch.setattr(endpoint_technical_evidence, 'collect_endpoint_technical_evidence',
                        lambda *args, **kwargs: {})
    monkeypatch.setattr(agent, '_device_id', lambda: 'dev-ok')
    monkeypatch.setenv('SENTINEL_HOSTNAME', 'host-ok')
    monkeypatch.setattr(agent, '_report_ai_inventory', lambda *a, **k: True)
    monkeypatch.setattr(inventory, 'build_inventory_snapshot',
                        lambda config: [{'tool_name': 'Claude Code'}])
    assert agent.run_endpoint_inventory_cycle({}) is True
