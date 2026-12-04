"""Offline ASGI and shell regressions for support and machine routing."""
import hashlib
import os
from pathlib import Path
import subprocess
import urllib.error
from types import SimpleNamespace
from unittest.mock import Mock

import jwt
import pytest

from tests.test_admin_session_status import admin, set_session, REPO, ADMIN
from tests.test_tenant_isolation import _location_blocks, srv
from tests.test_security_provisioning import layout, security
from tests.test_device_agent_boundaries import authority


def start_support(app, client):
    app.PUBLIC_ADMIN_URL = ADMIN
    with app.get_conn() as conn:
        conn.execute("UPDATE customers SET is_reseller=1 WHERE id='tenant'")
        conn.execute("INSERT INTO customers (id,name,created_at,parent_customer_id,port) "
                     "VALUES ('child','Child','2026-01-01','tenant',80)")
    original = set_session(app, client, 'customer')
    response = client.post('/api/reseller/impersonate', json={'customer_id': 'child'},
                           headers={'Origin': ADMIN})
    assert response.status_code == 200, response.text
    token = response.json()['token']
    client.cookies.set('token', token, domain='admin.riskraven.ai', path='/')
    return original, token


def test_real_support_token_verify_end_and_return(admin):
    app, client = admin
    original, token = start_support(app, client)
    response = client.get('/auth/verify', headers={'X-Customer-ID': 'child'})
    assert response.status_code == 200
    assert response.headers['X-Sentinel-Customer-ID'] == 'child'
    assert response.headers['X-Sentinel-Impersonated-By'] == 'customer@example.test'
    assert response.headers['X-Sentinel-Client-Org-ID'] == ''
    assert client.get('/auth/verify', headers={'X-Customer-ID': 'tenant'}).status_code == 403
    assert client.post('/api/reseller/impersonate', json={'customer_id': 'child'},
                       headers={'Origin': ADMIN}).status_code == 403
    assert client.post('/api/reseller/impersonate/end', headers={'Origin': ADMIN}).status_code == 200
    assert client.get('/auth/verify').status_code == 401
    assert client.post('/api/reseller/impersonate/end', headers={'Origin': ADMIN}).status_code == 401
    # Reopening/initializing the registry cannot revive the ended JWT.
    __import__('db').init_db()
    client.cookies.set('token', token, domain='admin.riskraven.ai', path='/')
    assert client.get('/auth/verify').status_code == 401
    client.cookies.set('token', original, domain='admin.riskraven.ai', path='/')
    assert client.get('/auth/verify').headers['X-Sentinel-Customer-ID'] == 'tenant'
    with app.get_conn() as conn:
        assert [r[0] for r in conn.execute('SELECT action FROM audit_log')] == [
            'impersonate_start', 'impersonate_end']


@pytest.mark.parametrize('change', [
    "UPDATE users SET active=0 WHERE id='customer'",
    "DELETE FROM users WHERE id='customer'",
    "UPDATE users SET role='client_viewer' WHERE id='customer'",
    "UPDATE users SET customer_id='child' WHERE id='customer'",
    "UPDATE customers SET is_reseller=0 WHERE id='tenant'",
    "UPDATE customers SET active=0 WHERE id='tenant'",
    "UPDATE customers SET parent_customer_id=NULL WHERE id='child'",
    "UPDATE customers SET active=0 WHERE id='child'",
    "UPDATE customers SET port=NULL WHERE id='child'",
])
def test_support_revalidates_current_relationship(admin, change):
    app, client = admin
    start_support(app, client)
    with app.get_conn() as conn:
        conn.execute(change)
    assert client.get('/auth/verify').status_code == 401
    assert client.post('/api/reseller/impersonate/end', headers={'Origin': ADMIN}).status_code == 401


@pytest.mark.parametrize('mutation', ['expired', 'missing-exp', 'fake-subject', 'wrong-target'])
def test_support_claims_are_not_a_revalidation_bypass(admin, mutation):
    app, client = admin
    _, token = start_support(app, client)
    auth = __import__('auth')
    claims = jwt.decode(token, auth.SECRET_KEY, algorithms=[auth.ALGORITHM])
    if mutation == 'expired':
        claims['exp'] = 1
    elif mutation == 'missing-exp':
        claims.pop('exp')
    elif mutation == 'fake-subject':
        claims['sub'] = 'customer'
    else:
        claims['customer_id'] = 'tenant'
    client.cookies.set('token', jwt.encode(claims, auth.SECRET_KEY, algorithm=auth.ALGORITHM),
                       domain='admin.riskraven.ai', path='/')
    assert client.get('/auth/verify').status_code == 401


def test_ingest_lookup_routes_only_registry_backed_credentials(admin, tmp_path, monkeypatch):
    app, client = admin
    monkeypatch.setenv('CUSTOMER_DATA_ROOT', str(tmp_path))
    tenant = tmp_path / 'tenant'
    tenant.mkdir()
    (tenant / 'cloud_ingest_token.sha256').write_text(hashlib.sha256(b'cloud-secret').hexdigest())
    spoofed = {'X-Customer-ID': 'other', 'X-Sentinel-Customer-ID': 'other',
               'X-Arckon-Customer-ID': 'other', 'X-Sentinel-User-Role': 'super_admin'}
    for token in ('cloud-secret', 'machine-secret'):
        response = client.get('/auth/ingest-lookup', headers={**spoofed, 'Authorization': 'Bearer ' + token})
        assert response.status_code == 200
        assert response.headers['X-Sentinel-Customer-ID'] == 'tenant'
    assert client.get('/auth/agent-lookup', headers={'Authorization': 'Bearer cloud-secret'}).status_code == 401
    assert client.get('/auth/ingest-lookup', headers={'Authorization': 'Bearer wrong'}).status_code == 401
    set_session(app, client, 'customer')
    assert client.get('/auth/ingest-lookup', headers=spoofed).status_code == 401
    with app.get_conn() as conn:
        conn.execute("UPDATE customers SET service_suspended=1 WHERE id='tenant'")
    for token in ('cloud-secret', 'machine-secret'):
        assert client.get('/auth/ingest-lookup', headers={'Authorization': 'Bearer ' + token}).status_code == 401


@pytest.mark.parametrize('corruption', [
    'nonascii', 'invalid-utf8', 'oversize', 'missing', 'empty', 'invalid-hex',
    'short', 'trailing-data', 'directory', 'symlink', 'fifo', 'unreadable',
])
def test_corrupt_fingerprint_cannot_break_other_tenant_ingest(admin, tmp_path, monkeypatch, corruption):
    app, client = admin
    monkeypatch.setenv('CUSTOMER_DATA_ROOT', str(tmp_path))
    with app.get_conn() as conn:
        conn.execute("INSERT INTO customers (id,name,created_at) VALUES ('broken','Broken','2026-01-01')")
    healthy = tmp_path / 'tenant'
    healthy.mkdir()
    (healthy / 'cloud_ingest_token.sha256').write_text(hashlib.sha256(b'healthy-secret').hexdigest() + '\n')
    broken = tmp_path / 'broken'
    broken.mkdir()
    path = broken / 'cloud_ingest_token.sha256'
    contents = {'nonascii': ('\u00e9' * 64).encode(), 'invalid-utf8': b'\xff' * 64,
                'oversize': b'0' * (2 * 1024 * 1024), 'empty': b'', 'invalid-hex': b'g' * 64,
                'short': b'a' * 63, 'trailing-data': b'a' * 64 + b'\nextra'}
    if corruption in contents:
        path.write_bytes(contents[corruption])
    elif corruption == 'directory':
        path.mkdir()
    elif corruption == 'symlink':
        path.symlink_to(healthy / path.name)
    elif corruption == 'fifo':
        os.mkfifo(path)
    elif corruption == 'unreadable':
        original_open = os.open
        def denied(filename, *args, **kwargs):
            if Path(filename) == path:
                raise PermissionError('unreadable fingerprint')
            return original_open(filename, *args, **kwargs)
        monkeypatch.setattr(os, 'open', denied)
    for token, status in [('healthy-secret', 200), ('machine-secret', 200), ('broken-secret', 401)]:
        response = client.get('/auth/ingest-lookup', headers={'Authorization': 'Bearer ' + token})
        assert response.status_code == status
        if status == 200:
            assert response.headers['X-Sentinel-Customer-ID'] == 'tenant'


@pytest.mark.parametrize('formatting', ['lower', 'upper', 'newline'])
def test_fingerprint_parser_is_ascii_hex_and_bounded(admin, tmp_path, monkeypatch, formatting):
    app, client = admin
    monkeypatch.setenv('CUSTOMER_DATA_ROOT', str(tmp_path))
    (tmp_path / 'tenant').mkdir()
    content = hashlib.sha256(b'valid-secret').hexdigest().encode('ascii')
    if formatting == 'upper':
        content = content.upper()
    elif formatting == 'newline':
        content += b'\n'
    (tmp_path / 'tenant/cloud_ingest_token.sha256').write_bytes(content)
    original_fdopen = os.fdopen
    reads = []
    def bounded(fd, mode):
        stream = original_fdopen(fd, mode)
        read = stream.read
        def checked(size=-1):
            reads.append(size)
            assert size == 66
            return read(size)
        stream.read = checked
        return stream
    monkeypatch.setattr(os, 'fdopen', bounded)
    response = client.get('/auth/ingest-lookup', headers={'Authorization': 'Bearer valid-secret'})
    assert response.status_code == 200
    assert response.headers['X-Sentinel-Customer-ID'] == 'tenant'
    assert reads == [66]


@pytest.mark.parametrize('change', [
    "UPDATE support_sessions SET actor_id='operator'",
    "UPDATE support_sessions SET target_customer_id='tenant'",
    "UPDATE support_sessions SET origin_customer_id='child'",
    "UPDATE support_sessions SET expires_at=0",
    "UPDATE support_sessions SET revoked_at=1",
    "DELETE FROM support_sessions",
])
def test_support_session_must_match_durable_state(admin, change):
    app, client = admin
    start_support(app, client)
    with app.get_conn() as conn:
        conn.execute(change)
    assert client.get('/auth/verify').status_code == 401
    assert client.post('/api/reseller/impersonate/end', headers={'Origin': ADMIN}).status_code == 401


@pytest.mark.parametrize('jti', [None, 'unknown-session-id'])
def test_unknown_and_legacy_synthetic_tokens_fail_closed(admin, jti):
    app, client = admin
    start_support(app, client)
    token = app.create_token('impersonate:customer:child', 'customer_admin', 'child',
                             'customer@example.test', impersonated_by='customer@example.test',
                             expire_minutes=30, jti=jti)
    client.cookies.set('token', token, domain='admin.riskraven.ai', path='/')
    assert client.get('/auth/verify').status_code == 401
    assert client.post('/api/reseller/impersonate/end', headers={'Origin': ADMIN}).status_code == 401


def test_support_end_revokes_cookie_session_not_body_selected_session(admin):
    app, client = admin
    original, first = start_support(app, client)
    client.cookies.set('token', original, domain='admin.riskraven.ai', path='/')
    second = client.post('/api/reseller/impersonate', json={'customer_id': 'child'},
                         headers={'Origin': ADMIN}).json()['token']
    auth = __import__('auth')
    second_id = jwt.decode(second, auth.SECRET_KEY, algorithms=[auth.ALGORITHM])['jti']
    client.cookies.set('token', first, domain='admin.riskraven.ai', path='/')
    assert client.post('/api/reseller/impersonate/end', json={'jti': second_id},
                       headers={'Origin': ADMIN}).status_code == 200
    assert client.get('/auth/verify').status_code == 401
    client.cookies.set('token', second, domain='admin.riskraven.ai', path='/')
    assert client.get('/auth/verify').status_code == 200
    with app.get_conn() as conn:
        assert conn.execute('SELECT revoked_at FROM support_sessions WHERE jti=?',
                            (second_id,)).fetchone()[0] is None


@pytest.mark.parametrize('status', [401, 503, None])
def test_browser_end_does_not_claim_revocation_or_restore_cookie_on_relay_failure(srv, monkeypatch, status):
    handler = object.__new__(srv._Handler)
    handler.headers = {'Cookie': 'token=header.payload.signature; sentinel_return_token=return-secret',
                       'Origin': 'https://arckon.riskraven.ai'}
    handler._admin_panel_url = lambda: 'http://admin.test'
    handler._json = Mock()
    handler.send_header = Mock()
    def unavailable(request, **kwargs):
        assert request.get_header('Cookie') == 'token=header.payload.signature'
        assert request.data == b'{}'
        if status is not None:
            raise urllib.error.HTTPError(request.full_url, status, 'rejected', {}, None)
        raise urllib.error.URLError('offline')
    monkeypatch.setattr('urllib.request.urlopen', unavailable)
    handler._api_reseller_impersonate_end()
    assert handler._json.call_args.args[1] == (status or 502)
    handler.send_header.assert_not_called()


@pytest.mark.parametrize('token', [
    None, '', 'not-a-jwt', 'header.payload', 'header.payload.signature.extra',
    '.payload.signature', 'header..signature', 'header.payload.',
    'header.pay+load.signature', 'header.payload.signature=',
    'header.pay load.signature', 'header.pay\tload.signature',
    'header.payload.sign\u00e9', 'header.\u0661.signature', 'header.\uff21.signature',
    'header.pay/load.signature', 'header.pay\r\nX-Evil: yes.signature',
    'header.payload.signature\r\n', 'a' * 4093 + '.b.c',
])
def test_browser_end_rejects_malformed_cookie_before_relay(srv, monkeypatch, token):
    handler = object.__new__(srv._Handler)
    cookie = 'sentinel_return_token=return-secret; sentinel_return_url=/reseller'
    if token is not None:
        cookie = 'token=' + token + '; ' + cookie
    handler.headers = {'Cookie': cookie, 'Origin': 'https://arckon.riskraven.ai'}
    handler._json = Mock()
    handler.send_header = Mock()
    relay = Mock(side_effect=AssertionError('malformed token must never be relayed'))
    monkeypatch.setattr('urllib.request.urlopen', relay)
    handler._api_reseller_impersonate_end()
    assert handler._json.call_args.args == ({'error': 'unauthorized'}, 401)
    relay.assert_not_called()
    handler.send_header.assert_not_called()
    assert handler.headers['Cookie'] == cookie


@pytest.mark.parametrize('token', ['a.b.c', 'AZaz09_-.AZaz09_-.AZaz09_-', 'a' * 4092 + '.b.c'])
def test_browser_end_relays_header_safe_syntax_for_downstream_auth(srv, monkeypatch, token):
    handler = object.__new__(srv._Handler)
    handler.headers = {'Cookie': 'token=' + token + '; sentinel_return_token=return-secret'}
    handler._admin_panel_url = lambda: 'http://admin.test'
    handler._admin_relay_headers = lambda: {}
    handler._json = Mock()
    handler.send_header = Mock()
    relay = Mock(side_effect=urllib.error.HTTPError(
        'http://admin.test/api/reseller/impersonate/end', 401, 'invalid signature', {}, None))
    monkeypatch.setattr('urllib.request.urlopen', relay)
    handler._api_reseller_impersonate_end()
    assert relay.call_args.args[0].get_header('Cookie') == 'token=' + token
    assert relay.call_args.args[0].data == b'{}'
    assert handler._json.call_args.args == ({'error': 'support session revocation failed'}, 401)
    handler.send_header.assert_not_called()


@pytest.mark.parametrize('newline', ['\r', '\n', '\r\n'])
def test_browser_end_rejects_newlines_elsewhere_in_raw_cookie(srv, monkeypatch, newline):
    handler = object.__new__(srv._Handler)
    handler.headers = {'Cookie': 'token=a.b.c; other=value' + newline + 'X-Evil: yes'}
    handler._json = Mock()
    handler.send_header = Mock()
    relay = Mock()
    monkeypatch.setattr('urllib.request.urlopen', relay)
    handler._api_reseller_impersonate_end()
    assert handler._json.call_args.args == ({'error': 'unauthorized'}, 401)
    relay.assert_not_called()
    handler.send_header.assert_not_called()


def test_support_issuance_prunes_only_expired_sessions_and_retains_audit(admin, monkeypatch):
    app, client = admin
    original, first = start_support(app, client)
    now = int(app.time.time())
    monkeypatch.setattr(app.time, 'time', lambda: now)
    with app.get_conn() as conn:
        for jti, expiry, revoked in [('expired', now - 1, None), ('boundary', now, None),
                                     ('expired-revoked', now - 1, now - 10),
                                     ('unexpired', now + 600, None), ('unexpired-revoked', now + 600, now)]:
            conn.execute('INSERT INTO support_sessions VALUES (?,?,?,?,?,?)',
                         (jti, 'customer', 'tenant', 'child', expiry, revoked))
        conn.execute("INSERT INTO audit_log (occurred_at, action, target) VALUES (?,?,?)",
                     ('2026-01-01', 'impersonate_end', 'expired'))
        active_before = [tuple(row) for row in conn.execute(
            'SELECT * FROM support_sessions WHERE expires_at>? ORDER BY jti', (now,))]
    client.cookies.set('token', original, domain='admin.riskraven.ai', path='/')
    response = client.post('/api/reseller/impersonate', json={'customer_id': 'child'},
                           headers={'Origin': ADMIN})
    assert response.status_code == 200
    with app.get_conn() as conn:
        rows = [tuple(row) for row in conn.execute('SELECT * FROM support_sessions ORDER BY jti')]
        assert len(rows) == len(active_before) + 1
        assert all(row in rows for row in active_before)
        assert not any(row[0] in {'expired', 'boundary', 'expired-revoked'} for row in rows)
        assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE target='expired'").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='impersonate_start'").fetchone()[0] == 2
    client.cookies.set('token', first, domain='admin.riskraven.ai', path='/')
    assert client.get('/auth/verify').status_code == 200


def test_existing_weak_ingest_secret_is_not_silently_rotated(srv, tmp_path, monkeypatch):
    monkeypatch.setattr(srv, 'ROOT', tmp_path)
    (tmp_path / 'data').mkdir()
    token = tmp_path / 'data/cloud_ingest_token.txt'
    token.write_text('1234\n')
    token.chmod(0o600)
    assert srv._cloud_ingest_token() == '1234'
    assert token.read_text() == '1234\n'
    assert token.stat().st_mode & 0o777 == 0o600


def test_all_gateway_locations_replace_identity_and_machine_routes_keep_backend_auth():
    source = (REPO / 'deploy/gcp/nginx/arckon.conf').read_text()
    blocks = _location_blocks(source)
    machine = next(body for spec, body in blocks.items() if 'cloud-assets/events' in spec)
    for route in ('etmf/events', 'model-monitoring/events', 'data-provenance/events'):
        assert route in source
    assert 'auth_request /_ingest_auth;' in machine
    assert 'proxy_set_header Authorization $http_authorization;' in machine
    for spec, body in blocks.items():
        if 'proxy_pass' not in body or 'internal;' in body:
            continue
        for prefix in ('X-Arckon-', 'X-Sentinel-'):
            for suffix in ('User-Email', 'User-Role', 'Customer-ID', 'Client-Org-ID',
                           'Is-Reseller', 'Is-MSP', 'Impersonated-By', 'Proxy-Token'):
                assert f'proxy_set_header {prefix}{suffix}' in body, (spec, prefix + suffix)
        assert 'proxy_set_header X-Customer-ID' in body
    assert 'proxy_set_header X-Customer-ID "";' in blocks['= /_auth']


@pytest.mark.parametrize('fail_at', [0, 1, 2, 3])
def test_stale_vhost_retired_only_with_valid_shared_gateway(tmp_path, fail_at):
    scripts = tmp_path / 'scripts'
    (scripts / 'nginx').mkdir(parents=True)
    conf = tmp_path / 'conf'
    conf.mkdir()
    stale = conf / 'tenant.conf'
    stale.write_text('server {\n server_name _;\n'
                     ' proxy_pass http://sentinel-tenant:7331;\n'
                     ' proxy_set_header X-Customer-ID tenant;\n}\n')
    (conf / 'arckon.conf').write_text('previous shared gateway')
    gateway = REPO / 'deploy/gcp/activate_customer_gateway.sh'
    (scripts / gateway.name).write_text(gateway.read_text())
    (scripts / 'nginx/arckon.conf').write_text('shared gateway')
    (scripts / 'regenerate_proxy_token_map.sh').write_text(
        'test -f "$NGINX_CONF_DIR/arckon.conf"\n'
        'printf "map candidate\\n" > "$NGINX_PROXY_TOKEN_MAP"\n')
    binary = tmp_path / 'bin'
    binary.mkdir()
    # A fake executable records only local calls; no Docker/container is used.
    docker = binary / 'docker'
    docker.write_text('#!/bin/bash\n'
                      'n=0; [ ! -f "$CALLS" ] || n=$(wc -l < "$CALLS")\n'
                      'n=$((n+1))\n'
                      'printf "%s\\n" "$*" >> "$CALLS"\n'
                      '[ "$n" != "$FAIL_AT" ]\n')
    docker.chmod(0o755)
    calls = tmp_path / 'calls'
    result = subprocess.run(['bash', str(scripts / gateway.name), 'tenant'],
                            env={**os.environ, 'PATH': str(binary) + ':' + os.environ['PATH'],
                                 'NGINX_CONF_DIR': str(conf),
                                 'GATEWAY_INSTALL_SHARED_CONFIG': '1',
                                 'NGINX_PROXY_TOKEN_MAP': str(tmp_path / 'gateway-map.conf'),
                                 'CALLS': str(calls), 'FAIL_AT': str(fail_at)},
                            capture_output=True, text=True)
    assert (result.returncode == 0) == (fail_at == 0), result.stderr
    assert stale.exists() == (fail_at != 0)
    recorded = calls.read_text().splitlines()
    assert recorded[:min(2, len(recorded))] == ['exec sentinel-nginx nginx -t'] * min(2, len(recorded))
    if fail_at in (1, 2):
        assert not any('reload' in call for call in recorded)
    assert (conf / 'arckon.conf').read_text() == (
        'shared gateway' if fail_at == 0 else 'previous shared gateway')


def test_restart_and_provision_use_same_gateway_lifecycle():
    for name in ('restart_customer.sh', 'provision_customer.sh'):
        assert 'bash "$SCRIPT_DIR/activate_customer_gateway.sh" "$CUSTOMER_ID"' in (
            REPO / 'deploy/gcp' / name).read_text()


def test_ingest_token_publishes_only_fingerprint(srv, tmp_path, monkeypatch):
    monkeypatch.setattr(srv, 'ROOT', tmp_path)
    token = srv._cloud_ingest_token()
    assert token
    secret = tmp_path / 'data/cloud_ingest_token.txt'
    fingerprint = tmp_path / 'data/cloud_ingest_token.sha256'
    assert secret.stat().st_mode & 0o777 == 0o600
    assert fingerprint.stat().st_mode & 0o777 == 0o644
    assert fingerprint.read_text().strip() == hashlib.sha256(token.encode()).hexdigest()
    fingerprint.unlink()
    assert srv._cloud_ingest_token() == token
    assert fingerprint.exists()


def test_unchanged_ingest_fingerprint_never_creates_or_replaces_files(srv, tmp_path, monkeypatch):
    import tempfile
    monkeypatch.setattr(srv, 'ROOT', tmp_path)
    token = srv._cloud_ingest_token()
    create = Mock(side_effect=AssertionError('unchanged fingerprint must not be written'))
    monkeypatch.setattr(tempfile, 'NamedTemporaryFile', create)
    monkeypatch.setattr(Path, 'replace', create)
    for _ in range(3):
        assert srv._cloud_ingest_token() == token
    create.assert_not_called()


@pytest.mark.parametrize('stale', [False, True])
@pytest.mark.parametrize('failure', ['create', 'write', 'chmod', 'replace'])
def test_fingerprint_publication_failure_preserves_backend_auth_and_cleans_temp(
        srv, tmp_path, monkeypatch, stale, failure):
    import tempfile
    monkeypatch.setattr(srv, 'ROOT', tmp_path)
    token = srv._cloud_ingest_token()
    secret = tmp_path / 'data/cloud_ingest_token.txt'
    fingerprint = secret.with_suffix('.sha256')
    if stale:
        fingerprint.write_text('0' * 64 + '\n')
    else:
        fingerprint.unlink()
    failed = Mock(side_effect=PermissionError('publication unavailable'))
    if failure == 'create':
        monkeypatch.setattr(tempfile, 'NamedTemporaryFile', failed)
    elif failure == 'write':
        from contextlib import contextmanager
        original_temporary = tempfile.NamedTemporaryFile
        @contextmanager
        def unwritable(*args, **kwargs):
            with original_temporary(*args, **kwargs) as stream:
                wrapped = Mock(wraps=stream)
                wrapped.name = stream.name
                wrapped.write = failed
                yield wrapped
        monkeypatch.setattr(tempfile, 'NamedTemporaryFile', unwritable)
    else:
        monkeypatch.setattr(Path, failure, failed)
    assert srv._cloud_ingest_token() == token
    assert secret.read_text() == token + '\n'
    assert secret.stat().st_mode & 0o777 == 0o600
    assert fingerprint.exists() == stale
    if stale:
        assert fingerprint.read_text() == '0' * 64 + '\n'
    assert set(secret.parent.iterdir()) == ({secret, fingerprint} if stale else {secret})
    monkeypatch.setenv('SENTINEL_AGENT_TOKEN', 'different-agent-secret')
    handler = object.__new__(srv._Handler)
    handler.headers = {'Authorization': 'Bearer ' + token,
                       'Content-Length': str(2 * 1024 * 1024)}
    handler._send = Mock()
    handler._store = Mock(side_effect=AssertionError('oversize request must not reach store'))
    handler._api_cloud_asset_events()
    assert handler._send.call_args.args[0] == 413
    handler._store.assert_not_called()


def test_new_ingest_secret_survives_fingerprint_publication_failure(srv, tmp_path, monkeypatch):
    import tempfile
    monkeypatch.setattr(srv, 'ROOT', tmp_path)
    monkeypatch.setattr(tempfile, 'NamedTemporaryFile', Mock(side_effect=PermissionError('unavailable')))
    token = srv._cloud_ingest_token()
    assert token
    secret = tmp_path / 'data/cloud_ingest_token.txt'
    assert secret.read_text() == token + '\n'
    assert secret.stat().st_mode & 0o777 == 0o600
    assert srv._cloud_ingest_token() == token
    assert set(secret.parent.iterdir()) == {secret}


def test_ingest_secret_creation_failure_still_fails_closed(srv, tmp_path, monkeypatch):
    monkeypatch.setattr(srv, 'ROOT', tmp_path)
    monkeypatch.setattr(os, 'open', Mock(side_effect=PermissionError('unavailable')))
    assert srv._cloud_ingest_token() == ''
    assert list((tmp_path / 'data').iterdir()) == []


@pytest.mark.parametrize('corruption', ['stale', 'oversize', 'symlink', 'fifo'])
def test_ingest_fingerprint_comparison_is_bounded_and_refreshes(srv, tmp_path, monkeypatch, corruption):
    monkeypatch.setattr(srv, 'ROOT', tmp_path)
    token = srv._cloud_ingest_token()
    fingerprint = tmp_path / 'data/cloud_ingest_token.sha256'
    fingerprint.unlink()
    target = tmp_path / 'target'
    if corruption == 'symlink':
        target.write_text('do not modify')
        fingerprint.symlink_to(target)
    elif corruption == 'fifo':
        os.mkfifo(fingerprint)
    else:
        fingerprint.write_bytes(b'0' * (2 * 1024 * 1024 if corruption == 'oversize' else 64))
    original_fdopen = os.fdopen
    reads = []
    def bounded(fd, mode, *args, **kwargs):
        stream = original_fdopen(fd, mode, *args, **kwargs)
        if mode == 'rb':
            read = stream.read
            def checked(size=-1):
                reads.append(size)
                assert size == 66
                return read(size)
            stream.read = checked
        return stream
    monkeypatch.setattr(os, 'fdopen', bounded)
    assert srv._cloud_ingest_token() == token
    assert reads == ([66] if corruption in ('stale', 'oversize') else [])
    assert not fingerprint.is_symlink()
    assert fingerprint.read_bytes() == hashlib.sha256(token.encode()).hexdigest().encode() + b'\n'
    if target.exists():
        assert target.read_text() == 'do not modify'


def test_restart_publishes_legacy_ingest_fingerprint_without_changing_secret(layout):
    root, secrets = layout
    security.prepare('acme', root, secrets, provision=True)
    (root / 'acme').mkdir()
    token = root / 'acme/cloud_ingest_token.txt'
    token.write_text('existing-secret\n')
    token.chmod(0o600)
    security.prepare('acme', root, secrets, provision=False)
    assert token.read_text() == 'existing-secret\n'
    assert token.stat().st_mode & 0o777 == 0o600
    fingerprint = root / 'acme/cloud_ingest_token.sha256'
    assert fingerprint.stat().st_mode & 0o777 == 0o644
    assert fingerprint.read_text().strip() == hashlib.sha256(b'existing-secret').hexdigest()


@pytest.mark.parametrize('method', ['_api_cloud_asset_events', '_api_etmf_events',
                                   '_api_model_monitoring_events', '_api_data_provenance_events'])
@pytest.mark.parametrize('credential', ['cloud', 'agent', 'fingerprint', 'wrong'])
def test_machine_backend_still_checks_actual_secret(srv, tmp_path, monkeypatch, authority, method, credential):
    monkeypatch.setattr(srv, 'ROOT', tmp_path)
    monkeypatch.setenv('SENTINEL_AGENT_TOKEN', 'agent-secret')
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'tenant')
    monkeypatch.setenv('SENTINEL_ADMIN_URL', authority.url)
    authority.bootstrap_tokens = {'agent-secret': 'tenant'}
    monkeypatch.setattr(srv, '_get_registry', lambda: SimpleNamespace(
        get_by_agent_token=lambda token: None))
    cloud = srv._cloud_ingest_token()
    tokens = {'cloud': cloud, 'agent': 'agent-secret',
              'fingerprint': hashlib.sha256(cloud.encode()).hexdigest(), 'wrong': 'not-a-secret'}
    handler = object.__new__(srv._Handler)
    handler.path = {
        '_api_cloud_asset_events': '/api/cloud-assets/events',
        '_api_etmf_events': '/api/etmf/events',
        '_api_model_monitoring_events': '/api/model-monitoring/events',
        '_api_data_provenance_events': '/api/data-provenance/events',
    }[method]
    handler.headers = {'Authorization': 'Bearer ' + tokens[credential],
                       'Content-Length': str(2 * 1024 * 1024),
                       'X-Sentinel-User-Role': 'super_admin', 'X-Sentinel-Customer-ID': 'victim'}
    handler._send = Mock()
    handler._store = Mock(side_effect=AssertionError('must not read a spoofed tenant store'))
    getattr(handler, method)()
    assert handler._send.call_args.args[0] == (413 if credential in ('cloud', 'agent') else 401)
    handler._store.assert_not_called()


def test_proxy_map_rejects_config_injection_without_replacing_usable_map(tmp_path):
    data = tmp_path / 'data/tenant'
    data.mkdir(parents=True)
    directory = tmp_path / 'maps'
    directory.mkdir()
    target = directory / 'gateway-map.conf'
    target.write_text('previous usable map')
    binary = tmp_path / 'bin'
    binary.mkdir()
    for name in ('install', 'chown'):
        stub = binary / name
        stub.write_text('#!/bin/sh\nexit 0\n')
        stub.chmod(0o755)
    token = data / 'proxy_token.txt'
    env = {**os.environ, 'PATH': str(binary) + ':' + os.environ['PATH'],
           'SENTINEL_DATA_ROOT': str(data.parent), 'NGINX_PROXY_TOKEN_DIR': str(directory)}
    script = str(REPO / 'deploy/gcp/regenerate_proxy_token_map.sh')
    token.write_text('unsafe"; include /tmp/evil; #')
    result = subprocess.run(['bash', script], env=env, capture_output=True, text=True)
    assert result.returncode != 0
    assert target.read_text() == 'previous usable map'
    assert list(directory.iterdir()) == [target]
    token.write_text('safe-proxy_token')
    result = subprocess.run(['bash', script], env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert 'tenant "safe-proxy_token";' in target.read_text()
    assert target.stat().st_mode & 0o777 == 0o400
