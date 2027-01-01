"""Trusted dedicated-container identity, with no Docker daemon or live rollout."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import sqlite3
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]
GCP = ROOT / 'deploy/gcp'
spec = importlib.util.spec_from_file_location(
    'device_auth_deploy_images', ROOT / 'scripts/deploy_images.py')
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)
IMAGE = 'sha256:' + 'a' * 64
SCRIPTS = ['provision_customer.sh', 'restart_customer.sh']
INVALID_IDS = ['', 'Tenant', '-tenant', '../tenant', 'tenant_id', 'a' * 64,
               'tenant\n', 'tenant=other', 'ténant']


@pytest.fixture
def shell(tmp_path):
    scripts = tmp_path / 'scripts'
    scripts.mkdir()
    for name in SCRIPTS:
        (scripts / name).write_text((GCP / name).read_text())
    # Security preparation is covered separately. Stop at Docker run so these
    # tests cannot activate gateways, timers, or reach a Docker daemon.
    (scripts / 'prepare_customer_security.py').write_text('pass\n')
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    (bin_dir / 'docker').write_text(
        f'#!{sys.executable}\nimport json, os, sys\n'
        "with open(os.environ['DOCKER_LOG'], 'a') as f:\n"
        "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "sys.exit(42 if sys.argv[1] == 'run' else 0)\n")
    for name in ('install', 'chown', 'chmod'):
        (bin_dir / name).write_text('#!/bin/sh\nexit 0\n')
    for path in bin_dir.iterdir():
        path.chmod(0o755)
    data = tmp_path / 'data'
    data.mkdir()
    proxy = tmp_path / 'proxy'
    proxy.mkdir()
    env = dict(os.environ, PATH=f'{bin_dir}:{os.environ["PATH"]}',
               SENTINEL_DATA_ROOT=str(data), NGINX_PROXY_TOKEN_DIR=str(proxy),
               HOST_LICENSES_DIR=str(tmp_path / 'licenses'),
               SENTINEL_FIELD_SECRET_ROOT=str(tmp_path / 'field-secrets'),
               SENTINEL_SPEND_SECRET_ROOT=str(tmp_path / 'spend-secrets'),
               SENTINEL_CUSTOMER_ID='attacker-inherited',
               DOCKER_LOG=str(tmp_path / 'docker.log'))
    return scripts, data, env


@pytest.mark.parametrize('script', SCRIPTS)
@pytest.mark.parametrize('cid', ['a', 'tenant-42', 'a' * 63])
def test_shell_binds_exact_identity_for_new_and_legacy_tenant(shell, script, cid):
    scripts, data, env = shell
    if script.startswith('restart'):
        tenant = data / cid
        tenant.mkdir()
        (tenant / 'agent_token.txt').write_text('legacy-agent-token')
        # Historical dedicated data need not contain a CustomerRegistry row.
        (tenant / 'agents.db').touch()
    result = subprocess.run(['bash', str(scripts / script), cid, '127.0.0.1'],
                            env=env, text=True, capture_output=True)
    assert result.returncode == 42, result.stderr
    calls = [json.loads(line) for line in Path(env['DOCKER_LOG']).read_text().splitlines()]
    args = next(call for call in calls if call[0] == 'run')
    assert [arg for arg in args if arg.startswith('SENTINEL_CUSTOMER_ID=')] == [
        'SENTINEL_CUSTOMER_ID=' + cid]
    assert args[args.index('--name') + 1] == 'sentinel-' + cid
    assert 'sentinel.customer=' + cid in args


@pytest.mark.parametrize('script', SCRIPTS)
@pytest.mark.parametrize('cid', INVALID_IDS)
def test_shell_rejects_noncanonical_identity_before_side_effects(shell, script, cid):
    scripts, data, env = shell
    result = subprocess.run(['bash', str(scripts / script), cid, '127.0.0.1'],
                            env=env, text=True, capture_output=True)
    assert result.returncode == 1
    assert 'invalid customer ID' in result.stderr
    assert not Path(env['DOCKER_LOG']).exists()
    assert list(data.iterdir()) == []


@pytest.mark.parametrize('old_env', [[], ['SENTINEL_CUSTOMER_ID=wrong'],
                                    ['SENTINEL_CUSTOMER_ID=wrong',
                                     'SENTINEL_CUSTOMER_ID=also-wrong']])
def test_rollout_replaces_old_identity_and_checks_expected_cid(monkeypatch, old_env):
    calls = []
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'attacker-inherited')
    monkeypatch.setattr(deploy.time, 'sleep', lambda _: None)

    def run(argv, *, env=None, input=None):
        calls.append((argv, env, input))
        if argv[:2] == ['docker', 'inspect']:
            return json.dumps([{'Image': IMAGE, 'State': {'Running': True},
                                'Config': {'Env': old_env}}])
        return ''

    monkeypatch.setattr(deploy, 'run', run)
    deploy.Engine(None).tenant('tenant-42', IMAGE)
    restart, env, _ = calls[0]
    assert restart[-1] == 'tenant-42'
    assert env['SENTINEL_CUSTOMER_ID'] == 'tenant-42'
    assert env['SENTINEL_IMAGE'] == IMAGE
    code = calls[-1][2]
    assert code.startswith(deploy.RUNTIME_CHECK)
    identity_check = code[len(deploy.RUNTIME_CHECK):]
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'tenant-42')
    exec(identity_check, {})
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'wrong')
    with pytest.raises(AssertionError):
        exec(identity_check, {})
    monkeypatch.delenv('SENTINEL_CUSTOMER_ID')
    with pytest.raises(AssertionError):
        exec(identity_check, {})


def test_preflight_allows_missing_legacy_identity_until_recreation(monkeypatch):
    calls = []
    monkeypatch.setattr(deploy, 'run', lambda argv, **kw: calls.append(kw))
    deploy.Engine(None).runtime('sentinel-tenant-42', 'f' * 64)
    assert 'SENTINEL_CUSTOMER_ID' not in calls[0]['input']
    assert 'hashlib.sha256(key)' in calls[0]['input']


@pytest.mark.parametrize('cid', INVALID_IDS)
def test_rollout_rejects_invalid_argument_before_restart(monkeypatch, cid):
    monkeypatch.setattr(deploy, 'run', lambda *a, **kw: pytest.fail('unexpected command'))
    with pytest.raises(deploy.DeploymentError, match='Invalid customer ID'):
        deploy.Engine(None).tenant(cid, IMAGE)


@pytest.mark.parametrize('name,label', [('sentinel-tenant', 'other'),
                                       ('sentinel-tenant', '../tenant'),
                                       ('sentinel-Tenant', 'Tenant'),
                                       ('sentinel-admin', 'tenant')])
def test_inventory_rejects_untrusted_label_name_binding(tmp_path, monkeypatch, name, label):
    def run(argv, **kw):
        if argv[:3] == ['docker', 'image', 'inspect']:
            return json.dumps([{'Id': argv[-1]}])
        if argv[:2] == ['docker', 'ps']:
            return name
        if argv[:2] == ['docker', 'inspect']:
            return json.dumps([{'Config': {'Labels': {'sentinel.customer': label}},
                                'State': {'Running': True}}])
        pytest.fail('unexpected mutation or preflight: ' + repr(argv))

    monkeypatch.setattr(deploy, 'run', run)
    args = argparse.Namespace(state_dir=tmp_path, tenant_image=IMAGE,
                              admin_image=IMAGE, skip_stopped=[])
    with pytest.raises(deploy.DeploymentError, match='customer label/container'):
        deploy.Engine(args).deploy()


def test_admin_recreation_does_not_inherit_tenant_identity(monkeypatch):
    calls = []
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'tenant-42')

    def run(argv, *, env=None, input=None):
        calls.append((argv, env))
        if argv[:2] == ['docker', 'inspect']:
            return json.dumps([{'Image': IMAGE}])
        return ''

    monkeypatch.setattr(deploy, 'run', run)
    deploy.Engine(None).admin(IMAGE)
    assert calls[0][1]['ARCKON_ADMIN_IMAGE'] == IMAGE
    assert 'SENTINEL_CUSTOMER_ID' not in calls[0][1]
    assert all('SENTINEL_CUSTOMER_ID=' not in arg for argv, _ in calls for arg in argv)


@pytest.fixture
def backend(tmp_path, monkeypatch):
    import server

    root = tmp_path / 'runtime'
    root.mkdir()
    monkeypatch.setattr(server, 'ROOT', root)
    monkeypatch.setattr(server, '_store_cache', {})
    monkeypatch.setattr(server, '_latest_out_dir', lambda: None)
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'tenant-42')
    monkeypatch.setenv('SENTINEL_DATA_ROOT', str(root / 'data'))
    monkeypatch.delenv('ARCKON_MASTER_KEY_FILE', raising=False)
    monkeypatch.setenv('ARCKON_MASTER_KEY', 'ab' * 32)
    return server


def health(backend):
    responses = []
    handler = backend._Handler.__new__(backend._Handler)
    handler._json = lambda body, status=200: responses.append((status, body))
    handler._api_health()
    return responses[0]


def test_empty_dedicated_root_initializes_canonical_schema_and_one_cache_entry(backend):
    assert not (backend.ROOT / 'data').exists()
    startup_store = backend._get_store()
    assert startup_store is backend._get_store('tenant-42')
    with pytest.raises(ValueError, match='does not match configured tenant'):
        backend._get_store('default')
    assert set(backend._store_cache) == {'tenant-42'}
    assert startup_store._path == backend.ROOT / 'data/agents.db'
    assert not (backend.ROOT / 'data/customers').exists()
    with sqlite3.connect(startup_store._path) as conn:
        columns = {row[1] for row in conn.execute('PRAGMA table_info(devices)')}
        assert {'device_id', 'client_org_id'} <= columns
        assert conn.execute('SELECT COUNT(*) FROM devices').fetchone()[0] == 0
    assert health(backend)[0] == 200


@pytest.mark.parametrize('cid', INVALID_IDS)
def test_invalid_configured_store_fails_before_creation_or_cache_use(backend, monkeypatch, cid):
    backend._get_store()
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', cid)
    with pytest.raises(ValueError, match='Invalid configured customer ID'):
        backend._get_store()
    assert health(backend)[0] == 503
    assert set(backend._store_cache) == {'tenant-42'}


def test_dedicated_store_rejects_other_customer_even_if_cached(backend):
    backend._store_cache['other'] = object()
    with pytest.raises(ValueError, match='does not match configured tenant'):
        backend._get_store('other')
    assert not (backend.ROOT / 'data').exists()


def test_health_never_initializes_or_recreates_missing_database(backend, monkeypatch):
    real_get_store = backend._get_store
    monkeypatch.setattr(backend, '_get_store', lambda *a: pytest.fail('health created a store'))
    assert health(backend)[0] == 503
    assert not (backend.ROOT / 'data').exists()
    store = real_get_store()
    assert health(backend)[0] == 200
    store._path.unlink()
    assert health(backend)[0] == 503
    assert not store._path.exists()


def test_health_rejects_existing_but_uninitialized_or_wrong_store(backend):
    path = backend.ROOT / 'data/agents.db'
    path.parent.mkdir()
    path.touch()
    assert health(backend)[0] == 503
    backend._store_cache['tenant-42'] = SimpleNamespace(_path=path.parent / 'wrong.db')
    assert health(backend)[0] == 503


@pytest.mark.parametrize('legacy_dedicated', [False, True])
def test_unconfigured_store_preserves_paths_without_sharing_legacy(backend, monkeypatch, legacy_dedicated):
    monkeypatch.delenv('SENTINEL_CUSTOMER_ID')
    dedicated = backend.ROOT / 'data/agents.db'
    if legacy_dedicated:
        dedicated.parent.mkdir()
        dedicated.touch()
        # Unbound legacy database: no customer may claim it, not even no-arg startup.
        with pytest.raises(RuntimeError, match='lacks dedicated customer binding'):
            backend._get_store()
        for customer in ('tenant-42', 'other', 'default'):
            with pytest.raises(RuntimeError, match='lacks dedicated customer binding'):
                backend._get_store(customer)
        assert health(backend)[0] == 503
    else:
        # Fresh unbound install: default store path is available; readiness stays
        # up because first-run /setup is the intended entry point.
        default = backend._get_store()
        assert default._path == backend.ROOT / 'data/customers/default/agents.db'
        tenant = backend._get_store('tenant-42')
        assert tenant._path == backend.ROOT / 'data/customers/tenant-42/agents.db'
        assert health(backend)[0] == 200


def test_startup_initializes_store_before_monitors_and_listener(backend, monkeypatch):
    stores = []
    monkeypatch.setattr(sys, 'argv', ['server.py', '--no-browser'])
    monkeypatch.setattr(backend, '_load_license', lambda: None)
    monkeypatch.setattr('license.start_monitors', lambda store: stores.append(store))
    monkeypatch.setattr(backend.threading.Thread, 'start', lambda self: None)
    monkeypatch.setattr(backend, '_build_tls_context', lambda *a: None)

    def listener(*args):
        assert health(backend)[0] == 200
        assert stores == [backend._get_store('tenant-42')]

        def stop():
            raise KeyboardInterrupt

        return SimpleNamespace(serve_forever=stop)

    monkeypatch.setattr(backend.http.server, 'ThreadingHTTPServer', listener)
    backend.main()
    assert not (backend.ROOT / 'data/customers').exists()


def test_startup_schema_failure_is_fatal_and_not_ready(backend, monkeypatch):
    monkeypatch.setattr(sys, 'argv', ['server.py', '--no-browser'])

    def fail_schema(self):
        self._path.touch()
        raise RuntimeError('schema migration failed')

    monkeypatch.setattr('storage.AgentStore._init_db', fail_schema)
    monkeypatch.setattr(backend, '_load_license', lambda: pytest.fail('license started'))
    monkeypatch.setattr(backend.threading.Thread, 'start', lambda self: pytest.fail('worker started'))
    monkeypatch.setattr(backend.http.server, 'ThreadingHTTPServer',
                        lambda *a: pytest.fail('listener started'))
    with pytest.raises(RuntimeError, match='schema migration failed'):
        backend.main()
    assert backend._store_cache == {}
    assert health(backend)[0] == 503


def test_first_central_grant_uses_empty_database_created_by_backend(backend, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    # The central /data/<cid> mount and backend ROOT/data refer to the same
    # directory in production. Using cid=data models that layout without links.
    monkeypatch.setenv('SENTINEL_CUSTOMER_ID', 'data')
    monkeypatch.setenv('CUSTOMER_DATA_ROOT', str(backend.ROOT))
    monkeypatch.setenv('DB_PATH', str(backend.ROOT / 'admin.sqlite'))
    monkeypatch.setenv('SECRET_KEY', 'provisioning-test-secret-not-production')
    assert not (backend.ROOT / 'data').exists()
    store = backend._get_store()
    assert store.list_devices() == []
    admin_dir = ROOT / 'admin'
    monkeypatch.syspath_prepend(str(admin_dir))
    modules = {}
    for name in ('db', 'auth', 'device_auth'):
        module_spec = importlib.util.spec_from_file_location(name, admin_dir / f'{name}.py')
        module = importlib.util.module_from_spec(module_spec)
        monkeypatch.setitem(sys.modules, name, module)
        module_spec.loader.exec_module(module)
        modules[name] = module
    modules['db'].init_db()
    authority = modules['device_auth']
    authority.init_device_auth_schema()
    with modules['db'].get_conn() as conn:
        conn.execute('INSERT INTO customers(id,name,created_at,agent_token) VALUES (?,?,?,?)',
                     ('data', 'New Tenant', 'now', 'legacy-bootstrap'))
    app = FastAPI()
    app.include_router(authority.router)
    app.dependency_overrides[authority.get_current_user] = lambda: {
        'sub': 'operator', 'role': 'customer_admin', 'customer_id': 'data', 'client_org_id': None}
    with TestClient(app) as client:
        issued = client.post('/api/device-enrollments', json={'device_id': 'first-host'})
        assert issued.status_code == 200, issued.text
        enrolled = client.post('/api/agent/enroll', json={'device_id': 'first-host'},
                               headers={'Authorization': 'Bearer ' + issued.json()['enrollment_token']})
        assert enrolled.status_code == 200, enrolled.text
        lookup = client.get('/auth/device-lookup',
                            headers={'Authorization': 'Bearer ' + enrolled.json()['device_token']})
        assert lookup.status_code == 204
        assert lookup.headers['X-Customer-Id'] == 'data'
    assert not (backend.ROOT / 'data/customers').exists()
    assert not (backend.ROOT / 'data/customers.db').exists()
