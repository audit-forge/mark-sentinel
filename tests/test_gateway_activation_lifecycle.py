"""Offline transaction and ownership tests for shared gateway activation."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest


REPO = Path(__file__).resolve().parents[1]
SECRET = 'synthetic-proxy-secret'


def test_shared_gateway_preserves_production_security_headers():
    source = (REPO / 'deploy/gcp/nginx/arckon.conf').read_text()
    assert 'add_header X-Frame-Options SAMEORIGIN always;' in source
    assert 'add_header Content-Security-Policy ' in source
    for directive in ("frame-ancestors 'self'", "object-src 'none'",
                      "base-uri 'self'", "form-action 'self'"):
        assert directive in source


def legacy(customer='tenant'):
    return (f'server {{\n server_name _;\n'
            f' proxy_pass http://sentinel-{customer}:7331;\n'
            f' proxy_set_header X-Customer-ID {customer};\n}}\n')


@pytest.fixture
def gateway(tmp_path):
    scripts = tmp_path / 'scripts'
    (scripts / 'nginx').mkdir(parents=True)
    shutil.copyfile(REPO / 'deploy/gcp/activate_customer_gateway.sh',
                    scripts / 'activate_customer_gateway.sh')
    (scripts / 'nginx/arckon.conf').write_text('new shared gateway\n')
    conf = tmp_path / 'conf'
    conf.mkdir()
    maps = tmp_path / 'maps'
    maps.mkdir()
    target = maps / 'custom-map.conf'
    (scripts / 'regenerate_proxy_token_map.sh').write_text(
        'set -e\numask 077\n'
        'tmp=$(mktemp "${NGINX_PROXY_TOKEN_MAP}.XXXXXX")\n'
        'printf "%s\\n" "$SECRET" > "$tmp"\n'
        'chmod 400 "$tmp"\n'
        'mv -f "$tmp" "$NGINX_PROXY_TOKEN_MAP"\n'
        'echo "$SECRET" >&2\n'
        '[ "$FAIL_AT" != map ]\n')
    binary = tmp_path / 'bin'
    binary.mkdir()
    docker = binary / 'docker'
    docker.write_text(
        '#!/bin/bash\n'
        'n=0; [ ! -f "$CALLS" ] || n=$(wc -l < "$CALLS")\n'
        'n=$((n+1))\n'
        'printf "%s\\n" "$*" >> "$CALLS"\n'
        # Check snapshots while live, not just after cleanup.
        'for d in "$NGINX_CONF_DIR"/.gateway-activation.*; do\n'
        ' "$TEST_PYTHON" -c "import os, sys; '
        'assert os.stat(sys.argv[1]).st_mode & 0o777 == 0o700" "$d" || exit 90\n'
        'done\n'
        'echo "$SECRET" >&2\n'
        '[ "$n" != "$FAIL_AT" ]\n')
    docker.chmod(0o755)
    env = {**os.environ, 'PATH': str(binary) + ':' + os.environ['PATH'],
           'NGINX_CONF_DIR': str(conf), 'NGINX_PROXY_TOKEN_MAP': str(target),
           'SENTINEL_DATA_ROOT': str(tmp_path / 'data'),
           'CALLS': str(tmp_path / 'calls'), 'SECRET': SECRET, 'TEST_PYTHON': sys.executable}

    def run(fail_at='0', customer='tenant', install_shared='1'):
        locked = Path(str(target) + '.lock').exists()
        result = subprocess.run(
            ['bash', str(scripts / 'activate_customer_gateway.sh'), customer],
            env={**env, 'FAIL_AT': str(fail_at),
                 'GATEWAY_INSTALL_SHARED_CONFIG': install_shared}, capture_output=True, text=True)
        assert SECRET not in result.stdout + result.stderr
        assert not list(conf.glob('.gateway-activation.*'))
        assert not list(tmp_path.rglob('*.restore.*'))
        assert not list(tmp_path.rglob('*.candidate.*'))
        assert Path(str(target) + '.lock').exists() == locked
        return result

    return conf, target, run, tmp_path / 'calls'


@pytest.mark.parametrize('fail_at', ['map', '1', '2', '3'])
@pytest.mark.parametrize('present', [
    (a, b, c) for a in (False, True) for b in (False, True) for c in (False, True)
])
def test_activation_restores_all_artifacts_on_failure(gateway, fail_at, present):
    conf, target, run, calls = gateway
    paths = [conf / 'arckon.conf', target, conf / 'tenant.conf']
    for path, content, mode, exists in zip(paths, ['old shared', SECRET, legacy()],
                                           [0o640, 0o400, 0o600], present):
        if exists:
            path.write_text(content)
            path.chmod(mode)
    before = {p: (p.read_bytes(), p.stat().st_mode, p.stat().st_uid, p.stat().st_gid)
              for p in paths if p.exists()}
    result = run(fail_at)
    assert result.returncode != 0
    assert 'ERROR: gateway activation failed during' in result.stderr
    for path in paths:
        if path in before:
            assert (path.read_bytes(), path.stat().st_mode,
                    path.stat().st_uid, path.stat().st_gid) == before[path]
        else:
            assert not path.exists()
    recorded = calls.read_text().splitlines() if calls.exists() else []
    assert len(recorded) == {'map': 0, '1': 1, '2': 2, '3': 3}[fail_at]
    if fail_at != '3':
        assert not any('reload' in call for call in recorded)


@pytest.mark.parametrize('existing_shared', [False, True])
def test_success_removes_only_owned_legacy_vhost(gateway, existing_shared):
    conf, target, run, calls = gateway
    if existing_shared:
        (conf / 'arckon.conf').write_text('old shared gateway')
        target.write_text('old proxy token')
        target.chmod(0o400)
    (conf / 'tenant.conf').write_text(legacy())
    unrelated = conf / 'metrics.conf'
    unrelated.write_text('infrastructure')
    assert run().returncode == 0
    assert not (conf / 'tenant.conf').exists()
    assert unrelated.read_text() == 'infrastructure'
    assert (conf / 'arckon.conf').read_text() == 'new shared gateway\n'
    assert target.read_text() == SECRET + '\n'
    assert target.stat().st_mode & 0o777 == 0o400
    assert calls.read_text().splitlines() == [
        'exec sentinel-nginx nginx -t', 'exec sentinel-nginx nginx -t',
        'exec sentinel-nginx nginx -s reload']


@pytest.mark.parametrize('customer', ['default', 'admin', 'direct', 'metrics', 'tenant'])
@pytest.mark.parametrize('signature', ['unrelated', 'other-tenant', 'commented', 'owned'])
def test_collision_requires_legacy_ownership_and_nonreserved_name(gateway, customer, signature):
    conf, _, run, _ = gateway
    content = {'unrelated': 'server { server_name infrastructure; }\n',
               'other-tenant': legacy('other'),
               'commented': '# ' + legacy(customer).replace('\n', '\n# '),
               'owned': legacy(customer)}[signature]
    stale = conf / f'{customer}.conf'
    stale.write_text(content)
    result = run(customer=customer)
    reserved = customer in ('default', 'admin', 'direct')
    assert (result.returncode == 0) == (reserved or signature == 'owned')
    if reserved:
        assert 'WARNING: reserved infrastructure vhost' in result.stderr
    elif signature != 'owned':
        assert 'cannot safely retire customer vhost' in result.stderr
        assert not (conf / 'arckon.conf').exists()
    removed = signature == 'owned' and customer not in ('default', 'admin', 'direct')
    assert stale.exists() != removed
    if not removed:
        assert stale.read_text() == content


def test_shared_name_is_never_retired(gateway):
    conf, _, run, _ = gateway
    (conf / 'arckon.conf').write_text(legacy('arckon'))
    assert run(customer='arckon').returncode == 0
    assert (conf / 'arckon.conf').read_text() == 'new shared gateway\n'


@pytest.mark.parametrize('artifact', ['arckon.conf', 'map'])
def test_symlink_shared_artifacts_fail_before_mutation(gateway, artifact):
    conf, target, run, calls = gateway
    outside = conf.parent / 'outside'
    outside.write_text(SECRET)
    path = target if artifact == 'map' else conf / artifact
    path.symlink_to(outside)
    assert run().returncode != 0
    assert path.is_symlink()
    assert outside.read_text() == SECRET
    assert not calls.exists()


@pytest.mark.parametrize('dangling', [False, True])
def test_symlink_vhost_fails_without_mutation(gateway, dangling):
    conf, target, run, calls = gateway
    outside = conf.parent / 'outside'
    if not dangling:
        outside.write_text(legacy())
    stale = conf / 'tenant.conf'
    stale.symlink_to(outside)
    result = run()
    assert result.returncode != 0
    assert 'cannot safely retire customer vhost' in result.stderr
    assert stale.is_symlink()
    if not dangling:
        assert outside.read_text() == legacy()
    assert not (conf / 'arckon.conf').exists()
    assert not target.exists()
    assert not calls.exists()


@pytest.mark.parametrize('kind', ['directory', 'fifo'])
def test_special_customer_vhost_fails_without_mutation(gateway, kind):
    conf, target, run, calls = gateway
    stale = conf / 'tenant.conf'
    if kind == 'directory':
        stale.mkdir()
    else:
        os.mkfifo(stale)
    result = run()
    assert result.returncode != 0
    assert 'cannot safely retire customer vhost' in result.stderr
    assert stale.exists()
    assert not target.exists()
    assert not calls.exists()


def test_restart_requires_opt_in_to_replace_differing_fleet_config(gateway):
    conf, target, run, calls = gateway
    shared = conf / 'arckon.conf'
    shared.write_text('operator-managed gateway\n')
    shared.chmod(0o640)
    target.write_text('old map')
    stale = conf / 'tenant.conf'
    stale.write_text(legacy())
    result = run(install_shared='0')
    assert result.returncode != 0
    assert 'GATEWAY_INSTALL_SHARED_CONFIG=1' in result.stderr
    assert shared.read_text() == 'operator-managed gateway\n'
    assert shared.stat().st_mode & 0o777 == 0o640
    assert target.read_text() == 'old map'
    assert stale.read_text() == legacy()
    assert not calls.exists()
    assert run().returncode == 0


def test_matching_shared_config_is_not_reinstalled_on_restart(gateway):
    conf, _, run, _ = gateway
    shared = conf / 'arckon.conf'
    shared.write_text('new shared gateway\n')
    shared.chmod(0o640)
    inode = shared.stat().st_ino
    assert run(install_shared='0').returncode == 0
    assert shared.stat().st_ino == inode
    assert shared.stat().st_mode & 0o777 == 0o640


def test_existing_map_lock_blocks_activation_without_removing_other_writer_lock(gateway):
    conf, target, run, calls = gateway
    lock = Path(str(target) + '.lock')
    lock.mkdir()
    target.write_text('concurrent map')
    result = run()
    assert result.returncode != 0
    assert 'gateway map is locked' in result.stderr
    assert lock.is_dir()
    assert target.read_text() == 'concurrent map'
    assert not (conf / 'arckon.conf').exists()
    assert not calls.exists()


@pytest.mark.parametrize('fail_at', ['0', '3'])
def test_standalone_map_writer_cannot_race_activation_or_rollback(gateway, fail_at):
    conf, target, run, _ = gateway
    (conf / 'arckon.conf').write_text('new shared gateway\n')
    target.write_text('old map')
    binary = conf.parent / 'bin'
    install = binary / 'install'
    install.write_text('#!/bin/sh\nexit 0\n')
    install.chmod(0o755)
    docker = binary / 'docker'
    diagnostic = conf.parent / 'writer-error'
    generator = REPO / 'deploy/gcp/regenerate_proxy_token_map.sh'
    docker.write_text(docker.read_text().replace(
        'echo "$SECRET" >&2',
        f'if bash "{generator}" 2> "{diagnostic}"; then exit 91; fi\n'
        'echo "$SECRET" >&2'))
    result = run(fail_at=fail_at)
    assert (result.returncode == 0) == (fail_at == '0')
    assert 'gateway map is locked' in diagnostic.read_text()
    assert target.read_text() == (SECRET + '\n' if fail_at == '0' else 'old map')


def test_real_generator_keeps_snapshot_directory_private(gateway):
    conf, target, run, _ = gateway
    (conf / 'arckon.conf').write_text('new shared gateway\n')
    scripts = conf.parent / 'scripts'
    shutil.copyfile(REPO / 'deploy/gcp/regenerate_proxy_token_map.sh',
                    scripts / 'regenerate_proxy_token_map.sh')
    binary = conf.parent / 'bin'
    # Emulate the generator's directory permissions without privileged chown.
    install = binary / 'install'
    install.write_text('#!/bin/bash\n'
                       'if [ "$1" = -d ]; then\n'
                       ' dir="${@: -1}"\n mkdir -p "$dir"\n chmod 750 "$dir"\n'
                       'else\n exec /usr/bin/install "$@"\nfi\n')
    install.chmod(0o755)
    chown = binary / 'chown'
    chown.write_text('#!/bin/sh\nexit 0\n')
    chown.chmod(0o755)
    assert run(install_shared='0').returncode == 0
    assert 'map $sentinel_customer_id $sentinel_proxy_token {' in target.read_text()
    assert target.stat().st_mode & 0o777 == 0o400


@pytest.mark.parametrize('present', [False, True])
def test_legacy_tunnel_helper_refuses_without_mutation_or_external_commands(tmp_path, present):
    conf = tmp_path / 'conf'
    conf.mkdir()
    if present:
        (conf / 'tenant.conf').write_text(legacy())
    (conf / 'arckon.conf').write_text('shared gateway')
    before = {p: p.read_bytes() for p in conf.iterdir()}
    binary = tmp_path / 'bin'
    binary.mkdir()
    calls = tmp_path / 'calls'
    for name in ('docker', 'python3'):
        stub = binary / name
        stub.write_text(f'#!/bin/sh\ntouch "{calls}"\nexit 99\n')
        stub.chmod(0o755)
    result = subprocess.run(
        ['bash', str(REPO / 'deploy/gcp/configure_tunnel_login_route.sh'),
         'tenant', 'app.example.test', 'admin.example.test'],
        env={**os.environ, 'NGINX_CONF_DIR': str(conf),
             'PATH': str(binary) + ':' + os.environ['PATH']}, capture_output=True, text=True)
    assert result.returncode != 0
    assert 'legacy dedicated-vhost' in result.stderr
    assert 'authenticated shared gateway' in result.stderr
    assert 'Cloudflare Tunnel' in result.stderr
    assert {p: p.read_bytes() for p in conf.iterdir()} == before
    assert not calls.exists()


def test_repeated_signals_cannot_interrupt_rollback(gateway):
    conf, target, run, _ = gateway
    (conf / 'arckon.conf').write_text('old shared')
    target.write_text('old map')
    (conf / 'tenant.conf').write_text(legacy())
    copy = conf.parent / 'bin/cp'
    copy.write_text('#!/bin/bash\n'
                    'case "$*" in *".restore."*)\n'
                    ' kill -TERM "$PPID"\n kill -TERM "$PPID"\n;; esac\n'
                    'exec /bin/cp "$@"\n')
    copy.chmod(0o755)
    assert run(fail_at='3').returncode != 0
    assert (conf / 'arckon.conf').read_text() == 'old shared'
    assert target.read_text() == 'old map'
    assert (conf / 'tenant.conf').read_text() == legacy()
