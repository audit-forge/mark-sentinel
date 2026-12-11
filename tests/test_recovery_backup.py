"""All operations use synthetic hosts, never /opt or production credentials."""
import importlib.util
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import tarfile
import time

import pytest

SPEC = importlib.util.spec_from_file_location(
    'recovery_backup', Path(__file__).resolve().parents[1] / 'scripts/recovery_backup.py')
b = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(b)


def put(path, content=b'fixture-secret-value', mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_bytes(content)
    path.chmod(mode)
    return path


def database(path):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    conn = sqlite3.connect(path)
    conn.execute('CREATE TABLE records (id INTEGER PRIMARY KEY, value TEXT)')
    conn.execute("INSERT INTO records VALUES (1, 'fixture-only')")
    conn.commit()
    path.chmod(0o600)
    return conn


@pytest.fixture
def host(tmp_path, monkeypatch):
    root = tmp_path / 'host'
    root.mkdir(mode=0o700)
    original_validate = b.validate

    def validate(info, path, directory=False, private=False):
        # The real OS security checks apply inside the fixture. Ancestors of
        # pytest's temp directory may be user-owned or /tmp mode 1777.
        if path == root or root in path.parents:
            original_validate(info, path, directory, private)

    monkeypatch.setattr(b, 'validate', validate)
    monkeypatch.setattr(b, 'owners', lambda path, directory=False: {os.getuid()})
    monkeypatch.setattr(b, 'HOST', root)
    monkeypatch.setattr(b, 'TARGET', root / 'opt/arckon-recovery')
    monkeypatch.setattr(b, 'APPROVAL', root / 'etc/arckon-recovery/backup.json')
    monkeypatch.setattr(b, 'CAP', 4 * 1024**2)
    monkeypatch.setattr(b, 'CONFIG_CAP', 128 * 1024)
    monkeypatch.setattr(b, 'RESERVE', 1024)
    approved = {'enabled': True, 'version': 'fixture-1', 'applied_manifest': 'a' * 40,
                'bucket': b.BUCKET, 'project': b.PROJECT, 'location': 'us-central1',
                'retention_days': b.RETENTION,
                'release_policy': 'require-reviewed-config-per-release',
                'components': {name: 'sha256:' + 'a' * 64 for name in ('admin', *b.TENANTS)}}
    put(b.APPROVAL, json.dumps(approved).encode())
    data = root / 'opt/sentinel-data'
    database(data / 'sentinel.db').close()
    for tenant in b.TENANTS:
        database(data / tenant / 'agents.db').close()
        database(data / tenant / 'nested/history.sqlite').close()
        put(data / tenant / 'registry.json', b'{"fixture": true}')
        put(data / '.field-secrets' / tenant / 'master-key', mode=0o400)
        put(data / '.field-secrets' / tenant / 'runtime.env')
        put(data / '.spend-secrets' / tenant / 'spend/key')
    put(root / 'opt/sentinel-secrets/admin-secret-key', mode=0o400)
    for name in b.FORWARDER_CREDENTIALS:
        put(root / 'opt/sentinel-secrets/mfdynamicsllc' / name,
            b'fixture-forwarder-credential', mode=0o400)
    put(root / 'opt/licenses/opco/license.json')
    put(root / 'etc/arckon/agent_config.json')
    put(root / 'opt/sentinel/deploy/gcp/.env',
        b'SMTP_HOST=fixture.invalid\nSMTP_PASS=fixture-compose-secret\n')
    for path in root.rglob('*'):
        if path.is_dir():
            path.chmod(0o700)
    return root


def bundle(host):
    run = b.fresh_run()
    result = b.create(run, b.approval())
    return run, result


@pytest.mark.parametrize('name', ['agents.db.backup-20261001', 'historical-snapshot',
                                 'nested/state.json'])
def test_positive_sqlite_header_snapshots_nonstandard_filenames(host, name):
    source = host / 'opt/sentinel-data/opco' / name
    conn = database(source)
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute("INSERT INTO records VALUES (2, 'fixture-committed-wal')")
    conn.commit()
    try:
        assert source.read_bytes()[:16] == b.HEADER
        run, result = bundle(host)
        manifest = json.loads((run / 'staging/manifest.json').read_bytes())
        entry = next(e for e in manifest['files'] if e['source'] == str(source))
        assert entry['kind'] == 'sqlite'
        assert entry['counts']['records'] == 2
        assert 'reason' not in entry
        assert result['databases'] == 8
        assert b.verify(run / 'bundle.tar', b.fresh_run()) == result
        restored = sqlite3.connect((run / 'verified' / entry['name']).as_uri() + '?mode=ro', uri=True)
        try:
            assert b.db_counts(restored) == entry['counts']
        finally:
            restored.close()
    finally:
        conn.close()


@pytest.mark.parametrize('tenant', b.TENANTS)
@pytest.mark.parametrize('name', b.LEGACY_PLACEHOLDERS)
def test_empty_legacy_placeholder_preserved_not_initialized(host, tenant, name):
    files, _ = b.inventory()
    payload_before, planned_before = b.plan(files)
    placeholder = put(host / 'opt/sentinel-data' / tenant / name, b'', 0o644)
    before = b.identity(placeholder.stat())
    files, _ = b.inventory()
    payload_after, planned_after = b.plan(files)
    assert payload_after == payload_before
    assert planned_after == planned_before + 1024
    run, result = bundle(host)
    manifest = json.loads((run / 'staging/manifest.json').read_bytes())
    entry = next(e for e in manifest['files'] if e['source'] == str(placeholder))
    assert entry['kind'] == 'file'
    assert entry['reason'] == 'empty_legacy_db_placeholder'
    assert entry['size'] == 0 and 'counts' not in entry
    assert entry['sha256'] == b.hashlib.sha256(b'').hexdigest()
    assert (run / 'staging' / entry['name']).read_bytes() == b''
    assert placeholder.read_bytes() == b''
    assert b.identity(placeholder.stat()) == before
    assert result['databases'] == 7
    assert b.verify(run / 'bundle.tar', b.fresh_run()) == result


@pytest.mark.parametrize('relative,content', [
    ('opt/sentinel-data/sentinel.db', b''),
    ('opt/sentinel-data/opco/agents.db', b''),
    ('opt/sentinel-data/opco/nested/arckon.db', b''),
    ('opt/sentinel-data/opco/nested/registry.db', b''),
    ('opt/sentinel-data/opco/nested/store.db', b''),
    ('opt/sentinel-data/opco/unknown.db', b''),
    ('opt/sentinel-data/opco/unknown.sqlite', b''),
    ('opt/sentinel-data/opco/arckon.db', b'invalid nonempty database'),
    ('opt/sentinel-data/opco/registry.db', b'invalid nonempty database'),
    ('opt/sentinel-data/opco/store.db', b'invalid nonempty database'),
])
def test_empty_db_exception_does_not_admit_other_bad_databases(host, relative, content):
    put(host / relative, content, 0o644)
    with pytest.raises(b.BackupError):
        bundle(host)


def test_legacy_allowlist_has_only_fixed_root_names(host):
    assert set(b.LEGACY_PLACEHOLDERS) == {'arckon.db', 'registry.db', 'store.db'}
    for relative in ('registry.db', 'unknown/store.db', 'opco/nested/store.db',
                     'sentinel.db', 'opco/agents.db', 'opco/unknown.db'):
        assert not b.empty_legacy_placeholder(host / 'opt/sentinel-data' / relative, 0, b'')


@pytest.mark.parametrize('attack', ['hardlink', 'symlink', 'orphan-wal'])
@pytest.mark.parametrize('name', b.LEGACY_PLACEHOLDERS)
def test_placeholder_retains_path_and_sidecar_guards(host, attack, name):
    path = put(host / 'opt/sentinel-data/opco' / name, b'', 0o644)
    if attack == 'hardlink':
        os.link(path, path.with_name('other'))
    elif attack == 'symlink':
        path.unlink()
        path.symlink_to(path.parent / 'registry.json')
    else:
        put(path.with_name(name + '-wal'), b'not a recoverable WAL')
    with pytest.raises((b.BackupError, OSError)):
        bundle(host)


@pytest.mark.parametrize('tamper', ['source', 'reason', 'size', 'kind'])
@pytest.mark.parametrize('name', b.LEGACY_PLACEHOLDERS)
def test_verify_rejects_misrepresented_placeholder(host, tamper, name):
    source = put(host / 'opt/sentinel-data/opco' / name, b'', 0o644)
    run, _ = bundle(host)
    entry = next(e for e in json.loads((run / 'staging/manifest.json').read_bytes())['files']
                 if e['source'] == str(source))

    def change(member, raw):
        if member.name == 'manifest.json':
            manifest = json.loads(raw)
            changed = next(e for e in manifest['files'] if e['name'] == entry['name'])
            if tamper == 'source':
                changed['source'] = str(source.parent / 'nested' / name)
            elif tamper == 'reason':
                del changed['reason']
            elif tamper == 'size':
                changed['size'] = 1
                changed['sha256'] = b.hashlib.sha256(b'x').hexdigest()
            else:
                changed['kind'] = 'sqlite'
            return member, json.dumps(manifest).encode()
        if tamper == 'size' and member.name == entry['name']:
            return member, b'x'
        return member, raw

    archive = rewrite(run / 'bundle.tar', run / 'misrepresented.tar', change)
    with pytest.raises(b.BackupError):
        b.verify(archive, b.fresh_run())


@pytest.mark.parametrize('tenant', b.TENANTS)
@pytest.mark.parametrize('name', b.FORWARDER_CREDENTIALS)
@pytest.mark.parametrize('uid,mode,nlink,allowed', [
    (65532, 0o400, 1, True),
    (0, 0o400, 1, False),
    (999, 0o400, 1, False),
    (1000, 0o400, 1, False),
    (65532, 0o600, 1, False),
    (65532, 0o444, 1, False),
    (65532, 0o400, 2, False),
])
def test_exact_forwarder_credential_role(tenant, name, uid, mode, nlink, allowed):
    from types import SimpleNamespace
    path = Path('/opt/sentinel-secrets') / tenant / name
    info = SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=uid, st_nlink=nlink)
    if allowed:
        b.validate(info, path)
    else:
        with pytest.raises(b.BackupError):
            b.validate(info, path)
    assert b.owners(path.parent, True) == {0}
    assert b.owners(path, True) == {0}
    for other in (path.with_name(name + '.old'), path.parent / 'nested' / name,
                  Path('/opt/sentinel-secrets/unknown') / name,
                  Path('/opt/sentinel-secrets') / name):
        # The existing top-level tunnel-token exception is unrelated.
        assert b.owners(other) == {0}


@pytest.mark.parametrize('uid,mode,allowed', [
    (0, 0o600, True), (0, 0o400, False), (0, 0o644, False),
    (999, 0o600, False), (1000, 0o600, False), (65532, 0o600, False),
])
def test_compose_environment_exact_private_role(uid, mode, allowed):
    from types import SimpleNamespace
    info = SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=uid, st_nlink=1)
    if allowed:
        b.validate(info, b.COMPOSE_ENV)
    else:
        with pytest.raises(b.BackupError):
            b.validate(info, b.COMPOSE_ENV)


def test_compose_and_forwarder_credentials_private_capture(host, monkeypatch, capsys):
    monkeypatch.setattr(b.os, 'geteuid', lambda: 0)
    assert b.main(['--create']) == 0
    captured = capsys.readouterr()
    assert 'fixture-compose-secret' not in captured.out + captured.err
    assert 'fixture-forwarder-credential' not in captured.out + captured.err
    run = next(p for p in b.TARGET.iterdir() if p.is_dir())
    manifest = json.loads((run / 'staging/manifest.json').read_bytes())
    sources = [host / b.COMPOSE_ENV.relative_to('/'),
               *(host / 'opt/sentinel-secrets/mfdynamicsllc' / name
                 for name in b.FORWARDER_CREDENTIALS)]
    for source in sources:
        entry = next(e for e in manifest['files'] if e['source'] == str(source))
        copied = run / 'staging' / entry['name']
        assert copied.read_bytes() == source.read_bytes()
        assert stat.S_IMODE(copied.stat().st_mode) == 0o600


def test_missing_compose_environment_blocks_bundle(host):
    (host / b.COMPOSE_ENV.relative_to('/')).unlink()
    run = b.fresh_run()
    with pytest.raises(FileNotFoundError):
        b.create(run, b.approval())
    assert not (run / 'bundle.tar').exists()


def rewrite(archive, target, change):
    with tarfile.open(archive, 'r:') as source, tarfile.open(
            target, 'w:', format=tarfile.USTAR_FORMAT) as output:
        for member in source:
            raw = source.extractfile(member).read()
            member, raw = change(member, raw)
            member.size = len(raw)
            output.addfile(member, io.BytesIO(raw))
    target.chmod(0o600)
    return target


def test_wal_bundle_roundtrip_and_private_evidence(host):
    source = host / 'opt/sentinel-data/opco/agents.db'
    conn = sqlite3.connect(source)
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute("INSERT INTO records VALUES (2, 'committed-only-in-wal')")
    conn.commit()
    try:
        run, result = bundle(host)
        assert result['databases'] == 7
        manifest = json.loads((run / 'staging/manifest.json').read_bytes())
        entry = next(e for e in manifest['files'] if e['source'] == str(source))
        assert entry['counts']['records'] == 2
        assert any(e['reason'] == 'included-through-sqlite-backup'
                   for e in manifest['exclusions'])
        assert manifest['strict_service_dr_requires_quiesced_writers'] is True
        assert manifest['consistency'] == 'per-db-not-cross-db'
        assert b.verify(run / 'bundle.tar', b.fresh_run()) == result
        for path in run.rglob('*'):
            assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600)
        assert set(result) == {'success', 'files', 'databases', 'bytes'}
    finally:
        conn.close()


@pytest.mark.parametrize('kind', ['hash', 'integrity', 'counts', 'traversal', 'duplicate'])
def test_reject_modified_bundles(host, kind):
    run, _ = bundle(host)

    def change(member, raw):
        if member.name == 'manifest.json':
            manifest = json.loads(raw)
            if kind == 'hash':
                manifest['files'][0]['sha256'] = '0' * 64
            elif kind == 'counts':
                next(e for e in manifest['files'] if e['kind'] == 'sqlite')['counts']['records'] = 99
            elif kind == 'traversal':
                manifest['files'][0]['name'] = '../escape'
            elif kind == 'duplicate':
                manifest['files'][1]['name'] = manifest['files'][0]['name']
            return member, json.dumps(manifest).encode()
        return member, raw

    if kind == 'integrity':
        # Match the manifest hash to a broken database: integrity must still fail.
        manifest = json.loads((run / 'staging/manifest.json').read_bytes())
        entry = next(e for e in manifest['files'] if e['kind'] == 'sqlite')
        payload = b.HEADER + bytes(entry['size'] - len(b.HEADER))

        def change(member, raw):
            if member.name == entry['name']:
                return member, payload
            if member.name == 'manifest.json':
                value = json.loads(raw)
                next(e for e in value['files'] if e['name'] == entry['name'])['sha256'] = b.hashlib.sha256(payload).hexdigest()
                return member, json.dumps(value).encode()
            return member, raw

    archive = rewrite(run / 'bundle.tar', run / 'corrupt.tar', change)
    with pytest.raises((b.BackupError, sqlite3.Error)):
        b.verify(archive, b.fresh_run())


@pytest.mark.parametrize('attack', ['symlink', 'ancestor', 'hardlink', 'owner', 'mode', 'orphan', 'unknown-db'])
def test_source_safety(host, monkeypatch, attack):
    path = host / 'opt/sentinel-data/opco/registry.json'
    if attack == 'symlink':
        path.unlink()
        path.symlink_to(host / 'etc/arckon/agent_config.json')
    elif attack == 'ancestor':
        directory = path.parent / 'nested'
        directory.rename(path.parent / 'original')
        directory.symlink_to(path.parent / 'original', target_is_directory=True)
    elif attack == 'hardlink':
        os.link(path, path.with_name('hardlinked.json'))
    elif attack == 'owner':
        monkeypatch.setattr(b, 'owners', lambda p, directory=False: {os.getuid() + 5000} if p == path else {os.getuid()})
    elif attack == 'mode':
        path.chmod(0o666)
    elif attack == 'orphan':
        put(path.with_name('missing.db-wal'))
    else:
        put(path.with_name('invalid.db'), b'not sqlite')
    with pytest.raises((b.BackupError, OSError)):
        bundle(host)


def test_exclusions_preserved_and_private_inventory(host):
    data = host / 'opt/sentinel-data'
    old = put(data / '.field-secrets/opco/upgrade-20260101/master-key')
    held = put(data / 'opco/quarantine-old/held.db', b'not a database')
    hold = put(data / 'pix/security-hold/evidence')
    files, exclusions = b.inventory()
    assert all(p not in files for p in (old, held, hold))
    assert len(exclusions) == 3
    before = {p: p.read_bytes() for p in (old, held, hold)}
    bundle(host)
    assert before == {p: p.read_bytes() for p in before}


def test_deadlines_nested_and_total():
    with pytest.raises(b.BackupError):
        with b.deadline(0.01):
            with b.deadline(60):
                time.sleep(0.1)
    assert b.signal.getitimer(b.signal.ITIMER_REAL)[0] == 0


def test_budget_and_partial_no_overwrite(host, monkeypatch):
    run = b.fresh_run()
    sentinel = put(run / 'bundle.partial', b'prior-evidence')
    with pytest.raises(FileExistsError):
        b.create(run, b.approval())
    assert sentinel.read_bytes() == b'prior-evidence'
    assert not (run / 'bundle.tar').exists()
    with pytest.raises(FileExistsError):
        with b.new_file(sentinel):
            pass
    monkeypatch.setattr(b, 'CAP', 512)
    with pytest.raises(b.BackupError):
        bundle(host)


def test_lock_exclusive(host):
    with b.state_lock():
        with pytest.raises(BlockingIOError):
            with b.state_lock():
                pass


def test_final_bundle_never_overwritten(host):
    run = b.fresh_run()
    prior = put(run / 'bundle.tar', b'prior-backup')
    with pytest.raises(FileExistsError):
        b.create(run, b.approval())
    assert prior.read_bytes() == b'prior-backup'
    assert (run / 'bundle.partial').exists()


def test_free_space_and_inventory_bounds(host, monkeypatch):
    usage = b.shutil.disk_usage(host)
    monkeypatch.setattr(b.shutil, 'disk_usage', lambda _: usage._replace(free=0))
    with pytest.raises(b.BackupError):
        bundle(host)
    monkeypatch.setattr(b, 'MAX_FILES', 2)
    with pytest.raises(b.BackupError):
        b.inventory()


def test_snapshot_progress_timeout_and_no_publication(host, monkeypatch):
    real_counts = b.db_counts
    real_monotonic = time.monotonic

    def slow_counts(conn):
        time.sleep(0.05)
        return real_counts(conn)

    elapsed = [0.0]

    def fast_clock():
        elapsed[0] += 300.0
        return elapsed[0]

    monkeypatch.setattr(b, 'db_counts', slow_counts)
    monkeypatch.setattr(time, 'monotonic', fast_clock)
    run = b.fresh_run()
    with pytest.raises(b.BackupError):
        b.create(run, b.approval())
    assert not (run / 'bundle.tar').exists()


def test_foreign_key_violation_blocks_backup(host):
    conn = sqlite3.connect(host / 'opt/sentinel-data/opco/agents.db')
    conn.executescript('CREATE TABLE parent(id INTEGER PRIMARY KEY);'
                       'CREATE TABLE child(id INTEGER REFERENCES parent(id));'
                       'INSERT INTO child VALUES (42);')
    conn.close()
    with pytest.raises(b.BackupError):
        bundle(host)


def test_secret_exception_not_printed(host, monkeypatch, capsys):
    monkeypatch.setattr(b.os, 'geteuid', lambda: 0)

    def failure(*_):
        raise RuntimeError('fixture-secret-value /private/object-name credential-hash')

    monkeypatch.setattr(b, 'create', failure)
    assert b.main(['--create']) == 1
    captured = capsys.readouterr()
    assert not captured.out
    assert captured.err == '{"success": false}\n'


def test_public_output_and_approval_fail_closed(host, monkeypatch, capsys):
    monkeypatch.setattr(b.os, 'geteuid', lambda: 0)
    assert b.main(['--create']) == 0
    captured = capsys.readouterr()
    result = json.loads(captured.out)
    assert set(result) == {'success', 'files', 'databases', 'bytes'}
    assert not captured.err
    b.APPROVAL.unlink()
    assert b.main(['--create']) == 1
    captured = capsys.readouterr()
    assert captured.err == '{"success": false}\n'
    assert not captured.out
    assert 'fixture-secret-value' not in str(result)


def test_production_role_owner_policy():
    assert b.owners(Path('/opt/sentinel-data'), True) == {0, 1000}
    assert b.owners(Path('/opt/sentinel-data/opco'), True) == {999}
    assert b.owners(Path('/opt/sentinel-data/opco/nested/db.sqlite')) == {999}
    assert b.owners(Path('/opt/sentinel-data/.field-secrets/opco'), True) == {0}
    assert b.owners(Path('/opt/sentinel-data/.field-secrets/opco/master-key')) == {999}
    assert b.owners(Path('/opt/sentinel-data/.spend-secrets/opco/spend'), True) == {999}
    assert b.owners(Path('/opt/sentinel-secrets/cloudflare-tunnel-token')) == {65532}
    assert b.owners(Path('/opt/sentinel-data/other'), True) == {0}


@pytest.mark.parametrize('tenant', b.TENANTS)
def test_forwarder_exact_owner_boundary(tenant):
    parent = Path('/opt/sentinel-data') / tenant
    state = parent / 'drive-forwarder-state'
    for path in (state, state / 'nested', state / 'watermark.json', state / 'nested/state.json'):
        assert b.owners(path, True) == {65532}
        assert b.owners(path, False) == {65532}
    assert b.owners(parent, True) == {999}
    assert b.owners(parent / 'normal.json') == {999}
    assert b.owners(parent / 'drive-forwarder-state-old', True) == {999}
    assert b.owners(parent / 'nested/drive-forwarder-state', True) == {999}
    assert b.owners(Path('/opt/sentinel-data/unknown/drive-forwarder-state'), True) == {0}


@pytest.mark.parametrize('tenant', b.TENANTS)
@pytest.mark.parametrize('relative,uid,mode,kind,nlink,allowed', [
    ('', 65532, 0o700, stat.S_IFDIR, 2, True),
    ('nested', 65532, 0o700, stat.S_IFDIR, 2, True),
    ('watermark.json', 65532, 0o600, stat.S_IFREG, 1, True),
    ('nested/state.json', 65532, 0o600, stat.S_IFREG, 1, True),
    ('', 999, 0o700, stat.S_IFDIR, 2, False),
    ('', 0, 0o700, stat.S_IFDIR, 2, False),
    ('watermark.json', 999, 0o600, stat.S_IFREG, 1, False),
    ('watermark.json', 0, 0o600, stat.S_IFREG, 1, False),
    ('', 65532, 0o755, stat.S_IFDIR, 2, False),
    ('', 65532, 0o770, stat.S_IFDIR, 2, False),
    ('watermark.json', 65532, 0o644, stat.S_IFREG, 1, True),
    ('watermark.json', 65532, 0o660, stat.S_IFREG, 1, False),
    ('watermark.json', 65532, 0o400, stat.S_IFREG, 1, False),
    ('watermark.json', 65532, 0o600, stat.S_IFREG, 2, False),
    ('watermark.json', 65532, 0o600, stat.S_IFLNK, 1, False),
])
def test_forwarder_metadata_policy(tenant, relative, uid, mode, kind, nlink, allowed):
    from types import SimpleNamespace
    path = Path('/opt/sentinel-data') / tenant / 'drive-forwarder-state' / relative
    info = SimpleNamespace(st_mode=kind | mode, st_uid=uid, st_nlink=nlink)
    if allowed:
        b.validate(info, path, kind == stat.S_IFDIR)
    else:
        with pytest.raises(b.BackupError):
            b.validate(info, path, kind == stat.S_IFDIR)


@pytest.mark.parametrize('attack', ['none', 'hardlink', 'symlink', 'ancestor-symlink'])
def test_forwarder_inventory_capture_and_nofollow(host, attack):
    state = host / 'opt/sentinel-data/mfdynamicsllc/drive-forwarder-state'
    watermark = put(state / 'watermark.json', b'{"fixture_watermark": 42}')
    if attack == 'hardlink':
        os.link(watermark, state / 'other.json')
    elif attack == 'symlink':
        watermark.unlink()
        watermark.symlink_to(state.parent / 'registry.json')
    elif attack == 'ancestor-symlink':
        state.rename(state.with_name('original-state'))
        state.symlink_to(state.with_name('original-state'), target_is_directory=True)
    if attack != 'none':
        with pytest.raises((b.BackupError, OSError)):
            bundle(host)
    else:
        run, _ = bundle(host)
        manifest = json.loads((run / 'staging/manifest.json').read_bytes())
        entry = next(e for e in manifest['files'] if e['source'] == str(watermark))
        assert (run / 'staging' / entry['name']).read_bytes() == watermark.read_bytes()


def test_spend_secret_directory_role_boundaries():
    root = Path('/opt/sentinel-data/.spend-secrets')
    assert b.owners(root, True) == {0, 1000}
    assert b.owners(root, False) == {0}
    for tenant in b.TENANTS:
        parent = root / tenant
        assert b.owners(parent, True) == {0, 1000}
        assert b.owners(parent, False) == {0}
        assert b.owners(parent / 'spend', True) == {999}
        assert b.owners(parent / 'spend/nested', True) == {999, 1000}
        assert b.owners(parent / 'spend/key') == {0, 999, 1000}
        assert b.owners(parent / 'other/key') == {0, 999}
        assert b.owners(parent / 'other', True) == {0}
    assert b.owners(root / 'unknown', True) == {0}
    assert b.owners(root / 'unknown/spend', True) == {0}
    assert b.owners(root / 'opco-extra', True) == {0}
    assert b.owners(Path('/opt/sentinel-data/.field-secrets'), True) == {0}
    assert b.owners(Path('/opt/sentinel-data/.field-secrets/opco'), True) == {0}


@pytest.mark.parametrize('tenant', b.TENANTS)
@pytest.mark.parametrize('relative,uid,mode,directory,allowed', [
    ('.spend-secrets/{tenant}/spend', 999, 0o700, True, True),
    ('.spend-secrets/{tenant}/spend', 999, 0o755, True, False),
    ('.spend-secrets/{tenant}/spend', 1000, 0o700, True, False),
    ('.spend-secrets/{tenant}/spend/index', 1000, 0o755, True, True),
    ('.spend-secrets/{tenant}/spend/index/nested', 999, 0o755, True, True),
    ('.spend-secrets/{tenant}/spend/index', 0, 0o755, True, False),
    ('.spend-secrets/{tenant}/spend/index', 65532, 0o700, True, False),
    ('.spend-secrets/{tenant}/spend/index', 1000, 0o775, True, False),
    ('.spend-secrets/{tenant}/spend/index/key', 1000, 0o600, False, True),
    ('.spend-secrets/{tenant}/spend/index/key', 0, 0o600, False, True),
    ('.spend-secrets/{tenant}/spend/index/key', 999, 0o600, False, True),
    ('.spend-secrets/{tenant}/spend/index/key', 1000, 0o644, False, False),
    ('.spend-secrets/{tenant}/spend/index/key', 999, 0o400, False, False),
    ('.spend-secrets/{tenant}/spend-old/key', 1000, 0o600, False, False),
    ('.spend-secrets/{tenant}/other/index', 1000, 0o755, True, False),
    ('.spend-secrets/unknown/spend/key', 1000, 0o600, False, False),
    ('{tenant}/baseline_profile.json', 0, 0o644, False, True),
    ('{tenant}/baseline_profile.json', 999, 0o644, False, True),
    ('{tenant}/baseline_profile.json', 1000, 0o644, False, False),
    ('{tenant}/baseline_profile.json', 65532, 0o644, False, False),
    ('{tenant}/baseline_profile.json', 0, 0o775, True, False),
    ('{tenant}/nested/baseline_profile.json', 0, 0o644, False, False),
    ('unknown/baseline_profile.json', 999, 0o644, False, False),
    ('{tenant}/other.json', 0, 0o644, False, False),
    ('{tenant}/other.json', 1000, 0o600, False, False),
    ('{tenant}/other.json', 65532, 0o644, False, False),
    ('{tenant}/drive-forwarder-state/state', 65532, 0o644, False, True),
    ('{tenant}/drive-forwarder-state/state', 65532, 0o664, False, False),
    ('{tenant}/drive-forwarder-state/nested', 65532, 0o755, True, False),
    ('{tenant}/drive-forwarder-state-old/state', 65532, 0o644, False, False),
    ('{tenant}/nested/history.db', 999, 0o664, False, False),
    ('{tenant}/nested/history.db', 999, 0o644, False, True),
])
def test_remaining_role_exceptions_are_narrow(tenant, relative, uid, mode, directory, allowed):
    from types import SimpleNamespace
    path = Path('/opt/sentinel-data') / relative.format(tenant=tenant)
    info = SimpleNamespace(st_mode=(stat.S_IFDIR if directory else stat.S_IFREG) | mode,
                           st_uid=uid, st_nlink=1)
    if allowed:
        b.validate(info, path, directory)
    else:
        with pytest.raises(b.BackupError):
            b.validate(info, path, directory)


@pytest.mark.parametrize('relative,uid,mode,directory,allowed', [
    ('', 1000, 0o755, True, True),
    ('', 0, 0o755, True, True),
    ('opco', 1000, 0o755, True, True),
    ('opco', 0, 0o700, True, True),
    ('opco', 999, 0o700, True, False),
    ('opco', 1000, 0o600, False, False),
    ('unknown', 1000, 0o755, True, False),
    ('opco/other', 1000, 0o755, True, False),
    ('opco/spend', 999, 0o700, True, True),
    ('opco/spend', 1000, 0o700, True, False),
    ('opco/spend/key', 999, 0o600, False, True),
    ('opco/spend/key', 0, 0o600, False, True),
    ('opco/spend/key', 1000, 0o600, False, True),
    ('opco/spend/key', 999, 0o644, False, False),
    ('opco', 1000, 0o775, True, False),
])
def test_spend_secret_metadata_validation(relative, uid, mode, directory, allowed):
    from types import SimpleNamespace
    path = Path('/opt/sentinel-data/.spend-secrets') / relative
    info = SimpleNamespace(st_mode=(stat.S_IFDIR if directory else stat.S_IFREG) | mode,
                           st_uid=uid, st_nlink=1)
    if allowed:
        b.validate(info, path, directory)
    else:
        with pytest.raises(b.BackupError):
            b.validate(info, path, directory)


def test_narrow_config_and_license_ownership(monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr(b.pwd, 'getpwnam', lambda name: SimpleNamespace(pw_uid=998))
    assert b.owners(Path('/etc/arckon'), True) == {998}
    assert b.owners(Path('/etc/arckon/agent_config.json')) == {998}
    assert b.owners(Path('/etc/arckon/other.json')) == {0}
    assert b.owners(Path('/etc/arckon-recovery'), True) == {0}
    assert b.owners(Path('/opt/licenses/opco/license.json')) == {0, 999}
    assert b.owners(Path('/opt/licenses/other/license.json')) == {0}
    assert b.owners(Path('/opt/licenses'), True) == {0, 1000}
    for tenant in b.TENANTS:
        assert b.owners(Path('/opt/licenses') / tenant, True) == {999}
    assert b.owners(Path('/opt/licenses/other'), True) == {0}
    assert b.owners(Path('/opt/licenses/opco/nested'), True) == {0}
    assert b.owners(Path('/opt/licenses/opco/other.json')) == {0}


@pytest.mark.parametrize('path,uid,mode,directory,allowed', [
    ('/opt/licenses', 1000, 0o755, True, True),
    ('/opt/licenses', 0, 0o755, True, True),
    ('/opt/licenses/opco', 999, 0o700, True, True),
    ('/opt/licenses/opco', 0, 0o700, True, False),
    ('/opt/licenses/other', 999, 0o700, True, False),
    ('/opt/licenses/opco/nested', 999, 0o700, True, False),
    ('/opt/licenses/opco/license.json', 999, 0o400, False, True),
    ('/opt/licenses/opco/other.json', 999, 0o400, False, False),
    ('/opt/licenses', 1000, 0o775, True, False),
])
def test_license_metadata_validation_is_exact(path, uid, mode, directory, allowed):
    from types import SimpleNamespace
    info = SimpleNamespace(st_mode=(stat.S_IFDIR if directory else stat.S_IFREG) | mode,
                           st_uid=uid, st_nlink=1)
    if allowed:
        b.validate(info, Path(path), directory)
    else:
        with pytest.raises(b.BackupError):
            b.validate(info, Path(path), directory)


def test_logical_plan_growth_wal_and_exact_admission(host, monkeypatch):
    source = host / 'opt/sentinel-data/opco/agents.db'
    conn = sqlite3.connect(source)
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute("INSERT INTO records VALUES (2, 'WAL growth')")
    conn.commit()
    try:
        files, _ = b.inventory()
        logical = 0
        for path in files:
            if path.name.endswith(('-wal', '-shm')):
                continue
            if path.read_bytes().startswith(b.HEADER):
                db = sqlite3.connect(path)
                logical += db.execute('PRAGMA page_count').fetchone()[0] * db.execute('PRAGMA page_size').fetchone()[0]
                db.close()
            else:
                logical += path.stat().st_size
        payload, planned = b.plan(files)
        assert payload == (logical * 5 + 3) // 4
        assert planned == payload + b.CONFIG_CAP + 10240 + len(files) * 1024
        usage = b.shutil.disk_usage(host)
        monkeypatch.setattr(b.shutil, 'disk_usage', lambda _: usage._replace(free=3 * planned + b.RESERVE - 1))
        with pytest.raises(b.BackupError):
            bundle(host)
        monkeypatch.setattr(b.shutil, 'disk_usage', lambda _: usage._replace(free=3 * planned + b.RESERVE))
        assert bundle(host)[1]['success']
        monkeypatch.setattr(b, 'CAP', planned - 1)
        with pytest.raises(b.BackupError):
            b.plan(files)
    finally:
        conn.close()


def test_disk_full_during_copy_fails_closed(host, monkeypatch):
    usage = b.shutil.disk_usage(host)
    calls = 0

    def space(_):
        nonlocal calls
        calls += 1
        return usage if calls == 1 else usage._replace(free=0)

    monkeypatch.setattr(b.shutil, 'disk_usage', space)
    run = b.fresh_run()
    with pytest.raises(b.BackupError):
        b.create(run, b.approval())
    assert not (run / 'bundle.tar').exists()


@pytest.mark.parametrize('field,value', [('bucket', 'gs://other'), ('location', 'europe-west1'),
                                        ('release_policy', 'automatic'), ('retention_days', {})])
def test_approval_policy_fixed(host, field, value):
    config = json.loads(b.APPROVAL.read_bytes())
    config[field] = value
    b.APPROVAL.write_text(json.dumps(config))
    with pytest.raises(b.BackupError):
        b.approval()
