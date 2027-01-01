"""No production paths, host processes, Docker, or systemd are accessed."""
import importlib.util
import contextlib
import json
import os
from pathlib import Path
import stat
import types
from unittest.mock import Mock

import pytest

SPEC = importlib.util.spec_from_file_location(
    'capacity', Path(__file__).parents[1] / 'scripts/host_capacity_maintenance.py')
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)
NATIVE_RENAME = m.rename_exclusive
NATIVE_FROZEN_AGENT = m.frozen_agent
NATIVE_PROCESS_SCAN = m.process_scan


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.delenv('INVOCATION_ID', raising=False)
    for key in ('SCRATCH', 'STATE', 'DEPLOY', 'SECRETS'):
        path = tmp_path / key.lower()
        path.mkdir(mode=0o700)
        monkeypatch.setattr(m, key, path)
    monkeypatch.setattr(m, 'ROOT_UID', os.getuid())
    monkeypatch.setattr(m.pwd, 'getpwnam', lambda name: types.SimpleNamespace(pw_uid=os.getuid() or 1234))
    if os.getuid() == 0:
        os.chown(m.SCRATCH, 1234, -1)
    monkeypatch.setattr(m, 'ancestors', lambda path, **kwargs: None)
    monkeypatch.setattr(m, 'process_scan', lambda **kwargs: (set(), set(), set()))
    @contextlib.contextmanager
    def frozen(uid, budget, audit):
        yield types.SimpleNamespace(verify=lambda: None)
    monkeypatch.setattr(m, 'frozen_agent', frozen)
    monkeypatch.setattr(m.time, 'time', lambda: 1_800_000_000)
    monkeypatch.setattr(m.shutil.rmtree, 'avoids_symlink_attacks', True, raising=False)
    # Production mandates Linux renameat2. This seam allows macOS unit execution.
    def rename(sfd, source, dfd, destination):
        try:
            os.stat(destination, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            os.rename(source, destination, src_dir_fd=sfd, dst_dir_fd=dfd)
        else:
            raise FileExistsError(destination)
    monkeypatch.setattr(m, 'rename_exclusive', rename)
    return tmp_path


def candidate(name='onefile_999999_123_test', age=90000):
    path = m.SCRATCH / name
    path.mkdir(mode=0o700)
    (path / 'payload').write_bytes(b'payload')
    if os.getuid() == 0:
        os.chown(path, m.pwd.getpwnam('arckon').pw_uid, -1)
        os.chown(path / 'payload', m.pwd.getpwnam('arckon').pw_uid, -1)
    os.utime(path, (m.time.time() - age, m.time.time() - age))
    return path


def nested_candidate(name='onefile_999999_123_test'):
    path = candidate(name)
    uid = m.pwd.getpwnam('arckon').pw_uid
    for name in ('lib', 'lib/python', 'lib/python/pkg', 'plugins', 'empty', 'bin', 'data'):
        directory = path / name
        directory.mkdir(mode=0o755 if name != 'empty' else 0o700)
        if os.getuid() == 0:
            os.chown(directory, uid, -1)
    for name, mode in (('lib/python/pkg/module.so', 0o755), ('bin/python', 0o755), ('data/config', 0o644)):
        file = path / name
        file.write_bytes(b'nested')
        file.chmod(mode)
        if os.getuid() == 0:
            os.chown(file, uid, -1)
    os.utime(path, (m.time.time() - 90000,) * 2)
    return path


def record():
    paths = [path for path in m.STATE.glob('*.json') if path.name != 'freeze-owner.json']
    assert len(paths) == 1
    assert paths[0].stat().st_mode & 0o777 == 0o600
    return json.loads(paths[0].read_text())


def test_report_default_keeps_candidate(host):
    path = candidate()
    m.run()
    assert path.exists()
    audit = record()
    assert audit['status'] == 'complete'
    assert audit['candidates'][0]['inode'] == path.stat().st_ino
    assert audit['candidates'][0]['bytes'] == 7
    assert audit['candidates'][0]['ctime_ns'] == path.stat().st_ctime_ns


def test_apply_deletes_only_eligible(host):
    old = candidate()
    recent = candidate('onefile_999998_123_test', 23 * 3600)
    other = candidate('not-onefile', 90000)
    m.run(True)
    assert not old.exists()
    assert recent.exists() and other.exists()
    assert record()['events'][-1]['status'] == 'deleted'


@pytest.mark.parametrize('kind', ['symlink', 'hardlink', 'nested', 'fifo', 'mode', 'owner'])
def test_unsafe_trees_refused(host, monkeypatch, kind):
    path = candidate()
    if kind == 'symlink':
        (path / 'link').symlink_to(path / 'payload')
    elif kind == 'hardlink':
        os.link(path / 'payload', path / 'second')
    elif kind == 'nested':
        (path / 'nested').mkdir(mode=0o777)
        (path / 'nested').chmod(0o777)
    elif kind == 'fifo':
        os.mkfifo(path / 'fifo')
    elif kind == 'mode':
        path.chmod(0o777)
    else:
        monkeypatch.setattr(m.pwd, 'getpwnam', lambda name: types.SimpleNamespace(pw_uid=os.getuid() + 1))
    os.utime(path, (0, 0))
    m.run(True)
    assert path.exists()
    assert record()['candidates'] == []


@pytest.mark.parametrize('reference', ['pid', 'cwd', 'exe', 'fd', 'maps', 'pid_reuse'])
def test_live_references_and_reused_pid_refused(host, monkeypatch, reference):
    path = candidate()
    pids, paths, inodes = set(), set(), set()
    if reference in ('pid', 'pid_reuse'):
        pids.add(999999)
    elif reference in ('cwd', 'exe'):
        paths.add(str(path / 'payload'))
    else:
        info = (path / 'payload').stat()
        inodes.add((info.st_dev, info.st_ino))
    monkeypatch.setattr(m, 'process_scan', lambda **kwargs: (pids, paths, inodes))
    m.run(True)
    assert path.exists() and record()['candidates'] == []


@pytest.mark.parametrize('failure', ['permission', 'metadata', 'live_after_move'])
def test_scan_failures_restore(host, monkeypatch, failure):
    path = candidate()
    calls = 0
    def scan(**kwargs):
        nonlocal calls
        calls += 1
        if calls == 3:
            if failure == 'live_after_move':
                return {999999}, set(), set()
            raise PermissionError() if failure == 'permission' else RuntimeError()
        return set(), set(), set()
    monkeypatch.setattr(m, 'process_scan', scan)
    assert m.run(True) == 1
    assert path.exists() and (path / 'payload').read_bytes() == b'payload'
    assert record()['events'][-1]['status'] == 'restored'


def test_restore_never_overwrites_new_source(host, monkeypatch):
    path = candidate()
    calls = 0
    def scan(**kwargs):
        nonlocal calls
        calls += 1
        if calls == 3:
            path.mkdir()
            (path / 'new').write_text('retain')
            raise RuntimeError()
        return set(), set(), set()
    monkeypatch.setattr(m, 'process_scan', scan)
    assert m.run(True) == 1
    assert (path / 'new').read_text() == 'retain'
    assert len(list((m.STATE / 'quarantine').iterdir())) == 1
    assert record()['events'][-1]['status'] == 'retained_quarantine_manual_review'


def test_predelete_mutation_refused(host, monkeypatch):
    path = candidate()
    original = m.snapshot
    calls = 0
    def snapshot(fd, uid, budget=None):
        nonlocal calls
        calls += 1
        if calls == 2:
            (path / 'payload').write_bytes(b'changed')
        return original(fd, uid, budget)
    monkeypatch.setattr(m, 'snapshot', snapshot)
    assert m.run(True) == 1
    assert path.exists() and record()['status'] == 'failed_closed'


@pytest.mark.parametrize('limit', ['bytes', 'objects'])
def test_limits(host, monkeypatch, limit):
    a = candidate()
    b = candidate('onefile_999998_123_test')
    monkeypatch.setattr(m, 'MAX_BYTES' if limit == 'bytes' else 'MAX_OBJECTS', 1)
    m.run(True)
    assert int(a.exists()) + int(b.exists()) == (2 if limit == 'bytes' else 1)


@pytest.mark.parametrize('name', ['run.lock', 'poll.lock', 'deploy.lock'])
def test_active_lock_fails_closed(host, name):
    directory = m.STATE if name == 'run.lock' else m.DEPLOY
    path = candidate()
    with m.lock(directory / name):
        assert m.run(True) == 1
    assert path.exists() and record()['status'] == 'failed_closed'


@pytest.mark.parametrize('marker,value', [
    ('transaction.json', {'status': 'deploying'}),
    ('transaction.json', {'status': 'rollback_failed'}),
    ('catalog-transaction.json', {}), ('pending.json', {}),
    ('key.migration-pending', {}),
])
def test_deployment_markers_refused(host, marker, value):
    path = candidate()
    (m.DEPLOY / marker).write_text(json.dumps(value))
    assert m.run(True) == 1
    assert path.exists() and record()['status'] == 'failed_closed'


def test_secret_migration_refused(host):
    tenant = m.SECRETS / 'tenant'
    tenant.mkdir(mode=0o700)
    (tenant / 'master-key.migration-pending').touch()
    path = candidate()
    assert m.run(True) == 1
    assert path.exists()


@pytest.fixture
def proc_tree(tmp_path, monkeypatch):
    proc = tmp_path / 'proc'
    task = proc / '1/task/1'
    task.mkdir(parents=True)
    (proc / '1/comm').write_text('systemd\n')
    (proc / '1/ns').mkdir()
    (proc / 'self/ns').mkdir(parents=True)
    (proc / '1/ns/pid').symlink_to('pid:[1]')
    (proc / 'self/ns/pid').symlink_to('pid:[1]')
    for namespace in ('user', 'cgroup'):
        (proc / '1/ns' / namespace).symlink_to(namespace + ':[1]')
        (proc / 'self/ns' / namespace).symlink_to(namespace + ':[1]')
    (task / 'ns').mkdir()
    for namespace in ('pid', 'user', 'cgroup', 'mnt'):
        (task / 'ns' / namespace).symlink_to(namespace + ':[1]')
    (task / 'status').write_text('Name:\tsystemd\nUid:\t0\t0\t0\t0\n')
    (proc / 'mounts').write_text('proc /proc proc rw 0 0\n')
    (task / 'stat').write_text('1 (systemd) ' + ' '.join(['S'] + ['0'] * 19))
    (task / 'maps').write_text('0000-1000 r-xp 0000 00:01 42 /safe/executable\n')
    (task / 'cwd').symlink_to(tmp_path)
    (task / 'root').symlink_to(tmp_path)
    (task / 'exe').symlink_to(tmp_path / 'executable')
    (tmp_path / 'executable').touch()
    (task / 'fd').mkdir()
    monkeypatch.setattr(m, 'PROC', proc)
    return task


def test_complete_proc_scan_fixture(proc_tree):
    task = proc_tree
    pids, paths, inodes = m.process_scan()
    assert pids == {1}
    assert '/safe/executable' in paths and (os.makedev(0, 1), 42) in inodes
    (task / 'maps').unlink()
    with pytest.raises(RuntimeError, match='incomplete'):
        m.process_scan()


def test_proc_permission_error_fails_closed(proc_tree, monkeypatch):
    original = Path.open
    def read(path, *args, **kwargs):
        if path == proc_tree / 'maps':
            raise PermissionError('must not expose this error text')
        return original(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', read)
    with pytest.raises(RuntimeError, match='incomplete host process scan'):
        m.process_scan()


def test_proc_disappearing_task_allowed(proc_tree, monkeypatch):
    original_read, original_exists = Path.open, Path.exists
    def read(path, *args, **kwargs):
        if path == proc_tree / 'maps':
            raise FileNotFoundError()
        return original_read(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', read)
    monkeypatch.setattr(Path, 'exists', lambda path: False if path == proc_tree else original_exists(path))
    assert m.process_scan()[0] == {1}


@pytest.mark.parametrize('mount', ['proc /proc proc rw,hidepid=2 0 0',
                                  'proc /proc proc rw,subset=pid 0 0'])
def test_restricted_proc_mount_refused(proc_tree, mount):
    (m.PROC / 'mounts').write_text(mount + '\n')
    with pytest.raises(RuntimeError):
        m.process_scan()


def test_alias_cwd_detected_by_inode(proc_tree):
    scan = m.process_scan()
    target = (proc_tree / 'cwd').stat()
    tree = {'root': m.identity(target), 'files': {}, 'dirs': {}}
    with pytest.raises(RuntimeError):
        m.unreferenced(scan, 999999, [Path('/unrelated/alias')], tree)


def test_own_known_descriptor_exemption_only(proc_tree, monkeypatch, tmp_path):
    monkeypatch.setattr(m.os, 'getpid', lambda: 1)
    payload = tmp_path / 'held'
    payload.write_text('safe')
    (proc_tree / 'fd/77').symlink_to(payload)
    key = (payload.stat().st_dev, payload.stat().st_ino)
    assert key in m.process_scan()[2]
    assert key not in m.process_scan(ignored_fds={77})[2]
    (proc_tree / 'fd/78').symlink_to(payload)
    assert key in m.process_scan(ignored_fds={77})[2]


@pytest.mark.parametrize('error', [False, True])
def test_renameat2_requires_noreplace(tmp_path, monkeypatch, error):
    function = Mock(return_value=-1 if error else 0)
    monkeypatch.setattr(m.ctypes, 'CDLL', lambda *args, **kwargs: types.SimpleNamespace(renameat2=function))
    fd = os.open(tmp_path, m.DIRECTORY)
    try:
        if error:
            with pytest.raises(OSError):
                NATIVE_RENAME(fd, 'source', fd, 'destination')
        else:
            NATIVE_RENAME(fd, 'source', fd, 'destination')
        assert function.call_args.args == (fd, b'source', fd, b'destination', 1)
    finally:
        os.close(fd)


def test_initial_scan_error_leaves_evidence(host, monkeypatch):
    path = candidate()
    def scan(**kwargs):
        raise PermissionError('private metadata')
    monkeypatch.setattr(m, 'process_scan', scan)
    assert m.run(True) == 1
    audit = record()
    assert path.exists() and audit['status'] == 'failed_closed'
    assert 'private metadata' not in json.dumps(audit)


def test_readonly_inventory_includes_nested_but_not_symlinks(host):
    path = candidate()
    (path / 'nested').mkdir()
    (path / 'nested/data').write_bytes(b'12345')
    (path / 'link').symlink_to(path / 'payload')
    m.run(True)
    audit = record()
    assert path.exists() and audit['candidates'] == []
    assert audit['scratch']['current_bytes'] == 12
    assert audit['scratch']['unmeasured_entries'] == 1


@pytest.mark.parametrize('used,free,severity,exit_code', [
    (75, 20, 'warning', 0), (85, 20, 'error', 1),
    (90, 20, 'critical', 1), (50, 9, 'error', 1),
])
def test_capacity_thresholds(host, monkeypatch, used, free, severity, exit_code):
    gib = 1024**3
    usage = types.SimpleNamespace(f_bavail=free * gib, f_frsize=1,
                                  f_blocks=100 * gib, f_bfree=(100 - used) * gib,
                                  f_files=1000, f_ffree=900, f_favail=900)
    monkeypatch.setattr(m.os, 'fstatvfs', lambda fd: usage)
    assert m.run() == exit_code
    assert record()['capacity']['severity'] == severity


def test_wrong_device_refused(host, monkeypatch):
    path = candidate()
    quarantine = m.STATE / 'quarantine'
    quarantine.mkdir(mode=0o700)
    qinode = quarantine.stat().st_ino
    original = os.fstat
    def fstat(fd):
        info = original(fd)
        if info.st_ino == qinode:
            return types.SimpleNamespace(st_dev=info.st_dev + 1)
        return info
    monkeypatch.setattr(m.os, 'fstat', fstat)
    assert m.run(True) == 1
    assert path.exists() and record()['status'] == 'failed_closed'


def test_quarantine_mutation_restored(host, monkeypatch):
    path = candidate()
    rename = m.rename_exclusive
    def mutate(sfd, source, dfd, destination):
        rename(sfd, source, dfd, destination)
        if source == path.name:
            (m.STATE / 'quarantine' / destination / 'payload').write_bytes(b'changed')
    monkeypatch.setattr(m, 'rename_exclusive', mutate)
    assert m.run(True) == 1
    assert path.exists() and (path / 'payload').read_bytes() == b'changed'
    assert record()['events'][-1]['status'] == 'restored'


def test_quarantine_fsync_error_restores(host, monkeypatch):
    path = candidate()
    original = os.fsync
    qinode = None
    def fsync(fd):
        nonlocal qinode
        quarantine = m.STATE / 'quarantine'
        if quarantine.exists():
            qinode = quarantine.stat().st_ino
        if qinode == os.fstat(fd).st_ino and list(quarantine.iterdir()):
            raise OSError('disk sync failure')
        return original(fd)
    monkeypatch.setattr(m.os, 'fsync', fsync)
    assert m.run(True) == 1
    assert (path / 'payload').read_bytes() == b'payload'
    assert record()['events'][-1]['status'] == 'restored'


@pytest.mark.parametrize('age,deleted', [(24 * 3600 - 1, False), (24 * 3600, True)])
def test_fixed_age_boundary(host, age, deleted):
    path = candidate(age=age)
    m.run(True)
    assert path.exists() is not deleted


def test_cli_rejects_report_apply():
    with pytest.raises(SystemExit):
        m.main(['report', '--apply'])


def test_no_public_target_or_age_switch():
    for flag in ('--target', '--min-age-hours', '--manifest'):
        with pytest.raises(SystemExit):
            m.main([flag, '/tmp'])


@pytest.mark.parametrize('root_mode', [0o700, 0o755])
def test_nested_nuitka_cleanup_success(host, root_mode):
    path = nested_candidate()
    path.chmod(root_mode)
    assert m.run(True) in (0, 1)  # A host-capacity alert is independent of deletion.
    audit = record()
    assert audit['status'] == 'complete'
    assert audit['candidates'][0]['bytes'] == 25
    assert audit['events'][-1]['status'] == 'deleted'
    assert not path.exists()


def test_nested_report_snapshot_includes_every_inode(host):
    path = nested_candidate()
    fd = os.open(path, m.DIRECTORY)
    try:
        tree = m.snapshot(fd, m.pwd.getpwnam('arckon').pw_uid)
    finally:
        os.close(fd)
    assert len(list(m.tree_identities(tree))) == 12  # root, seven directories, four files
    assert tree['bytes'] == 25
    m.run()
    assert path.exists() and record()['scratch']['eligible_bytes'] == 25


@pytest.mark.parametrize('kind', ['directory', 'file'])
@pytest.mark.parametrize('phase', ['inventory', 'quarantine'])
def test_nested_alias_inode_reference_blocks_cleanup(host, monkeypatch, kind, phase):
    path = nested_candidate()
    info = (path / ('lib/python' if kind == 'directory' else 'lib/python/pkg/module.so')).stat()
    calls = 0
    def scan(**kwargs):
        nonlocal calls
        calls += 1
        active = phase == 'inventory' or calls == 3
        return set(), {'/unrelated/bind-alias'}, {(info.st_dev, info.st_ino)} if active else set()
    monkeypatch.setattr(m, 'process_scan', scan)
    m.run(True)
    assert (path / 'lib/python/pkg/module.so').read_bytes() == b'nested'
    if phase == 'quarantine':
        assert record()['events'][-1]['status'] == 'restored'
    else:
        assert record()['candidates'] == []


@pytest.mark.parametrize('mode', [0o777, 0o775, 0o750, 0o1700, 0o2755])
def test_nested_directory_modes_refused(host, mode):
    path = nested_candidate()
    (path / 'lib/python').chmod(mode)
    m.run(True)
    assert path.exists() and record()['candidates'] == []


@pytest.mark.parametrize('kind', ['symlink', 'hardlink', 'fifo', 'foreign_file', 'foreign_dir',
                                  'other_device', 'other_device_dir'])
def test_nested_unsafe_entry_refuses_whole_tree(host, monkeypatch, kind):
    path = nested_candidate()
    leaf = path / 'lib/python/pkg'
    if kind == 'symlink':
        (leaf / 'link').symlink_to(path / 'payload')
    elif kind == 'hardlink':
        os.link(path / 'payload', leaf / 'link')
    elif kind == 'fifo':
        os.mkfifo(leaf / 'fifo')
    else:
        original = os.stat
        target = 'python' if kind in ('foreign_dir', 'other_device_dir') else 'module.so'
        def changed(name, *args, **kwargs):
            info = original(name, *args, **kwargs)
            if name == target and kwargs.get('dir_fd') is not None:
                values = {field: getattr(info, field) for field in dir(info) if field.startswith('st_')}
                values['st_dev' if kind.startswith('other_device') else 'st_uid'] += 1
                return types.SimpleNamespace(**values)
            return info
        monkeypatch.setattr(m.os, 'stat', changed)
    m.run(True)
    assert (path / 'payload').exists() and record()['candidates'] == []


def test_child_descriptors_closed_before_process_scans(host, monkeypatch):
    path = nested_candidate()
    original_open, original_close = os.open, os.close
    child_fds = set()
    candidate_fd = None
    scans = 0
    def opened(name, flags, *args, **kwargs):
        nonlocal candidate_fd
        fd = original_open(name, flags, *args, **kwargs)
        if flags == m.DIRECTORY and kwargs.get('dir_fd') is not None:
            if name == path.name:
                candidate_fd = fd
            else:
                child_fds.add(fd)
        return fd
    def closed(fd):
        child_fds.discard(fd)
        original_close(fd)
    def scan(**kwargs):
        nonlocal scans
        scans += 1
        assert not child_fds
        assert kwargs.get('ignored_fds', set()) == (set() if scans == 1 else {candidate_fd})
        return set(), set(), set()
    monkeypatch.setattr(m.os, 'open', opened)
    monkeypatch.setattr(m.os, 'close', closed)
    monkeypatch.setattr(m, 'process_scan', scan)
    m.run(True)
    assert scans == 3 and not path.exists() and not child_fds


@pytest.mark.parametrize('mutation', ['file', 'directory_ctime', 'symlink'])
def test_nested_quarantine_mutations_restore(host, monkeypatch, mutation):
    path = nested_candidate()
    original = m.rename_exclusive
    def rename(sfd, source, dfd, destination):
        original(sfd, source, dfd, destination)
        if source == path.name:
            root = m.STATE / 'quarantine' / destination
            if mutation == 'file':
                (root / 'lib/python/pkg/module.so').write_bytes(b'changed')
            elif mutation == 'directory_ctime':
                directory = root / 'lib/python'
                directory.chmod(0o700)
                directory.chmod(0o755)
            else:
                (root / 'lib/python/pkg/link').symlink_to(root / 'payload')
    monkeypatch.setattr(m, 'rename_exclusive', rename)
    assert m.run(True) == 1
    assert path.exists() and record()['events'][-1]['status'] == 'restored'


def test_snapshot_child_name_swap_refused(host, monkeypatch):
    path = nested_candidate()
    original = os.open
    def opened(name, flags, *args, **kwargs):
        fd = original(name, flags, *args, **kwargs)
        if name == 'python' and kwargs.get('dir_fd') is not None:
            (path / 'lib/python').rename(path / 'lib/previous')
            (path / 'lib/python').mkdir(mode=0o755)
        return fd
    monkeypatch.setattr(m.os, 'open', opened)
    fd = original(path, m.DIRECTORY)
    try:
        with pytest.raises(RuntimeError):
            m.snapshot(fd, m.pwd.getpwnam('arckon').pw_uid)
    finally:
        os.close(fd)
    assert (path / 'lib/previous/pkg/module.so').exists()


def test_unknown_quarantined_root_is_not_restored_or_deleted(host, monkeypatch):
    path = nested_candidate()
    original = m.rename_exclusive
    def rename(sfd, source, dfd, destination):
        if source == path.name:
            path.rename(m.SCRATCH / 'original-retained')
            path.mkdir(mode=0o700)
            (path / 'unknown').write_text('retain')
        original(sfd, source, dfd, destination)
    monkeypatch.setattr(m, 'rename_exclusive', rename)
    assert m.run(True) == 1
    assert not path.exists()
    assert (m.SCRATCH / 'original-retained/lib/python/pkg/module.so').exists()
    retained = list((m.STATE / 'quarantine').iterdir())
    assert len(retained) == 1 and (retained[0] / 'unknown').read_text() == 'retain'
    assert record()['events'][-1]['status'] == 'retained_quarantine_manual_review'


def test_service_parent_scratch_swap_retains_quarantine(host, monkeypatch):
    path = nested_candidate()
    calls = 0
    def scan(**kwargs):
        nonlocal calls
        calls += 1
        if calls == 3:
            m.SCRATCH.rename(host / 'old-scratch')
            m.SCRATCH.mkdir(mode=0o700)
        return set(), set(), set()
    monkeypatch.setattr(m, 'process_scan', scan)
    assert m.run(True) == 1
    assert not path.exists()
    assert record()['events'][-1]['status'] == 'retained_quarantine_manual_review'


@pytest.mark.parametrize('owner,mode,allowed', [(0, 0o755, True), (998, 0o755, True),
                                               (999, 0o755, False), (998, 0o777, False)])
def test_exact_arckon_ancestor_ownership_exception(monkeypatch, owner, mode, allowed):
    monkeypatch.setattr(m, 'ROOT_UID', 0)
    monkeypatch.setattr(m, 'SCRATCH', Path('/opt/arckon/tmp'))
    infos = {name: types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
             for name in ('/', '/opt')}
    infos['/opt/arckon'] = types.SimpleNamespace(st_uid=owner, st_mode=stat.S_IFDIR | mode)
    monkeypatch.setattr(Path, 'lstat', lambda path: infos[str(path)])
    if allowed:
        m.ancestors(m.SCRATCH, scratch_uid=998)
    else:
        with pytest.raises(RuntimeError):
            m.ancestors(m.SCRATCH, scratch_uid=998)


@pytest.mark.parametrize('target,bad_parent', [('/opt/arckon/tmp', '/opt'),
                                              ('/opt/arckon/other', '/opt/arckon'),
                                              ('/opt/sentinel-data/.field-secrets', '/opt/sentinel-data'),
                                              ('/opt/arckon-maintenance/quarantine', '/opt/arckon-maintenance'),
                                              ('/opt/arckon-deploy/locks', '/opt/arckon-deploy')])
def test_other_ancestor_ownership_not_relaxed(monkeypatch, target, bad_parent):
    monkeypatch.setattr(m, 'ROOT_UID', 0)
    def info(path):
        return types.SimpleNamespace(st_uid=998 if str(path) == bad_parent else 0,
                                     st_mode=stat.S_IFDIR | 0o755)
    monkeypatch.setattr(Path, 'lstat', info)
    with pytest.raises(RuntimeError):
        m.ancestors(Path(target), scratch_uid=998)


@pytest.mark.parametrize('owner,mode,allowed', [
    (0, stat.S_IFDIR | 0o755, True),
    (1000, stat.S_IFDIR | 0o755, True),
    (999, stat.S_IFDIR | 0o755, False),
    (998, stat.S_IFDIR | 0o755, False),
    (1000, stat.S_IFDIR | 0o775, False),
    (1000, stat.S_IFDIR | 0o757, False),
    (1000, stat.S_IFLNK | 0o755, False),
])
def test_exact_field_secret_data_ancestor_role(monkeypatch, owner, mode, allowed):
    monkeypatch.setattr(m, 'ROOT_UID', 0)
    monkeypatch.setattr(m, 'SECRETS', Path('/opt/sentinel-data/.field-secrets'))
    infos = {name: types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
             for name in ('/', '/opt')}
    infos['/opt/sentinel-data'] = types.SimpleNamespace(st_uid=owner, st_mode=mode)
    monkeypatch.setattr(Path, 'lstat', lambda path: infos[str(path)])
    if allowed:
        m.ancestors(m.SECRETS)
    else:
        with pytest.raises(RuntimeError):
            m.ancestors(m.SECRETS)


@pytest.mark.parametrize('target,bad_parent', [
    ('/opt/sentinel-data/other', '/opt/sentinel-data'),
    ('/opt/sentinel-data/.field-secrets/tenant', '/opt/sentinel-data'),
    ('/opt/sentinel-data/.field-secrets', '/opt'),
    ('/opt/sentinel-data/.field-secrets', '/'),
    ('/opt/arckon-maintenance/state', '/opt/arckon-maintenance'),
    ('/opt/arckon-deploy/locks', '/opt/arckon-deploy'),
])
def test_data_root_uid_1000_exception_does_not_spread(monkeypatch, target, bad_parent):
    monkeypatch.setattr(m, 'ROOT_UID', 0)
    monkeypatch.setattr(m, 'SECRETS', Path('/opt/sentinel-data/.field-secrets'))
    def info(path):
        return types.SimpleNamespace(st_uid=1000 if str(path) == bad_parent else 0,
                                     st_mode=stat.S_IFDIR | 0o755)
    monkeypatch.setattr(Path, 'lstat', info)
    with pytest.raises(RuntimeError):
        m.ancestors(Path(target))


def test_terminal_deployment_pending_equals_applied_allows_cleanup(host):
    path = nested_candidate()
    for name in ('pending.json', 'applied.json'):
        (m.DEPLOY / name).write_text(json.dumps({'revision': 'same'}))
    (m.DEPLOY / 'transaction.json').write_text(json.dumps({'status': 'succeeded'}))
    m.run(True)
    assert not path.exists() and record()['status'] == 'complete'


def test_removal_child_name_swap_does_not_follow_replacement(host, monkeypatch):
    path = nested_candidate()
    outside = host / 'outside'
    outside.mkdir()
    (outside / 'retain').write_bytes(b'not scratch')
    original_remove, original_open = m.remove_tree, os.open
    deleting = False
    def remove(fd, tree, budget=None):
        nonlocal deleting
        deleting = True
        return original_remove(fd, tree, budget)
    def opened(name, flags, *args, **kwargs):
        fd = original_open(name, flags, *args, **kwargs)
        if deleting and name == 'python' and kwargs.get('dir_fd') is not None:
            root = next((m.STATE / 'quarantine').iterdir())
            (root / 'lib/python').rename(root / 'lib/previous')
            (root / 'lib/python').symlink_to(outside, target_is_directory=True)
        return fd
    monkeypatch.setattr(m, 'remove_tree', remove)
    monkeypatch.setattr(m.os, 'open', opened)
    assert m.run(True) == 1
    assert (outside / 'retain').read_bytes() == b'not scratch'
    root = next((m.STATE / 'quarantine').iterdir())
    assert (root / 'lib/previous/pkg/module.so').exists()
    assert not path.exists()
    assert record()['events'][-1]['status'] == 'partial_or_uncertain_quarantine_manual_review'


@pytest.mark.parametrize('directory', ['root', 'tenant'])
def test_secret_root_and_tenant_stay_root_private(host, directory):
    path = nested_candidate()
    tenant = m.SECRETS / 'tenant'
    tenant.mkdir(mode=0o700)
    (m.SECRETS if directory == 'root' else tenant).chmod(0o755)
    assert m.run(True) == 1
    assert path.exists() and record()['status'] == 'failed_closed'


def retirement_evidence():
    path = m.SECRETS / 'splunk-source-before-retirement.json'
    path.write_bytes(b'not-json-private-retirement-evidence'.ljust(265, b'x'))
    path.chmod(0o600)
    return path


def test_exact_retirement_evidence_metadata_only_with_three_tenants(host, monkeypatch):
    for name in ('tenant-a', 'tenant-b', 'tenant-c'):
        (m.SECRETS / name).mkdir(mode=0o700)
    evidence = retirement_evidence()
    before = evidence.lstat()
    original_open, original_path_open = os.open, Path.open
    def opened(path, *args, **kwargs):
        assert Path(path) != evidence, 'retirement evidence must never be opened'
        return original_open(path, *args, **kwargs)
    def path_open(path, *args, **kwargs):
        assert path != evidence, 'retirement evidence contents must never be read'
        return original_path_open(path, *args, **kwargs)
    with monkeypatch.context() as guard:
        guard.setattr(m.os, 'open', opened)
        guard.setattr(Path, 'open', path_open)
        m.deployment_idle()
    after = evidence.lstat()
    assert m.identity(after) == m.identity(before)
    assert after.st_atime_ns == before.st_atime_ns
    assert evidence.read_bytes() == b'not-json-private-retirement-evidence'.ljust(265, b'x')
    assert all((m.SECRETS / name).stat().st_mode & 0o777 == 0o700
               for name in ('tenant-a', 'tenant-b', 'tenant-c'))


@pytest.mark.parametrize('kind', ['mode', 'owner', 'hardlink', 'symlink', 'directory', 'fifo'])
def test_retirement_evidence_unsafe_metadata_refused(host, monkeypatch, kind):
    evidence = retirement_evidence()
    if kind == 'mode':
        evidence.chmod(0o644)
    elif kind == 'owner':
        original = Path.lstat
        def lstat(path, *args, **kwargs):
            info = original(path, *args, **kwargs)
            if path == evidence:
                values = {field: getattr(info, field) for field in dir(info) if field.startswith('st_')}
                values['st_uid'] += 1
                return types.SimpleNamespace(**values)
            return info
        monkeypatch.setattr(Path, 'lstat', lstat)
    elif kind == 'hardlink':
        os.link(evidence, host / 'evidence-alias')
    else:
        evidence.unlink()
        if kind == 'symlink':
            target = host / 'protected-evidence'
            target.write_bytes(b'private')
            target.chmod(0o600)
            evidence.symlink_to(target)
        elif kind == 'directory':
            evidence.mkdir(mode=0o700)
        else:
            os.mkfifo(evidence, 0o600)
    with pytest.raises(RuntimeError):
        m.deployment_idle()
    assert evidence.lstat() is not None


@pytest.mark.parametrize('kind', ['regular', 'symlink', 'hardlink'])
def test_unknown_field_secret_file_is_not_skipped(host, kind):
    path = m.SECRETS / 'unknown-retirement.json'
    target = host / 'outside-file'
    target.write_bytes(b'preserve')
    target.chmod(0o600)
    if kind == 'regular':
        path.write_bytes(b'{}')
        path.chmod(0o600)
    elif kind == 'symlink':
        path.symlink_to(target)
    else:
        os.link(target, path)
    with pytest.raises(RuntimeError):
        m.deployment_idle()
    assert path.lstat() is not None and target.read_bytes() == b'preserve'


@pytest.mark.parametrize('unsafe', ['mode', 'symlink', 'migration'])
def test_evidence_allowance_does_not_bypass_any_tenant_validation(host, monkeypatch, unsafe):
    retirement_evidence()
    for name in ('tenant-a', 'tenant-b', 'tenant-c'):
        (m.SECRETS / name).mkdir(mode=0o700)
    tenant = m.SECRETS / 'tenant-c'
    if unsafe == 'mode':
        tenant.chmod(0o755)
    elif unsafe == 'symlink':
        tenant.rmdir()
        tenant.symlink_to(m.SECRETS / 'tenant-a', target_is_directory=True)
    else:
        (tenant / 'master-key.migration-pending').touch()
    original = m.Budget.names
    def names(budget, directory, depth=0):
        entries = list(original(budget, directory, depth))
        if directory == m.SECRETS:
            entries.sort(key=lambda name: name != 'splunk-source-before-retirement.json')
        yield from entries
    monkeypatch.setattr(m.Budget, 'names', names)
    with pytest.raises(RuntimeError):
        m.deployment_idle()


@pytest.fixture
def freezer(host, proc_tree, monkeypatch):
    cgroup = host / 'cgroup'
    directory = cgroup / 'system.slice/arckon-agent.service'
    directory.mkdir(parents=True, mode=0o755)
    (cgroup / 'cgroup.controllers').write_text('cpu io memory\n')
    (directory / 'cgroup.freeze').write_text('0\n')
    (directory / 'cgroup.events').write_text('populated 1\nfrozen 0\n')
    (m.PROC / '1/stat').write_text((proc_tree / 'stat').read_text())
    (proc_tree / 'status').write_text('Name:\tagent\nUid:\t998\t998\t998\t998\n')
    (proc_tree / 'cgroup').write_text('0::/system.slice/arckon-agent.service\n')
    state = {'ActiveState': 'active', 'ControlGroup': '/system.slice/arckon-agent.service',
             'FreezerState': 'running', 'InvocationID': 'a' * 32, 'MainPID': '1'}
    actions = []
    def command(*args):
        actions.append(args[0])
        if args[0] == 'show':
            return '\n'.join(k + '=' + v for k, v in state.items())
        assert args[0] in ('freeze', 'thaw')
        frozen = args[0] == 'freeze'
        state['FreezerState'] = 'frozen' if frozen else 'running'
        (directory / 'cgroup.freeze').write_text('1\n' if frozen else '0\n')
        (directory / 'cgroup.events').write_text('populated 1\nfrozen ' + ('1' if frozen else '0') + '\n')
        return ''
    monkeypatch.setattr(m, 'CGROUP', cgroup)
    monkeypatch.setattr(m, 'systemctl', command)
    return types.SimpleNamespace(task=proc_tree, state=state, actions=actions,
                                 command=command, directory=directory, uid=998)


def freeze_audit():
    return Mock(record={'run_id': '20261210T000000Z-' + m.uuid.uuid4().hex})


def test_verified_freeze_scan_and_finally_thaw(freezer):
    audit = freeze_audit()
    budget = m.Budget()
    with NATIVE_FROZEN_AGENT(freezer.uid, budget, audit) as guard:
        assert freezer.state['FreezerState'] == 'frozen'
        assert 1 in NATIVE_PROCESS_SCAN(budget=budget, frozen=guard)[0]
    assert freezer.state['FreezerState'] == 'running'
    assert freezer.actions.count('freeze') == freezer.actions.count('thaw') == 1
    assert audit.event.call_args.args == ('agent', 'thawed')


@pytest.mark.parametrize('uid_field', [0, 1, 2, 3])
def test_any_service_uid_outside_frozen_subtree_refused(freezer, uid_field):
    uids = [0] * 4
    uids[uid_field] = 998
    (freezer.task / 'status').write_text('Uid:\t' + '\t'.join(map(str, uids)) + '\n')
    (freezer.task / 'cgroup').write_text('0::/user.slice/not-frozen\n')
    with pytest.raises(RuntimeError):
        with NATIVE_FROZEN_AGENT(998, m.Budget(), freeze_audit()) as guard:
            NATIVE_PROCESS_SCAN(frozen=guard)
    assert 'thaw' in freezer.actions


@pytest.mark.parametrize('failure', ['freeze_exception', 'freeze_events', 'body', 'unit_changed', 'namespace'])
def test_freeze_failures_only_thaw_matching_owned_instance(freezer, monkeypatch, failure):
    def command(*args):
        result = freezer.command(*args)
        if args[0] == 'freeze':
            if failure == 'freeze_exception':
                raise TimeoutError('freeze result unknown')
            if failure == 'freeze_events':
                (freezer.directory / 'cgroup.events').write_text('frozen 0\n')
        return result
    monkeypatch.setattr(m, 'systemctl', command)
    with pytest.raises((RuntimeError, TimeoutError)):
        with NATIVE_FROZEN_AGENT(998, m.Budget(), freeze_audit()) as guard:
            if failure == 'unit_changed':
                freezer.state['InvocationID'] = 'b' * 32
                guard.verify()
            elif failure == 'namespace':
                (freezer.task / 'ns/user').unlink()
                (freezer.task / 'ns/user').symlink_to('user:[other]')
                NATIVE_PROCESS_SCAN(frozen=guard)
            else:
                raise RuntimeError('body failure')
    if failure == 'unit_changed':
        assert 'thaw' not in freezer.actions
        assert m.read_freeze_owner() is not None
    else:
        assert 'thaw' in freezer.actions
        assert freezer.state['FreezerState'] == 'running'
        assert m.read_freeze_owner() is None


@pytest.mark.parametrize('failure', ['inactive', 'already_frozen', 'no_cgroup_v2'])
def test_unsupported_freeze_refused_without_freezing(freezer, failure):
    if failure == 'inactive':
        freezer.state['ActiveState'] = 'inactive'
    elif failure == 'already_frozen':
        freezer.state['FreezerState'] = 'frozen'
    else:
        (m.CGROUP / 'cgroup.controllers').unlink()
    with pytest.raises(RuntimeError):
        with NATIVE_FROZEN_AGENT(998, m.Budget(), freeze_audit()):
            pytest.fail('must not enter apply interval')
    assert 'freeze' not in freezer.actions and 'thaw' not in freezer.actions
    assert not (m.STATE / 'freeze-owner.json').exists()


def test_thaw_failure_is_explicit(freezer, monkeypatch):
    def command(*args):
        if args[0] == 'thaw':
            raise TimeoutError()
        return freezer.command(*args)
    monkeypatch.setattr(m, 'systemctl', command)
    audit = freeze_audit()
    with pytest.raises(TimeoutError):
        with NATIVE_FROZEN_AGENT(998, m.Budget(), audit):
            pass
    assert audit.event.call_args.args == ('agent', 'thaw_failed_manual_intervention')


def test_apply_is_frozen_before_inventory_and_thawed_on_error(host, monkeypatch):
    path = candidate()
    history = []
    @contextlib.contextmanager
    def freeze(*args):
        history.append('freeze')
        try:
            yield types.SimpleNamespace(verify=lambda: history.append('verify'))
        finally:
            history.append('thaw')
    def inventory(*args):
        assert history[0] == 'freeze'
        raise m.BudgetExceeded()
    monkeypatch.setattr(m, 'frozen_agent', freeze)
    monkeypatch.setattr(m, 'inventory', inventory)
    assert m.run(True) == 1
    assert path.exists() and history[-1] == 'thaw'
    assert record()['error'] == 'traversal_budget_exhausted'


def test_report_never_freezes(host, monkeypatch):
    freeze = Mock(side_effect=AssertionError('report cannot freeze'))
    monkeypatch.setattr(m, 'frozen_agent', freeze)
    m.run()
    freeze.assert_not_called()
    assert record()['status'] == 'complete'


def test_root_only_alias_reference_detected(host, proc_tree, monkeypatch):
    path = nested_candidate()
    target = path / 'lib/python'
    (proc_tree / 'root').unlink()
    (proc_tree / 'root').symlink_to(target)
    original = os.readlink
    monkeypatch.setattr(m.os, 'readlink', lambda p, *args, **kwargs:
                        '/chroot/alias' if p == proc_tree / 'root' else original(p, *args, **kwargs))
    fd = os.open(path, m.DIRECTORY)
    try:
        tree = m.snapshot(fd, m.pwd.getpwnam('arckon').pw_uid)
    finally:
        os.close(fd)
    with pytest.raises(RuntimeError):
        m.unreferenced(NATIVE_PROCESS_SCAN(), 999999, [path], tree)


def test_missing_live_root_metadata_fails_closed(proc_tree):
    (proc_tree / 'root').unlink()
    with pytest.raises(RuntimeError, match='incomplete'):
        NATIVE_PROCESS_SCAN()


def test_explicit_kernel_thread_missing_root_allowed(proc_tree):
    fields = ['S'] + ['0'] * 19
    fields[6] = str(0x00200000)
    (proc_tree / 'stat').write_text('1 (kernel) ' + ' '.join(fields))
    (proc_tree / 'maps').write_text('')
    for name in ('root', 'exe', 'cwd'):
        (proc_tree / name).unlink()
    assert NATIVE_PROCESS_SCAN()[0] == {1}


@pytest.mark.parametrize('budget_kind', ['depth', 'entries', 'metadata', 'deadline', 'snapshot'])
def test_budget_exhaustion_is_audited_not_skipped(host, monkeypatch, budget_kind):
    path = nested_candidate()
    if budget_kind == 'depth':
        monkeypatch.setattr(m, 'MAX_DEPTH', 1)
    elif budget_kind == 'entries':
        monkeypatch.setattr(m, 'MAX_ENTRIES', 5)
    elif budget_kind == 'metadata':
        monkeypatch.setattr(m, 'MAX_WORK_BYTES', 100)
    elif budget_kind == 'deadline':
        monkeypatch.setattr(m, 'DEADLINE', 0)
    else:
        monkeypatch.setattr(m, 'snapshot', Mock(side_effect=m.BudgetExceeded()))
    assert m.run(True) == 1
    assert path.exists() and record()['error'] == 'traversal_budget_exhausted'


def test_failure_after_first_unlink_never_restores_partial_tree(host, monkeypatch):
    path = nested_candidate()
    original = os.unlink
    unlinks = 0
    def unlink(*args, **kwargs):
        nonlocal unlinks
        unlinks += 1
        if unlinks == 2:
            raise OSError('injected deletion failure')
        return original(*args, **kwargs)
    monkeypatch.setattr(m.os, 'unlink', unlink)
    assert m.run(True) == 1
    assert unlinks == 2 and not path.exists()
    quarantined = next((m.STATE / 'quarantine').iterdir())
    assert not (quarantined / 'payload').exists()
    assert record()['events'][-1]['status'] == 'partial_or_uncertain_quarantine_manual_review'
    assert not any(event['status'] == 'restored' for event in record()['events'])


def test_phase_freeze_loss_before_delete_retains_intact_quarantine(host, monkeypatch):
    path = nested_candidate()
    class Guard:
        def verify(self):
            if any(event['status'] == 'delete_intent' for event in record()['events']):
                raise RuntimeError('freeze lost')
    @contextlib.contextmanager
    def frozen(*args):
        yield Guard()
    monkeypatch.setattr(m, 'frozen_agent', frozen)
    assert m.run(True) == 1
    assert not path.exists()
    quarantined = next((m.STATE / 'quarantine').iterdir())
    assert (quarantined / 'payload').read_bytes() == b'payload'
    assert record()['events'][-1]['status'] == 'retained_quarantine_manual_review'


@pytest.mark.parametrize('exdev', [False, True])
def test_harmless_probe_only_touches_own_empty_directory(host, monkeypatch, exdev):
    path = nested_candidate()
    if exdev:
        monkeypatch.setattr(m, 'rename_exclusive', Mock(side_effect=OSError(18, 'EXDEV')))
    freeze = Mock(side_effect=AssertionError('probe must not freeze'))
    monkeypatch.setattr(m, 'frozen_agent', freeze)
    assert m.run(probe=True) == (1 if exdev else 0)
    assert (path / 'payload').read_bytes() == b'payload'
    assert list(m.SCRATCH.iterdir()) == [path]
    assert not list((m.STATE / 'quarantine').iterdir())
    freeze.assert_not_called()


def test_systemctl_fixed_public_command_and_timeout(monkeypatch):
    # Use the original function, not the freezer fixture's fake.
    run = Mock(return_value=types.SimpleNamespace(stdout=''))
    monkeypatch.setattr(m.subprocess, 'run', run)
    m.systemctl('freeze')
    assert run.call_args.args[0] == ['/usr/bin/systemctl', 'freeze', 'arckon-agent.service']
    assert run.call_args.kwargs['timeout'] == 10
    assert set(run.call_args.kwargs['env']) == {'PATH', 'LANG', 'LC_ALL'}


def test_systemd_mount_and_thaw_contract():
    root = Path(__file__).parents[1] / 'deploy/gcp'
    cleanup = (root / 'arckon-capacity-cleanup.service').read_text()
    report = (root / 'arckon-capacity-report.service').read_text()
    assert 'ReadWritePaths=/opt /opt/arckon-deploy/poll.lock /opt/arckon-deploy/deploy.lock' in cleanup
    assert 'ReadOnlyPaths=/opt/sentinel /opt/sentinel-data -/opt/sentinel-secrets -/opt/licenses /opt/arckon-deploy' in cleanup
    assert 'ExecStopPost=/opt/sentinel/venv/bin/python -I -B /opt/sentinel/scripts/host_capacity_maintenance.py recover-freeze' in cleanup
    assert 'ExecStopPost=/usr/bin/systemctl thaw' not in cleanup
    assert 'ReadWritePaths=/opt/arckon/tmp' not in cleanup + report
    assert 'ReadWritePaths=/opt/arckon-maintenance /opt/arckon-deploy/poll.lock /opt/arckon-deploy/deploy.lock' in report


def test_new_task_during_frozen_scan_is_a_blocker(freezer, monkeypatch):
    original = m.Budget.names
    censuses = 0
    def names(budget, directory, depth=0):
        nonlocal censuses
        if directory == m.PROC:
            censuses += 1
            if censuses == 2:
                (m.PROC / '2/task/2').mkdir(parents=True)
        yield from original(budget, directory, depth)
    monkeypatch.setattr(m.Budget, 'names', names)
    with pytest.raises(RuntimeError):
        with NATIVE_FROZEN_AGENT(998, m.Budget(), freeze_audit()) as guard:
            NATIVE_PROCESS_SCAN(frozen=guard)
    # The fresh second attempt must inspect the new task, whose metadata is absent.
    assert censuses == 3 and 'thaw' in freezer.actions


def test_verified_frozen_child_cgroup_is_allowed(freezer):
    child = freezer.directory / 'worker'
    child.mkdir(mode=0o755)
    (child / 'cgroup.events').write_text('populated 1\nfrozen 1\n')
    (freezer.task / 'cgroup').write_text('0::/system.slice/arckon-agent.service/worker\n')
    with NATIVE_FROZEN_AGENT(998, m.Budget(), freeze_audit()) as guard:
        assert 1 in NATIVE_PROCESS_SCAN(frozen=guard)[0]
    assert 'thaw' in freezer.actions


def test_unfrozen_child_cgroup_is_not_proof_of_quiescence(freezer):
    child = freezer.directory / 'worker'
    child.mkdir(mode=0o755)
    (child / 'cgroup.events').write_text('frozen 0\n')
    (freezer.task / 'cgroup').write_text('0::/system.slice/arckon-agent.service/worker\n')
    with pytest.raises(m.QuiescenceError):
        with NATIVE_FROZEN_AGENT(998, m.Budget(), freeze_audit()) as guard:
            NATIVE_PROCESS_SCAN(frozen=guard)
    assert 'thaw' in freezer.actions


def test_observed_outside_uid_task_exit_does_not_excuse_escape(freezer, monkeypatch):
    (freezer.task / 'cgroup').write_text('0::/outside\n')
    original = Path.exists
    monkeypatch.setattr(Path, 'exists', lambda path: False if path == freezer.task else original(path))
    with pytest.raises(m.QuiescenceError):
        with NATIVE_FROZEN_AGENT(998, m.Budget(), freeze_audit()) as guard:
            NATIVE_PROCESS_SCAN(frozen=guard)


def test_incremental_directory_budget_stops_without_full_list(tmp_path, monkeypatch):
    for index in range(20):
        (tmp_path / str(index)).touch()
    monkeypatch.setattr(m, 'MAX_ENTRIES', 3)
    budget = m.Budget()
    with pytest.raises(m.BudgetExceeded):
        list(budget.names(tmp_path))
    assert budget.entries == 4


def test_metadata_read_is_bounded_before_allocation(tmp_path, monkeypatch):
    path = tmp_path / 'metadata'
    path.write_bytes(b'x' * 1000)
    monkeypatch.setattr(m, 'MAX_WORK_BYTES', 16)
    budget = m.Budget()
    with pytest.raises(m.BudgetExceeded):
        budget.read(path)
    assert budget.work_bytes == 17  # At most remaining work bytes + one byte was read.


@pytest.mark.parametrize('name', ['transaction.json', 'pending.json', 'applied.json'])
def test_symlinked_deployment_json_refused(host, name):
    path = candidate()
    (m.DEPLOY / 'pending.json').write_text('{}')
    (m.DEPLOY / 'applied.json').write_text('{}')
    marker = m.DEPLOY / name
    if marker.exists():
        marker.unlink()
    marker.symlink_to(host / 'missing')
    assert m.run(True) == 1
    assert path.exists() and record()['status'] == 'failed_closed'


def test_probe_apply_combination_rejected():
    with pytest.raises(SystemExit):
        m.main(['probe', '--apply'])


def abandon_owned_freeze(freezer, invocation):
    """Simulate helper death: durable ownership survives release of run.lock."""
    with m.lock(m.STATE / 'run.lock'):
        guard = m.FrozenAgent(998, m.Budget())
        owner = {'version': 1, 'run_id': freeze_audit().record['run_id'],
                 'invocation_id': invocation, 'agent': guard.original,
                 'main_start': guard.start, 'cgroup_identity': guard.cgroup_identity}
        m.create_freeze_owner(owner)
        freezer.command('freeze')
    return owner


def test_lock_refused_scheduled_b_cannot_thaw_manual_a(freezer, monkeypatch):
    with m.lock(m.STATE / 'run.lock'):
        with NATIVE_FROZEN_AGENT(998, m.Budget(), freeze_audit()):
            owner = m.read_freeze_owner()
            assert owner['invocation_id'] is None
            with monkeypatch.context() as unit:
                unit.setenv('INVOCATION_ID', 'b' * 32)
                assert m.recover_freeze() == 0
            assert 'thaw' not in freezer.actions
            assert m.read_freeze_owner() == owner
            assert freezer.state['FreezerState'] == 'frozen'
    assert freezer.actions.count('thaw') == 1
    assert m.read_freeze_owner() is None
    assert record()['events'][-1]['status'] == 'recovery_skipped_busy_lock'


@pytest.mark.parametrize('new_owner_active', [False, True])
def test_delayed_old_stoppost_cannot_thaw_new_owner(freezer, monkeypatch, new_owner_active):
    owner = abandon_owned_freeze(freezer, 'c' * 32)
    monkeypatch.setenv('INVOCATION_ID', 'b' * 32)  # A's delayed stop-post, B owns the marker.
    with contextlib.ExitStack() as stack:
        if new_owner_active:
            stack.enter_context(m.lock(m.STATE / 'run.lock'))
        assert m.recover_freeze() == 0
    assert 'thaw' not in freezer.actions and m.read_freeze_owner() == owner
    expected = 'recovery_skipped_busy_lock' if new_owner_active else 'recovery_skipped_other_owner'
    assert record()['events'][-1]['status'] == expected


@pytest.mark.parametrize('current', [None, 'b' * 32])
def test_manual_death_marker_never_enables_generic_recovery(freezer, monkeypatch, current):
    owner = abandon_owned_freeze(freezer, None)
    if current:
        monkeypatch.setenv('INVOCATION_ID', current)
    assert m.recover_freeze() == 0
    assert m.read_freeze_owner() == owner and 'thaw' not in freezer.actions
    expected = 'recovery_skipped_other_owner' if current else 'recovery_skipped_no_invocation'
    assert record()['events'][-1]['status'] == expected


def test_matching_owned_process_death_recovery_is_durable(freezer, monkeypatch):
    owner = abandon_owned_freeze(freezer, 'b' * 32)
    monkeypatch.setenv('INVOCATION_ID', 'b' * 32)
    original = os.unlink
    def unlink(path, *args, **kwargs):
        if path == m.STATE / 'freeze-owner.json':
            assert m.read_freeze_owner() == owner
            assert record()['events'][-1]['status'] == 'owned_recovery_thawed'
            assert freezer.state['FreezerState'] == 'running'
        return original(path, *args, **kwargs)
    monkeypatch.setattr(m.os, 'unlink', unlink)
    assert m.recover_freeze() == 0
    assert m.read_freeze_owner() is None
    assert freezer.actions.count('thaw') == 1
    audit = record()
    assert audit['recovery'] and audit['status'] == 'complete'
    assert audit['owner_run_id'] == owner['run_id']


def test_operator_frozen_unit_never_creates_thaw_ownership(freezer, monkeypatch):
    freezer.command('freeze')  # An operator, not this helper, froze the service.
    monkeypatch.setenv('INVOCATION_ID', 'b' * 32)
    with m.lock(m.STATE / 'run.lock'):
        with pytest.raises(RuntimeError):
            with NATIVE_FROZEN_AGENT(998, m.Budget(), freeze_audit()):
                pytest.fail('operator freeze must not be adopted')
    assert m.read_freeze_owner() is None
    assert m.recover_freeze() == 0
    assert 'thaw' not in freezer.actions
    assert record()['events'][-1]['status'] == 'recovery_skipped_no_marker'


def test_marker_is_exclusive_private_and_synced_before_freeze(freezer, monkeypatch):
    synced_files = []
    original_sync, original_command = os.fsync, m.systemctl
    def sync(fd):
        info = os.fstat(fd)
        synced_files.append((info.st_dev, info.st_ino))
        original_sync(fd)
    def command(*args):
        if args[0] == 'freeze':
            marker = m.STATE / 'freeze-owner.json'
            owner = m.read_freeze_owner()
            assert owner['invocation_id'] is None
            assert marker.stat().st_mode & 0o777 == 0o600
            assert (marker.stat().st_dev, marker.stat().st_ino) in synced_files
            assert (m.STATE.stat().st_dev, m.STATE.stat().st_ino) in synced_files
            with pytest.raises(FileExistsError):
                m.create_freeze_owner(owner)
        return original_command(*args)
    monkeypatch.setattr(m.os, 'fsync', sync)
    monkeypatch.setattr(m, 'systemctl', command)
    with m.lock(m.STATE / 'run.lock'):
        with NATIVE_FROZEN_AGENT(998, m.Budget(), freeze_audit()):
            pass
    assert m.read_freeze_owner() is None


@pytest.mark.parametrize('kind', ['json', 'schema', 'mode', 'hardlink', 'symlink', 'oversize', 'fifo'])
def test_invalid_marker_never_authorizes_thaw(freezer, monkeypatch, kind):
    owner = abandon_owned_freeze(freezer, 'b' * 32)
    path = m.STATE / 'freeze-owner.json'
    if kind == 'json':
        path.write_bytes(b'{broken')
    elif kind == 'schema':
        owner['agent']['ControlGroup'] = '/../outside'
        path.write_text(json.dumps(owner))
    elif kind == 'mode':
        path.chmod(0o644)
    elif kind == 'hardlink':
        os.link(path, m.STATE / 'another-link')
    elif kind == 'oversize':
        path.write_bytes(b'x' * 20000)
    else:
        path.unlink()
        if kind == 'symlink':
            path.symlink_to(m.STATE / 'missing')
        else:
            os.mkfifo(path, 0o600)
    before = m.identity(path.lstat())
    monkeypatch.setenv('INVOCATION_ID', 'b' * 32)
    assert m.recover_freeze() == 0
    assert m.identity(path.lstat()) == before
    assert 'thaw' not in freezer.actions
    assert record()['events'][-1]['status'] == 'recovery_skipped_invalid_marker'


@pytest.mark.parametrize('changed', ['invocation', 'main_pid', 'main_start', 'cgroup_inode'])
def test_owned_recovery_requires_original_agent_instance(freezer, monkeypatch, changed):
    owner = abandon_owned_freeze(freezer, 'b' * 32)
    monkeypatch.setenv('INVOCATION_ID', 'b' * 32)
    if changed == 'invocation':
        freezer.state['InvocationID'] = 'd' * 32
    elif changed == 'main_pid':
        freezer.state['MainPID'] = '2'
    elif changed == 'main_start':
        (m.PROC / '1/stat').write_text('1 (replacement) ' + ' '.join(['S'] + ['1'] * 19))
    else:
        freezer.directory.rename(freezer.directory.with_name('previous-cgroup'))
        freezer.directory.mkdir(mode=0o755)
    assert m.recover_freeze() == 0
    assert 'thaw' not in freezer.actions and m.read_freeze_owner() == owner
    assert record()['events'][-1]['status'] == 'recovery_skipped_agent_instance'


@pytest.mark.parametrize('operation', ['report', 'apply'])
def test_outstanding_marker_blocks_apply_but_report_records_gap(freezer, monkeypatch, operation):
    path = nested_candidate()
    owner = abandon_owned_freeze(freezer, 'b' * 32)
    quarantine = m.STATE / 'quarantine'
    quarantine.mkdir(mode=0o700)
    (quarantine / 'retained').mkdir(mode=0o700)
    frozen = Mock(side_effect=AssertionError('must never adopt outstanding ownership'))
    monkeypatch.setattr(m, 'frozen_agent', frozen)
    assert m.run(operation == 'apply') == 1
    assert path.exists() and m.read_freeze_owner() == owner
    assert 'thaw' not in freezer.actions
    frozen.assert_not_called()
    audit = record()
    assert audit['freeze_gap']['status'] == 'outstanding'
    if operation == 'report':
        assert audit['status'] == 'complete'
        assert 'capacity' in audit and audit['quarantine_entries'] == 1
        assert audit['scratch']['current_bytes'] == 25
    else:
        assert audit['status'] == 'failed_closed'


def test_busy_report_preserves_readonly_freeze_gap_and_capacity(freezer):
    with m.lock(m.STATE / 'run.lock'):
        with NATIVE_FROZEN_AGENT(998, m.Budget(), freeze_audit()):
            assert m.run() == 1
            audit = record()
            assert audit['freeze_gap']['status'] == 'outstanding'
            assert 'capacity' in audit and 'thaw' not in freezer.actions


def test_invalid_marker_report_still_produces_readonly_capacity(host):
    (m.STATE / 'freeze-owner.json').write_bytes(b'{broken')
    assert m.run() == 1
    audit = record()
    assert audit['status'] == 'complete' and 'capacity' in audit
    assert audit['freeze_gap']['status'] == 'invalid_marker'


def test_normal_release_cannot_clear_replaced_ownership(freezer):
    replacement = None
    with m.lock(m.STATE / 'run.lock'):
        with pytest.raises(RuntimeError):
            with NATIVE_FROZEN_AGENT(998, m.Budget(), freeze_audit()):
                replacement = m.read_freeze_owner()
                replacement['run_id'] = freeze_audit().record['run_id']
                (m.STATE / 'freeze-owner.json').write_text(json.dumps(replacement))
    assert 'thaw' not in freezer.actions and m.read_freeze_owner() == replacement


def test_confirmed_thaw_is_required_before_marker_clear(freezer, monkeypatch):
    owner = abandon_owned_freeze(freezer, 'b' * 32)
    monkeypatch.setenv('INVOCATION_ID', 'b' * 32)
    original = m.systemctl
    def command(*args):
        if args[0] == 'thaw':
            return ''  # A successful bus response alone is not a frozen-state proof.
        return original(*args)
    monkeypatch.setattr(m, 'systemctl', command)
    assert m.recover_freeze() == 1
    assert m.read_freeze_owner() == owner
    assert record()['error'] == 'owned_freeze_recovery_failed'


def test_only_invocation_id_is_read_from_environment(monkeypatch):
    values = Mock()
    values.get.return_value = 'b' * 32
    with monkeypatch.context() as change:
        change.setattr(m.os, 'environ', values)
        result = m.invocation_id()
    assert result == 'b' * 32
    values.get.assert_called_once_with('INVOCATION_ID')


def test_recover_apply_combination_rejected():
    with pytest.raises(SystemExit):
        m.main(['recover-freeze', '--apply'])


def test_unavailable_bus_cannot_prove_recovery_instance(freezer, monkeypatch):
    owner = abandon_owned_freeze(freezer, 'b' * 32)
    monkeypatch.setenv('INVOCATION_ID', 'b' * 32)
    monkeypatch.setattr(m, 'systemctl', Mock(side_effect=m.subprocess.TimeoutExpired('systemctl', 10)))
    assert m.recover_freeze() == 0
    assert m.read_freeze_owner() == owner and 'thaw' not in freezer.actions
    assert record()['events'][-1]['status'] == 'recovery_skipped_agent_instance'


def test_recovery_confirmation_must_be_durable_before_clear(freezer, monkeypatch):
    owner = abandon_owned_freeze(freezer, 'b' * 32)
    monkeypatch.setenv('INVOCATION_ID', 'b' * 32)
    original = m.Audit.event
    def event(audit, name, status):
        if status == 'owned_recovery_thawed':
            raise OSError('cannot persist confirmation')
        original(audit, name, status)
    monkeypatch.setattr(m.Audit, 'event', event)
    assert m.recover_freeze() == 1
    assert m.read_freeze_owner() == owner
    assert freezer.state['FreezerState'] == 'running'
    assert record()['error'] == 'owned_freeze_recovery_failed'


def test_missing_normal_owner_never_authorizes_thaw(freezer):
    with m.lock(m.STATE / 'run.lock'):
        with pytest.raises(RuntimeError):
            with NATIVE_FROZEN_AGENT(998, m.Budget(), freeze_audit()):
                (m.STATE / 'freeze-owner.json').unlink()
    assert 'thaw' not in freezer.actions


def test_marker_mode_remains_exact_under_restrictive_umask(freezer):
    with m.lock(m.STATE / 'run.lock'):
        previous = os.umask(0o777)
        try:
            with NATIVE_FROZEN_AGENT(998, m.Budget(), freeze_audit()):
                assert (m.STATE / 'freeze-owner.json').stat().st_mode & 0o777 == 0o600
        finally:
            os.umask(previous)
    assert m.read_freeze_owner() is None


def test_independent_read_cap_not_remaining_run_allowance(tmp_path, monkeypatch):
    path = tmp_path / 'metadata'
    path.write_bytes(b'x' * 1000)
    monkeypatch.setattr(m, 'MAX_READ_BYTES', 16)
    budget = m.Budget()
    with pytest.raises(m.BudgetExceeded):
        budget.read(path)
    assert budget.limit_hit == 'per_read_bytes'
    assert budget.read_bytes == budget.work_bytes == 17


def test_repeated_bounded_reads_can_exceed_former_64m_work_cap(tmp_path):
    path = tmp_path / 'metadata'
    chunk = 512 * 1024
    path.write_bytes(b'x' * chunk)
    budget = m.Budget()
    for _ in range(129):
        with budget.process_scan():
            assert len(budget.read(path)) == chunk
    assert budget.read_bytes == budget.work_bytes == 129 * chunk > 64 * 1024**2
    assert budget.peak_scan_work_bytes == chunk
    assert not budget.scan_bounds and budget.limit_hit is None


@pytest.mark.parametrize('limit', ['entries', 'work'])
def test_complete_process_scan_has_its_own_bound(proc_tree, monkeypatch, limit):
    monkeypatch.setattr(m, 'MAX_SCAN_ENTRIES' if limit == 'entries' else 'MAX_SCAN_WORK_BYTES',
                        3 if limit == 'entries' else 512)
    budget = m.Budget()
    with pytest.raises(m.BudgetExceeded):
        NATIVE_PROCESS_SCAN(budget=budget)
    assert budget.limit_hit == ('process_scan_entry_visits' if limit == 'entries'
                                else 'process_scan_metadata_work_bytes')
    assert not budget.scan_bounds
    assert budget.peak_scan_entries or budget.peak_scan_work_bytes


def test_snapshot_tree_cap_checked_before_collecting_large_directory(host, monkeypatch):
    path = candidate()
    for index in range(20):
        (path / ('entry-' + str(index))).touch()
    monkeypatch.setattr(m, 'MAX_TREE_ENTRIES', 5)
    budget = m.Budget()
    fd = os.open(path, m.DIRECTORY)
    try:
        with pytest.raises(m.BudgetExceeded):
            m.snapshot(fd, m.pwd.getpwnam('arckon').pw_uid, budget)
    finally:
        os.close(fd)
    assert budget.limit_hit == 'per_tree_entries' and budget.entries == 5
    assert len(list(path.iterdir())) == 21


def test_inventory_per_tree_cap_failure_is_audited(host, monkeypatch):
    path = nested_candidate()
    monkeypatch.setattr(m, 'MAX_TREE_ENTRIES', 5)
    assert m.run() == 1
    assert path.exists()
    audit = record()
    assert audit['error'] == 'traversal_budget_exhausted'
    assert audit['budget']['limit_hit'] == 'per_tree_entries'


def test_per_tree_count_resets_for_each_candidate_and_snapshot(host, monkeypatch):
    a = nested_candidate()
    b = nested_candidate('onefile_999998_123_test')
    monkeypatch.setattr(m, 'MAX_TREE_ENTRIES', 12)
    m.run()
    audit = record()
    assert a.exists() and b.exists() and audit['status'] == 'complete'
    assert len(audit['candidates']) == 2
    assert audit['budget']['peak_tree_entries'] == 12


def test_explicit_run_work_ceiling_still_fails_closed(host, monkeypatch):
    monkeypatch.setattr(m, 'MAX_WORK_BYTES', 100)
    assert m.run() == 1
    assert record()['budget']['limit_hit'] == 'run_metadata_work_bytes'


def test_work_allowance_models_60_candidates_without_reducing_proofs():
    # Accounting model, not a host benchmark: 121 complete proof passes, each
    # with 10k entry visits, 10 MiB reads, and 20k charged mapping rows.
    budget = m.Budget()
    for _ in range(1 + 2 * 60):
        with budget.process_scan():
            budget.entries += 10_000
            budget.check(amount=10_000 * 1024 + 10 * 1024**2 + 20_000 * 512)
    # Inventory + five double-enumerated snapshots + removal for 60 1k-entry trees.
    budget.entries += 60 * 1000 * 12
    budget.check(amount=60 * 1000 * 12 * 1024)
    assert budget.entries == 1_930_000 < m.MAX_ENTRIES
    assert budget.work_bytes < m.MAX_WORK_BYTES and budget.limit_hit is None


def make_sparse_backlog(recent=0):
    paths = []
    for index in range(64):
        path = nested_candidate('onefile_' + str(999800 + index) + '_123_batch')
        with (path / 'payload').open('r+b') as stream:
            stream.truncate(125 * 1024**2)
        age = 3600 if index >= 64 - recent else 90000
        os.utime(path, (m.time.time() - age,) * 2)
        paths.append(path)
    return paths


def test_report_previews_all_64_nested_sparse_trees(host):
    paths = make_sparse_backlog()
    m.run()
    audit = record()
    assert audit['status'] == 'complete' and len(audit['candidates']) == 64
    assert audit['scratch']['entries'] == 64
    assert audit['scratch']['current_bytes'] > 7 * 1024**3
    assert audit['scratch']['eligible_bytes'] == audit['scratch']['current_bytes']
    assert all(path.exists() for path in paths)
    assert audit['budget']['limit_hit'] is None


def test_apply_60_old_nested_trees_keeps_recent_and_both_proof_scans(host, monkeypatch):
    paths = make_sparse_backlog(recent=4)
    scans = []
    original = m.process_scan
    def scan(**kwargs):
        assert kwargs['frozen'] is not None
        scans.append(kwargs.get('ignored_fds', set()))
        return original(**kwargs)
    monkeypatch.setattr(m, 'process_scan', scan)
    m.run(True)
    audit = record()
    assert audit['status'] == 'complete' and len(audit['candidates']) == 60
    assert all(not path.exists() for path in paths[:60])
    assert all(path.exists() for path in paths[60:])
    assert len(scans) == 1 + 2 * 60 and scans[0] == set()
    assert all(len(ignored) == 1 for ignored in scans[1:])
    assert len([e for e in audit['events'] if e['status'] == 'deleted']) == 60


@pytest.mark.parametrize('platform,multiplier', [('linux', 1024), ('darwin', 1)])
def test_rss_telemetry_normalized_without_claiming_cgroup_peak(host, monkeypatch, platform, multiplier):
    with monkeypatch.context() as change:
        change.setattr(m.sys, 'platform', platform)
        change.setattr(m.resource, 'getrusage', lambda who: types.SimpleNamespace(ru_maxrss=512))
        m.run()
    assert record()['peak_rss_bytes'] == 512 * multiplier


def test_scratch_root_name_collection_is_bounded_separately(host, monkeypatch):
    for index in range(6):
        (m.SCRATCH / ('unknown-' + str(index))).touch()
    monkeypatch.setattr(m, 'MAX_TREE_ENTRIES', 5)
    assert m.run() == 1
    assert record()['budget']['limit_hit'] == 'per_tree_entries'
    assert len(list(m.SCRATCH.iterdir())) == 6


@pytest.mark.parametrize('depth,complete', [(2, False), (3, True)])
def test_inventory_depth_is_relative_to_candidate_root(host, monkeypatch, depth, complete):
    path = nested_candidate()
    monkeypatch.setattr(m, 'MAX_DEPTH', depth)
    m.run()
    audit = record()
    assert (audit['status'] == 'complete') is complete
    if not complete:
        assert audit['budget']['limit_hit'] == 'tree_depth'
    assert path.exists()


@pytest.mark.parametrize('size,allowed', [(16, True), (17, False)])
def test_metadata_read_boundary_is_independent_of_total_work(tmp_path, monkeypatch, size, allowed):
    path = tmp_path / 'metadata'
    path.write_bytes(b'x' * size)
    monkeypatch.setattr(m, 'MAX_READ_BYTES', 16)
    budget = m.Budget()
    if allowed:
        assert len(budget.read(path)) == size
    else:
        with pytest.raises(m.BudgetExceeded):
            budget.read(path)
        assert budget.limit_hit == 'per_read_bytes'


def add_unrelated_proc_task(template, pid):
    task = m.PROC / str(pid) / 'task' / str(pid)
    m.shutil.copytree(template, task, symlinks=True)
    (task / 'stat').write_text(str(pid) + ' (other) ' + ' '.join(['S'] + ['0'] * 19))
    (task / 'status').write_text('Name:\tother\nUid:\t0\t0\t0\t0\n')
    (task / 'cgroup').write_text('0::/system.slice/other.service\n')
    return task


def test_census_change_retries_entire_proof_with_fresh_task_data(freezer, monkeypatch):
    original_names, original_scan = m.Budget.names, m._process_scan
    censuses = 0
    attempts = []
    failed_cost = []
    budget = m.Budget()
    deadline = budget.end
    def names(work, directory, depth=0, entry_limit=None):
        nonlocal censuses
        if directory == m.PROC:
            censuses += 1
            if censuses == 2:
                add_unrelated_proc_task(freezer.task, 2)
        yield from original_names(work, directory, depth, entry_limit)
    def scan(ignored, work, frozen):
        attempts.append((work, work.entries, work.read_bytes, work.scan_bounds[-1]))
        try:
            return original_scan(ignored, work, frozen)
        except m.TaskCensusChanged:
            failed_cost.append((work.entries, work.read_bytes, work.work_bytes))
            raise
    monkeypatch.setattr(m.Budget, 'names', names)
    monkeypatch.setattr(m, '_process_scan', scan)
    with m.lock(m.STATE / 'run.lock'):
        with NATIVE_FROZEN_AGENT(998, budget, freeze_audit()) as guard:
            verify = Mock(wraps=guard.verify)
            monkeypatch.setattr(guard, 'verify', verify)
            result = NATIVE_PROCESS_SCAN(budget=budget, frozen=guard)
            assert result[0] == {1, 2}  # Not the stale first attempt's {1}.
            assert verify.call_count == 4  # Before and after both attempts.
    assert censuses == 4 and len(attempts) == 2 and len(failed_cost) == 1
    assert attempts[0][0] is attempts[1][0] is budget
    assert attempts[1][1] == failed_cost[0][0]
    assert attempts[1][2] > failed_cost[0][1]  # Boundary freeze verification also charges reads.
    assert attempts[1][3][0] > attempts[0][3][0]  # Fresh per-attempt scope, not a fresh run.
    assert budget.end == deadline and not budget.scan_bounds
    assert budget.entries > failed_cost[0][0] and budget.work_bytes > failed_cost[0][2]


def test_persistent_census_churn_exhausts_three_proofs_and_thaws(freezer, monkeypatch):
    original = m.Budget.names
    censuses = 0
    budget = m.Budget()
    def names(work, directory, depth=0, entry_limit=None):
        nonlocal censuses
        if directory == m.PROC:
            censuses += 1
            if censuses % 2 == 0:
                add_unrelated_proc_task(freezer.task, 1 + censuses // 2)
        yield from original(work, directory, depth, entry_limit)
    monkeypatch.setattr(m.Budget, 'names', names)
    with m.lock(m.STATE / 'run.lock'):
        with pytest.raises(m.TaskCensusChanged):
            with NATIVE_FROZEN_AGENT(998, budget, freeze_audit()) as guard:
                NATIVE_PROCESS_SCAN(budget=budget, frozen=guard)
    assert censuses == 2 * m.MAX_SCAN_ATTEMPTS == 6
    assert freezer.actions.count('thaw') == 1 and freezer.state['FreezerState'] == 'running'
    assert m.read_freeze_owner() is None and not budget.scan_bounds


@pytest.mark.parametrize('error', [m.BudgetExceeded, m.QuiescenceError, PermissionError,
                                  RuntimeError, FileNotFoundError, ValueError])
def test_only_typed_census_difference_is_retried(monkeypatch, error):
    scan = Mock(side_effect=error('not a census difference'))
    guard = types.SimpleNamespace(verify=Mock())
    budget = m.Budget()
    monkeypatch.setattr(m, '_process_scan', scan)
    with pytest.raises(error):
        NATIVE_PROCESS_SCAN(budget=budget, frozen=guard)
    assert scan.call_count == guard.verify.call_count == 1
    assert not budget.scan_bounds


@pytest.mark.parametrize('boundary', ['before', 'after_changed', 'after_success'])
def test_freeze_validation_failure_never_retries(monkeypatch, boundary):
    result = (set(), set(), set())
    scan = Mock(side_effect=m.TaskCensusChanged() if boundary == 'after_changed' else None,
                return_value=result)
    verify = Mock(side_effect=[m.QuiescenceError()] if boundary == 'before'
                  else [None, m.QuiescenceError()])
    monkeypatch.setattr(m, '_process_scan', scan)
    with pytest.raises(m.QuiescenceError):
        NATIVE_PROCESS_SCAN(frozen=types.SimpleNamespace(verify=verify))
    assert scan.call_count == (0 if boundary == 'before' else 1)


@pytest.mark.parametrize('limit', ['entries', 'work', 'deadline', 'read'])
def test_census_retry_keeps_shared_run_and_read_limits(tmp_path, monkeypatch, limit):
    path = tmp_path / 'metadata'
    path.write_bytes(b'abcd')
    clock = [100.0]
    monkeypatch.setattr(m.time, 'monotonic', lambda: clock[0])
    monkeypatch.setattr(m, 'MAX_ENTRIES', 1 if limit == 'entries' else 100)
    monkeypatch.setattr(m, 'MAX_WORK_BYTES', 6 if limit == 'work' else 100)
    monkeypatch.setattr(m, 'MAX_READ_BYTES', 3 if limit == 'read' else 16)
    budget = m.Budget()
    original_deadline = budget.end
    calls = []
    def scan(ignored, work, frozen):
        assert work is budget and work.end == original_deadline
        calls.append((work.entries, work.read_bytes, work.work_bytes))
        work.entries += 1
        work.check()
        work.read(path)
        if limit == 'deadline':
            clock[0] = original_deadline
        raise m.TaskCensusChanged()
    monkeypatch.setattr(m, '_process_scan', scan)
    with pytest.raises(m.BudgetExceeded):
        NATIVE_PROCESS_SCAN(budget=budget)
    assert budget.end == original_deadline and not budget.scan_bounds
    assert len(calls) == (2 if limit in ('entries', 'work') else 1)
    if limit in ('entries', 'work'):
        assert calls[1] == (1, 4, 4)
    expected = {'entries': 'run_entry_visits', 'work': 'run_metadata_work_bytes',
                'deadline': 'work_deadline', 'read': 'per_read_bytes'}
    assert budget.limit_hit == expected[limit]


def test_census_retry_exhaustion_run_retains_parent_failure_locations(host, monkeypatch):
    path = candidate()
    lifetime = []
    @contextlib.contextmanager
    def frozen(*args):
        lifetime.append('freeze')
        try:
            yield types.SimpleNamespace(verify=lambda: None)
        finally:
            lifetime.append('thaw')
    scan = Mock(side_effect=m.TaskCensusChanged('fixed census failure'))
    monkeypatch.setattr(m, 'frozen_agent', frozen)
    monkeypatch.setattr(m, 'process_scan', NATIVE_PROCESS_SCAN)
    monkeypatch.setattr(m, '_process_scan', scan)
    assert m.run(True) == 1
    audit = record()
    assert scan.call_count == 3 and lifetime == ['freeze', 'thaw'] and path.exists()
    assert audit['status'] == 'failed_closed'
    assert audit['failure_locations']
    assert all(set(location) == {'function', 'line'} for location in audit['failure_locations'])
    assert 'fixed census failure' not in json.dumps(audit)


@pytest.mark.parametrize('outcome', ['exhausted', 'new_reference'])
def test_post_quarantine_retry_never_deletes_without_fresh_proof(host, monkeypatch, outcome):
    path = candidate()
    original_inode = (path / 'payload').stat().st_ino
    calls = 0
    def scan(ignored, budget, frozen):
        nonlocal calls
        calls += 1
        if calls <= 2:
            return set(), set(), set()
        if outcome == 'exhausted' or calls == 3:
            raise m.TaskCensusChanged()
        quarantined = next((m.STATE / 'quarantine').iterdir())
        info = (quarantined / 'payload').stat()
        return set(), set(), {(info.st_dev, info.st_ino)}
    monkeypatch.setattr(m, 'process_scan', NATIVE_PROCESS_SCAN)
    monkeypatch.setattr(m, '_process_scan', scan)
    assert m.run(True) == 1
    assert calls == (5 if outcome == 'exhausted' else 4)
    assert (path / 'payload').read_bytes() == b'payload'
    assert (path / 'payload').stat().st_ino == original_inode
    assert record()['events'][-1]['status'] == 'restored'
    assert not any(event['status'] == 'delete_intent' for event in record()['events'])


@pytest.mark.parametrize('failure', ['uid_group', 'namespace', 'permission'])
def test_real_proof_failures_other_than_census_are_not_retried(freezer, monkeypatch, failure):
    if failure == 'uid_group':
        (freezer.task / 'cgroup').write_text('0::/outside\n')
    elif failure == 'namespace':
        (freezer.task / 'ns/user').unlink()
        (freezer.task / 'ns/user').symlink_to('user:[different]')
    else:
        original = Path.open
        def opened(path, *args, **kwargs):
            if path == freezer.task / 'maps':
                raise PermissionError('unreadable live metadata')
            return original(path, *args, **kwargs)
        monkeypatch.setattr(Path, 'open', opened)
    scan = Mock(wraps=m._process_scan)
    monkeypatch.setattr(m, '_process_scan', scan)
    with m.lock(m.STATE / 'run.lock'):
        with pytest.raises(RuntimeError):
            with NATIVE_FROZEN_AGENT(998, m.Budget(), freeze_audit()) as guard:
                NATIVE_PROCESS_SCAN(frozen=guard)
    assert scan.call_count == 1
    assert freezer.actions.count('thaw') == 1
