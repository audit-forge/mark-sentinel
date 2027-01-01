#!/usr/bin/env python3
"""Fixed-host capacity inventory and conservative orphan scratch cleanup."""

import argparse
import contextlib
import ctypes
import datetime
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import time
import uuid

SCRATCH = Path('/opt/arckon/tmp')
STATE = Path('/opt/arckon-maintenance')
DEPLOY = Path('/opt/arckon-deploy')
SECRETS = Path('/opt/sentinel-data/.field-secrets')
PROC = Path('/proc')
CGROUP = Path('/sys/fs/cgroup')
AGENT = 'arckon-agent.service'
AGE = 24 * 3600
MAX_BYTES = 8 * 1024**3
MAX_OBJECTS = 100
NAME = re.compile(r'onefile_([1-9][0-9]*)_([0-9]+)_([A-Za-z0-9_-]+)\Z')
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
ROOT_UID = 0
MAX_DEPTH = 32
MAX_ENTRIES = 2_000_000
MAX_WORK_BYTES = 8 * 1024**3
MAX_READ_BYTES = 16 * 1024**2
MAX_TREE_ENTRIES = 10_000
MAX_SCAN_ENTRIES = 100_000
MAX_SCAN_WORK_BYTES = 128 * 1024**2
MAX_SCAN_ATTEMPTS = 3
DEADLINE = 180


class BudgetExceeded(RuntimeError):
    pass


class QuiescenceError(RuntimeError):
    pass


class TaskCensusChanged(RuntimeError):
    pass


class Budget:
    """Cumulative work accounting, independent of structural and per-read bounds."""

    def __init__(self):
        self.end = time.monotonic() + DEADLINE
        self.entries = self.work_bytes = self.read_bytes = self.peak_tree_entries = 0
        self.peak_scan_entries = self.peak_scan_work_bytes = 0
        self.limit_hit = None
        self.scan_bounds = []

    def fail(self, reason):
        self.limit_hit = reason
        raise BudgetExceeded(reason)

    def check(self, depth=0, amount=0):
        self.work_bytes += amount
        if depth > MAX_DEPTH:
            self.fail('tree_depth')
        if self.entries > MAX_ENTRIES:
            self.fail('run_entry_visits')
        if self.work_bytes > MAX_WORK_BYTES:
            self.fail('run_metadata_work_bytes')
        if time.monotonic() >= self.end:
            self.fail('work_deadline')
        for entries, work in self.scan_bounds:
            if self.entries > entries:
                self.fail('process_scan_entry_visits')
            if self.work_bytes > work:
                self.fail('process_scan_metadata_work_bytes')

    def tree_entries(self, count):
        self.check()
        self.peak_tree_entries = max(self.peak_tree_entries, count)
        if count > MAX_TREE_ENTRIES:
            self.fail('per_tree_entries')

    @contextlib.contextmanager
    def process_scan(self):
        start_entries, start_work = self.entries, self.work_bytes
        self.scan_bounds.append((self.entries + MAX_SCAN_ENTRIES,
                                 self.work_bytes + MAX_SCAN_WORK_BYTES))
        try:
            yield
        finally:
            self.scan_bounds.pop()
            self.peak_scan_entries = max(self.peak_scan_entries, self.entries - start_entries)
            self.peak_scan_work_bytes = max(self.peak_scan_work_bytes, self.work_bytes - start_work)

    def names(self, directory, depth=0, entry_limit=None):
        self.check(depth)
        # scandir is incremental; listdir would allocate before enforcing the cap.
        with os.scandir(directory) as entries:
            seen = 0
            for entry in entries:
                self.entries += 1
                seen += 1
                self.check(depth, 1024 + 4 * len(os.fsencode(entry.name)))
                if entry_limit is not None and seen > entry_limit:
                    self.fail('per_tree_entries')
                yield entry.name

    def read(self, path):
        self.check()
        limit = min(MAX_READ_BYTES, max(0, MAX_WORK_BYTES - self.work_bytes))
        with path.open('rb') as stream:
            raw = stream.read(limit + 1)
        self.read_bytes += len(raw)
        self.check(amount=len(raw))
        if len(raw) > MAX_READ_BYTES:
            self.fail('per_read_bytes')
        return raw.decode('utf-8')


def systemctl(*arguments):
    result = subprocess.run(['/usr/bin/systemctl', *arguments, AGENT], check=True,
                            capture_output=True, text=True, timeout=10,
                            env={'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C'})
    require(len(result.stdout) < 16384)
    return result.stdout


class FrozenAgent:
    def __init__(self, uid, budget):
        self.uid, self.budget = uid, budget
        self.original = self.unit()
        require(self.original['FreezerState'] == 'running')
        self.path = self.original['ControlGroup']
        require(bool(re.fullmatch(r'/[A-Za-z0-9_.@:/-]+', self.path)))
        require(all(part not in ('.', '..') for part in self.path.split('/')[1:]))
        require(self.path != '/')
        require((CGROUP / 'cgroup.controllers').is_file())
        self.directory = CGROUP / self.path.lstrip('/')
        ancestors(self.directory)
        info = trusted(self.directory)
        self.cgroup_identity = [info.st_dev, info.st_ino]
        require(self.budget.read(self.directory / 'cgroup.freeze').strip() == '0')
        require(dict(line.split() for line in self.budget.read(self.directory / 'cgroup.events').splitlines())['frozen'] == '0')
        self.start = self.budget.read(PROC / self.original['MainPID'] / 'stat').rsplit(')', 1)[1].split()[19]

    def unit(self):
        self.budget.check()
        values = dict(line.split('=', 1) for line in systemctl(
            'show', '--property=ActiveState,ControlGroup,FreezerState,InvocationID,MainPID').splitlines())
        require(values['ActiveState'] == 'active' and int(values['MainPID']) > 0)
        require(bool(re.fullmatch(r'[0-9a-f]{32}', values['InvocationID'])))
        return values

    def verify(self):
        info = trusted(self.directory)
        require([info.st_dev, info.st_ino] == self.cgroup_identity)
        current = self.unit()
        require(current == {**self.original, 'FreezerState': 'frozen'})
        require(self.budget.read(PROC / current['MainPID'] / 'stat').rsplit(')', 1)[1].split()[19] == self.start)
        require(self.budget.read(self.directory / 'cgroup.freeze').strip() == '1')
        for name in ('cgroup.freeze', 'cgroup.events'):
            info = (self.directory / name).lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == ROOT_UID and not info.st_mode & 0o022)
        require(dict(line.split() for line in self.budget.read(self.directory / 'cgroup.events').splitlines())['frozen'] == '1')

    def task(self, entry, uids):
        path = self.budget.read(entry / 'cgroup').strip()
        require(path.startswith('0::/') and '\n' not in path)
        group = path[3:]
        is_main = entry.name == self.original['MainPID']
        if self.uid in uids or is_main:
            try:
                require(group == self.path or group.startswith(self.path + '/'))
                require(self.uid in uids)
                require(os.readlink(entry / 'ns/user') == os.readlink(PROC / '1/ns/user'))
                directory = CGROUP / group.lstrip('/')
                require(all(part not in ('.', '..') for part in group.split('/')[1:]))
                ancestors(directory)
                trusted(directory)
                require(dict(line.split() for line in self.budget.read(directory / 'cgroup.events').splitlines())['frozen'] == '1')
            except BudgetExceeded:
                raise
            except (OSError, ValueError, KeyError, RuntimeError):
                # An observed UID escape is not excused by a subsequent exit.
                raise QuiescenceError('service task not provably frozen') from None
        return is_main


@contextlib.contextmanager
def frozen_agent(uid, budget, audit):
    # The caller holds run.lock through marker creation, freeze, and release.
    guard = FrozenAgent(uid, budget)
    owner = {'version': 1, 'run_id': audit.record['run_id'],
             'invocation_id': invocation_id(), 'agent': guard.original,
             'main_start': guard.start, 'cgroup_identity': guard.cgroup_identity}
    create_freeze_owner(owner)
    try:
        audit.event('agent', 'freeze_intent')
        systemctl('freeze')
        guard.verify()
        audit.event('agent', 'frozen')
        yield guard
    finally:
        try:
            thaw_owned_freeze(owner, audit, 'thawed')
        except BaseException:
            audit.event('agent', 'thaw_failed_manual_intervention')
            raise


def invocation_id():
    # This is the only inherited environment value inspected by the helper.
    value = os.environ.get('INVOCATION_ID')
    require(value is None or bool(re.fullmatch(r'[0-9a-f]{32}', value)))
    return value


def validate_freeze_owner(owner):
    require(isinstance(owner, dict) and set(owner) == {
        'version', 'run_id', 'invocation_id', 'agent', 'main_start', 'cgroup_identity'})
    require(type(owner['version']) is int and owner['version'] == 1)
    require(isinstance(owner['run_id'], str) and bool(re.fullmatch(
        r'[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}', owner['run_id'])))
    value = owner['invocation_id']
    require(value is None or isinstance(value, str) and bool(re.fullmatch(r'[0-9a-f]{32}', value)))
    agent = owner['agent']
    require(isinstance(agent, dict) and set(agent) == {
        'ActiveState', 'ControlGroup', 'FreezerState', 'InvocationID', 'MainPID'})
    require(all(isinstance(value, str) for value in agent.values()))
    require(agent['ActiveState'] == 'active' and agent['FreezerState'] == 'running')
    require(bool(re.fullmatch(r'[0-9a-f]{32}', agent['InvocationID'])))
    require(bool(re.fullmatch(r'[1-9][0-9]*', agent['MainPID'])))
    path = agent['ControlGroup']
    require(bool(re.fullmatch(r'/[A-Za-z0-9_.@:/-]+', path)) and path != '/')
    require(all(part not in ('', '.', '..') for part in path.split('/')[1:]))
    require(isinstance(owner['main_start'], str) and owner['main_start'].isdecimal())
    values = owner['cgroup_identity']
    require(isinstance(values, list) and len(values) == 2 and
            all(type(value) is int and value >= 0 for value in values) and values[1] > 0)


def sync_state():
    fd = os.open(STATE, DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def create_freeze_owner(owner):
    validate_freeze_owner(owner)
    trusted(STATE, private=True)
    fd = os.open(STATE / 'freeze-owner.json',
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write((json.dumps(owner, sort_keys=True) + '\n').encode())
        stream.flush()
        os.fsync(stream.fileno())
    sync_state()  # A partial/failed creation remains an outstanding blocker.


def read_freeze_owner():
    trusted(STATE, private=True)
    try:
        fd = os.open(STATE / 'freeze-owner.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == ROOT_UID and
                stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1 and info.st_size <= 16384)
        raw = stream.read(16385)
        require(len(raw) <= 16384)
        require(identity(info) == identity(os.fstat(stream.fileno())) ==
                identity((STATE / 'freeze-owner.json').lstat()))
    owner = json.loads(raw)
    validate_freeze_owner(owner)
    return owner


def freeze_gap():
    try:
        owner = read_freeze_owner()
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        return {'status': 'invalid_marker'}
    if owner is None:
        return {'status': 'none'}
    return {'status': 'outstanding', 'run_id': owner['run_id'],
            'recovery': 'unit-bound' if owner['invocation_id'] else 'manual-review'}


def matching_agent(owner, thawed=False):
    # A fresh budget makes finally/recovery independent of expired inventory work.
    guard = FrozenAgent.__new__(FrozenAgent)
    guard.budget = Budget()
    current = guard.unit()
    require(current['FreezerState'] in ('running', 'freezing', 'frozen', 'thawing'))
    if thawed:
        require(current['FreezerState'] == 'running')
    require({**current, 'FreezerState': 'running'} == owner['agent'])
    directory = CGROUP / owner['agent']['ControlGroup'].lstrip('/')
    ancestors(directory)
    info = trusted(directory)
    require([info.st_dev, info.st_ino] == owner['cgroup_identity'])
    start = guard.budget.read(PROC / current['MainPID'] / 'stat').rsplit(')', 1)[1].split()[19]
    require(start == owner['main_start'])
    return directory


def thaw_owned_freeze(owner, audit, outcome):
    require(owner['invocation_id'] == invocation_id())
    require(read_freeze_owner() == owner)
    directory = matching_agent(owner)
    systemctl('thaw')
    require(matching_agent(owner, thawed=True) == directory)
    require(Budget().read(directory / 'cgroup.freeze').strip() == '0')
    require(dict(line.split() for line in Budget().read(directory / 'cgroup.events').splitlines())['frozen'] == '0')
    audit.event('agent', outcome)  # Persist confirmation before clearing ownership.
    require(read_freeze_owner() == owner)
    os.unlink(STATE / 'freeze-owner.json')
    sync_state()


def require(condition):
    if not condition:
        raise RuntimeError('safety check failed')


def trusted(path, uid=None, private=False):
    uid = ROOT_UID if uid is None else uid
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid)
    require(stat.S_IMODE(info.st_mode) == 0o700 if private else not info.st_mode & 0o022)
    return info


def ancestors(path, scratch_uid=None):
    for parent in reversed(path.parents):
        if path == SCRATCH and parent == Path('/opt/arckon') and scratch_uid is not None:
            owner = parent.lstat().st_uid
            require(owner in (ROOT_UID, scratch_uid))
            trusted(parent, owner)
        elif path == SECRETS and parent == Path('/opt/sentinel-data'):
            owner = parent.lstat().st_uid
            require(owner in (ROOT_UID, 1000))
            trusted(parent, owner)
        else:
            trusted(parent)


def identity(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_mode,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def snapshot(fd, uid, budget=None):
    """Snapshot every inode using single-component nofollow descriptor lookups."""
    device = os.fstat(fd).st_dev
    budget = budget or Budget()
    tree_entries = 1
    budget.tree_entries(tree_entries)

    def visit(directory, depth=0):
        nonlocal tree_entries
        budget.check(depth)
        root = os.fstat(directory)
        require(stat.S_ISDIR(root.st_mode) and root.st_uid == uid and root.st_dev == device)
        require(stat.S_IMODE(root.st_mode) in (0o700, 0o755))
        files, dirs, entries = {}, {}, {}
        size = allocated = 0
        names = sorted(budget.names(directory, depth, MAX_TREE_ENTRIES - tree_entries))
        tree_entries += len(names)
        budget.tree_entries(tree_entries)
        for name in names:
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            require(info.st_uid == uid and info.st_dev == device)
            entries[name] = identity(info)
            if stat.S_ISDIR(info.st_mode):
                child = os.open(name, DIRECTORY, dir_fd=directory)
                try:
                    require(identity(os.fstat(child)) == identity(info))
                    nested = visit(child, depth + 1)
                    require(identity(os.stat(name, dir_fd=directory, follow_symlinks=False))
                            == identity(os.fstat(child)) == identity(info))
                finally:
                    os.close(child)
                dirs[name] = nested
                size += nested['bytes']
                allocated += nested['allocated_bytes']
            else:
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
                files[name] = identity(info)
                size += info.st_size
                allocated += info.st_blocks * 512
        require(set(budget.names(directory, depth, MAX_TREE_ENTRIES)) == set(entries))
        for name, expected in entries.items():
            require(identity(os.stat(name, dir_fd=directory, follow_symlinks=False)) == expected)
        require(identity(root) == identity(os.fstat(directory)))
        return {'root': identity(root), 'files': files, 'dirs': dirs,
                'bytes': size, 'allocated_bytes': allocated}

    return visit(fd)


def tree_identities(tree):
    yield tree['root']
    yield from tree['files'].values()
    for nested in tree['dirs'].values():
        yield from tree_identities(nested)


def remove_tree(fd, tree, budget=None):
    """Only used inside trusted root-private quarantine, after a full rescan."""
    budget = budget or Budget()
    budget.check()
    require(identity(os.fstat(fd)) == tree['root'])
    require(set(budget.names(fd, entry_limit=MAX_TREE_ENTRIES)) == set(tree['files']) | set(tree['dirs']))
    for name, expected in tree['files'].items():
        budget.check()
        require(identity(os.stat(name, dir_fd=fd, follow_symlinks=False)) == expected)
        os.unlink(name, dir_fd=fd)
    for name, nested in tree['dirs'].items():
        require(identity(os.stat(name, dir_fd=fd, follow_symlinks=False)) == nested['root'])
        child = os.open(name, DIRECTORY, dir_fd=fd)
        try:
            require(identity(os.fstat(child)) == nested['root'])
            remove_tree(child, nested, budget)
            # Our deletes change timestamps/link counts; the name must still
            # identify the held directory, with its original owner/type/mode.
            current = identity(os.fstat(child))
            require(current[:4] == nested['root'][:4])
            require(identity(os.stat(name, dir_fd=fd, follow_symlinks=False)) == current)
            os.rmdir(name, dir_fd=fd)
        finally:
            os.close(child)
    require(not list(budget.names(fd, entry_limit=MAX_TREE_ENTRIES)))
    require(identity(os.fstat(fd))[:4] == tree['root'][:4])
    os.fsync(fd)


def scratch_anchor(fd, uid):
    ancestors(SCRATCH, scratch_uid=uid)
    info = trusted(SCRATCH, uid, private=True)
    require(identity(info)[:4] == identity(os.fstat(fd))[:4])


def inventory(fd, device, budget=None, depth=0, tree_entries=None):
    """Read-only aggregate inventory; never follow links or cross filesystems."""
    budget = budget or Budget()
    budget.check(depth)
    if tree_entries is not None:
        budget.tree_entries(tree_entries[0])
    result = {'current_bytes': 0, 'current_allocated_bytes': 0,
              'regular_files': 0, 'unmeasured_entries': 0}
    for name in budget.names(fd, depth):
        if tree_entries is not None:
            tree_entries[0] += 1
            budget.tree_entries(tree_entries[0])
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if info.st_dev != device:
            result['unmeasured_entries'] += 1
        elif stat.S_ISREG(info.st_mode):
            result['current_bytes'] += info.st_size
            result['current_allocated_bytes'] += info.st_blocks * 512
            result['regular_files'] += 1
        elif stat.S_ISDIR(info.st_mode):
            child = os.open(name, DIRECTORY, dir_fd=fd)
            try:
                require(identity(os.fstat(child)) == identity(info))
                nested = inventory(child, device, budget,
                                   depth + 1 if tree_entries is not None else 0,
                                   tree_entries if tree_entries is not None else [1])
                for key in result:
                    result[key] += nested[key]
            finally:
                os.close(child)
        else:
            result['unmeasured_entries'] += 1
    return result


def process_scan(ignored_fds=(), budget=None, frozen=None):
    budget = budget or Budget()
    for attempt in range(MAX_SCAN_ATTEMPTS):
        with budget.process_scan():
            budget.check()
            if frozen:
                frozen.verify()
            try:
                result = _process_scan(ignored_fds, budget, frozen)
            except TaskCensusChanged:
                if frozen:
                    frozen.verify()
                if attempt == MAX_SCAN_ATTEMPTS - 1:
                    raise
            else:
                if frozen:
                    frozen.verify()
                return result


def _process_scan(ignored_fds, budget, frozen):
    """Do not expose process paths, maps or command lines in audit records."""
    require(budget.read(PROC / '1/comm').strip() in ('systemd', 'init'))
    for namespace in ('pid', 'user', 'cgroup'):
        require(os.readlink(PROC / '1/ns' / namespace) == os.readlink(PROC / 'self/ns' / namespace))
    mounts = budget.read(PROC / 'mounts').splitlines()
    require(any(len(m.split()) >= 4 and m.split()[1:3] == ['/proc', 'proc']
                and not any(x.startswith(('hidepid=', 'subset=')) and x not in ('hidepid=0',)
                            for x in m.split()[3].split(',')) for m in mounts))
    pids, paths, inodes = set(), set(), set()
    found_main = False
    def task_entries():
        result = []
        for name in budget.names(PROC):
            process = PROC / name
            if name.isdecimal():
                try:
                    tids = list(budget.names(process / 'task'))
                    require(tids or not process.exists())
                    result.extend(process / 'task' / tid for tid in tids)
                except FileNotFoundError:
                    if process.exists():
                        raise RuntimeError('incomplete task enumeration') from None
        return result

    tasks = task_entries()
    for entry in tasks:
        try:
            budget.check()
            before = budget.read(entry / 'stat').rsplit(')', 1)[1].split()
            start = before[19]
            kernel = bool(int(before[6]) & 0x00200000)  # PF_KTHREAD, not an inferred missing exe.
            dead = before[0] in ('Z', 'X')
            status = budget.read(entry / 'status')
            uid_lines = [line.split()[1:] for line in status.splitlines() if line.startswith('Uid:')]
            require(len(uid_lines) == 1 and len(uid_lines[0]) == 4)
            uids = tuple(int(value) for value in uid_lines[0])
            if frozen:
                try:
                    found_main = frozen.task(entry, uids) or found_main
                except BudgetExceeded:
                    raise
                except (OSError, ValueError, KeyError, RuntimeError):
                    raise QuiescenceError('task cgroup not verified') from None
            namespaces = {}
            for name in budget.names(entry / 'ns'):
                try:
                    namespaces[name] = os.readlink(entry / 'ns' / name)
                except FileNotFoundError:
                    require(kernel or dead)
            require(kernel or dead or {'pid', 'user', 'mnt'} <= namespaces.keys())
            pids.add(int(entry.name))
            maps = budget.read(entry / 'maps')
            missing = False
            for name in ('exe', 'cwd', 'root'):
                try:
                    reference = os.readlink(entry / name).removesuffix(' (deleted)')
                    budget.check(amount=1024 + 4 * len(os.fsencode(reference)))
                    paths.add(reference)
                    info = (entry / name).stat()
                    inodes.add((info.st_dev, info.st_ino))
                except FileNotFoundError:
                    missing = True
            descriptors = [entry / 'fd' / name for name in budget.names(entry / 'fd')]
            for descriptor in descriptors:
                if entry.name == str(os.getpid()) and int(descriptor.name) in ignored_fds:
                    continue  # Only our explicitly held candidate descriptor is exempt.
                try:
                    reference = os.readlink(descriptor).removesuffix(' (deleted)')
                    budget.check(amount=1024 + 4 * len(os.fsencode(reference)))
                    paths.add(reference)
                    info = descriptor.stat()
                    inodes.add((info.st_dev, info.st_ino))
                except FileNotFoundError:
                    pass  # A descriptor closed during enumeration.
            for line in maps.splitlines():
                budget.check(amount=512)
                fields = line.split(None, 5)
                require(len(fields) >= 5)
                major, minor = (int(x, 16) for x in fields[3].split(':'))
                inodes.add((os.makedev(major, minor), int(fields[4])))
                if len(fields) == 6:
                    paths.add(fields[5].removesuffix(' (deleted)'))
            if missing:
                require((kernel or dead) and not maps.strip() and not descriptors)
            require(namespaces == {name: os.readlink(entry / 'ns' / name) for name in namespaces})
            after_status = budget.read(entry / 'status')
            require([line.split()[1:] for line in after_status.splitlines() if line.startswith('Uid:')] == uid_lines)
            if frozen:
                frozen.task(entry, uids)
            after = budget.read(entry / 'stat').rsplit(')', 1)[1].split()
            require(start == after[19])
        except (BudgetExceeded, QuiescenceError):
            raise
        except (OSError, ValueError, IndexError, RuntimeError):
            # Only an exited process may excuse inaccessible metadata.
            if entry.exists():
                raise RuntimeError('incomplete host process scan') from None
    require(1 in pids)
    if frozen:
        require(found_main)
        if set(tasks) != set(task_entries()):
            raise TaskCensusChanged('host task census changed')
    return pids, paths, inodes


def unreferenced(scan, pid, paths, tree):
    pids, references, inodes = scan
    require(pid not in pids)  # A reused parent PID is deliberately not distinguished.
    for reference in references:
        require(not any(reference == str(p) or reference.startswith(str(p) + '/') for p in paths))
    require(not any((value[0], value[1]) in inodes for value in tree_identities(tree)))


def rename_exclusive(source_fd, source, destination_fd, destination):
    # Linux renameat2 is mandatory: check-then-rename could overwrite a new path.
    function = ctypes.CDLL(None, use_errno=True).renameat2
    function.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    function.restype = ctypes.c_int
    if function(source_fd, os.fsencode(source), destination_fd, os.fsencode(destination), 1):
        raise OSError(ctypes.get_errno(), 'exclusive rename failed')


def deployment_idle(budget=None):
    budget = budget or Budget()
    names = list(budget.names(DEPLOY))
    require(not any('migration' in n or n == 'catalog-transaction.json' for n in names))
    def load(name):
        path = DEPLOY / name
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == ROOT_UID and
                info.st_nlink == 1 and not info.st_mode & 0o022)
        return json.loads(budget.read(path))
    if 'transaction.json' in names:
        require(load('transaction.json').get('status') in ('succeeded', 'rolled_back'))
    if 'pending.json' in names:
        require(load('pending.json') == load('applied.json'))
    # Matches deploy_images.host_key_check's default secret root. No secret reads.
    ancestors(SECRETS)
    trusted(SECRETS, private=True)
    for name in budget.names(SECRETS):
        tenant = SECRETS / name
        if name == 'splunk-source-before-retirement.json':
            info = tenant.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == ROOT_UID and
                    info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600)
            continue
        trusted(tenant, private=True)
        require(not any('migration' in n for n in budget.names(tenant)))


@contextlib.contextmanager
def lock(path):
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == ROOT_UID and
                stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


class Audit:
    def __init__(self, record):
        self.record = record
        self.fd = os.open(STATE / (record['run_id'] + '.json'),
                          os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        self.save()
        fd = os.open(STATE, DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def save(self):
        raw = (json.dumps(self.record, sort_keys=True) + '\n').encode()
        temporary = STATE / (self.record['run_id'] + '-' + uuid.uuid4().hex + '.tmp')
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            view = memoryview(raw)
            while view:
                written = os.write(fd, view)
                require(written > 0)
                view = view[written:]
            os.fsync(fd)
            os.replace(temporary, STATE / (self.record['run_id'] + '.json'))
            directory = os.open(STATE, DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            os.close(fd)

    def event(self, name, status):
        self.record['events'].append({'name': name, 'status': status})
        self.save()


def recover_freeze():
    """Unit stop-post recovery, never a generic operator/manual thaw command."""
    require(os.geteuid() == ROOT_UID)
    ancestors(STATE)
    STATE.mkdir(mode=0o700, exist_ok=True)
    trusted(STATE, private=True)
    now = datetime.datetime.now(datetime.timezone.utc)
    record = {'run_id': now.strftime('%Y%m%dT%H%M%SZ-') + uuid.uuid4().hex,
              'utc': now.isoformat(), 'recovery': True, 'events': [], 'status': 'started'}
    audit = Audit(record)
    try:
        with contextlib.ExitStack() as stack:
            try:
                stack.enter_context(lock(STATE / 'run.lock'))
            except BlockingIOError:
                audit.event('agent', 'recovery_skipped_busy_lock')
                record['status'] = 'complete'
                return 0
            current = invocation_id()
            if current is None:
                audit.event('agent', 'recovery_skipped_no_invocation')
            else:
                try:
                    owner = read_freeze_owner()
                except (OSError, ValueError, TypeError, KeyError, RuntimeError):
                    audit.event('agent', 'recovery_skipped_invalid_marker')
                    owner = None
                else:
                    if owner is None:
                        audit.event('agent', 'recovery_skipped_no_marker')
                if owner is not None:
                    if owner['invocation_id'] != current:
                        audit.event('agent', 'recovery_skipped_other_owner')
                    else:
                        try:
                            matching_agent(owner)
                        except (OSError, ValueError, KeyError, IndexError, RuntimeError, subprocess.SubprocessError):
                            audit.event('agent', 'recovery_skipped_agent_instance')
                        else:
                            record['owner_run_id'] = owner['run_id']
                            audit.event('agent', 'owned_recovery_intent')
                            thaw_owned_freeze(owner, audit, 'owned_recovery_thawed')
            record['status'] = 'complete'
            return 0
    except BaseException:
        record['status'] = 'failed_closed'
        record['error'] = 'owned_freeze_recovery_failed'
        return 1
    finally:
        audit.save()
        os.close(audit.fd)


def capacity(fd):
    usage = os.fstatvfs(fd)
    free = usage.f_bavail * usage.f_frsize
    percent = 100 * (usage.f_blocks - usage.f_bfree) / max(usage.f_blocks, 1)
    inode_percent = 100 * (usage.f_files - usage.f_ffree) / max(usage.f_files, 1)
    pressure = max(percent, inode_percent)
    severity = 'critical' if pressure >= 90 else 'error' if pressure >= 85 or free < 10 * 1024**3 else 'warning' if pressure >= 75 else 'ok'
    return {'free_bytes': free, 'used_percent': percent,
            'inode_used_percent': inode_percent, 'free_inodes': usage.f_favail,
            'severity': severity}


def remove_candidate(sfd, qfd, name, tree, uid, audit, budget, guard):
    pid = int(NAME.fullmatch(name)[1])
    scratch_anchor(sfd, uid)
    with contextlib.ExitStack() as stack:
        fd = os.open(name, DIRECTORY, dir_fd=sfd)
        stack.callback(os.close, fd)
        guard.verify()
        require(snapshot(fd, uid, budget) == tree)
        require(time.time() - os.fstat(fd).st_mtime >= AGE)
        unreferenced(process_scan(ignored_fds={fd}, budget=budget, frozen=guard), pid, [SCRATCH / name], tree)
        require(snapshot(fd, uid, budget) == tree)
        token = audit.record['run_id'] + '-' + name
        audit.event(name, 'quarantine_intent')
        scratch_anchor(sfd, uid)
        guard.verify()
        require(identity(os.stat(name, dir_fd=sfd, follow_symlinks=False)) == tree['root'])
        rename_exclusive(sfd, name, qfd, token)
        destructive = False
        try:
            guard.verify()
            os.fsync(sfd)
            os.fsync(qfd)
            moved = os.stat(token, dir_fd=qfd, follow_symlinks=False)
            require(identity(moved) == identity(os.fstat(fd)))
            after = snapshot(fd, uid, budget)
            # Rename changes only the root directory ctime, not its contents.
            require(after['root'][:-1] == tree['root'][:-1])
            require({**after, 'root': tree['root']} == tree)
            unreferenced(process_scan(ignored_fds={fd}, budget=budget, frozen=guard), pid, [SCRATCH / name, STATE / 'quarantine' / token], after)
            require(snapshot(fd, uid, budget) == after)
            scratch_anchor(sfd, uid)
            require(shutil.rmtree.avoids_symlink_attacks)
            audit.event(name, 'delete_intent')
            guard.verify()
            budget.check()
            destructive = True  # No restoration after even the first possible unlink.
            remove_tree(fd, after, budget)
            require(identity(os.stat(token, dir_fd=qfd, follow_symlinks=False)) == identity(os.fstat(fd)))
            os.rmdir(token, dir_fd=qfd)
            os.fsync(qfd)
            budget.check()
            audit.event(name, 'deleted')
        except BaseException:
            if destructive:
                audit.event(name, 'partial_or_uncertain_quarantine_manual_review')
                raise
            try:
                guard.verify()
                scratch_anchor(sfd, uid)
                moved = os.stat(token, dir_fd=qfd, follow_symlinks=False)
                require(stat.S_ISDIR(moved.st_mode))
                require((moved.st_dev, moved.st_ino) == tree['root'][:2])
                require(identity(moved) == identity(os.fstat(fd)))
                rename_exclusive(qfd, token, sfd, name)
            except BaseException:
                audit.event(name, 'retained_quarantine_manual_review')
            else:
                try:
                    os.fsync(sfd)
                    os.fsync(qfd)
                except OSError:
                    audit.event(name, 'restored_durability_uncertain')
                else:
                    audit.event(name, 'restored')
            raise


def rename_probe(sfd, qfd, audit):
    """Only move/remove a newly created empty root-owned probe, never inventory."""
    name = '.capacity-rename-probe-' + uuid.uuid4().hex
    os.mkdir(name, mode=0o700, dir_fd=sfd)
    fd = os.open(name, DIRECTORY, dir_fd=sfd)
    expected = identity(os.fstat(fd))[:2]
    moved = False
    try:
        audit.event(name, 'probe_intent')
        rename_exclusive(sfd, name, qfd, name)
        moved = True
        require(identity(os.stat(name, dir_fd=qfd, follow_symlinks=False))[:2] == expected)
        rename_exclusive(qfd, name, sfd, name)
        moved = False
        os.fsync(sfd)
        os.fsync(qfd)
        audit.event(name, 'probe_rename_succeeded')
    finally:
        try:
            parent = qfd if moved else sfd
            require(identity(os.stat(name, dir_fd=parent, follow_symlinks=False))[:2] == expected)
            require(not os.listdir(fd))
            os.rmdir(name, dir_fd=parent)
            os.fsync(parent)
        finally:
            os.close(fd)


def run(apply=False, probe=False):
    require(os.geteuid() == ROOT_UID)
    uid = pwd.getpwnam('arckon').pw_uid
    require(uid != 0)
    ancestors(STATE)
    STATE.mkdir(mode=0o700, exist_ok=True)
    trusted(STATE, private=True)
    now = datetime.datetime.now(datetime.timezone.utc)
    budget = Budget()
    record = {'run_id': now.strftime('%Y%m%dT%H%M%SZ-') + uuid.uuid4().hex,
              'utc': now.isoformat(), 'apply': apply, 'events': [], 'candidates': [],
              'probe': probe, 'status': 'started'}
    audit = Audit(record)
    try:
        # Reports preserve a read-only gap/capacity observation even if another
        # maintenance job holds run.lock. No marker is ever cleared by reports.
        if not apply and not probe:
            record['freeze_gap'] = freeze_gap()
            ancestors(SCRATCH, scratch_uid=uid)
            trusted(SCRATCH, uid, private=True)
            fd = os.open(SCRATCH, DIRECTORY)
            try:
                scratch_anchor(fd, uid)
                record['capacity'] = capacity(fd)
            finally:
                os.close(fd)
            audit.save()
        with contextlib.ExitStack() as stack:
            stack.enter_context(lock(STATE / 'run.lock'))
            record['freeze_gap'] = freeze_gap()
            if apply or probe:
                require(record['freeze_gap']['status'] == 'none')
            ancestors(SCRATCH, scratch_uid=uid)
            trusted(SCRATCH, uid, private=True)
            ancestors(DEPLOY)
            trusted(DEPLOY, private=True)
            for name in ('poll.lock', 'deploy.lock'):
                stack.enter_context(lock(DEPLOY / name))
            deployment_idle(budget)
            quarantine = STATE / 'quarantine'
            quarantine.mkdir(mode=0o700, exist_ok=True)
            trusted(quarantine, private=True)
            record['quarantine_entries'] = len(list(budget.names(quarantine)))
            if apply or probe:
                require(record['quarantine_entries'] == 0)
            sfd, qfd = os.open(SCRATCH, DIRECTORY), os.open(quarantine, DIRECTORY)
            stack.callback(os.close, sfd)
            stack.callback(os.close, qfd)
            require(os.fstat(sfd).st_dev == os.fstat(qfd).st_dev)
            scratch_anchor(sfd, uid)
            if probe:
                require(not apply)
                rename_probe(sfd, qfd, audit)
                record['status'] = 'complete'
                return 0
            record['capacity'] = capacity(sfd)
            record['scratch'] = {'entries': 0, 'valid_tree_bytes': 0, 'eligible_bytes': 0,
                                 'excluded_entries': 0}
            audit.save()
            guard = stack.enter_context(frozen_agent(uid, budget, audit)) if apply else None
            # Apply is frozen before any scratch enumeration or process inventory.
            scan = process_scan(budget=budget, frozen=guard)
            record['scratch'].update(inventory(sfd, os.fstat(sfd).st_dev, budget))
            audit.save()
            selected_bytes = 0
            for name in sorted(budget.names(sfd, entry_limit=MAX_TREE_ENTRIES)):
                record['scratch']['entries'] += 1
                match = NAME.fullmatch(name)
                if not match:
                    record['scratch']['excluded_entries'] += 1
                    continue
                try:
                    fd = os.open(name, DIRECTORY, dir_fd=sfd)
                    try:
                        tree = snapshot(fd, uid, budget)
                    finally:
                        os.close(fd)
                    record['scratch']['valid_tree_bytes'] += tree['bytes']
                    require(time.time() - tree['root'][6] / 10**9 >= AGE)
                    unreferenced(scan, int(match[1]), [SCRATCH / name], tree)
                except BudgetExceeded:
                    raise
                except (OSError, RuntimeError):
                    record['scratch']['excluded_entries'] += 1
                    continue
                record['scratch']['eligible_bytes'] += tree['bytes']
                charge = max(tree['bytes'], tree['allocated_bytes'])
                if len(record['candidates']) >= MAX_OBJECTS or selected_bytes + charge > MAX_BYTES:
                    continue
                selected_bytes += charge
                record['candidates'].append({'name': name, 'inode': tree['root'][1],
                                             'ctime_ns': tree['root'][7], 'bytes': tree['bytes']})
                audit.save()
                if apply:
                    guard.verify()
                    deployment_idle(budget)
                    remove_candidate(sfd, qfd, name, tree, uid, audit, budget, guard)
            budget.check()
            record['status'] = 'complete'
            return 1 if (record['capacity']['severity'] in ('error', 'critical') or
                         record['freeze_gap']['status'] != 'none' or record['quarantine_entries']) else 0
    except BudgetExceeded:
        record['status'] = 'failed_closed'
        record['error'] = 'traversal_budget_exhausted'
        return 1
    except BaseException as exc:
        record['status'] = 'failed_closed'
        record['error'] = 'maintenance_safety_or_io_failure'
        locations = []
        seen = set()
        while exc is not None and id(exc) not in seen:
            seen.add(id(exc))
            frame = exc.__traceback__
            while frame is not None:
                if frame.tb_frame.f_code.co_filename == __file__:
                    locations.append({'function': frame.tb_frame.f_code.co_name,
                                      'line': frame.tb_lineno})
                frame = frame.tb_next
            exc = exc.__context__
        record['failure_locations'] = locations[-12:]
        return 1
    finally:
        record['budget'] = {
            'charged_entry_visits': budget.entries, 'charged_metadata_work_bytes': budget.work_bytes,
            'metadata_read_bytes': budget.read_bytes, 'peak_tree_entries': budget.peak_tree_entries,
            'peak_process_scan_entry_visits': budget.peak_scan_entries,
            'peak_process_scan_work_bytes': budget.peak_scan_work_bytes,
            'limit_hit': budget.limit_hit,
            'limits': {'entry_visits': MAX_ENTRIES, 'metadata_work_bytes': MAX_WORK_BYTES,
                       'per_read_bytes': MAX_READ_BYTES, 'per_tree_entries': MAX_TREE_ENTRIES,
                       'scratch_root_entries': MAX_TREE_ENTRIES,
                       'tree_depth': MAX_DEPTH, 'process_scan_entry_visits': MAX_SCAN_ENTRIES,
                       'process_scan_work_bytes': MAX_SCAN_WORK_BYTES,
                       'process_scan_attempts': MAX_SCAN_ATTEMPTS, 'work_seconds': DEADLINE}}
        record['peak_rss_bytes'] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1024 if sys.platform == 'linux' else 1)
        audit.save()
        os.close(audit.fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', nargs='?', choices=('report', 'cleanup', 'probe', 'recover-freeze'), default='report')
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args(argv)
    if args.apply and args.command != 'cleanup':
        parser.error('--apply requires cleanup')
    def interrupted(signum, frame):
        raise RuntimeError('interrupted')
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        result = recover_freeze() if args.command == 'recover-freeze' else run(args.apply, probe=args.command == 'probe')
    except Exception:
        result = 1
    print('capacity maintenance: failed or capacity alert' if result else 'capacity maintenance: complete')
    return result


if __name__ == '__main__':
    raise SystemExit(main())
