#!/usr/bin/env python3
"""Local, root-only recovery bundles. No restore, shell, cloud, or deletion."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import sqlite3
import stat
import sys
import tarfile
import time
import uuid

TARGET = Path('/opt/arckon-recovery')
APPROVAL = Path('/etc/arckon-recovery/backup.json')
BUCKET = 'gs://arckon-recovery-infra-analyzer-496922-p0'
PROJECT = 'infra-analyzer-496922-p0'
RETENTION = {'daily': 35, 'weekly': 84, 'monthly': 366}
TENANTS = ('mfdynamicsllc', 'opco', 'pix')
LEGACY_PLACEHOLDERS = ('arckon.db', 'registry.db', 'store.db')
FORWARDER_CREDENTIALS = ('drive_forwarder_ingest_token', 'drive-forwarder-ingest-token',
                         'drive-forwarder-service-account.json')
COMPOSE_ENV = Path('/opt/sentinel/deploy/gcp/.env')
CAP = 8 * 1024**3
CONFIG_CAP = 10 * 1024**2
RESERVE = 1024**3
MAX_FILES = 10000
HEADER = b'SQLite format 3\x00'
HOST = Path('/')  # Test seam only; deliberately not configurable on the CLI.


class BackupError(Exception):
    """Never expose underlying paths, values, SQL, or exception messages."""


def require(condition):
    if not condition:
        raise BackupError('Recovery validation failed')


@contextmanager
def deadline(seconds):
    def expired(*_):
        raise BackupError('Recovery deadline exceeded')
    previous = signal.signal(signal.SIGALRM, expired)
    old = signal.setitimer(signal.ITIMER_REAL, seconds)
    start = time.monotonic()
    if old[0]:
        signal.setitimer(signal.ITIMER_REAL, min(seconds, old[0]))
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        if old[0]:
            remaining = old[0] - (time.monotonic() - start)
            if remaining <= 0:
                raise BackupError('Recovery deadline exceeded')
            signal.setitimer(signal.ITIMER_REAL, remaining, old[1])


def owners(path, directory=False):
    """Only these exact role boundaries may depart from root ownership."""
    s = str(path)
    data = '/opt/sentinel-data'
    if path in (Path('/etc/arckon'), Path('/etc/arckon/agent_config.json')):
        uid = pwd.getpwnam('arckon').pw_uid
        require(uid != 0)
        return {uid}
    if s == data:
        return {0, 1000}
    if directory and s == f'{data}/.spend-secrets':
        return {0, 1000}
    if directory and s == '/opt/licenses':
        return {0, 1000}
    for tenant in TENANTS:
        if (not directory and path.parent == Path('/opt/sentinel-secrets') / tenant
                and path.name in FORWARDER_CREDENTIALS):
            return {65532}
        if directory and s == f'{data}/.spend-secrets/{tenant}':
            return {0, 1000}
        if directory and s == f'/opt/licenses/{tenant}':
            return {999}
        if not directory and s == f'/opt/licenses/{tenant}/license.json':
            return {0, 999}
        forwarder = f'{data}/{tenant}/drive-forwarder-state'
        if s == forwarder or s.startswith(forwarder + '/'):
            return {65532}
        if not directory and s == f'{data}/{tenant}/baseline_profile.json':
            return {0, 999}
        if s == f'{data}/{tenant}' or s.startswith(f'{data}/{tenant}/'):
            return {999}
        if not directory and s == f'{data}/.field-secrets/{tenant}/master-key':
            return {999}
        spend = f'{data}/.spend-secrets/{tenant}/spend'
        if directory and s == spend:
            return {999}
        if s.startswith(spend + '/'):
            return {999, 1000} if directory else {0, 999, 1000}
        if not directory and s.startswith(f'{data}/.spend-secrets/{tenant}/'):
            return {0, 999}
    if not directory and path.parent == Path(data) and path.name in {
            'sentinel.db', 'sentinel.db-wal', 'sentinel.db-shm'}:
        return {1000}
    if not directory and path.parent == Path('/opt/sentinel-secrets'):
        if path.name == 'cloudflare-tunnel-token':
            return {65532}
        if path.name in {'admin-secret-key', 'deployer-token', 'deployer-op-token',
                         'admin-password', 'smtp-pass'}:
            return {1000}
    return {0}


def validate(info, path, directory=False, private=False):
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
    require(info.st_uid in owners(path, directory))
    require(not info.st_mode & 0o022)
    if not directory:
        require(info.st_nlink == 1)
    if private:
        require(stat.S_IMODE(info.st_mode) == (0o700 if directory else 0o600))
    if not directory and path == COMPOSE_ENV:
        require(stat.S_IMODE(info.st_mode) == 0o600)
    if any(path.is_relative_to(Path('/opt/sentinel-data') / tenant / 'drive-forwarder-state')
           for tenant in TENANTS):
        require(stat.S_IMODE(info.st_mode) in ({0o700} if directory else {0o600, 0o644}))
    for tenant in TENANTS:
        if (not directory and path.parent == Path('/opt/sentinel-secrets') / tenant
                and path.name in FORWARDER_CREDENTIALS):
            require(stat.S_IMODE(info.st_mode) == 0o400)
        spend = Path('/opt/sentinel-data/.spend-secrets') / tenant / 'spend'
        if directory and path == spend:
            require(stat.S_IMODE(info.st_mode) == 0o700)
        if not directory and spend in path.parents:
            require(stat.S_IMODE(info.st_mode) == 0o600)
    if directory and '/.field-secrets' in str(path):
        require(stat.S_IMODE(info.st_mode) == 0o700)
    if directory and path == Path('/etc/arckon'):
        require(stat.S_IMODE(info.st_mode) == 0o700)
    if '/.field-secrets/' in str(path) and path.name == 'master-key':
        require(stat.S_IMODE(info.st_mode) == 0o400)
    if not directory and any(part in path.parts for part in
                             ('.field-secrets', '.spend-secrets', 'sentinel-secrets')):
        require(not info.st_mode & 0o077)


@contextmanager
def opened(path, directory=False, private=False):
    """Walk from / with dirfds: never follow even an intermediate symlink."""
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts)
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        validate(os.fstat(fd), Path('/'), True)
        current = Path('/')
        for index, part in enumerate(path.parts[1:]):
            current /= part
            is_dir = index < len(path.parts) - 2 or directory
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            if is_dir:
                flags |= os.O_DIRECTORY
            new = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = new
            validate(os.fstat(fd), current, is_dir, private and current == path)
        yield fd
    finally:
        os.close(fd)


def identity(info):
    return [info.st_dev, info.st_ino, info.st_uid, info.st_gid,
            stat.S_IMODE(info.st_mode), info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def read_small(path):
    with opened(path) as fd:
        before = identity(os.fstat(fd))
        require(before[5] <= CONFIG_CAP)
        content = os.read(fd, CONFIG_CAP + 1)
        require(len(content) <= CONFIG_CAP and identity(os.fstat(fd)) == before)
        return content


def new_file(path):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                             os.O_NOFOLLOW, 0o600), 'wb')


def private_dir(path):
    # Existing directories are checked, never chmodded or repaired.
    with opened(path.parent, directory=True) as parent:
        try:
            path.mkdir(mode=0o700)
            os.fsync(parent)
        except FileExistsError:
            pass
    with opened(path, directory=True, private=True):
        pass


def inventory():
    files, exclusions = [], []
    objects = 0

    def visit(path, depth=0):
        nonlocal objects
        require(depth <= 12 and len(files) + len(exclusions) < MAX_FILES)
        # Holds/quarantines and historical security upgrades are evidence, not daily data.
        name = path.name.lower()
        if (any(word in name for word in ('quarantine', 'hold')) or
                ('/.field-secrets/' in str(path) and name.startswith('upgrade-'))):
            exclusions.append({'path': str(path), 'reason': 'preserved-evidence-not-copied'})
            return
        with opened(path, directory=True) as fd:
            entries = []
            with os.scandir(fd) as scan:
                for entry in scan:
                    objects += 1
                    require(objects <= MAX_FILES)
                    entries.append(entry.name)
            entries.sort()
            for name in entries:
                child = path / name
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    visit(child, depth + 1)
                else:
                    require(len(files) < MAX_FILES)
                    files.append(child)

    data = HOST / 'opt/sentinel-data'
    files.append(data / 'sentinel.db')
    with opened(data, directory=True) as fd:
        for name in ('sentinel.db-wal', 'sentinel.db-shm'):
            try:
                os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            else:
                files.append(data / name)
    for tenant in TENANTS:
        base = data / tenant
        visit(base)
        require(base / 'agents.db' in files)
        secret = data / '.field-secrets' / tenant
        visit(secret)
        require(secret / 'master-key' in files)
        visit(data / '.spend-secrets' / tenant)
    visit(HOST / 'opt/sentinel-secrets')
    visit(HOST / 'opt/licenses')
    files.append(HOST / 'etc/arckon/agent_config.json')
    files.append(HOST / COMPOSE_ENV.relative_to('/'))
    return sorted(files), exclusions


def db_counts(conn):
    conn.execute('PRAGMA trusted_schema=OFF')
    require(conn.execute('PRAGMA quick_check').fetchall() == [('ok',)])
    require(conn.execute('PRAGMA foreign_key_check').fetchone() is None)
    names = [r[0] for r in conn.execute(
        "SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name")]
    return {name: conn.execute('SELECT count(*) FROM "' + name.replace('"', '""') + '"').fetchone()[0]
            for name in names}


def snapshot(source, destination, budget):
    # Caller holds a validated source fd. SQLite needs a pathname to find live WAL.
    # Identity is checked again after backup; service writers must be cooperative.
    # 120s progress-handler timeout covers source integrity + backup
    # copy + destination integrity for a ~1 GiB WAL database.
    with opened(source) as fd:
        end = time.monotonic() + 300
        before = os.fstat(fd)
        with new_file(destination):
            pass
        src = sqlite3.connect(source.as_uri() + '?mode=ro', uri=True, timeout=5)
        dst = sqlite3.connect(destination, timeout=5)
        try:
            src.set_progress_handler(lambda: time.monotonic() >= end, 1000)
            dst.set_progress_handler(lambda: time.monotonic() >= end, 1000)
            src.execute('PRAGMA query_only=ON')
            src.execute('PRAGMA trusted_schema=OFF')
            src.execute('BEGIN')
            src.execute('SELECT count(*) FROM sqlite_schema').fetchone()
            require(src.execute('PRAGMA page_count').fetchone()[0] *
                    src.execute('PRAGMA page_size').fetchone()[0] <= budget)
            baseline = db_counts(src)

            def progress(*_):
                require(time.monotonic() < end)
                require(destination.stat().st_size <= budget)
                require(shutil.disk_usage(destination.parent).free >= RESERVE)

            src.backup(dst, pages=256, progress=progress, sleep=0.01)
            require(db_counts(dst) == baseline)
            with opened(source) as after:
                require(identity(os.fstat(after))[:5] == identity(before)[:5])
            require(destination.stat().st_size <= budget)
            return baseline
        finally:
            dst.close()
            src.close()


def digest(path):
    h = hashlib.sha256()
    with opened(path, private=True) as fd:
        while chunk := os.read(fd, 1024**2):
            h.update(chunk)
    return h.hexdigest()


def approval():
    with opened(APPROVAL.parent, directory=True, private=True):
        pass
    with opened(APPROVAL, private=True):
        pass
    value = json.loads(read_small(APPROVAL))
    require(set(value) == {'enabled', 'version', 'applied_manifest', 'components',
                           'bucket', 'project', 'location', 'retention_days', 'release_policy'})
    require(value['enabled'] is True)
    require(value['bucket'] == BUCKET and value['project'] == PROJECT)
    require(value['location'] == 'us-central1' and value['retention_days'] == RETENTION)
    require(value['release_policy'] == 'require-reviewed-config-per-release')
    for key in ('version', 'applied_manifest'):
        require(isinstance(value[key], str) and
                re.fullmatch(r'[A-Za-z0-9._:/@+-]{1,256}', value[key]))
    require(set(value['components']) == {'admin', *TENANTS})
    require(all(isinstance(v, str) and re.fullmatch(r'sha256:[0-9a-f]{64}', v)
                for v in value['components'].values()))
    return value


def fresh_run():
    private_dir(TARGET)
    run = TARGET / (datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ-') + uuid.uuid4().hex)
    run.mkdir(mode=0o700)  # No exist_ok: collisions and partial runs never reused.
    with opened(TARGET, directory=True, private=True) as parent:
        os.fsync(parent)
    return run


@contextmanager
def state_lock():
    private_dir(TARGET)
    fd = os.open(TARGET / 'lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        validate(os.fstat(fd), TARGET / 'lock', private=True)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def empty_legacy_placeholder(path, size, header):
    return size == 0 and header == b'' and any(
        path == HOST / 'opt/sentinel-data' / tenant / name
        for tenant in TENANTS for name in LEGACY_PLACEHOLDERS)


def verify(archive, run):
    """Reconstitute exclusively into a fresh private directory, never extractall."""
    restored = run / 'verified'
    restored.mkdir(mode=0o700)
    with opened(archive, private=True) as fd, os.fdopen(os.dup(fd), 'rb') as stream:
        require(os.fstat(fd).st_size <= CAP)
        require(shutil.disk_usage(run).free >= os.fstat(fd).st_size + RESERVE)
        # Accept only our simple USTAR regular-file dialect; reject extension
        # headers before tarfile can allocate memory for an attacker-sized PAX.
        blocks = 0
        while block := stream.read(512):
            require(len(block) == 512)
            if block == bytes(512):
                break
            require(block[156:157] in (b'0', b'\x00') and not block[345:500].strip(b'\x00'))
            size = int(block[124:136].strip(b'\x00 '), 8)
            require(0 <= size <= CAP)
            blocks += 1
            require(blocks <= MAX_FILES + 1)
            stream.seek(((size + 511) // 512) * 512, 1)
            require(stream.tell() <= os.fstat(fd).st_size)
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode='r:') as tar:
            first = tar.next()
            require(first is not None and first.name == 'manifest.json' and
                    first.isfile() and first.size <= CONFIG_CAP and first.mode == 0o600)
            manifest = json.load(tar.extractfile(first))
            require(manifest['schema'] == 1 and manifest['consistency'] == 'per-db-not-cross-db')
            entries = manifest['files']
            require(isinstance(entries, list) and 0 < len(entries) <= MAX_FILES)
            require(len({e['name'] for e in entries}) == len(entries))
            total = 0
            for entry in entries:
                name = entry['name']
                require(re.fullmatch(r'file-[0-9]{5}', name) is not None)
                member = tar.next()
                require(member is not None and member.name == name and member.isfile() and
                        member.mode == 0o600 and member.size == entry['size'])
                total += member.size
                require(total <= CAP)
                path = restored / name
                with new_file(path) as output, tar.extractfile(member) as source:
                    shutil.copyfileobj(source, output, 1024**2)
                    output.flush()
                    os.fsync(output.fileno())
                require(digest(path) == entry['sha256'])
                if entry.get('reason') == 'empty_legacy_db_placeholder':
                    require(entry['kind'] == 'file' and
                            empty_legacy_placeholder(Path(entry['source']), member.size, b''))
                if entry['kind'] == 'sqlite':
                    end = time.monotonic() + 300
                    conn = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)
                    try:
                        conn.set_progress_handler(lambda: time.monotonic() >= end, 1000)
                        require(db_counts(conn) == entry['counts'])
                    finally:
                        conn.close()
                else:
                    require(entry['kind'] == 'file' and member.size <= CONFIG_CAP)
                    if entry.get('reason') != 'empty_legacy_db_placeholder':
                        require(Path(entry['source']).suffix.lower() not in {'.db', '.sqlite'})
            require(tar.next() is None)
    return {'success': True, 'files': len(entries), 'bytes': total,
            'databases': sum(e['kind'] == 'sqlite' for e in entries)}


def plan(files):
    """Logical WAL-aware bytes, full 25% growth, tar/manifest overhead; never shrink."""
    logical = 0
    for path in files:
        with opened(path) as fd:
            if path.name.endswith(('-wal', '-shm')):
                continue
            header = os.read(fd, 16)
            if header == HEADER:
                end = time.monotonic() + 300
                conn = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=5)
                try:
                    conn.set_progress_handler(lambda: time.monotonic() >= end, 1000)
                    conn.execute('PRAGMA query_only=ON')
                    conn.execute('PRAGMA trusted_schema=OFF')
                    conn.execute('BEGIN')
                    conn.execute('SELECT count(*) FROM sqlite_schema').fetchone()
                    logical += (conn.execute('PRAGMA page_count').fetchone()[0] *
                                conn.execute('PRAGMA page_size').fetchone()[0])
                except sqlite3.OperationalError:
                    raise BackupError('plan_failed_at:' + str(path)) from None
                finally:
                    conn.close()
            else:
                size = os.fstat(fd).st_size
                require(path.suffix.lower() not in {'.db', '.sqlite'} or
                        empty_legacy_placeholder(path, size, header))
                require(size <= CONFIG_CAP)
                logical += size
            require(logical <= CAP)
    payload = (logical * 5 + 3) // 4
    planned = payload + CONFIG_CAP + 10240 + len(files) * 1024
    require(planned <= CAP)
    return payload, planned


def create(run, approved, copies=3):
    files, exclusions = inventory()
    payload_limit, planned = plan(files)
    require(copies >= 3)
    require(shutil.disk_usage(run).free >= copies * planned + RESERVE)
    staging = run / 'staging'
    staging.mkdir(mode=0o700)
    entries, sidecars, databases = [], [], set()
    total = 0
    for path in files:
        with opened(path) as fd:
            info = os.fstat(fd)
            header = os.read(fd, 16)
            if path.name.endswith(('-wal', '-shm')):
                sidecars.append(path)
                continue
            is_db = header == HEADER
            placeholder = empty_legacy_placeholder(path, info.st_size, header)
            if path.suffix.lower() in {'.db', '.sqlite'}:
                require(is_db or placeholder)
            destination = staging / f'file-{len(entries):05d}'
            if is_db:
                counts = snapshot(path, destination, payload_limit - total)
                with opened(path) as after:
                    require(identity(os.fstat(after))[:5] == identity(info)[:5])
                databases.add(path)
            else:
                require(info.st_size <= min(CONFIG_CAP, payload_limit - total))
                os.lseek(fd, 0, os.SEEK_SET)
                before = identity(info)
                with new_file(destination) as output:
                    limit = min(CONFIG_CAP, payload_limit - total)
                    copied = 0
                    while chunk := os.read(fd, min(1024**2, limit - copied + 1)):
                        copied += len(chunk)
                        require(copied <= limit)
                        require(shutil.disk_usage(run).free >= len(chunk) + RESERVE)
                        output.write(chunk)
                    require(identity(os.fstat(fd)) == before)
                    output.flush()
                    os.fsync(output.fileno())
                with opened(path) as after:
                    require(identity(os.fstat(after)) == before)
            size = destination.stat().st_size
            total += size
            require(total <= payload_limit)
            entry = {'name': destination.name, 'source': str(path), 'size': size,
                     'sha256': digest(destination), 'metadata': identity(info),
                     'kind': 'sqlite' if is_db else 'file'}
            if is_db:
                entry['counts'] = counts
            if placeholder:
                entry['reason'] = 'empty_legacy_db_placeholder'
            entries.append(entry)
    for path in sidecars:
        require(path.with_name(path.name[:-4]) in databases)
        exclusions.append({'path': str(path), 'reason': 'included-through-sqlite-backup'})
    manifest = {'schema': 1, 'consistency': 'per-db-not-cross-db',
                'capture_mode': 'online-per-db',
                'restore_requires_deletion_revocation_reconciliation': True,
                'planned_bytes': planned,
                'strict_service_dr_requires_quiesced_writers': True,
                'operator_attested_release': approved, 'files': entries,
                'exclusions': exclusions,
                'coverage': 'fixed-admin-three-tenants-secrets-licenses-agent-config'}
    manifest_path = staging / 'manifest.json'
    with new_file(manifest_path) as output:
        raw = json.dumps(manifest, sort_keys=True).encode()
        require(len(raw) <= CONFIG_CAP)
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    partial = run / 'bundle.partial'
    require(shutil.disk_usage(run).free >= planned + RESERVE)
    with new_file(partial) as output:
        with tarfile.open(fileobj=output, mode='w:', format=tarfile.USTAR_FORMAT) as tar:
            for path in [manifest_path, *(staging / e['name'] for e in entries)]:
                tar.add(path, arcname=path.name, recursive=False)
                require(output.tell() <= CAP - 10240)
        output.flush()
        os.fsync(output.fileno())
    require(partial.stat().st_size <= CAP)
    result = verify(partial, run)
    # link is exclusive unlike rename/replace; retain the partial as private evidence.
    final = run / 'bundle.tar'
    os.link(partial, final, follow_symlinks=False)
    partial.unlink()  # Only our just-created publication link, never prior evidence.
    directory_fd = os.open(run, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--create', action='store_true')
    modes.add_argument('--verify', metavar='ARCHIVE', type=Path)
    args = parser.parse_args(argv)
    try:
        require(os.geteuid() == 0)
        os.umask(0o077)
        with deadline(900), state_lock():
            approved = approval() if args.create else None
            run = fresh_run()
            result = create(run, approved) if args.create else verify(args.verify, run)
            with new_file(run / 'evidence.json') as output:
                output.write(json.dumps(result, sort_keys=True).encode())
                output.flush()
                os.fsync(output.fileno())
        print(json.dumps(result, sort_keys=True))
        return 0
    except (Exception, KeyboardInterrupt):
        # No exception text: filenames, SQLite messages and credentials are private.
        print('{"success": false}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
