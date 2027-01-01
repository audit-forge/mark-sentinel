#!/usr/bin/env python3
"""Approved fixed-bucket online backup job; no provisioning, restore, or emails.

Approval: root:root /etc/arckon-recovery (0700)/backup.json (0600), exactly:
enabled=true, version=<applied version>, applied_manifest=<40-hex revision>,
components={admin,mfdynamicsllc,opco,pix: sha256 image IDs},
bucket=gs://arckon-recovery-infra-analyzer-496922-p0,
project=infra-analyzer-496922-p0, location=us-central1,
retention_days={daily:35,weekly:84,monthly:366},
release_policy=require-reviewed-config-per-release.

Parent must review/update this config after EVERY release; stale config fails.
The parent owns prefix lifecycle rules, IAM, holds and $5-10/month cost alerts;
this job neither configures retention nor guarantees costs. No irreversible lock.
Enable the timer only after the first live verified successful job and notifier
whitelist update. This change performs neither. Snapshots are ONLINE per-DB,
not cross-DB atomic: reconcile deletion/revocation state before any restore.
Key decryption and application DR remain untested; no SOC/RPO/RTO claim.
"""
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import shutil
import subprocess
import sys
import uuid

_spec = importlib.util.spec_from_file_location(
    'recovery_backup_engine', Path(__file__).with_name('recovery_backup.py'))
b = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(b)
MAINT = Path('/opt/arckon-maintenance')
DEPLOY = Path('/opt/arckon-deploy')
GCLOUD = '/snap/google-cloud-cli/current/bin/gcloud'  # Trusted OS-managed SDK; no PATH fallback.
DOCKER = '/usr/bin/docker'


@contextmanager
def lock(path):
    with b.opened(path.parent, directory=True, private=True):
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        b.validate(os.fstat(fd), path, private=True)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def names(path):
    with b.opened(path, directory=True) as fd, os.scandir(fd) as entries:
        result = set()
        for entry in entries:
            result.add(entry.name)
            b.require(len(result) <= b.MAX_FILES)
        return result


def save(path, value):
    with b.new_file(path) as output:
        output.write(json.dumps(value, sort_keys=True).encode())
        output.flush()
        os.fsync(output.fileno())
    with b.opened(path.parent, directory=True, private=True) as fd:
        os.fsync(fd)


class Commands:
    def __init__(self, run):
        self.run = run
        self.count = 0
        config = run / 'cloudsdk'
        config.mkdir(mode=0o700)
        # No inherited credential files, tokens, Docker env or gcloud config.
        self.env = {'PATH': '/usr/bin:/bin', 'HOME': str(run),
                    'CLOUDSDK_CONFIG': str(config), 'CLOUDSDK_CORE_PROJECT': b.PROJECT,
                    'CLOUDSDK_CORE_DISABLE_PROMPTS': '1', 'CLOUDSDK_CORE_DISABLE_USAGE_REPORTING': 'true',
                    'CLOUDSDK_STORAGE_PARALLEL_COMPOSITE_UPLOAD_ENABLED': 'False'}

    def call(self, argv, download=None):
        self.count += 1
        stdout = download or self.run / f'command-{self.count:03d}.stdout'
        stderr = self.run / f'command-{self.count:03d}.stderr'
        limit = b.CAP if download else b.CONFIG_CAP

        def limits():
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))

        with b.new_file(stdout) as out, b.new_file(stderr) as err:
            result = subprocess.run(argv, stdout=out, stderr=err, env=self.env,
                                    timeout=180, check=False, preexec_fn=limits)
            out.flush()
            os.fsync(out.fileno())
            err.flush()
            os.fsync(err.fileno())
        b.require(result.returncode == 0)
        return None if download else b.read_small(stdout).decode('utf-8')


def release_check(approved, commands):
    b.require('freeze-owner.json' not in names(MAINT))
    entries = names(DEPLOY)
    b.require(not any('migration' in n or n == 'catalog-transaction.json' for n in entries))
    applied = json.loads(b.read_small(DEPLOY / 'applied.json'))
    b.require(re.fullmatch(r'[0-9a-f]{40}', approved['applied_manifest']) is not None)
    b.require(applied['version'] == approved['version'] and
              applied['revision'] == approved['applied_manifest'])
    if 'pending.json' in entries:
        b.require(json.loads(b.read_small(DEPLOY / 'pending.json')) == applied)
    if 'transaction.json' in entries:
        b.require(json.loads(b.read_small(DEPLOY / 'transaction.json'))['status'] in
                  ('succeeded', 'rolled_back'))
    for tenant in b.TENANTS:
        b.require(not any('migration' in n for n in
                         names(b.HOST / 'opt/sentinel-data/.field-secrets' / tenant)))
    for component, expected in approved['components'].items():
        role = 'admin' if component == 'admin' else 'tenant'
        b.require(applied['images'][role]['id'] == expected)
        # A format-only inspect never collects Docker Config.Env.
        raw = commands.call([DOCKER, 'inspect', '--type=container',
                             '--format={{json .Image}} {{json .State.Running}}',
                             'sentinel-' + component]).strip().split()
        b.require(len(raw) == 2 and json.loads(raw[0]) == expected and raw[1] == 'true')


def metadata(commands, url, size):
    value = json.loads(commands.call([GCLOUD, 'storage', 'objects', 'describe', url,
                                      '--format=json(generation,size)']))
    generation = str(value['generation'])
    b.require(re.fullmatch(r'[1-9][0-9]{0,29}', generation) is not None)
    b.require(int(value['size']) == size)
    return {'url': url, 'generation': generation, 'size': size}


def upload_verified(commands, source, url, scratch, archive=False):
    size = source.stat().st_size
    # For archives, b.create already verified databases locally; only
    # confirm the remote object exists with the correct size and a
    # fresh generation. For small receipts, download and hash-check.
    need_download = not archive
    b.require(shutil.disk_usage(scratch.parent).free >= (2 if need_download else 1) * size + b.RESERVE)
    commands.call([GCLOUD, 'storage', 'cp', '--if-generation-match=0', str(source), url])
    receipt = metadata(commands, url, size)
    receipt['sha256'] = b.digest(source)
    if need_download:
        scratch.mkdir(mode=0o700)
        downloaded = scratch / 'download'
        commands.call([GCLOUD, 'storage', 'cat', url + '#' + receipt['generation']], download=downloaded)
        b.require(downloaded.stat().st_size == size and b.digest(downloaded) == b.digest(source))
    return receipt


def execute(now=None):
    b.require(os.geteuid() == 0)
    os.umask(0o077)
    now = now or datetime.now(timezone.utc)
    prefixes = ['daily'] + (['weekly'] if now.weekday() == 6 else []) + (['monthly'] if now.day == 1 else [])
    # Deployment/maintenance locks are held only for release_check, then
    # released. Holding flock on /opt/arckon-deploy/*.lock during b.create
    # caused SQLite progress-handler interruptions on live tenant DBs.
    # state_lock serializes backup runs for the entire job.
    with ExitStack() as stack:
        stack.enter_context(b.state_lock())
        approved = b.approval()
        run = b.fresh_run()
        run_identity = b.identity(run.stat())[:5]
        commands = Commands(run)
        with ExitStack() as release_stack:
            for path in (MAINT / 'run.lock', DEPLOY / 'poll.lock', DEPLOY / 'deploy.lock'):
                release_stack.enter_context(lock(path))
            release_check(approved, commands)
        # 3 copies of planned: staging + bundle + receipt staging/download.
        # Archives are no longer downloaded for re-verification (b.create already
        # verified databases locally), so the old 5-copy admission is excessive.
        result = b.create(run, approved, copies=3)
        result['objects'] = len(prefixes)
        objects, receipts = [], []
        for prefix in prefixes:
            url = b.BUCKET + '/' + prefix + '/' + run.name + '/bundle.tar'
            scratch = run / ('remote-' + prefix)
            receipt_scratch = run / ('receipt-' + prefix)
            object_receipt = upload_verified(commands, run / 'bundle.tar', url,
                                             scratch, archive=True)
            objects.append(object_receipt)
            prefix_receipt = run / (prefix + '-manifest-receipt.json')
            save(prefix_receipt, {'schema': 1, 'capture_mode': 'online-per-db',
                                  'cross_db_atomic': False, 'release': approved,
                                  'retention_days': b.RETENTION, 'objects': [object_receipt],
                                  'restore_requires_deletion_revocation_reconciliation': True})
            receipt_url = b.BUCKET + '/' + prefix + '/' + run.name + '/manifest-receipt.json'
            remote_receipt = upload_verified(commands, prefix_receipt, receipt_url, receipt_scratch)
            receipts.append(remote_receipt)
            save(run / (prefix + '-verified.json'),
                 {'object': object_receipt, 'receipt': remote_receipt})
            # Both generations verified and their receipts fsynced locally: only
            # this fresh prefix's scratch may go, never the original bundle.
            with b.opened(run, directory=True, private=True) as fd:
                b.require(b.identity(os.fstat(fd))[:5] == run_identity)
            # Archives skip the download, so remote-<prefix> is never created;
            # only remove it if it exists. receipt-<prefix> is always created.
            if scratch.exists():
                shutil.rmtree(scratch)
            shutil.rmtree(receipt_scratch)
            with b.opened(run, directory=True, private=True) as fd:
                os.fsync(fd)
        receipt_path = run / 'manifest-receipt.json'
        save(receipt_path, {'schema': 1, 'capture_mode': 'online-per-db',
                            'cross_db_atomic': False, 'release': approved,
                            'retention_days': b.RETENTION, 'objects': objects,
                            'restore_requires_deletion_revocation_reconciliation': True})
        save(run / 'success.json', {'result': result, 'objects': objects, 'receipts': receipts})
        # Only explicit paths created by THIS run are disposable. Never enumerate
        # TARGET for age-based cleanup or touch a previous/failed run.
        with b.opened(run, directory=True, private=True) as fd:
            b.require(b.identity(os.fstat(fd))[:5] == run_identity)
        for path in [run / 'staging', run / 'verified', run / 'cloudsdk']:
            shutil.rmtree(path)
        (run / 'bundle.tar').unlink()
        with b.opened(run, directory=True, private=True) as fd:
            os.fsync(fd)
        return result


def failure_evidence(error):
    """Best-effort code locations only; never format exceptions or source lines."""
    try:
        b.require(os.geteuid() == 0)
        with b.opened(b.TARGET, directory=True, private=True) as directory:
            errors, pending, seen = [], [error], set()
            while pending and len(errors) < 16:
                current = pending.pop()
                if id(current) in seen:
                    continue
                seen.add(id(current))
                frames, tb = [], current.__traceback__
                while tb is not None:
                    frames.append({'function': tb.tb_frame.f_code.co_name, 'line': tb.tb_lineno})
                    frames = frames[-64:]
                    tb = tb.tb_next
                errors.append({'error_class': type(current).__name__, 'frames': frames})
                for chained in (current.__context__, current.__cause__):
                    if chained is not None and id(chained) not in seen:
                        pending.append(chained)
            name = ('failure-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ-') +
                    uuid.uuid4().hex + '.json')
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=directory)
            with os.fdopen(fd, 'wb') as output:
                os.fchmod(output.fileno(), 0o600)
                output.write(json.dumps({'errors': errors}, sort_keys=True).encode())
                output.flush()
                os.fsync(output.fileno())
            os.fsync(directory)
    except (Exception, KeyboardInterrupt):
        # Missing/insecure state or failed evidence I/O must not expose details,
        # create/repair TARGET, or mask the original job failure.
        pass


def main():
    if len(sys.argv) != 1:
        print('{"success": false}', file=sys.stderr)
        return 2
    try:
        print(json.dumps(execute(), sort_keys=True))
        return 0
    except (Exception, KeyboardInterrupt) as error:
        failure_evidence(error)
        print('{"success": false}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
