"""Synthetic host, Docker and GCS only. Never invoke a real child command."""
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess

import pytest

from tests.test_recovery_backup import b, host as host_fixture, put

host = host_fixture

SPEC = importlib.util.spec_from_file_location(
    'recovery_backup_job', Path(__file__).resolve().parents[1] / 'scripts/recovery_backup_job.py')
j = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(j)


@pytest.fixture
def job(host, monkeypatch):
    monkeypatch.setattr(j, 'b', b)
    monkeypatch.setattr(j, 'MAINT', host / 'opt/arckon-maintenance')
    monkeypatch.setattr(j, 'DEPLOY', host / 'opt/arckon-deploy')
    j.MAINT.mkdir(mode=0o700)
    j.DEPLOY.mkdir(mode=0o700)
    config = b.approval()
    applied = {'version': config['version'], 'revision': config['applied_manifest'],
               'images': {role: {'id': 'sha256:' + 'a' * 64} for role in ('admin', 'tenant')}}
    put(j.DEPLOY / 'applied.json', json.dumps(applied).encode())
    monkeypatch.setattr(b.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(j.sys, 'argv', ['recovery_backup_job.py'])
    monkeypatch.setenv('GOOGLE_APPLICATION_CREDENTIALS', '/ambient/credential')
    monkeypatch.setenv('CLOUDSDK_AUTH_ACCESS_TOKEN', 'ambient-secret')
    state = {'objects': {}, 'commands': [], 'failure': None}

    def fake_run(argv, *, stdout, stderr, env, timeout, check, preexec_fn):
        state['commands'].append(argv)
        assert 'GOOGLE_APPLICATION_CREDENTIALS' not in env
        assert 'CLOUDSDK_AUTH_ACCESS_TOKEN' not in env
        assert env['CLOUDSDK_CONFIG'].startswith(str(b.TARGET))
        assert timeout == 180 and check is False
        stderr.write(b'fixture-secret-stderr never public\n')
        failure = state['failure']
        rc = 0
        if argv[0] == j.DOCKER:
            assert '.Config' not in ' '.join(argv) and '.Env' not in ' '.join(argv)
            image = 'b' * 64 if failure == 'image' else 'a' * 64
            stdout.write(json.dumps('sha256:' + image).encode() + b' true\n')
        elif argv[1:3] == ['storage', 'cp']:
            assert argv[3] == '--if-generation-match=0'
            source, url = Path(argv[4]), argv[5]
            assert url.startswith(b.BUCKET + '/')
            if (url in state['objects'] or failure == 'upload' or
                    (failure == 'receipt' and source.name.endswith('manifest-receipt.json'))):
                rc = 1
            else:
                state['objects'][url] = (str(len(state['objects']) + 123), source.read_bytes())
        elif argv[1:4] == ['storage', 'objects', 'describe']:
            generation, raw = state['objects'][argv[4]]
            if failure == 'generation':
                generation = 'bad#name'
            stdout.write(json.dumps({'generation': generation,
                                     'size': len(raw) + (1 if failure == 'size' else 0)}).encode())
        elif argv[1:3] == ['storage', 'cat']:
            url, generation = argv[3].split('#')
            actual, raw = state['objects'][url]
            assert generation == actual
            if failure == 'download':
                rc = 1
            elif failure == 'hash':
                # Archives are no longer downloaded; the only download is the
                # small manifest-receipt.json. Corrupt it to force a hash mismatch.
                stdout.write(b'X' + raw[1:])
            else:
                stdout.write(raw)
        else:
            pytest.fail('Unexpected child command')
        return subprocess.CompletedProcess(argv, rc)

    monkeypatch.setattr(j.subprocess, 'run', fake_run)
    return state


@pytest.mark.parametrize('date,prefixes', [('2026-12-10', ['daily']),
                                        ('2026-12-13', ['daily', 'weekly']),
                                        ('2027-01-01', ['daily', 'monthly']),
                                        ('2026-11-01', ['daily', 'weekly', 'monthly'])])
def test_success_generations_receipts_cleanup_only_current(job, date, prefixes, monkeypatch):
    prior = b.fresh_run()
    evidence = put(prior / 'bundle.tar', b'previous-backup-never-delete')
    failed = b.fresh_run()
    failure_evidence = put(failed / 'staging/preserved', b'failed-evidence')
    actual_verify = b.verify
    actual_create = b.create
    verified = []

    def create(run, approved, copies=3):
        assert copies == 3
        return actual_create(run, approved, copies=copies)

    def verify(archive, run):
        verified.append(archive)
        return actual_verify(archive, run)

    monkeypatch.setattr(b, 'verify', verify)
    monkeypatch.setattr(b, 'create', create)
    result = j.execute(datetime.fromisoformat(date).replace(tzinfo=timezone.utc))
    assert result['success'] and result['objects'] == len(prefixes)
    # b.verify is called only once inside b.create (on bundle.partial);
    # archives are no longer downloaded and re-verified remotely.
    assert len(verified) == 1
    assert len(job['objects']) == 2 * len(prefixes)
    assert evidence.read_bytes() == b'previous-backup-never-delete'
    assert failure_evidence.read_bytes() == b'failed-evidence'
    runs = [p for p in b.TARGET.iterdir() if p.is_dir() and p not in (prior, failed)]
    assert len(runs) == 1
    run = runs[0]
    assert not (run / 'bundle.tar').exists()
    assert not (run / 'staging').exists()
    assert not (run / 'verified').exists()
    assert not (run / 'cloudsdk').exists()
    for prefix in prefixes:
        assert not (run / ('remote-' + prefix)).exists()
        assert not (run / ('receipt-' + prefix)).exists()
        ack = json.loads((run / (prefix + '-verified.json')).read_bytes())
        assert ack['object']['url'].endswith('/bundle.tar')
        assert ack['receipt']['url'].endswith('/manifest-receipt.json')
    receipt = json.loads((run / 'success.json').read_bytes())
    assert receipt['result'] == result
    assert len(receipt['objects']) == len(prefixes)
    assert len(receipt['receipts']) == len(prefixes)
    for remote in receipt['objects'] + receipt['receipts']:
        generation, content = job['objects'][remote['url']]
        assert remote['generation'] == generation
        assert remote['sha256'] == b.hashlib.sha256(content).hexdigest()
    assert {url[len(b.BUCKET) + 1:].split('/')[0] for url in job['objects']} == set(prefixes)
    assert 'fixture-secret-stderr' in (run / 'command-001.stderr').read_text()


@pytest.mark.parametrize('prefix', ['weekly', 'monthly'])
@pytest.mark.parametrize('failure', ['hash', 'receipt', 'local-ack'])
def test_later_prefix_failure_reuses_only_acknowledged_scratch(job, monkeypatch, prefix, failure):
    prior = b.fresh_run()
    preserved = put(prior / 'bundle.tar', b'previous-run-evidence')
    upload = j.upload_verified
    save = j.save
    completed = []

    def upload_verified(commands, source, url, scratch, archive=False):
        current = url[len(b.BUCKET) + 1:].split('/')[0]
        run = scratch.parent
        assert (run / 'bundle.tar').exists()
        if archive:
            for previous in completed:
                assert (run / (previous + '-verified.json')).exists()
                assert not (run / ('remote-' + previous)).exists()
                assert not (run / ('receipt-' + previous)).exists()
            completed.append(current)
        if current == prefix and failure != 'local-ack':
            job['failure'] = failure
        return upload(commands, source, url, scratch, archive)

    def durable_save(path, value):
        if path.name == prefix + '-verified.json' and failure == 'local-ack':
            raise OSError('fixture fsync failure')
        return save(path, value)

    monkeypatch.setattr(j, 'upload_verified', upload_verified)
    monkeypatch.setattr(j, 'save', durable_save)
    with pytest.raises((b.BackupError, OSError)):
        j.execute(datetime(2026, 11, 1, tzinfo=timezone.utc))
    run = next(p for p in b.TARGET.iterdir() if p.is_dir() and p != prior)
    assert preserved.read_bytes() == b'previous-run-evidence'
    assert (run / 'bundle.tar').exists()
    assert (run / 'staging').exists()
    assert (run / 'verified').exists()
    # Archives skip the download, so the failing prefix's retained scratch is
    # receipt-<prefix> (the small downloaded receipt), not remote-<prefix>.
    # For the 'receipt' failure the cp fails before any download is created.
    if failure in ('hash', 'local-ack'):
        assert (run / ('receipt-' + prefix) / 'download').exists()
    assert not (run / 'success.json').exists()
    for previous in completed[:-1]:
        ack = json.loads((run / (previous + '-verified.json')).read_bytes())
        for entry in ack.values():
            assert entry['generation'] == job['objects'][entry['url']][0]
        assert not (run / ('remote-' + previous)).exists()
        assert not (run / ('receipt-' + previous)).exists()


@pytest.mark.parametrize('failure', ['upload', 'download', 'hash', 'receipt', 'generation', 'size'])
def test_remote_failure_keeps_local_state(job, failure, capsys):
    job['failure'] = failure
    assert j.main() == 1
    captured = capsys.readouterr()
    assert captured.out == '' and captured.err == '{"success": false}\n'
    runs = [p for p in b.TARGET.iterdir() if p.is_dir()]
    assert len(runs) == 1
    run = runs[0]
    assert (run / 'bundle.tar').exists()
    assert (run / 'staging').exists()
    assert (run / 'verified').exists()
    assert not (run / 'success.json').exists()


def test_remote_sqlite_verification_failure_retains_everything(job, monkeypatch):
    # Archives are no longer downloaded/re-verified remotely; the remote
    # verification that remains is the hash check on the downloaded receipt.
    # A digest failure on that downloaded receipt must retain all local state.
    digest = b.digest

    def reject(path):
        if path.name == 'download':
            raise b.BackupError('fixture SQL failure')
        return digest(path)

    monkeypatch.setattr(b, 'digest', reject)
    with pytest.raises(b.BackupError):
        j.execute(datetime(2026, 12, 10, tzinfo=timezone.utc))
    run = next(p for p in b.TARGET.iterdir() if p.is_dir())
    assert (run / 'bundle.tar').exists()
    assert (run / 'receipt-daily/download').exists()
    assert not (run / 'success.json').exists()


def test_generation_zero_collision_and_download_no_overwrite(job):
    run = b.fresh_run()
    commands = j.Commands(run)
    source = put(run / 'source', b'new-backup')
    url = b.BUCKET + '/daily/collision/bundle.tar'
    job['objects'][url] = ('99', b'existing-backup')
    with pytest.raises(b.BackupError):
        j.upload_verified(commands, source, url, run / 'remote')
    assert job['objects'][url] == ('99', b'existing-backup')
    assert not (run / 'remote').exists()
    prior = put(run / 'download', b'prior-download')
    with pytest.raises(FileExistsError):
        commands.call([j.GCLOUD, 'storage', 'cat', url + '#99'], download=prior)
    assert prior.read_bytes() == b'prior-download'


@pytest.mark.parametrize('stale', ['version', 'revision', 'applied-image', 'image', 'pending', 'migration', 'freeze'])
def test_stale_release_or_operational_gap_blocks_upload(job, stale):
    path = j.DEPLOY / 'applied.json'
    applied = json.loads(path.read_bytes())
    if stale in ('version', 'revision'):
        applied[stale] = 'unexpected'
    elif stale == 'applied-image':
        applied['images']['tenant']['id'] = 'sha256:' + 'b' * 64
    elif stale == 'image':
        job['failure'] = 'image'
    elif stale == 'pending':
        put(j.DEPLOY / 'pending.json', b'{}')
    elif stale == 'migration':
        put(b.HOST / 'opt/sentinel-data/.field-secrets/opco/master-key.migration-pending')
    elif stale == 'freeze':
        put(j.MAINT / 'freeze-owner.json', b'{}')
    path.write_text(json.dumps(applied))
    with pytest.raises(b.BackupError):
        j.execute()
    assert not job['objects']
    assert not any(p.name == 'bundle.tar' for p in b.TARGET.rglob('*'))


def test_lock_order_and_busy_maintenance(job, monkeypatch):
    from contextlib import contextmanager
    actual_lock = j.lock
    order = []

    @contextmanager
    def lock(path):
        order.append(path)
        with actual_lock(path):
            yield

    monkeypatch.setattr(j, 'lock', lock)
    with actual_lock(j.MAINT / 'run.lock'):
        with pytest.raises(BlockingIOError):
            j.execute()
    assert not job['commands']
    order.clear()
    j.execute(datetime(2026, 12, 10, tzinfo=timezone.utc))
    assert order == [j.MAINT / 'run.lock', j.DEPLOY / 'poll.lock', j.DEPLOY / 'deploy.lock']


def test_child_paths_exclusive_and_error_output_private(job, capsys):
    run = b.fresh_run()
    commands = j.Commands(run)
    stdout = put(run / 'command-001.stdout', b'prior-output')
    with pytest.raises(FileExistsError):
        commands.call([j.DOCKER])
    assert stdout.read_bytes() == b'prior-output'
    assert not job['commands']
    job['failure'] = 'upload'
    assert j.main() == 1
    captured = capsys.readouterr()
    assert 'fixture-secret' not in captured.out + captured.err


def test_units_are_guarded_not_silent_or_enabled():
    root = Path(__file__).resolve().parents[1] / 'deploy/gcp'
    service = (root / 'arckon-recovery-backup.service').read_text()
    timer = (root / 'arckon-recovery-backup.timer').read_text()
    assert '\nConditionPathExists=' not in service
    assert 'OnFailure=arckon-maintenance-notify@%n.service' in service
    assert 'TimeoutStartSec=25min' in service and 'ProtectSystem=strict' in service
    assert '/opt/sentinel-data' in service and '/opt/arckon-recovery' in service
    assert 'ProtectHome=yes' in service
    assert 'OnCalendar=*-*-* 02:00:00 UTC' in timer
    assert 'RandomizedDelaySec=5min' in timer and 'Persistent=true' in timer
    assert j.GCLOUD == '/snap/google-cloud-cli/current/bin/gcloud'


@pytest.mark.parametrize('chain', ['cause', 'suppressed-context'])
def test_private_failure_evidence_has_only_code_labels(job, monkeypatch, capsys, chain):
    b.private_dir(b.TARGET)

    def inner_label():
        private_local = 'secret-sentinel-local-config'
        raise ValueError('secret-sentinel-SQL-and-token', private_local)

    def outer_label():
        try:
            inner_label()
        except ValueError as error:
            if chain == 'cause':
                raise b.BackupError('secret-sentinel-outer-message') from error
            raise b.BackupError('secret-sentinel-outer-message') from None

    monkeypatch.setattr(j, 'execute', outer_label)
    assert j.main() == 1
    captured = capsys.readouterr()
    assert captured.out == '' and captured.err == '{"success": false}\n'
    events = list(b.TARGET.glob('failure-*.json'))
    assert len(events) == 1
    raw = events[0].read_text()
    assert 'secret-sentinel' not in raw + captured.out + captured.err
    assert str(b.TARGET) not in raw
    assert events[0].stat().st_mode & 0o777 == 0o600
    evidence = json.loads(raw)
    assert set(evidence) == {'errors'}
    assert {e['error_class'] for e in evidence['errors']} == {'BackupError', 'ValueError'}
    labels = set()
    for error in evidence['errors']:
        assert set(error) == {'error_class', 'frames'}
        for frame in error['frames']:
            assert set(frame) == {'function', 'line'}
            assert isinstance(frame['line'], int) and frame['line'] > 0
            labels.add(frame['function'])
    assert {'main', 'outer_label', 'inner_label'} <= labels


@pytest.mark.parametrize('state', ['missing', 'symlink', 'mode', 'owner'])
def test_failure_evidence_never_creates_or_repairs_untrusted_target(job, monkeypatch, capsys, state):
    outside = b.HOST / 'outside'
    outside.mkdir(mode=0o700)
    if state == 'symlink':
        b.TARGET.symlink_to(outside, target_is_directory=True)
    elif state != 'missing':
        b.private_dir(b.TARGET)
        if state == 'mode':
            b.TARGET.chmod(0o755)
        else:
            owners = b.owners
            monkeypatch.setattr(b, 'owners', lambda path, directory=False:
                                {os.getuid() + 1} if path == b.TARGET else owners(path, directory))

    def failure():
        raise RuntimeError('secret-sentinel')

    monkeypatch.setattr(j, 'execute', failure)
    assert j.main() == 1
    captured = capsys.readouterr()
    assert captured.out == '' and captured.err == '{"success": false}\n'
    assert not list(outside.iterdir())
    if state == 'missing':
        assert not b.TARGET.exists()
    elif state == 'mode':
        assert b.TARGET.stat().st_mode & 0o777 == 0o755
        assert not list(b.TARGET.iterdir())
    elif state == 'owner':
        assert not list(b.TARGET.iterdir())


def test_failure_evidence_write_error_does_not_mask_failure(job, monkeypatch, capsys):
    b.private_dir(b.TARGET)

    def failure(*_):
        raise OSError('secret-sentinel-disk-error')

    monkeypatch.setattr(j, 'execute', failure)
    monkeypatch.setattr(j.os, 'fsync', failure)
    assert j.main() == 1
    captured = capsys.readouterr()
    assert captured.out == '' and captured.err == '{"success": false}\n'
    for event in b.TARGET.glob('failure-*.json'):
        assert event.stat().st_mode & 0o777 == 0o600
        assert 'secret-sentinel' not in event.read_text()


def test_failure_evidence_cycles_and_existing_evidence_preserved(job):
    b.private_dir(b.TARGET)
    prior = put(b.TARGET / 'failure-prior.json', b'prior-evidence')
    error = ValueError('secret-sentinel')
    context = RuntimeError('secret-sentinel')
    error.__context__ = context
    context.__context__ = error
    j.failure_evidence(error)
    j.failure_evidence(error)
    assert prior.read_bytes() == b'prior-evidence'
    events = [p for p in b.TARGET.glob('failure-*.json') if p != prior]
    assert len(events) == 2
    for event in events:
        assert len(json.loads(event.read_bytes())['errors']) == 2
        assert 'secret-sentinel' not in event.read_text()
