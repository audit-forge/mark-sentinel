"""Hermetic notifier tests: no Docker daemon, host credentials, or SMTP access."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import types
from unittest.mock import Mock

import pytest

SPEC = importlib.util.spec_from_file_location(
    'notify', Path(__file__).parents[1] / 'scripts/notify_host_maintenance.py')
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)
IMAGE = 'sha256:' + 'a' * 64
IDENTITY = 'b' * 64
SECRET = 'PRIVATE-recipient-and-SMTP-error'


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n'


def result(success=True, configured=True):
    value = dict.fromkeys(m.FIELDS, True)
    value.update(success=success, configured=configured)
    if not configured:
        value['alert_to'] = False
    return value


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.setattr(m, 'ROOT_UID', os.getuid())
    monkeypatch.setattr(m.os, 'geteuid', lambda: os.getuid())
    monkeypatch.setattr(m, 'APPLIED', tmp_path / 'applied.json')
    m.APPLIED.write_text(json.dumps({'images': {'admin': {'id': IMAGE}}}))
    m.APPLIED.chmod(0o600)
    monkeypatch.setattr(m, 'STATE', tmp_path / 'state')
    m.STATE.mkdir(mode=0o700)

    @contextlib.contextmanager
    def directory(path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            yield fd
        finally:
            os.close(fd)

    monkeypatch.setattr(m, 'trusted_directory', directory)
    inspection = {'id': IDENTITY, 'name': '/sentinel-admin', 'running': True,
                  'image': IMAGE, 'mounts': [{'Destination': '/run/secrets/smtp_pass'},
                                            {'Destination': '/data'}]}
    calls = []

    def docker(config, *args, input=None):
        assert Path(config).parent == m.STATE
        assert Path(config).stat().st_mode & 0o777 == 0o700
        assert list(Path(config).iterdir()) == []
        calls.append((args, input))
        output = json.dumps(inspection) if args[0] == 'inspect' else encoded(result())
        return types.SimpleNamespace(returncode=0, stdout=output, stderr='')

    monkeypatch.setattr(m, 'docker', docker)
    return inspection, calls


def test_check_configured(host, capsys):
    assert m.main(['--unit', m.UNITS[0], '--check']) == 0
    assert json.loads(capsys.readouterr().out) == result()
    args, code = host[1][-1]
    assert args == ('exec', '-i', '--user', '1000:1000', IDENTITY, 'python', '-I', '-B', '-')
    assert '"mode": "check"' in code
    assert 'Root available bytes:' not in code
    assert list(m.STATE.iterdir()) == []


@pytest.mark.parametrize('mode', ['test', 'failure'])
def test_fixed_messages(host, mode):
    assert m.notify(mode, m.UNITS[1]) == 0
    code = host[1][-1][1]
    assert 'mark-sentinel' in code and m.UNITS[1] in code
    assert 'Root available bytes:' in code
    assert ('TEST notification only; no failure or application incident is asserted.' in code) == (mode == 'test')
    assert ('Host maintenance unit failed.' in code) == (mode == 'failure')
    assert len([call for call in host[1] if call[0][0] == 'exec']) == 1


@pytest.mark.parametrize('mode', ['check', 'test', 'failure'])
@pytest.mark.parametrize('matching_image', [True, False])
def test_backup_unit_requires_applied_admin_image(host, capsys, mode, matching_image):
    unit = 'arckon-recovery-backup.service'
    if not matching_image:
        host[0]['image'] = 'sha256:' + 'c' * 64
    args = ['--unit', unit] + ([] if mode == 'failure' else ['--' + mode])
    assert m.main(args) == (0 if matching_image else 1)
    executions = [call for call in host[1] if call[0][0] == 'exec']
    assert len(executions) == int(matching_image)
    captured = capsys.readouterr()
    if matching_image:
        assert json.loads(captured.out) == result()
        assert not captured.err
        assert f'"mode": "{mode}"' in executions[0][1]
        if mode != 'check':
            assert unit in executions[0][1]
    else:
        assert not captured.out
        assert captured.err == 'Maintenance notification failed (details suppressed).\n'


@pytest.mark.parametrize('args', [[], ['--unit', 'evil.service'], ['--unit', '../secret'],
                                  ['--unit', m.UNITS[0], '--check', '--test']])
def test_invalid_cli(host, args):
    with pytest.raises(SystemExit) as error:
        m.main(args)
    assert error.value.code == 2
    assert host[1] == []


@pytest.mark.parametrize('patch', [
    {'running': False}, {'image': 'sha256:' + 'c' * 64}, {'id': 'short'},
    {'name': '/wrong'}, {'mounts': [{'Destination': '/app'}]},
    {'mounts': [{'Destination': '/app/mailer.py'}]},
    {'mounts': [{'Destination': '/'}]}, {'mounts': [{'Destination': '/usr/local/lib'}]},
    {'mounts': [{'Destination': '/data/../app'}]},
])
def test_container_rejected_before_exec(host, patch, capsys):
    host[0].update(patch)
    assert m.main(['--unit', m.UNITS[0], '--check']) == 1
    assert len(host[1]) == 1
    assert capsys.readouterr().err == 'Maintenance notification failed (details suppressed).\n'


@pytest.mark.parametrize('damage', ['writable', 'owner', 'hardlink', 'symlink', 'oversize', 'directory', 'short-image'])
def test_untrusted_applied(host, damage, monkeypatch):
    if damage == 'writable':
        m.APPLIED.chmod(0o622)
    elif damage == 'owner':
        monkeypatch.setattr(m, 'ROOT_UID', os.getuid() + 1)
    elif damage == 'hardlink':
        os.link(m.APPLIED, m.APPLIED.with_name('other'))
    elif damage == 'symlink':
        target = m.APPLIED.with_name('target')
        m.APPLIED.rename(target)
        m.APPLIED.symlink_to(target)
    elif damage == 'oversize':
        m.APPLIED.write_bytes(b' ' * 16385)
    elif damage == 'directory':
        m.APPLIED.unlink()
        m.APPLIED.mkdir()
    else:
        m.APPLIED.write_text('{"images":{"admin":{"id":"sha256:abc"}}}')
    with pytest.raises((ValueError, OSError)):
        m.applied_image()
    assert host[1] == []


@pytest.mark.parametrize('stdout,stderr,returncode', [
    (SECRET, '', 0), (encoded(result()) + SECRET, '', 0),
    (encoded(result()), SECRET, 0), (encoded(result()), '', 1),
    (encoded({**result(), 'smtp_host': SECRET}), '', 0),
    (encoded({**result(), 'unexpected': True}), '', 0),
    (json.dumps(result()) + '\n', '', 0),
    (encoded({**result(), 'alert_to': False}), '', 0),
])
def test_unexpected_child_output_never_printed(host, monkeypatch, capsys, stdout, stderr, returncode):
    original = m.docker

    def docker(config, *args, **kwargs):
        if args[0] == 'inspect':
            return original(config, *args, **kwargs)
        return types.SimpleNamespace(stdout=stdout, stderr=stderr, returncode=returncode)

    monkeypatch.setattr(m, 'docker', docker)
    assert m.main(['--unit', m.UNITS[0]]) == 1
    captured = capsys.readouterr()
    assert not captured.out and SECRET not in captured.err


@pytest.mark.parametrize('configured,success', [(False, False), (True, False)])
def test_missing_configuration_or_send_failure_is_nonzero(host, monkeypatch, capsys, configured, success):
    original = m.docker

    def docker(config, *args, **kwargs):
        if args[0] == 'inspect':
            return original(config, *args, **kwargs)
        return types.SimpleNamespace(stdout=encoded(result(success, configured)), stderr='', returncode=0)

    monkeypatch.setattr(m, 'docker', docker)
    assert m.main(['--unit', m.UNITS[0]]) == 1
    assert json.loads(capsys.readouterr().out) == result(success, configured)


@pytest.mark.parametrize('mode', ['check', 'test', 'failure'])
@pytest.mark.parametrize('problem', ['', 'no-address', 'no-host', 'no-from', 'credentials', 'port', 'send-false', 'send-raises', 'import-raises'])
def test_child_mailer_protocol(monkeypatch, mode, problem):
    def send(*args):
        print(SECRET)
        print(SECRET, file=sys.stderr)
        if problem == 'send-raises':
            raise RuntimeError(SECRET)
        return problem != 'send-false'

    mailer = types.SimpleNamespace(SMTP_HOST='configured', SMTP_PORT=587,
                                  SMTP_USER='user', SMTP_PASS='private',
                                  ALERT_FROM='internal', ALERT_TO='existing', send_alert=Mock(side_effect=send))
    if problem in ('no-address', 'no-host', 'no-from', 'credentials', 'port'):
        key = {'no-address': 'ALERT_TO', 'no-host': 'SMTP_HOST', 'no-from': 'ALERT_FROM',
               'credentials': 'SMTP_PASS', 'port': 'SMTP_PORT'}[problem]
        setattr(mailer, key, '' if problem != 'port' else 0)
    monkeypatch.setitem(sys.modules, 'mailer', mailer)
    if problem == 'import-raises':
        monkeypatch.setitem(sys.modules, 'mailer', None)
    output = io.StringIO()
    errors = io.StringIO()
    path = sys.path[:]
    import logging
    disabled = logging.root.manager.disable
    try:
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            exec(m.CHILD, {'FIELDS': m.FIELDS, 'payload': {'mode': mode, 'subject': 'fixed', 'body': 'fixed'}})
    finally:
        sys.path[:] = path
        logging.disable(disabled)
    value = json.loads(output.getvalue())
    configured = problem in ('', 'send-false', 'send-raises')
    assert value['configured'] is configured
    assert value['success'] is (configured and (mode == 'check' or problem == ''))
    assert mailer.send_alert.call_count == int(configured and mode != 'check')
    if mailer.send_alert.called:
        mailer.send_alert.assert_called_once_with('fixed', 'fixed')
    assert SECRET not in output.getvalue() and not errors.getvalue()
    assert all(type(v) is bool for v in value.values())


def test_docker_transport_sanitized(monkeypatch):
    run = Mock()
    monkeypatch.setattr(m.subprocess, 'run', run)
    monkeypatch.setenv('DOCKER_HOST', 'tcp://untrusted')
    monkeypatch.setenv('DOCKER_CONTEXT', 'untrusted')
    m.docker('/private/empty', 'exec', input='private stdin')
    args, kwargs = run.call_args
    assert args[0] == ['/usr/bin/docker', '--host=unix:///var/run/docker.sock',
                       '--config', '/private/empty', 'exec']
    assert set(kwargs['env']) == {'PATH', 'HOME', 'LANG'}
    assert kwargs['capture_output'] and kwargs['timeout'] == 25
    assert kwargs['input'] == 'private stdin'
    assert '.Env' not in m.INSPECT


def test_timeout_is_redacted(host, monkeypatch, capsys):
    monkeypatch.setattr(m, 'docker', Mock(side_effect=subprocess.TimeoutExpired(SECRET, 25, output=SECRET)))
    assert m.main(['--unit', m.UNITS[0]]) == 1
    assert SECRET not in str(capsys.readouterr())


@pytest.mark.parametrize('owner,mode', [(1, 0o40755), (0, 0o40777), (0, 0o40775)])
def test_trusted_directory_rejects_untrusted_ancestors(monkeypatch, owner, mode):
    opened = Mock(side_effect=[10, 11])
    closed = Mock()
    # Keep fake descriptors/stat objects away from pytest's shared OS/FD capture.
    monkeypatch.setattr(m, 'os', types.SimpleNamespace(**vars(os)))
    monkeypatch.setattr(m.os, 'open', opened)
    monkeypatch.setattr(m.os, 'close', closed)
    monkeypatch.setattr(m.os, 'fstat', lambda fd: types.SimpleNamespace(st_uid=owner, st_mode=mode))
    with pytest.raises(ValueError), m.trusted_directory(Path('/opt/deploy')):
        pytest.fail('untrusted ancestor accepted')
    assert opened.call_args.args == ('opt', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    assert opened.call_args.kwargs == {'dir_fd': 10}
    assert [call.args for call in closed.call_args_list] == [(10,), (11,)]


def test_private_state_required(host):
    m.STATE.chmod(0o755)
    with pytest.raises(ValueError):
        m.notify('check', m.UNITS[0])
    assert not host[1]


def test_template_hardening():
    text = (Path(__file__).parents[1] / 'deploy/gcp/arckon-maintenance-notify@.service').read_text()
    for setting in ('Type=oneshot', 'User=root', 'UMask=0077', 'TimeoutStartSec=60',
                    'NoNewPrivileges=true', 'ProtectSystem=strict',
                    'ReadWritePaths=/opt/arckon-maintenance', 'ProtectHome=yes', 'PrivateTmp=true',
                    'notify_host_maintenance.py --unit %i'):
        assert setting in text
    assert 'OnFailure=' not in text
