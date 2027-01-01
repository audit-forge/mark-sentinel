"""Source-isolated scanner tests: no agent imports, credentials, or real scans.

Tree cleanup coverage is POSIX only. Windows delegation is not a tree fix.
"""
import ast
import json
import logging
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


@pytest.fixture
def scanner(tmp_path):
    source = Path(__file__).resolve().parents[1] / 'agent.py'
    names = {'_run_scanner', 'run_scan', 'run_k8s_scan', 'run_docker_security_scan'}
    tree = ast.parse(source.read_text(encoding='utf-8'))
    functions = [node for node in tree.body
                 if isinstance(node, ast.FunctionDef) and node.name in names]
    assert {node.name for node in functions} == names
    processes = []

    def spawn(*args, **kwargs):
        proc = subprocess.Popen(*args, **kwargs)
        processes.append(proc)
        return proc

    namespace = dict(
        os=SimpleNamespace(**vars(os)), sys=SimpleNamespace(**vars(sys)),
        subprocess=SimpleNamespace(**{**vars(subprocess), 'Popen': spawn}),
        signal=signal, time=time, json=json, Path=Path,
        log=logging.getLogger('scanner-lifecycle-test'), ROOT=tmp_path,
        _SCANNER_TERMINATE_GRACE=0.4, _SCANNER_KILL_GRACE=0.3,
        _k8s_env=lambda: {'SYNTHETIC_K8S': 'yes'},
    )
    exec(compile(ast.Module(body=functions, type_ignores=[]), str(source), 'exec'), namespace)
    module = SimpleNamespace(**namespace)
    # Function globals remain isolated and mutable through this explicit handle.
    module.globals = namespace
    module.processes = processes
    yield module
    for proc in processes:
        proc.poll()
        if os.name == 'posix':
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        elif proc.poll() is None:
            proc.kill()
        proc.wait(timeout=3)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                stream.close()


posix_only = pytest.mark.skipif(os.name != 'posix', reason='POSIX session/group cleanup only')


@posix_only
@pytest.mark.parametrize('returncode', [0, 1, 7])
def test_completion_preserves_argv_env_cwd_output_and_returncode(scanner, tmp_path, returncode):
    cmd = [sys.executable, '-c',
           'import json, os, sys; '
           'print(json.dumps([os.getcwd(), os.environ["SCANNER_TEST"], sys.argv[1]])); '
           'print("diagnostic", file=sys.stderr); sys.exit(int(sys.argv[2]))',
           'argument with spaces', str(returncode)]
    result = scanner._run_scanner(cmd, timeout=3, capture_output=True,
                                  text=True, encoding='utf-8', cwd=str(tmp_path),
                                  env={**os.environ, 'SCANNER_TEST': 'synthetic'})
    assert isinstance(result, subprocess.CompletedProcess)
    assert result.args == cmd
    assert result.returncode == returncode
    assert json.loads(result.stdout) == [str(tmp_path), 'synthetic', 'argument with spaces']
    assert result.stderr == 'diagnostic\n'
    assert scanner.processes[0].returncode == returncode


@posix_only
def test_timeout_allows_wrapper_to_reap_child_and_write_cleanup_marker(scanner, tmp_path):
    marker = tmp_path / 'cleanup_marker'
    code = '''
import os, signal, subprocess, sys, time
from pathlib import Path
child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
def cleanup(sig, frame):
    child.wait(timeout=2)
    Path(sys.argv[1]).write_text('wrapper cleanup completed')
    sys.exit(0)
signal.signal(signal.SIGTERM, cleanup)
print(os.getpid(), child.pid, os.getpgrp(), flush=True)
while True:
    time.sleep(1)
'''
    cmd = [sys.executable, '-c', code, str(marker)]
    start = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired) as error:
        scanner._run_scanner(cmd, timeout=0.8, text=True, encoding='utf-8')
    assert time.monotonic() - start < 3
    assert error.value.cmd == cmd
    assert error.value.timeout == 0.8
    parent, child, group = map(int, error.value.output.split())
    assert group == parent == scanner.processes[0].pid
    assert group != os.getpgrp()
    assert marker.read_text() == 'wrapper cleanup completed'
    assert scanner.processes[0].returncode == 0
    with pytest.raises(ProcessLookupError):
        os.kill(child, 0)


@posix_only
@pytest.mark.parametrize('close_pipes', [False, True])
@pytest.mark.parametrize('parent_resists', [False, True])
def test_timeout_kills_term_resistant_descendant_even_after_leader_exits(
        scanner, tmp_path, close_pipes, parent_resists):
    ready = tmp_path / 'child-ready'
    child_code = '''
import os, signal, sys, time
from pathlib import Path
signal.signal(signal.SIGTERM, signal.SIG_IGN)
if sys.argv[2] == 'True':
    os.close(1)
    os.close(2)
Path(sys.argv[1]).write_text(str(os.getpid()))
time.sleep(60)
'''
    code = '''
import signal, subprocess, sys, time
from pathlib import Path
signal.signal(signal.SIGTERM, signal.SIG_IGN if sys.argv[4] == 'True' else lambda *args: sys.exit(0))
child = subprocess.Popen([sys.executable, '-c', sys.argv[1], sys.argv[2], sys.argv[3]])
while not Path(sys.argv[2]).exists():
    time.sleep(0.01)
print('ready', flush=True)
time.sleep(60)
'''
    start = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired) as error:
        scanner._run_scanner([sys.executable, '-c', code, child_code, str(ready),
                              str(close_pipes), str(parent_resists)], timeout=0.8, text=True)
    assert error.value.output == b'ready\n'
    assert time.monotonic() - start < 3
    assert scanner.processes[0].returncode == (-signal.SIGKILL if parent_resists else 0)
    child_pid = int(ready.read_text())
    # Orphans can remain zombies until the OS reaps them; they must not run.
    deadline = time.monotonic() + 2
    while True:
        status = subprocess.run(['ps', '-o', 'stat=', '-p', str(child_pid)],
                                capture_output=True, text=True, timeout=2).stdout.strip()
        if not status or status.startswith('Z'):
            break
        assert time.monotonic() < deadline, f'descendant still running: {status}'
        time.sleep(0.02)


@posix_only
def test_escaped_pipe_holder_cannot_make_timeout_cleanup_hang(scanner, tmp_path):
    ready = tmp_path / 'escaped-child'
    child_code = '''
import os, time, sys
from pathlib import Path
Path(sys.argv[1]).write_text(str(os.getpid()))
time.sleep(60)
'''
    code = '''
import subprocess, sys, time
from pathlib import Path
subprocess.Popen([sys.executable, '-c', sys.argv[1], sys.argv[2]], start_new_session=True)
while not Path(sys.argv[2]).exists():
    time.sleep(0.01)
print('ready', flush=True)
time.sleep(60)
'''
    try:
        start = time.monotonic()
        with pytest.raises(subprocess.TimeoutExpired):
            scanner._run_scanner([sys.executable, '-c', code, child_code, str(ready)],
                                 timeout=0.8, text=True)
        assert time.monotonic() - start < 3
        assert ready.exists()
        proc = scanner.processes[0]
        assert proc.returncode is not None
        assert proc.stdout.closed and proc.stderr.closed
    finally:
        # Deliberately escaped sessions are outside the helper's owned group.
        if ready.exists():
            try:
                os.kill(int(ready.read_text()), signal.SIGKILL)
            except ProcessLookupError:
                pass


@posix_only
@pytest.mark.parametrize('failure_phase', ['normal', 'term', 'final_drain'])
def test_invalid_utf8_cleans_resistant_descendant_and_preserves_original_failure(
        scanner, tmp_path, caplog, failure_phase):
    ready = tmp_path / 'invalid-utf8-child'
    secret = 'SCANNER_SECRET_SENTINEL_UTF8'
    child_code = '''
import os, signal, sys, time
from pathlib import Path
signal.signal(signal.SIGTERM, signal.SIG_IGN)
if sys.argv[2] != 'final_drain':
    os.close(1)
    os.close(2)
Path(sys.argv[1]).write_text(str(os.getpid()))
time.sleep(60)
'''
    code = '''
import os, signal, subprocess, sys, time
from pathlib import Path
def invalid_output(*args):
    os.write(1, sys.argv[4].encode() + b'\\xff')
    os.write(2, sys.argv[4].encode())
    sys.exit(0)
signal.signal(signal.SIGTERM, invalid_output)
subprocess.Popen([sys.executable, '-c', sys.argv[1], sys.argv[2], sys.argv[3]])
while not Path(sys.argv[2]).exists():
    time.sleep(0.01)
if sys.argv[3] == 'normal':
    invalid_output()
print('ready', flush=True)
time.sleep(60)
'''
    start = time.monotonic()
    expected = UnicodeDecodeError if failure_phase == 'normal' else subprocess.TimeoutExpired
    with caplog.at_level(logging.WARNING), pytest.raises(expected) as error:
        scanner._run_scanner([sys.executable, '-c', code, child_code, str(ready),
                              failure_phase, secret], timeout=0.8, text=True, encoding='utf-8')
    assert time.monotonic() - start < 3
    if failure_phase != 'normal':
        assert error.value.timeout == 0.8
        assert error.value.output == b'ready\n'
    proc = scanner.processes[0]
    assert proc.returncode == 0
    assert proc.stdout.closed and proc.stderr.closed
    child_pid = int(ready.read_text())
    deadline = time.monotonic() + 2
    while True:
        status = subprocess.run(['ps', '-o', 'stat=', '-p', str(child_pid)],
                                capture_output=True, text=True, timeout=2).stdout.strip()
        if not status or status.startswith('Z'):
            break
        assert time.monotonic() < deadline, f'descendant still running: {status}'
        time.sleep(0.02)
    assert 'Scanner cleanup encountered an error' in caplog.text
    assert secret not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)


@posix_only
@pytest.mark.parametrize('error_type', [OSError, KeyboardInterrupt])
def test_initial_and_cleanup_io_or_interrupt_errors_keep_original_and_reap(
        scanner, tmp_path, caplog, error_type):
    ready = tmp_path / 'interrupt-ready'
    secret = 'SCANNER_SECRET_SENTINEL_EXCEPTION'
    original_error = error_type(secret)
    spawn = scanner.subprocess.Popen

    def faulty_spawn(*args, **kwargs):
        proc = spawn(*args, **kwargs)
        deadline = time.monotonic() + 3
        while not ready.exists():
            assert time.monotonic() < deadline
            time.sleep(0.01)
        proc.communicate = Mock(side_effect=[original_error, OSError(secret), KeyboardInterrupt(secret)])
        return proc

    scanner.subprocess.Popen = faulty_spawn
    code = '''
import signal, sys, time
from pathlib import Path
signal.signal(signal.SIGTERM, signal.SIG_IGN)
Path(sys.argv[1]).write_text('ready')
time.sleep(60)
'''
    start = time.monotonic()
    with caplog.at_level(logging.WARNING), pytest.raises(error_type) as error:
        scanner._run_scanner([sys.executable, '-c', code, str(ready)], timeout=0.8, text=True)
    assert error.value is original_error
    assert time.monotonic() - start < 3
    proc = scanner.processes[0]
    assert proc.communicate.call_count == 3
    assert proc.returncode == -signal.SIGKILL
    assert proc.stdout.closed and proc.stderr.closed
    assert 'Scanner cleanup encountered an error' in caplog.text
    assert secret not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)


@posix_only
def test_spawn_failure_never_signals_a_group(scanner, tmp_path, caplog):
    scanner.os.killpg = Mock(side_effect=AssertionError('no owned process group'))
    secret = 'SCANNER_SECRET_SENTINEL_SPAWN'
    with pytest.raises(FileNotFoundError):
        scanner._run_scanner([str(tmp_path / secret)], timeout=0.1)
    scanner.os.killpg.assert_not_called()
    assert scanner.processes == []
    assert secret not in caplog.text


def test_windows_retains_run_delegation_without_claiming_tree_cleanup(scanner):
    scanner.os.name = 'nt'
    result = subprocess.CompletedProcess(['synthetic.exe'], 1, 'output', 'error')
    scanner.subprocess.run = Mock(return_value=result)
    assert scanner._run_scanner(['synthetic.exe'], timeout=120, text=True,
                                cwd='synthetic-dir', env={'SYNTHETIC': 'yes'}) is result
    scanner.subprocess.run.assert_called_once_with(
        ['synthetic.exe'], timeout=120, capture_output=True, text=True,
        cwd='synthetic-dir', env={'SYNTHETIC': 'yes'})
    scanner.subprocess.run.side_effect = subprocess.TimeoutExpired(['synthetic.exe'], 120)
    with pytest.raises(subprocess.TimeoutExpired):
        scanner._run_scanner(['synthetic.exe'], timeout=120)
    assert scanner.processes == []


@pytest.mark.parametrize('name,args,mode,timeout', [
    ('run_scan', ('synthetic-target', 'synthetic-profile'), 'config', 300),
    ('run_k8s_scan', ('synthetic-context',), 'k8s', 120),
    ('run_docker_security_scan', (), 'docker', 120),
])
@pytest.mark.parametrize('outcome', ['findings', 'timeout', 'spawn_failure', 'empty', 'invalid'])
def test_scan_sites_keep_contracts_without_real_scans(
        scanner, tmp_path, name, args, mode, timeout, outcome):
    (tmp_path / 'audit.py').write_text('# synthetic path selection only\n')
    scanner.sys.platform = 'linux'  # Do not inspect macOS Docker homes.
    report = {'findings': [{'check_id': 'SYNTHETIC', 'status': 'FAIL'}]}
    output = {'findings': 'preamble\n' + json.dumps(report), 'empty': '',
              'invalid': 'not json'}.get(outcome, '')
    run = Mock(return_value=subprocess.CompletedProcess([], 1, output, 'diagnostic'))
    if outcome == 'timeout':
        run.side_effect = subprocess.TimeoutExpired(['synthetic'], timeout)
    elif outcome == 'spawn_failure':
        run.side_effect = FileNotFoundError('synthetic spawn failure')
    scanner.globals['_run_scanner'] = run
    result = getattr(scanner, name)(*args)
    assert result == (report if outcome == 'findings' else None)
    run.assert_called_once()
    cmd = run.call_args.args[0]
    assert cmd[:2] == [sys.executable, str(tmp_path / 'audit.py')]
    assert cmd[cmd.index('--mode') + 1] == mode
    assert cmd[-3:] == ['--output', 'json', '--quiet']
    kwargs = run.call_args.kwargs
    assert {key: kwargs[key] for key in ('capture_output', 'text', 'encoding', 'timeout', 'cwd')} == {
        'capture_output': True, 'text': True, 'encoding': 'utf-8',
        'timeout': timeout, 'cwd': str(tmp_path)}
    if mode == 'k8s':
        assert kwargs['env'] == {'SYNTHETIC_K8S': 'yes'}
    elif mode == 'docker':
        assert kwargs['env'] == dict(os.environ)
    else:
        assert 'env' not in kwargs
    assert scanner.processes == []
