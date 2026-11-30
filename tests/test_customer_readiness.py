"""Offline readiness regressions with a fake Docker client and monotonic clock."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import time
from types import SimpleNamespace
import urllib.error
import urllib.request

import pytest


GCP = Path(__file__).resolve().parents[1] / 'deploy/gcp'
spec = importlib.util.spec_from_file_location('customer_readiness', GCP / 'wait_customer_ready.py')
readiness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(readiness)


@pytest.fixture
def fake(monkeypatch):
    clock = SimpleNamespace(now=0.0)
    calls = []

    def advance(seconds):
        clock.now += seconds

    def run(args, **kwargs):
        calls.append((args, kwargs))
        assert 0 < kwargs['timeout'] <= min(5, 60 - clock.now)
        if args[1] == 'inspect':
            output = {'status': 'running', 'oom': False, 'exit': 0, 'restarts': 0}
        else:
            assert float(args[-1]) <= min(4, 60 - clock.now)
            output = [200, 401] if clock.now >= clock.ready_at else [0, 0]
        return SimpleNamespace(returncode=0, stdout=json.dumps(output), stderr='SECRET')

    clock.ready_at = 0
    monkeypatch.setattr(readiness.time, 'monotonic', lambda: clock.now)
    monkeypatch.setattr(readiness.time, 'sleep', advance)
    monkeypatch.setattr(readiness.subprocess, 'run', run)
    return SimpleNamespace(clock=clock, calls=calls, run=run, advance=advance)


@pytest.mark.parametrize('ready_at', [18, 59])
def test_slow_stable_startup_gets_full_sixty_seconds(fake, capsys, ready_at):
    fake.clock.ready_at = ready_at
    assert readiness.wait_ready('sentinel-test')
    assert fake.clock.now == ready_at
    output = capsys.readouterr().out
    assert 'stage=ready' in output and 'health=200 status=401' in output
    assert 'SECRET' not in output


@pytest.mark.parametrize('codes,stage', [([200, 200], 'auth'), ([200, 403], 'auth'),
                                       ([401, 401], 'health'), ([503, 401], 'health'),
                                       ([0, 0], 'health')])
def test_wrong_health_or_auth_exhausts_exact_budget(fake, monkeypatch, capsys, codes, stage):
    def run(args, **kwargs):
        if args[1] == 'exec':
            return SimpleNamespace(returncode=0, stdout=json.dumps(codes))
        return fake.run(args, **kwargs)
    monkeypatch.setattr(readiness.subprocess, 'run', run)
    assert not readiness.wait_ready('sentinel-test')
    assert fake.clock.now == 60
    assert f'stage={stage}' in capsys.readouterr().out


@pytest.mark.parametrize('operation', ['inspect', 'exec'])
@pytest.mark.parametrize('failure', ['timeout', 'error', 'invalid'])
def test_docker_failures_are_bounded_and_sanitized(fake, monkeypatch, capsys, operation, failure):
    def run(args, **kwargs):
        if args[1] != operation:
            return fake.run(args, **kwargs)
        if failure == 'timeout':
            fake.advance(kwargs['timeout'])
            raise subprocess.TimeoutExpired(args, kwargs['timeout'], output='SECRET', stderr='SECRET')
        if failure == 'error':
            return SimpleNamespace(returncode=1, stdout='SECRET', stderr='SECRET')
        return SimpleNamespace(returncode=0, stdout='SECRET', stderr='SECRET')
    monkeypatch.setattr(readiness.subprocess, 'run', run)
    assert not readiness.wait_ready('sentinel-test')
    assert fake.clock.now == 60
    output = capsys.readouterr().out
    assert f'stage={"probe" if operation == "exec" else "inspect"}_' in output
    assert 'SECRET' not in output


@pytest.mark.parametrize('changes,stage', [({'oom': True}, 'container_oom'),
    ({'status': 'exited', 'exit': 1}, 'container_stopped'),
    ({'status': 'dead'}, 'container_stopped'),
    ({'status': 'restarting'}, 'container_restarted'),
    ({'restarts': 1}, 'container_restarted')])
@pytest.mark.parametrize('after_probe', [False, True])
def test_failed_container_is_rejected_promptly(fake, monkeypatch, capsys, changes, stage, after_probe):
    inspections = 0
    def run(args, **kwargs):
        nonlocal inspections
        result = fake.run(args, **kwargs)
        if args[1] == 'inspect':
            inspections += 1
            if not after_probe or inspections == 2:
                result.stdout = json.dumps({**json.loads(result.stdout), **changes})
        return result
    monkeypatch.setattr(readiness.subprocess, 'run', run)
    assert not readiness.wait_ready('sentinel-test')
    assert fake.clock.now == 0
    assert stage in capsys.readouterr().out


@pytest.mark.parametrize('operation,stage', [('inspect', 'inspect'), ('exec', 'probe')])
def test_real_hung_client_is_terminated_at_remaining_deadline(monkeypatch, capsys, operation, stage):
    real_run = subprocess.run
    def run(args, **kwargs):
        if args[1] != operation:
            return SimpleNamespace(returncode=0, stdout=json.dumps({
                'status': 'running', 'oom': False, 'exit': 0, 'restarts': 0}))
        return real_run([sys.executable, '-c', 'import time; time.sleep(10)'], **kwargs)
    monkeypatch.setattr(readiness.subprocess, 'run', run)
    start = time.monotonic()
    assert not readiness.wait_ready('sentinel-test', timeout=0.15)
    assert time.monotonic() - start < 2
    assert f'{stage}_docker_timeout' in capsys.readouterr().out


def test_slow_docker_calls_use_remaining_budget_not_attempt_count(fake, monkeypatch, capsys):
    def run(args, **kwargs):
        result = fake.run(args, **kwargs)
        fake.advance(min(4, kwargs['timeout']))
        if args[1] == 'exec':
            result.stdout = '[0, 0]'
        return result
    monkeypatch.setattr(readiness.subprocess, 'run', run)
    assert not readiness.wait_ready('sentinel-test')
    assert fake.clock.now == 60
    assert any(kwargs['timeout'] < 5 for _, kwargs in fake.calls)
    assert 'elapsed_ms=60000' in capsys.readouterr().out


@pytest.mark.parametrize('codes', [[200, 401], [302, 401], [200, 200], [503, 403]])
def test_inner_probe_emits_only_numeric_codes(monkeypatch, capsys, codes):
    urls = []
    def open_url(url, timeout):
        urls.append(url)
        assert 0 < timeout <= 2
        code = codes[len(urls) - 1]
        if code != 200:
            raise urllib.error.HTTPError(url, code, 'SECRET', {}, None)
        class Response:
            status = code
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass
        return Response()
    def build_opener(*handlers):
        assert isinstance(handlers[0], urllib.request.ProxyHandler)
        assert handlers[0].proxies == {}
        assert handlers[1].redirect_request(None) is None
        return SimpleNamespace(open=open_url)
    monkeypatch.setattr(urllib.request, 'build_opener', build_opener)
    monkeypatch.setattr(sys, 'argv', ['-c', '4'])
    exec(readiness.PROBE, {})
    assert urls == ['http://127.0.0.1:7331/health', 'http://127.0.0.1:7331/api/status']
    assert capsys.readouterr().out.strip() == json.dumps(codes)


def test_inner_probe_does_not_start_second_request_after_deadline(fake, monkeypatch, capsys):
    def open_url(url, timeout):
        assert url.endswith('/health') and timeout == 2
        fake.advance(4)
        raise TimeoutError('SECRET')
    monkeypatch.setattr(urllib.request, 'build_opener', lambda *args: SimpleNamespace(open=open_url))
    monkeypatch.setattr(sys, 'argv', ['-c', '4'])
    exec(readiness.PROBE, {})
    assert capsys.readouterr().out.strip() == '[0, 0]'


def test_gateway_failure_reports_safe_stage_only(tmp_path):
    (tmp_path / 'activate_customer_gateway.sh').write_text('echo SECRET; echo SECRET >&2; exit 1\n')
    source = (GCP / 'restart_customer.sh').read_text()
    block = source[source.index('if ! bash "$SCRIPT_DIR/activate_customer_gateway.sh"'):]
    result = subprocess.run(['bash', '-c', block], capture_output=True, text=True,
                            env={'SCRIPT_DIR': str(tmp_path), 'CUSTOMER_ID': 'test'})
    assert result.returncode == 1
    assert result.stderr.strip() == 'ERROR: restart stage=gateway_activation result=failed'
    assert not result.stdout
