"""Bounded local readiness checks; never forward Docker or HTTP diagnostics."""
import json
import subprocess
import sys
import time


PROBE = r'''
import json, time, urllib.request, urllib.error
deadline = time.monotonic() + float(__import__('sys').argv[1])
codes = []
# Do not follow redirects or use proxy environment variables for local probes.
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
for path in ('/health', '/api/status'):
    code = 0
    remaining = deadline - time.monotonic()
    if remaining > 0:
        try:
            with opener.open('http://127.0.0.1:7331' + path,
                             timeout=min(2, remaining)) as response:
                code = response.status
        except urllib.error.HTTPError as error:
            code = error.code
            error.close()
        except Exception:
            pass
    codes.append(code)
print(json.dumps(codes))
'''

INSPECT = ('{"status":{{json .State.Status}},"oom":{{json .State.OOMKilled}},'
           '"exit":{{.State.ExitCode}},"restarts":{{.RestartCount}}}')


def wait_ready(container, timeout=60):
    start = time.monotonic()
    deadline = start + timeout
    stage = 'deadline'
    health = auth = attempts = 0
    state = 'unknown'
    exit_code = restarts = 0
    oom = False

    def docker(args):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError('deadline')
        try:
            result = subprocess.run(['docker', *args], capture_output=True, text=True,
                                    timeout=min(5, remaining), check=False)
        except subprocess.TimeoutExpired:
            raise RuntimeError('docker_timeout') from None
        except OSError:
            raise RuntimeError('docker_error') from None
        except UnicodeError:
            raise RuntimeError('invalid_result') from None
        if result.returncode:
            raise RuntimeError('docker_error')
        try:
            return json.loads(result.stdout)
        except (ValueError, TypeError):
            raise RuntimeError('invalid_result') from None

    def inspect():
        nonlocal state, oom, exit_code, restarts
        data = docker(['inspect', '--format', INSPECT, container])
        if (not isinstance(data, dict) or type(data.get('oom')) is not bool
                or type(data.get('exit')) is not int or type(data.get('restarts')) is not int):
            raise RuntimeError('invalid_result')
        state = data.get('status')
        if state not in ('created', 'running', 'paused', 'restarting', 'removing', 'exited', 'dead'):
            state = 'unknown'
            raise RuntimeError('invalid_result')
        oom, exit_code, restarts = data['oom'], data['exit'], data['restarts']
        if oom:
            raise RuntimeError('container_oom')
        if restarts or state == 'restarting':
            raise RuntimeError('container_restarted')
        if state != 'running':
            raise RuntimeError('container_stopped')

    ready = False
    while time.monotonic() < deadline:
        attempts += 1
        try:
            stage = 'inspect'
            inspect()
            stage = 'probe'
            codes = docker(['exec', container, 'python3', '-c', PROBE,
                            str(min(4, max(0, deadline - time.monotonic())))])
            if (not isinstance(codes, list) or len(codes) != 2
                    or any(type(code) is not int or not 0 <= code <= 599 for code in codes)):
                raise RuntimeError('invalid_result')
            health, auth = codes
            stage = 'health' if health != 200 else 'auth'
            if health == 200 and auth == 401:
                stage = 'inspect'
                inspect()  # A successful HTTP response must not hide a restart.
                if time.monotonic() < deadline:
                    ready, stage = True, 'ready'
                    break
        except RuntimeError as error:
            stage += '_' + str(error)
            if str(error).startswith('container_'):
                break
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(1, remaining))
    print(f'readiness result={"ready" if ready else "failed"} stage={stage} '
          f'elapsed_ms={int((time.monotonic() - start) * 1000)} attempts={attempts} '
          f'health={health} status={auth} container={state} oom={int(oom)} '
          f'exit={exit_code} restarts={restarts}', flush=True)
    return ready


if __name__ == '__main__':
    sys.exit(0 if wait_ready(sys.argv[1]) else 1)
