#!/usr/bin/env python3
"""
RiskRaven Arckon Agent — distributed device scanner

Runs local AI security checks on a schedule and reports results to a
central Sentinel server. Designed to be installed as a system service
(systemd, launchd, Windows Service, Intune) on every device you want
to audit.

Usage:
  python3 agent.py --server http://10.0.1.50:7331 --token <tok>
  python3 agent.py --daemon --interval 7200
  python3 agent.py --config /etc/sentinel/agent_config.json --once
  python3 agent.py --scan-only          # local scan, no reporting

Config file (agent_config.json):
  {
    "server":           "http://10.0.1.50:7331",
    "token":            "legacy bootstrap token for signed releases only",
    "device_enrollment_token": "optional one-shot operator enrollment grant",
    "device_token":     "device credential persisted after enrollment",
    "target":           "~",
    "profile":          "default",
    "interval":         7200
  }

Environment overrides:
  SENTINEL_SERVER       — server URL
  SENTINEL_AGENT_TOKEN  — legacy signed-release bootstrap token
  SENTINEL_DEVICE_ENROLLMENT_TOKEN — one-shot operator enrollment grant
"""
import sys
if sys.version_info < (3, 10):
    sys.exit(
        "RiskRaven Arckon requires Python 3.10 or later.\n"
        f"Running: Python {sys.version.split()[0]}\n"
        "Install: https://python.org/downloads/"
    )
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

import argparse
import base64
import hashlib
import io
import json
import logging
import os
import platform
import re
import signal
import socket
import ssl
import subprocess
import tarfile
import tempfile
import time
import shutil
import threading
from pathlib import Path, PurePosixPath
from urllib import error as _urlerr
from urllib import request as _urlreq
from urllib.parse import quote, urlparse
import certifi
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from arckon_version import VERSION

# When running as a Nuitka onefile compiled binary, __file__ points to a temp
# directory, not the directory where the binary actually is. Use sys.argv[0]
# to find the executable location instead.
_exec_path = Path(sys.argv[0]).resolve()
ROOT = _exec_path.parent if _exec_path.is_file() else Path(__file__).parent
DEFAULT_CONFIG = ROOT / 'agent_config.json'
_PROCESS_NAME = 'sentinel-agent'
UPDATE_PRODUCT = 'sentinel-agent'
_WINDOWS_SERVICE_NAME = 'ArckonAgent'
PINNED_UPDATE_PUBLIC_KEY_DER_B64 = 'MCowBQYDK2VwAyEAxQSQJT9gaFKKcPEy7nPM7Bdk0fT8LXNDIsQkw1qfLyw='
_UPDATE_MANIFEST_KEYS = frozenset({'product', 'version', 'artifact', 'sha256', 'size', 'platform'})
_VERSION_RE = re.compile(r'^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$')
_HTTPS_CONTEXT = ssl.create_default_context(cafile=certifi.where())
_UPDATE_CHECK_INTERVAL = 3600


def _urlopen(request, timeout: int):
    """Open URLs with certifi so compiled macOS agents trust public HTTPS CAs."""
    return _urlreq.urlopen(request, timeout=timeout, context=_HTTPS_CONTEXT)


def _set_process_name() -> None:
    """Rename the process so it shows as 'sentinel-agent' in Activity Monitor,
    ps, top, Task Manager, etc. — not as 'python3' or 'python.exe'."""
    import ctypes
    import ctypes.util

    sys.argv[0] = _PROCESS_NAME  # affects ps on some systems

    system = __import__('platform').system()

    if system == 'Darwin':
        try:
            libc = ctypes.CDLL(ctypes.util.find_library('c'), use_errno=True)
            libc.setproctitle(b'sentinel-agent')
        except Exception:
            pass

    elif system == 'Linux':
        try:
            ctypes.CDLL('libc.so.6', use_errno=True).prctl(
                15, b'sentinel-agent', 0, 0, 0)  # PR_SET_NAME = 15
        except Exception:
            pass

    elif system == 'Windows':
        try:
            ctypes.windll.kernel32.SetConsoleTitleW('sentinel-agent')
        except Exception:
            pass

logging.basicConfig(
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%H:%M:%S',
    level=logging.INFO,
)
log = logging.getLogger('sentinel-agent')


# ── Device identity ────────────────────────────────────────────────────────────

def _hardware_seed() -> str:
    """Return a stable platform hardware identifier that survives network changes."""
    # macOS: IOPlatformUUID — motherboard UUID, never changes
    if sys.platform == 'darwin':
        try:
            out = subprocess.run(
                ['ioreg', '-rd1', '-c', 'IOPlatformExpertDevice'],
                capture_output=True, text=True, timeout=5,
            ).stdout
            for line in out.splitlines():
                if 'IOPlatformUUID' in line and '=' in line:
                    val = line.split('=', 1)[1].strip().strip('"')
                    if val:
                        return val
        except Exception:
            pass

    # Windows: MachineGuid from registry (written at OS install, stable)
    if sys.platform == 'win32':
        try:
            import winreg
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                 r'SOFTWARE\Microsoft\Cryptography')
            guid, _ = winreg.QueryValueEx(key, 'MachineGuid')
            if guid:
                return guid
        except Exception:
            pass

    # Linux: /etc/machine-id (systemd, written at first boot)
    for mid_path in ('/etc/machine-id', '/var/lib/dbus/machine-id'):
        try:
            val = Path(mid_path).read_text().strip()
            if val:
                return val
        except OSError:
            pass

    # Fallback: MAC address (may change between interfaces — last resort)
    try:
        import uuid as _uuid
        node = _uuid.getnode()
        if not (node & (1 << 40)):
            return ':'.join(f'{(node >> i) & 0xff:02x}' for i in range(0, 48, 8))
    except Exception:
        pass
    return socket.gethostname()


def _device_id() -> str:
    """Stable 16-char hex ID. Persisted to disk so containers/VMs get a consistent ID."""
    # Explicit override for containers and K8s — set SENTINEL_DEVICE_ID to a stable
    # value (e.g. derived from pod name or container name) to avoid ID churn on restart.
    explicit = os.environ.get('SENTINEL_DEVICE_ID', '').strip()
    if explicit:
        return hashlib.sha256(explicit.encode()).hexdigest()[:16]

    id_file = ROOT / 'output' / '.device_id'
    if id_file.exists():
        try:
            stored = id_file.read_text().strip()
            if len(stored) == 16 and stored.isalnum():
                return stored
        except OSError:
            pass
    # SENTINEL_HOSTNAME lets K8s/containers pass a stable name (e.g. NODE_NAME)
    # into the hardware seed so the generated ID is deterministic even without a
    # persistent volume.
    seed_hint = os.environ.get('SENTINEL_HOSTNAME', '').strip()
    seed = f'{seed_hint}:{_hardware_seed()}' if seed_hint else _hardware_seed()
    new_id = hashlib.sha256(seed.encode()).hexdigest()[:16]
    try:
        id_file.parent.mkdir(parents=True, exist_ok=True)
        id_file.write_text(new_id)
    except OSError:
        pass
    return new_id


# ── Config loading ─────────────────────────────────────────────────────────────

def load_config(path: Path | None = None) -> dict:
    path = path or DEFAULT_CONFIG
    cfg: dict = {}
    if path.exists():
        try:
            cfg = json.loads(path.read_text())
        except Exception as e:
            log.warning('Could not parse config %s: %s', path, e)
    if os.environ.get('SENTINEL_SERVER'):
        cfg['server'] = os.environ['SENTINEL_SERVER']
    if os.environ.get('SENTINEL_AGENT_TOKEN'):
        cfg['token'] = os.environ['SENTINEL_AGENT_TOKEN']
    if os.environ.get('SENTINEL_DEVICE_ENROLLMENT_TOKEN'):
        cfg['device_enrollment_token'] = os.environ['SENTINEL_DEVICE_ENROLLMENT_TOKEN']
    if cfg.get('device_token'):
        cfg['token'] = cfg['device_token']
    cfg['_config_path'] = str(path)
    return cfg


def _ensure_device_credential(config: dict) -> bool:
    """Enroll once and commit the device credential before permitting ordinary traffic."""
    device_token = config.get('device_token')
    if isinstance(device_token, str) and re.fullmatch(r'[A-Za-z0-9_-]{32,256}', device_token):
        config['token'] = device_token
        return True
    enrollment_token = config.get('device_enrollment_token')
    if not isinstance(enrollment_token, str) or not enrollment_token.strip():
        log.warning('Device credential unavailable; operator enrollment grant required; ordinary traffic disabled')
        return False

    grant_fingerprint = hashlib.sha256(enrollment_token.encode('utf-8')).hexdigest()
    state = config.get('_device_enrollment_state', {})
    if state.get('grant_fingerprint') != grant_fingerprint:
        state = {'grant_fingerprint': grant_fingerprint, 'retry_at': 0,
                 'retry_delay': 60, 'recovery_required': False}
        config['_device_enrollment_state'] = state
    now = time.monotonic()
    if state['recovery_required'] or now < state['retry_at']:
        return False

    temporary_path = None
    credential_received = False
    try:
        server = config.get('server', '').rstrip('/')
        parsed = urlparse(server)
        allow_http = os.environ.get('SENTINEL_ALLOW_HTTP_UPDATE', '').lower() in ('1', 'true', 'yes')
        if (parsed.scheme != 'https' and not (allow_http and parsed.scheme == 'http')
                or not parsed.hostname or parsed.username or parsed.password
                or parsed.query or parsed.fragment):
            raise ValueError('invalid enrollment server')
        # Validate the existing operator-selected config before consuming a grant.
        config_path = Path(config['_config_path'])
        if config_path.is_symlink() or not config_path.is_file():
            raise ValueError('invalid config path')
        config_path = config_path.parent.resolve(strict=True) / config_path.name
        persisted = json.loads(config_path.read_text(encoding='utf-8'))
        if not isinstance(persisted, dict):
            raise ValueError('invalid config')
        device_id = _device_id()
        req = _urlreq.Request(
            f'{server}/api/agent/enroll', method='POST',
            data=json.dumps({'device_id': device_id}).encode('utf-8'),
            headers={'Authorization': f'Bearer {enrollment_token}',
                     'Content-Type': 'application/json',
                     'User-Agent': f'sentinel-agent/{VERSION}'})
        opener = _urlreq.build_opener(
            _NoRedirect(), _urlreq.HTTPSHandler(context=_HTTPS_CONTEXT))
        with opener.open(req, timeout=30) as resp:
            if not 200 <= resp.status < 300:
                raise _urlerr.HTTPError(req.full_url, resp.status, 'enrollment refused', {}, None)
            body = resp.read(65537)
        if len(body) > 65536:
            raise ValueError('enrollment response too large')
        result = json.loads(body)
        if (not isinstance(result, dict)
                or set(result) != {'device_id', 'customer_id', 'client_org_id', 'device_token'}
                or result['device_id'] != device_id):
            raise ValueError('invalid enrollment response')
        for key in ('customer_id', 'client_org_id'):
            value = result[key]
            if key == 'client_org_id' and value is None:
                continue
            if (not isinstance(value, str) or not value.strip() or len(value) > 256
                    or any(ord(c) < 32 or ord(c) == 127 for c in value)):
                raise ValueError('invalid enrollment scope')
        device_token = result['device_token']
        if not isinstance(device_token, str) or not re.fullmatch(r'[A-Za-z0-9_-]{32,256}', device_token):
            raise ValueError('invalid device credential')
        credential_received = True
        persisted.update(device_token=device_token, token=device_token)
        persisted.pop('device_enrollment_token', None)
        fd, temporary_path = tempfile.mkstemp(prefix='.agent-enrollment-', dir=config_path.parent)
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            os.chmod(temporary_path, 0o600)
            json.dump(persisted, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, config_path)
        temporary_path = None
    except Exception as error:
        retryable = (not credential_received and (
            isinstance(error, (OSError, _urlerr.URLError))
            and (not isinstance(error, _urlerr.HTTPError)
                 or error.code in (429, 500, 502, 503, 504))))
        state['recovery_required'] = not retryable
        state['retry_at'] = time.monotonic() + state['retry_delay']
        state['retry_delay'] = min(state['retry_delay'] * 2, 300)
        # A lost response or failed disk commit may already have consumed the grant.
        log.warning('Device enrollment failed; grant may be consumed; request a new admin grant; no bootstrap fallback')
        if state['recovery_required']:
            log.warning('Device enrollment recovery required; automatic retries stopped until operator recovery')
        return False
    finally:
        if temporary_path is not None:
            try:
                os.unlink(temporary_path)
            except OSError:
                pass
    config.update(device_token=device_token, token=device_token)
    config.pop('device_enrollment_token', None)
    config.pop('_device_enrollment_state', None)
    return True


# ── Local scan ─────────────────────────────────────────────────────────────────

_SCANNER_TERMINATE_GRACE = 5
_SCANNER_KILL_GRACE = 2


def _run_scanner(cmd, *, timeout, capture_output=True, **kwargs):
    # POSIX only: own the wrapper/payload group, allowing wrapper cleanup on TERM.
    # Windows retains subprocess.run behavior; this is not a Windows tree fix.
    if os.name != 'posix':
        return subprocess.run(cmd, timeout=timeout, capture_output=capture_output, **kwargs)
    if capture_output:
        kwargs.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    proc = subprocess.Popen(cmd, start_new_session=True, **kwargs)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)
    except BaseException:
        # Once spawned, every failure (including decoding and interruption) owns
        # cleanup. Cleanup failures must never replace the original exception.
        cleanup_failed = False

        def cleanup_step(operation, *args, **kw):
            nonlocal cleanup_failed
            try:
                operation(*args, **kw)
                return True
            except (ProcessLookupError, subprocess.TimeoutExpired):
                return False
            except BaseException:
                cleanup_failed = True
                return False

        try:
            deadline = time.monotonic() + _SCANNER_TERMINATE_GRACE
            cleanup_step(os.killpg, proc.pid, signal.SIGTERM)
            cleanup_step(proc.communicate, timeout=max(0, deadline - time.monotonic()))
            # Pipes/leader may exit before a TERM-resistant descendant. Give the
            # whole group its grace even when communicate returned or failed.
            while True:
                cleanup_step(proc.poll)  # Reap even if an escaped child holds pipes.
                try:
                    os.killpg(proc.pid, 0)
                except ProcessLookupError:
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(0.05, remaining))
        except BaseException:
            cleanup_failed = True
        finally:
            cleanup_step(os.killpg, proc.pid, signal.SIGKILL)
            # Escaped descendants can hold pipes. Bound drain/reap independently
            # of EOF or decoding errors; never remove onefile directories here.
            cleanup_step(proc.communicate, timeout=_SCANNER_KILL_GRACE)
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    cleanup_step(stream.close)
            reaped = cleanup_step(proc.wait, timeout=_SCANNER_KILL_GRACE)
        if cleanup_failed or not reaped:
            try:
                log.warning('Scanner cleanup encountered an error or exceeded its reap deadline')
            except BaseException:
                pass
        raise


def run_scan(target: str, profile: str) -> dict | None:
    """
    Run a config-mode Sentinel scan and return the parsed JSON report.
    Captures stdout (JSON) separately from stderr (progress output).
    """
    audit_script = ROOT / 'audit.py'
    audit_binary = ROOT / ('audit.exe' if sys.platform == 'win32' else 'audit')
    audit_dist_binary = ROOT / 'audit.dist' / ('audit.exe' if sys.platform == 'win32' else 'audit')

    # Use compiled binary if available, fall back to audit.dist (standalone Nuitka), then Python script
    if audit_binary.exists() and os.access(audit_binary, os.X_OK):
        cmd = [
            str(audit_binary),
            '--mode', 'config',
            '--target', target,
            '--profile', profile,
            '--output', 'json',
            '--quiet',
        ]
    elif audit_dist_binary.exists() and os.access(audit_dist_binary, os.X_OK):
        cmd = [
            str(audit_dist_binary),
            '--mode', 'config',
            '--target', target,
            '--profile', profile,
            '--output', 'json',
            '--quiet',
        ]
    elif audit_script.exists():
        cmd = [
            sys.executable, str(audit_script),
            '--mode', 'config',
            '--target', target,
            '--profile', profile,
            '--output', 'json',
            '--quiet',
        ]
    else:
        log.error('Neither audit binary, audit.dist/audit, nor audit.py found at %s', ROOT)
        return None
    log.info('Scan: %s', ' '.join(cmd))

    try:
        proc = _run_scanner(
            cmd, capture_output=True, text=True, encoding='utf-8',
            timeout=300, cwd=str(ROOT),
        )
    except subprocess.TimeoutExpired:
        log.error('Scan timed out after 300 s')
        return None
    except Exception as e:
        log.error('Failed to launch scan: %s', e)
        return None

    # audit.py exits 1 when findings exist (standard scanner behavior).
    # Only treat it as a fatal error if there's no JSON on stdout.
    stdout = proc.stdout.strip()
    if not stdout:
        log.error('Scan produced no output (exit %d): %s',
                  proc.returncode, (proc.stderr or '')[-400:])
        return None

    # Find the first '{' — audit.py should only write JSON to stdout when --output json
    # is set, but guard against any stray preamble lines.
    json_start = stdout.find('{')
    if json_start > 0:
        log.debug('Stripping %d bytes of non-JSON preamble from audit stdout', json_start)
        stdout = stdout[json_start:]
    try:
        return json.loads(stdout)
    except json.JSONDecodeError as e:
        log.error('Could not parse scan JSON (exit %d): %s\nOutput: %s\nStderr: %s',
                  proc.returncode, e, stdout[:300], (proc.stderr or '')[-200:])
        return None


# ── Reporting ──────────────────────────────────────────────────────────────────

def report_mcp(results: list, config: dict, device_id: str, hostname: str) -> bool:
    """POST MCP server discoveries to the central server."""
    if not _ensure_device_credential(config):
        return False
    server = config.get('server', '').rstrip('/')
    if not server:
        return True
    token = config['device_token']
    headers: dict[str, str] = {'Content-Type': 'application/json',
                               'User-Agent': f'sentinel-agent/{VERSION}'}
    if token:
        headers['Authorization'] = f'Bearer {token}'
    url = f'{server}/api/agent/mcp'
    batches = [results[i:i + 10] for i in range(0, len(results), 10)] or [[]]
    for batch in batches:
        payload = json.dumps({'device_id': device_id, 'hostname': hostname, 'results': batch}).encode()
        if len(payload) > 1024 * 1024:
            log.warning('MCP report batch exceeds server limit')
            return False
        try:
            req = _urlreq.Request(url, data=payload, headers=headers, method='POST')
            with _urlopen(req, timeout=30) as resp:
                if not 200 <= resp.status < 300:
                    log.warning('MCP report: server returned HTTP %s', resp.status)
                    return False
        except _urlerr.URLError as e:
            log.warning('MCP report connection error: %s', e.reason)
            return False
        except Exception as e:
            log.warning('MCP report error: %s', e)
            return False
    log.info('MCP report accepted (%d servers)', len(results))
    return True


def report_discovery(results: list, config: dict, device_id: str, hostname: str) -> bool:
    """POST subnet discovery results to the central server."""
    if not _ensure_device_credential(config):
        return False
    server = config.get('server', '').rstrip('/')
    if not server:
        return True
    token = config['device_token']
    payload = json.dumps({
        'device_id': device_id,
        'hostname':  hostname,
        'results':   results,
    }).encode()
    headers: dict[str, str] = {
        'Content-Type':   'application/json',
        'Content-Length': str(len(payload)),
        'User-Agent':     f'sentinel-agent/{VERSION}',
    }
    if token:
        headers['Authorization'] = f'Bearer {token}'
    url = f'{server}/api/agent/discovery'
    try:
        req = _urlreq.Request(url, data=payload, headers=headers, method='POST')
        with _urlopen(req, timeout=30) as resp:
            if 200 <= resp.status < 300:
                log.info('Discovery report accepted (%d results)', len(results))
                return True
            log.warning('Discovery report: server returned HTTP %s', resp.status)
    except _urlerr.URLError as e:
        log.warning('Discovery report connection error: %s', e.reason)
    except Exception as e:
        log.warning('Discovery report error: %s', e)
    return False


def report_network_assets(results: list, config: dict, device_id: str, hostname: str,
                          scan: dict | None = None) -> bool:
    """POST passive neighbor-cache observations to the separate asset inventory."""
    if not _ensure_device_credential(config):
        return False
    server = config.get('server', '').rstrip('/')
    if not server:
        return True
    payload = json.dumps({'device_id': device_id, 'hostname': hostname, 'results': results, 'scan': scan or {}}).encode()
    headers = {'Content-Type': 'application/json', 'Content-Length': str(len(payload)),
               'User-Agent': f'sentinel-agent/{VERSION}'}
    headers['Authorization'] = f"Bearer {config['device_token']}"
    try:
        req = _urlreq.Request(f'{server}/api/agent/network-assets', data=payload, headers=headers, method='POST')
        with _urlopen(req, timeout=30) as resp:
            if 200 <= resp.status < 300:
                log.info('Passive network asset report accepted (%d observations)', len(results))
                return True
    except Exception as e:
        log.warning('Passive network asset report error: %s', e)
    return False


def collect_and_report_passive_network_assets(config: dict, device_id: str, hostname: str,
                                              collector=None) -> bool:
    """Collect neighbor-cache observations and always report the scan outcome."""
    try:
        if collector is None:
            from network_inventory import collect_passive_neighbors
            collector = collect_passive_neighbors
        results = collector()
        count = len(results)
        scan = {
            'type': 'passive_neighbors',
            'scope': 'local neighbor cache',
            'status': 'complete',
            'detail': f'{count} host(s) observed' if count else 'No hosts in the local neighbor cache',
        }
        return report_network_assets(results, config, device_id, hostname, scan)
    except Exception as e:
        log.error('Passive network asset discovery error: %s', e)
        return report_network_assets([], config, device_id, hostname, {
            'type': 'passive_neighbors',
            'scope': 'local neighbor cache',
            'status': 'failed',
            'detail': f'Passive collection failed: {e}'[:500],
        })


# ── Protected Files access-event reporting ───────────────────────────────────

def post_access_events(events: list, config: dict) -> bool:
    """POST a batch of protected-file access events to the server.

    FedRAMP SC-8: transmitted over HTTPS. FedRAMP AU-12: events generated
    by the platform collector are forwarded to the central server for
    alerting and audit. Rate limited to 100 events per batch server-side.
    """
    if not _ensure_device_credential(config):
        return False
    if not events:
        return True
    server = config.get('server', '').rstrip('/')
    if not server:
        return True
    payload = json.dumps({'events': events[:100]}).encode()
    headers = {
        'Content-Type': 'application/json',
        'Content-Length': str(len(payload)),
        'User-Agent': f'sentinel-agent/{VERSION}',
    }
    headers['Authorization'] = f"Bearer {config['device_token']}"
    url = f'{server}/api/agent/access-events'
    try:
        req = _urlreq.Request(url, data=payload, headers=headers, method='POST')
        with _urlopen(req, timeout=30) as resp:
            if 200 <= resp.status < 300:
                log.info('Access events accepted (%d events)', len(events[:100]))
                return True
            log.warning('Access events: server returned HTTP %s', resp.status)
    except Exception as e:
        log.warning('Access events report error: %s', e)
    return False


def _start_access_event_reporter(queue, config: dict) -> threading.Thread:
    """Start a background thread that posts access events immediately.

    Protected-files alerts must be near-instant — waiting for the next scan
    cycle (up to 15 minutes) defeats the purpose of real-time AI access
    monitoring. This thread drains the queue every 3 seconds and posts
    any matching events to the server without waiting for a scan.
    """
    stop = threading.Event()

    def _reporter_loop():
        log.info('Access event reporter thread started (3s poll)')
        while not stop.is_set():
            try:
                if queue is not None and len(queue) > 0:
                    events = queue.drain(limit=100)
                    if events:
                        log.info('Posting %d access event(s) to server', len(events))
                        post_access_events(events, config)
            except Exception as e:
                log.warning('Access event reporter error (non-fatal): %s', e)
            stop.wait(3)

    t = threading.Thread(target=_reporter_loop, name='access-event-reporter', daemon=True)
    t.start()
    t._stop_event = stop  # noqa: SLF001 — caller stops via _stop_access_event_reporter
    return t


def _stop_access_event_reporter(t: threading.Thread | None) -> None:
    if t and hasattr(t, '_stop_event'):
        t._stop_event.set()  # noqa: SLF001


def start_access_collector(config: dict, device_id: str, hostname: str):
    """Start the platform-appropriate protected-files access collector.

    Returns (collector, queue) or (None, None) if the platform is not
    supported or no protected paths are configured. The collector runs
    in a daemon thread; a separate reporter thread drains and posts
    events to the server every 3 seconds for near-instant alerting.

    FedRAMP SI-4: continuous system monitoring for AI access to protected
    resources. The collector is purely additive — if it fails to start,
    the agent continues normal scan operations.
    """
    protected_paths = config.get('protected_paths', [])
    if not protected_paths:
        return None, None
    platform = _platform_key()
    try:
        from monitors.base import EventQueue
        queue = EventQueue(max_size=5000)
        if platform == 'linux':
            from monitors.linux import LinuxCollector as Collector
        elif platform == 'windows':
            from monitors.windows import WindowsCollector as Collector
        elif platform == 'macos':
            from monitors.macos_esf import MacOSESCollector as Collector
        else:
            log.info('Protected-files monitoring not supported on platform %s', platform)
            return None, None
        collector = Collector(
            device_id=device_id, hostname=hostname, platform=platform,
            protected_paths=protected_paths, queue=queue)
        collector.start()
        log.info('Protected-files collector started (%s, %d protected paths)',
                 platform, len(protected_paths))
        return collector, queue
    except Exception as e:
        log.warning('Protected-files collector failed to start: %s', e)
        return None, None


def _platform_key() -> str:
    """Return 'linux', 'windows', or 'macos'."""
    import platform as _pf
    system = _pf.system().lower()
    if system == 'darwin':
        return 'macos'
    return system


def _apply_token_update(config: dict, new_token: str) -> None:
    """Update legacy bootstrap configs only; device-bound rotation is not supported."""
    if config.get('device_token'):
        log.warning('Legacy token update rejected; device credential rotation is not supported')
        return
    config_path = Path(config.get('_config_path', DEFAULT_CONFIG))
    try:
        existing: dict = {}
        if config_path.exists():
            try:
                existing = json.loads(config_path.read_text(encoding='utf-8'))
            except Exception:
                pass
        existing['token'] = new_token
        config_path.write_text(json.dumps(existing, indent=2), encoding='utf-8')
        config['token'] = new_token
        log.info('Token rotated: config updated')
    except Exception as e:
        log.error('Failed to persist token update: %s', e)


def report_to_server(report: dict, config: dict,
                     device_id: str, hostname: str) -> bool:
    """POST the scan report to the central Sentinel server."""
    if not _ensure_device_credential(config):
        return False
    server = config.get('server', '').rstrip('/')
    if not server:
        log.warning('No server configured — scan-only mode')
        return True

    token = config['device_token']
    payload_dict = {
        'device_id':     device_id,
        'hostname':      hostname,
        'platform':      platform.system(),
        'agent_version': VERSION,
        'report':        report,
    }
    payload = json.dumps(payload_dict).encode()

    headers: dict[str, str] = {
        'Content-Type':   'application/json',
        'Content-Length': str(len(payload)),
        'User-Agent':     f'sentinel-agent/{VERSION}',
    }
    if token:
        headers['Authorization'] = f'Bearer {token}'

    url = f'{server}/api/agent/report'
    for attempt in range(1, 4):
        try:
            req = _urlreq.Request(url, data=payload, headers=headers, method='POST')
            with _urlopen(req, timeout=30) as resp:
                if 200 <= resp.status < 300:
                    try:
                        body = json.loads(resp.read())
                        warn = body.get('warning')
                        if warn:
                            log.warning('SERVER WARNING: %s', warn.get('message', warn))
                        token_upd = body.get('token_update')
                        if token_upd and token_upd.get('token'):
                            _apply_token_update(config, token_upd['token'])
                    except Exception:
                        pass
                    log.info('Report accepted (HTTP %s)', resp.status)
                    return True
                log.warning('Server returned HTTP %s (attempt %d/3)', resp.status, attempt)
        except _urlerr.HTTPError as e:
            if e.code == 429:
                log.warning('Rate limited by server — waiting 65s before retry')
                time.sleep(65)
                continue
            log.warning('HTTP %s from server (attempt %d/3)', e.code, attempt)
        except _urlerr.URLError as e:
            log.warning('Connection error (attempt %d/3): %s', attempt, e.reason)
        except Exception as e:
            log.warning('Unexpected error (attempt %d/3): %s', attempt, e)

        if attempt < 3:
            wait = 2 ** attempt
            log.info('Retry in %ds…', wait)
            time.sleep(wait)

    log.error('Failed to deliver report after 3 attempts')
    return False


# ── Command polling ────────────────────────────────────────────────────────────

def _command_log_label(command: str) -> str:
    """Return a safe command label that never logs set_config secrets."""
    return 'set_config:[redacted]' if command.startswith('set_config:') else command


def poll_for_command(config: dict, device_id: str) -> str | None:
    """Check the server for a pending on-demand command. Returns command string or None."""
    if not _ensure_device_credential(config):
        return None
    server = config.get('server', '').rstrip('/')
    if not server:
        return None
    token = config['device_token']
    url = f'{server}/api/agent/commands/{device_id}'
    headers: dict[str, str] = {'User-Agent': f'sentinel-agent/{VERSION}'}
    if token:
        headers['Authorization'] = f'Bearer {token}'
    try:
        req = _urlreq.Request(url, headers=headers)
        with _urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
            cmd = data.get('command')
            if cmd:
                # set_config can carry a replacement bearer token; never write it to logs.
                log.info('Command received from server: %s', _command_log_label(cmd))
            return cmd
    except _urlerr.HTTPError as e:
        log.warning('Command poll HTTP %s from %s', e.code, server)
        return None
    except _urlerr.URLError as e:
        log.warning('Command poll connection error: %s', e.reason)
        return None
    except Exception as e:
        log.warning('Command poll error: %s', e)
        return None


# ── Self-update ────────────────────────────────────────────────────────────────

class _NoRedirect(_urlreq.HTTPRedirectHandler):
    """Fail rather than allowing a release request to change its destination."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _read_update_url(url: str, headers: dict[str, str], timeout: int = 60) -> bytes:
    opener = _urlreq.build_opener(
        _NoRedirect(), _urlreq.HTTPSHandler(context=_HTTPS_CONTEXT))
    req = _urlreq.Request(url, headers=headers)
    with opener.open(req, timeout=timeout) as resp:
        if not 200 <= resp.status < 300:
            raise ValueError(f'unexpected HTTP status {resp.status}')
        return resp.read()


def _version_tuple(version: str) -> tuple[int, int, int] | None:
    match = _VERSION_RE.fullmatch(version)
    return tuple(int(part) for part in match.groups()) if match else None


def _validate_update_manifest(manifest_bytes: bytes, signature: bytes) -> dict:
    """Verify the signed, exact release manifest before using any of its fields."""
    try:
        public_key = serialization.load_der_public_key(
            base64.b64decode(PINNED_UPDATE_PUBLIC_KEY_DER_B64, validate=True))
        if not isinstance(public_key, Ed25519PublicKey):
            raise ValueError('pinned key is not Ed25519')
        public_key.verify(signature, manifest_bytes)
    except (ValueError, TypeError, InvalidSignature) as e:
        raise ValueError('invalid manifest signature') from e

    try:
        manifest = json.loads(manifest_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError('manifest is not valid JSON') from e
    if not isinstance(manifest, dict) or set(manifest) != _UPDATE_MANIFEST_KEYS:
        raise ValueError('manifest has an invalid schema')
    if manifest.get('platform') not in (None, 'linux', 'macos', 'windows'):
        raise ValueError('manifest platform is invalid')
    if manifest_bytes != json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode('utf-8'):
        raise ValueError('manifest is not canonical JSON')
    if manifest['product'] != UPDATE_PRODUCT:
        raise ValueError('manifest product does not match this agent')
    if not isinstance(manifest['version'], str) or _version_tuple(manifest['version']) is None:
        raise ValueError('manifest version is invalid')
    if not isinstance(manifest['artifact'], str) or not manifest['artifact']:
        raise ValueError('manifest artifact is invalid')
    artifact = PurePosixPath(manifest['artifact'])
    if ('\\' in manifest['artifact'] or artifact.is_absolute()
            or any(part in ('', '.', '..') for part in artifact.parts)):
        raise ValueError('manifest artifact path is unsafe')
    if not isinstance(manifest['sha256'], str) or not re.fullmatch(r'[0-9a-f]{64}', manifest['sha256']):
        raise ValueError('manifest sha256 is invalid')
    if isinstance(manifest['size'], bool) or not isinstance(manifest['size'], int) or manifest['size'] < 0:
        raise ValueError('manifest size is invalid')
    return manifest


def self_update(config: dict) -> bool:
    """Install only a newer, signed release whose artifact verifies exactly."""
    server = config.get('server', '').rstrip('/')
    if not server:
        log.error('self_update: no server configured')
        return False
    parsed_server = urlparse(server)
    # Production deployments MUST use HTTPS. The dev flag below is only for
    # isolated testbeds and should never be enabled for paying customers.
    allow_http = os.environ.get('SENTINEL_ALLOW_HTTP_UPDATE', '').lower() in ('1', 'true', 'yes')
    scheme_ok = parsed_server.scheme == 'https' or (allow_http and parsed_server.scheme == 'http')
    if (not scheme_ok or not parsed_server.hostname
            or parsed_server.username or parsed_server.password
            or parsed_server.query or parsed_server.fragment):
        log.error('self_update: refusing non-HTTPS or malformed update server')
        return False
    token = config.get('token', '')
    headers: dict[str, str] = {'User-Agent': f'sentinel-agent/{VERSION}'}
    if token:
        headers['Authorization'] = f'Bearer {token}'
    try:
        plat = {'Linux': 'linux', 'Darwin': 'macos', 'Windows': 'windows'}.get(platform.system())
        release_url = f'{server}/releases/{plat}' if plat else f'{server}/releases/current'
        manifest_bytes = _read_update_url(f'{release_url}/manifest.json', headers)
        signature = _read_update_url(f'{release_url}/manifest.sig', headers)
        manifest = _validate_update_manifest(manifest_bytes, signature)
        expected_platform = plat or 'linux'
        if manifest.get('platform') != expected_platform:
            log.error('self_update: platform mismatch (expected %s, got %s)',
                      expected_platform, manifest.get('platform'))
            return False
        if _version_tuple(manifest['version']) <= _version_tuple(VERSION):
            log.info('self_update: release %s is not newer than %s', manifest['version'], VERSION)
            return False
        artifact_url = f"{release_url}/{quote(manifest['artifact'], safe='/')}"
        log.info('self_update: downloading verified release %s', manifest['version'])
        data = _read_update_url(artifact_url, headers)
        if len(data) != manifest['size']:
            log.error('self_update: artifact size mismatch')
            return False
        if hashlib.sha256(data).hexdigest() != manifest['sha256']:
            log.error('self_update: artifact hash mismatch')
            return False
        agent_binary_updated = False
        staged_agent_binary: Path | None = None
        live_agent_binary: Path | None = None
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as tar:
            for member in tar.getmembers():
                # strip leading 'sentinel/' prefix from archive paths
                parts = Path(member.name).parts
                if parts and parts[0] == 'sentinel':
                    rel = Path(*parts[1:]) if len(parts) > 1 else None
                else:
                    rel = Path(member.name)
                if rel is None or not member.isfile():
                    continue
                if (rel.is_absolute()
                        or any(p == '..' for p in rel.parts)
                        or member.issym()
                        or member.islnk()):
                    log.warning('self_update: skipping unsafe path %s', member.name)
                    continue
                # Never write over the running agent executable. Windows needs a
                # service-managed swap; POSIX can atomically replace the pathname.
                is_agent_binary = len(rel.parts) == 1 and rel.name.lower() in ('agent', 'agent.exe')
                dest = ROOT / (str(rel) + '.new' if is_agent_binary else str(rel))
                dest.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(member) as src, open(dest, 'wb') as dst:
                    dst.write(src.read())
                # Mark executable bits for compiled binaries
                if rel.name.lower() in ('agent', 'agent.exe', 'audit', 'audit.exe') and len(rel.parts) == 1:
                    dest.chmod(0o755)
                    if is_agent_binary:
                        agent_binary_updated = True
                        staged_agent_binary = dest
                        live_agent_binary = ROOT / rel

        log.info('self_update: bundle extracted — restarting')
        if sys.platform == 'win32' and agent_binary_updated:
            return _restart_windows_service_after_update(staged_agent_binary, live_agent_binary)
        if agent_binary_updated:
            if staged_agent_binary is None or live_agent_binary is None:
                log.error('self_update: staged agent binary is missing')
                return False
            _backup_agent_binary()
            os.replace(staged_agent_binary, live_agent_binary)
        # Replace this process so update checks cannot create a daemon chain.
        # A onefile binary runs its payload in a child process; re-execing its
        # outer executable from that child nests another onefile wrapper. Exit
        # instead and let the service manager start a clean wrapper pair.
        agent_bin = ROOT / ('agent.exe' if sys.platform == 'win32' else 'agent')
        if agent_binary_updated and agent_bin.exists() and os.access(agent_bin, os.X_OK):
            if '__compiled__' in globals() or getattr(sys, 'frozen', False):
                log.info('self_update: executable updated; exiting for service-managed restart')
                os._exit(75)
            os.execv(str(agent_bin), [str(agent_bin)] + sys.argv[1:])
        if '__compiled__' in globals() or getattr(sys, 'frozen', False):
            log.info('self_update: no executable update in bundle; continuing with current compiled agent')
            return True
        os.execv(sys.executable, [sys.executable, str(Path(__file__).resolve())] + sys.argv[1:])
    except Exception as e:
        log.error('self_update failed: %s', e)
        return False


def _update_check_due(last_check: float, now: float) -> bool:
    """Check releases once at daemon startup and then no more than hourly."""
    return last_check <= 0 or now - last_check >= _UPDATE_CHECK_INTERVAL


def _agent_binary_paths() -> tuple[Path, Path, Path]:
    """Return (live, staged, backup) paths for the compiled agent binary."""
    live = ROOT / ('agent.exe' if sys.platform == 'win32' else 'agent')
    staged = ROOT / ('agent.exe.new' if sys.platform == 'win32' else 'agent.new')
    backup = ROOT / ('agent.exe.bak' if sys.platform == 'win32' else 'agent.bak')
    return live, staged, backup


def _backup_agent_binary() -> bool:
    """Copy the current live agent binary to agent.exe.bak / agent.bak."""
    live, _, backup = _agent_binary_paths()
    try:
        if live.is_file() and live.stat().st_size > 0:
            shutil.copy2(str(live), str(backup))
            return True
    except Exception as e:
        log.warning('self_update: could not back up agent binary: %s', e)
    return False


def _restore_agent_binary() -> bool:
    """Repair a missing live agent binary from staged .new or .bak files.

    This is the customer-side safety net: if an AV quarantine, interrupted
    update, or failed rename leaves agent.exe missing, the next service
    start (or daemon startup) can recover without backend intervention.
    """
    live, staged, backup = _agent_binary_paths()
    if live.is_file() and live.stat().st_size > 0:
        return True
    sources = [staged, backup]
    # Also consider dated backups left by the installer/older updates.
    sources += sorted(ROOT.glob('agent.exe.*.bak' if sys.platform == 'win32' else 'agent.*.bak'), reverse=True)
    for src in sources:
        try:
            if src.is_file() and src.stat().st_size > 0:
                shutil.copy2(str(src), str(live))
                live.chmod(0o755)
                log.info('self_update: restored missing agent binary from %s', src)
                return True
        except Exception as e:
            log.warning('self_update: failed to restore agent binary from %s: %s', src, e)
    return False


def _restart_windows_service_after_update(staged: Path | None, live: Path | None) -> bool:
    """Atomically activate a staged Windows agent through the service manager.

    The temporary SYSTEM scheduled task runs a batch script that:
      1. Backs up the current live binary.
      2. Stops the service and waits for the lock to release.
      3. Moves the staged binary into place.
      4. If the move fails or leaves agent.exe missing, restores from backup.
      5. Starts the service only after verifying agent.exe exists.

    A detached child of the service cannot perform this work: Windows kills
    it when ``sc stop`` terminates its parent service. Scheduling it as SYSTEM
    before stopping the service makes the activation independent and prevents
    stranded update files.
    """
    if staged is None or live is None or not staged.is_file():
        log.error('self_update: staged Windows agent binary is missing')
        return False
    _backup_agent_binary()
    script = ROOT / 'activate-agent-update.cmd'
    script.write_text(
        '@echo off\r\n'
        'setlocal enabledelayedexpansion\r\n'
        f'set "LIVE={live}"\r\n'
        f'set "STAGED={staged}"\r\n'
        f'set "BACKUP={live}.bak"\r\n'
        f'set "SVC={_WINDOWS_SERVICE_NAME}"\r\n'
        'set "REPAIRED=0"\r\n'
        'rem Backup current binary before touching it\r\n'
        'if exist "%LIVE%" copy /y "%LIVE%" "%BACKUP%" >nul 2>&1\r\n'
        'rem Stop the service\r\n'
        f'sc stop {_WINDOWS_SERVICE_NAME} >nul 2>&1\r\n'
        f'schtasks /end /tn {_WINDOWS_SERVICE_NAME} >nul 2>&1\r\n'
        'set /a WAITED=0\r\n'
        ':wait_stop\r\n'
        f'sc query {_WINDOWS_SERVICE_NAME} | find "STOPPED" >nul\r\n'
        'if not errorlevel 1 goto stopped\r\n'
        'if %WAITED% GEQ 60 goto update_failed\r\n'
        'ping -n 2 127.0.0.1 >nul\r\n'
        'set /a WAITED+=1\r\n'
        'goto wait_stop\r\n'
        ':stopped\r\n'
        'rem Attempt the swap\r\n'
        'move /y "%STAGED%" "%LIVE%" >nul 2>&1\r\n'
        'if not exist "%LIVE%" set "REPAIRED=1"\r\n'
        'if errorlevel 1 set "REPAIRED=1"\r\n'
        'rem If swap failed or live binary is gone, restore from backup\r\n'
        'if "%REPAIRED%"=="1" (\r\n'
        '    if exist "%BACKUP%" (\r\n'
        '        copy /y "%BACKUP%" "%LIVE%" >nul 2>&1\r\n'
        '        echo %date% %time% [WARN] Update swap failed; restored agent.exe from backup >> "%~dp0arckon-agent.log"\r\n'
        '    ) else (\r\n'
        '        echo %date% %time% [ERROR] Update swap failed and no backup exists >> "%~dp0arckon-agent.log"\r\n'
        '    )\r\n'
        ')\r\n'
        'rem Ensure the binary is executable (best effort)\r\n'
        'if exist "%LIVE%" icacls "%LIVE%" /grant Everyone:RX >nul 2>&1\r\n'
        'rem Start the service only if we have a binary\r\n'
        'if not exist "%LIVE%" goto update_failed\r\n'
        f'    sc start {_WINDOWS_SERVICE_NAME} >nul 2>&1\r\n'
        '    schtasks /delete /tn ArckonAgentUpdate /f >nul 2>&1\r\n'
        '    del "%~f0"\r\n'
        '    exit /b 0\r\n'
        ':update_failed\r\n'
        '    echo %date% %time% [ERROR] Cannot start service: agent.exe missing after update >> "%~dp0arckon-agent.log"\r\n'
        '    del "%~f0"\r\n'
        '    exit /b 1\r\n',
        encoding='utf-8',
    )
    try:
        task_name = 'ArckonAgentUpdate'
        # ONCE is only a trigger type; /run starts it immediately. The task
        # executes as LocalSystem and survives the service it is about to stop.
        subprocess.run([
            'schtasks.exe', '/create', '/tn', task_name, '/tr',
            f'cmd.exe /d /s /c "{script}"', '/sc', 'ONCE', '/st', '00:00',
            '/ru', 'SYSTEM', '/rl', 'HIGHEST', '/f',
        ], check=True, capture_output=True, timeout=30)
        subprocess.run(['schtasks.exe', '/run', '/tn', task_name],
                       check=True, capture_output=True, timeout=30)
        log.info('self_update: staged Windows agent activation through SYSTEM task')
        return True
    except (OSError, subprocess.SubprocessError) as e:
        log.error('self_update: could not schedule Windows activation: %s', e)
        return False


def _reinstall_agent(config: dict) -> bool:
    """Legacy unsigned installers are never downloaded or executed."""
    log.warning('Legacy reinstall disabled; use signed self-update')
    return False


# ── On-device OS notification ──────────────────────────────────────────────────

def _notify_critical_findings(report: dict) -> None:
    """Fire a native OS notification for any new CRITICAL or HIGH findings."""
    return  # disabled — remove this line to re-enable on-device notifications
    findings = report.get('findings', [])
    crits = [f for f in findings if f.get('status') == 'FAIL' and f.get('severity') == 'CRITICAL']
    highs = [f for f in findings if f.get('status') == 'FAIL' and f.get('severity') == 'HIGH']
    if not crits and not highs:
        return

    parts = []
    if crits:
        parts.append(f'{len(crits)} Critical')
    if highs:
        parts.append(f'{len(highs)} High')
    summary_line = ', '.join(parts) + ' finding' + ('' if len(crits) + len(highs) == 1 else 's') + ' detected'
    first = (crits or highs)[0]
    detail = f"{first.get('check_id', '')} — {first.get('title', '')}"

    try:
        if sys.platform == 'darwin':
            import subprocess
            script = (
                f'display notification "{detail}" '
                f'with title "RiskRaven Arckon" '
                f'subtitle "{summary_line}" '
                f'sound name "Basso"'
            )
            subprocess.run(['osascript', '-e', script], timeout=5,
                           capture_output=True, check=False)
        elif sys.platform.startswith('linux'):
            import subprocess
            subprocess.run(
                ['notify-send', '--urgency=critical', '--icon=dialog-warning',
                 'RiskRaven Arckon', f'{summary_line}\n{detail}'],
                timeout=5, capture_output=True, check=False,
            )
        elif sys.platform == 'win32':
            import subprocess
            ps_script = (
                f'Add-Type -AssemblyName System.Windows.Forms;'
                f'$n = New-Object System.Windows.Forms.NotifyIcon;'
                f'$n.Icon = [System.Drawing.SystemIcons]::Warning;'
                f'$n.Visible = $true;'
                f'$n.ShowBalloonTip(8000, "RiskRaven Arckon", '
                f'"{summary_line}: {detail}", '
                f'[System.Windows.Forms.ToolTipIcon]::Warning);'
                f'Start-Sleep -s 9; $n.Dispose()'
            )
            subprocess.Popen(
                ['powershell', '-WindowStyle', 'Hidden', '-Command', ps_script],
                creationflags=0x08000000,  # CREATE_NO_WINDOW
            )
    except Exception as e:
        log.debug('OS notification failed (non-fatal): %s', e)


# ── Main scan cycle ────────────────────────────────────────────────────────────

def _usable_dir(path: str) -> bool:
    """True if path exists, is a directory, and we can actually read+traverse it.
    A service account's /etc/passwd entry can point at a home directory that was
    never created (e.g. `useradd --no-create-home`) — Path.home() / pwd lookups
    happily return that dead path, and the first os.scandir() inside it then
    blows up with PermissionError/FileNotFoundError. Validate before trusting it."""
    try:
        p = Path(path)
        return p.is_dir() and os.access(path, os.R_OK | os.X_OK)
    except Exception:
        return False


def _resolve_home() -> str:
    """Return the real user's home directory — works correctly even when the process runs as root."""
    if os.name != 'posix':
        # Windows: no pwd/sudo/loginctl — Path.home() already resolves to the
        # right profile for the account the service runs under.
        own_home = str(Path.home())
        if _usable_dir(own_home):
            return own_home
        log.warning('No usable home directory found for scan target — defaulting to "C:\\\\"'
                    ' (set "target" explicitly in agent_config.json to scan a specific path)')
        return 'C:\\'
    import pwd as _pwd
    # When invoked via sudo, SUDO_USER holds the original user
    for var in ('SUDO_USER', 'LOGNAME', 'USER'):
        user = os.environ.get(var, '')
        if user and user != 'root':
            try:
                home = _pwd.getpwnam(user).pw_dir
                if _usable_dir(home):
                    return home
            except KeyError:
                pass
    # macOS: ask the system who owns the console session
    try:
        import subprocess as _sp
        user = _sp.run(
            ['stat', '-f', '%Su', '/dev/console'],
            capture_output=True, text=True, timeout=2
        ).stdout.strip()
        if user and user != 'root':
            home = _pwd.getpwnam(user).pw_dir
            if _usable_dir(home):
                return home
    except Exception:
        pass
    # Linux: check loginctl for the active session user
    try:
        import subprocess as _sp
        out = _sp.run(['loginctl', 'list-sessions', '--no-legend'],
                      capture_output=True, text=True, timeout=2).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                user = parts[2]
                if user and user != 'root':
                    home = _pwd.getpwnam(user).pw_dir
                    if _usable_dir(home):
                        return home
    except Exception:
        pass
    # Last resort: the running process's own home, if it actually exists and is
    # readable (true for real users; false for homeless system/service accounts
    # like the `sentinel` user created by install.sh's systemd path).
    own_home = str(Path.home())
    if _usable_dir(own_home):
        return own_home
    # Headless service account with no usable home of its own — fall back to
    # scanning the filesystem root rather than crashing on a dead path.
    log.warning('No usable home directory found for scan target — defaulting to "/"'
                ' (set "target" explicitly in agent_config.json to scan a specific path)')
    return '/'


_WINDOWS_SYSTEM_PROFILES = frozenset({
    'all users', 'default', 'default user', 'public', 'systemprofile',
})


def _windows_profile_dirs(users_root: Path | None = None) -> list[Path]:
    """Return actual user profiles, excluding Windows template/system profiles."""
    if users_root is None:
        system_drive = os.environ.get('SystemDrive', 'C:').rstrip('\\/')
        users_root = Path(system_drive + '\\Users')
    try:
        return sorted(
            (path for path in users_root.iterdir()
             if path.is_dir() and path.name.lower() not in _WINDOWS_SYSTEM_PROFILES
             and _usable_dir(str(path))),
            key=lambda path: path.name.lower(),
        )
    except OSError:
        return []


def _scan_targets(config: dict) -> list[str]:
    """Choose scan roots without letting a Windows service miss real user data."""
    configured = config.get('target') or '~'
    if configured not in ('.', '~', ''):
        return [str(configured)]
    if sys.platform == 'win32':
        profiles = _windows_profile_dirs()
        if profiles:
            return [str(profile) for profile in profiles]
    return [_resolve_home()]


def _k8s_env() -> dict:
    """Return env vars that help kubectl find the right kubeconfig when running as root.
    Rancher Desktop and Docker Desktop install kubeconfig under the user's home, not /root.
    Also ensures kubectl is in PATH by adding common homebrew locations."""
    env = os.environ.copy()

    # Add homebrew kubectl to PATH if not present
    homebrew_paths = ['/opt/homebrew/bin', '/usr/local/bin']
    current_path = env.get('PATH', '')
    for hb_path in homebrew_paths:
        if hb_path not in current_path:
            env['PATH'] = f"{hb_path}:{current_path}"
            break

    if os.geteuid() == 0 and 'KUBECONFIG' not in env:
        # Search for kubeconfig in all user home directories
        search_roots = [Path('/Users'), Path('/home')]
        for base in search_roots:
            if not base.exists():
                continue
            for home in base.iterdir():
                cfg = home / '.kube' / 'config'
                if cfg.exists():
                    env['KUBECONFIG'] = str(cfg)
                    env['HOME'] = str(home)
                    break
            if 'KUBECONFIG' in env:
                break
    return env


def _k8s_cluster_context() -> str:
    """Return kubectl context name if a cluster is reachable, else empty string."""
    try:
        env = _k8s_env()
        r = subprocess.run(
            ['kubectl', 'config', 'current-context'],
            capture_output=True, text=True, timeout=5, env=env,
        )
        if r.returncode != 0:
            return ''
        ctx = r.stdout.strip()
        r2 = subprocess.run(
            ['kubectl', 'cluster-info', '--context', ctx],
            capture_output=True, timeout=5, env=env,
        )
        return ctx if r2.returncode == 0 else ''
    except Exception:
        return ''


def _k8s_device_id(server_url: str) -> str:
    """Stable 16-char device ID derived from the cluster's API server URL."""
    return hashlib.sha256(f'k8s:{server_url}'.encode()).hexdigest()[:16]


def run_k8s_scan(context_name: str) -> dict | None:
    """Run a k8s-mode Sentinel audit and return the parsed JSON report."""
    audit_script = ROOT / 'audit.py'
    audit_binary = ROOT / ('audit.exe' if sys.platform == 'win32' else 'audit')
    audit_dist_binary = ROOT / 'audit.dist' / ('audit.exe' if sys.platform == 'win32' else 'audit')

    # Use compiled binary if available, fall back to audit.dist (standalone Nuitka), then Python script
    if audit_binary.exists() and os.access(audit_binary, os.X_OK):
        cmd = [
            str(audit_binary),
            '--mode', 'k8s',
            '--profile', 'kubernetes',
            '--output', 'json',
            '--quiet',
        ]
    elif audit_dist_binary.exists() and os.access(audit_dist_binary, os.X_OK):
        cmd = [
            str(audit_dist_binary),
            '--mode', 'k8s',
            '--profile', 'kubernetes',
            '--output', 'json',
            '--quiet',
        ]
    elif audit_script.exists():
        cmd = [
            sys.executable, str(audit_script),
            '--mode', 'k8s',
            '--profile', 'kubernetes',
            '--output', 'json',
            '--quiet',
        ]
    else:
        return None
    log.info('K8s scan: %s (context: %s)', ' '.join(cmd[:5]), context_name)
    try:
        proc = _run_scanner(
            cmd, capture_output=True, text=True, encoding='utf-8',
            timeout=120, cwd=str(ROOT), env=_k8s_env(),
        )
    except subprocess.TimeoutExpired:
        log.error('K8s scan timed out after 120s')
        return None
    except Exception as e:
        log.error('Failed to launch K8s scan: %s', e)
        return None

    stdout = proc.stdout.strip()
    if not stdout:
        log.error('K8s scan produced no output (exit %d): %s',
                  proc.returncode, (proc.stderr or '')[-300:])
        return None
    json_start = stdout.find('{')
    if json_start > 0:
        stdout = stdout[json_start:]
    try:
        report = json.loads(stdout)
    except json.JSONDecodeError as e:
        log.error('Could not parse K8s scan JSON: %s', e)
        return None
    # Discard reports where audit.py reported cluster unreachable (exit 1, empty results)
    if report.get('error') or not isinstance(report.get('findings', report.get('results')), list):
        log.warning('K8s scan returned no results: %s',
                    report.get('error', 'empty results — cluster may have been unreachable during scan'))
        return None
    return report


def run_k8s_cycle(config: dict, *, collect_only: bool = False) -> bool | dict | None:
    """Scan a cluster; collection returns a report, False on failure, None if absent."""
    ctx_name = _k8s_cluster_context()
    if not ctx_name:
        return None if collect_only else True  # no cluster reachable

    from connectors.kubectl_connector import cluster_server_url
    server_url    = cluster_server_url()
    device_id     = _device_id()
    machine_host  = os.environ.get('SENTINEL_HOSTNAME', '').strip() or socket.gethostname()

    log.info('K8s cluster detected: %s  Device: %s  Host: %s', ctx_name, device_id, machine_host)
    report = run_k8s_scan(ctx_name)
    if report is None:
        return False

    report['scan_subject'] = {'kind': 'kubernetes', 'identifier': _k8s_device_id(server_url or ctx_name)}
    report.setdefault('mode', 'k8s')
    report.setdefault('profile', 'kubernetes')
    report.setdefault('target', 'k8s:' + report['scan_subject']['identifier'])
    summary = report.get('summary', {})
    log.info('K8s scan complete — FAIL:%d WARN:%d PASS:%d',
             summary.get('fail', 0), summary.get('warn', 0), summary.get('pass', 0))
    return report if collect_only else report_to_server(report, config, device_id, machine_host)


_DOCKER_BIN = next(
    (p for p in ['/usr/local/bin/docker', '/usr/bin/docker', '/opt/homebrew/bin/docker']
     if Path(p).exists()),
    'docker',
)


def _docker_env() -> dict:
    """Return env vars that help docker CLI find Docker Desktop's socket when running as root.
    On macOS, Docker Desktop exposes its socket under the user's home dir, not /var/run/docker.sock."""
    env = os.environ.copy()
    if sys.platform == 'darwin' and os.geteuid() == 0:
        # Try each logged-in user's Docker Desktop socket
        for home in Path('/Users').iterdir():
            sock = home / '.docker' / 'run' / 'docker.sock'
            if sock.exists():
                env['DOCKER_HOST'] = f'unix://{sock}'
                break
    return env


def _docker_running() -> bool:
    """Return True if a Docker daemon is reachable on this machine."""
    try:
        r = subprocess.run(
            [_DOCKER_BIN, 'info', '--format', '{{.ServerVersion}}'],
            capture_output=True, text=True, timeout=5, env=_docker_env(),
        )
        return r.returncode == 0 and bool(r.stdout.strip())
    except Exception:
        return False


def run_docker_security_scan() -> dict | None:
    """Run docker-mode audit and return parsed JSON report."""
    audit_script = ROOT / 'audit.py'
    audit_binary = ROOT / ('audit.exe' if sys.platform == 'win32' else 'audit')
    audit_dist_binary = ROOT / 'audit.dist' / ('audit.exe' if sys.platform == 'win32' else 'audit')
    if audit_binary.exists() and os.access(audit_binary, os.X_OK):
        cmd = [str(audit_binary), '--mode', 'docker', '--profile', 'docker',
               '--output', 'json', '--quiet']
    elif audit_dist_binary.exists() and os.access(audit_dist_binary, os.X_OK):
        cmd = [str(audit_dist_binary), '--mode', 'docker', '--profile', 'docker',
               '--output', 'json', '--quiet']
    elif audit_script.exists():
        cmd = [sys.executable, str(audit_script), '--mode', 'docker', '--profile', 'docker',
               '--output', 'json', '--quiet']
    else:
        log.error('Neither audit binary, audit.dist/audit, nor audit.py found at %s', ROOT)
        return None
    log.info('Docker security scan: %s', ' '.join(cmd[:5]))
    try:
        env = os.environ.copy()
        if sys.platform == 'darwin' and os.geteuid() == 0:
            from pathlib import Path as _Path
            for home in _Path('/Users').iterdir():
                sock = home / '.docker' / 'run' / 'docker.sock'
                if sock.exists():
                    env['DOCKER_HOST'] = f'unix://{sock}'
                    break
        proc = _run_scanner(cmd, capture_output=True, text=True, encoding='utf-8',
                              timeout=120, cwd=str(ROOT), env=env)
    except subprocess.TimeoutExpired:
        log.error('Docker scan timed out')
        return None
    except Exception as e:
        log.error('Failed to launch docker scan: %s', e)
        return None
    stdout = proc.stdout.strip()
    if not stdout:
        log.error('Docker scan produced no output (exit %d): %s',
                  proc.returncode, (proc.stderr or '')[-300:])
        return None
    json_start = stdout.find('{')
    if json_start > 0:
        stdout = stdout[json_start:]
    try:
        return json.loads(stdout)
    except json.JSONDecodeError as e:
        log.error('Could not parse docker scan JSON: %s', e)
        return None


def run_docker_cycle(config: dict, *, collect_only: bool = False) -> bool | dict | None:
    """Scan Docker; collection returns a report, False on failure, None if absent."""
    if not _docker_running():
        return None if collect_only else True  # no Docker daemon reachable

    machine_host = os.environ.get('SENTINEL_HOSTNAME', '').strip() or socket.gethostname()
    device_id    = _device_id()

    log.info('Docker daemon detected on %s  Device: %s', machine_host, device_id)
    report = run_docker_security_scan()
    if report is None:
        return False

    report['scan_subject'] = {
        'kind': 'docker',
        'identifier': hashlib.sha256(f'docker:{device_id}'.encode()).hexdigest()[:16],
    }
    report.setdefault('mode', 'docker')
    report.setdefault('profile', 'docker')
    report.setdefault('target', 'docker:' + report['scan_subject']['identifier'])
    summary = report.get('summary', {})
    log.info('Docker scan complete — FAIL:%d WARN:%d PASS:%d',
             summary.get('fail', 0), summary.get('warn', 0), summary.get('pass', 0))
    return report if collect_only else report_to_server(report, config, device_id, machine_host)


def run_ai_connections_cycle(config: dict) -> bool:
    """Scan active TCP connections for known SaaS AI services and report as shadow_devices."""
    device_id = _device_id()
    hostname  = os.environ.get('SENTINEL_HOSTNAME', '').strip() or socket.gethostname()
    try:
        sys.path.insert(0, str(ROOT))
        from checks.ai_connections import scan as _ai_scan
        results = _ai_scan()
    except Exception as e:
        log.warning('AI connection scan error (non-fatal): %s', e)
        return True  # non-fatal
    if results:
        log.info('AI connections: %d active SaaS AI sessions detected', len(results))
        report_discovery(results, config, device_id, hostname)
    return True


# ── AI tool session tracking ──────────────────────────────────────────────────

_AI_TOOL_PROCESSES = {
    # process name (lowercase): (tool_name, category)
    'claude':         ('Claude Code', 'coding_assistant'),
    'codex':          ('OpenAI Codex', 'coding_assistant'),
    'cursor':         ('Cursor', 'coding_assistant'),
    'aider':          ('Aider', 'coding_assistant'),
    'copilot':        ('GitHub Copilot', 'coding_assistant'),
    'codeium':        ('Codeium', 'coding_assistant'),
    'continue':       ('Continue', 'coding_assistant'),
    'opencode':       ('OpenCode', 'coding_assistant'),
    'gemini':         ('Gemini CLI', 'coding_assistant'),
    'ollama':         ('Ollama', 'local_llm'),
    'lm-studio':      ('LM Studio', 'local_llm'),
    'lmstudio':       ('LM Studio', 'local_llm'),
    'llama-server':   ('llama.cpp', 'local_llm'),
    'llamafile':      ('llamafile', 'local_llm'),
    'koboldcpp':      ('KoboldCPP', 'local_llm'),
    'jan':            ('Jan', 'local_llm'),
    'vllm':           ('vLLM', 'local_llm'),
    'localai':        ('LocalAI', 'local_llm'),
    'comfyui':        ('ComfyUI', 'image_gen'),
    'stable-diffusion-webui': ('Stable Diffusion WebUI', 'image_gen'),
    'tabby':          ('TabbyML', 'coding_assistant'),
    'mcp-server':     ('MCP Server', 'mcp'),
    'fastmcp':        ('FastMCP', 'mcp'),
    'chatgpt':        ('ChatGPT', 'saas_ai'),
    'otter':          ('Otter.ai', 'transcription'),
    'otter.ai':       ('Otter.ai', 'transcription'),
}

_active_ai_sessions: dict[str, dict] = {}  # pid -> {tool_name, category, start_ts, last_report_ts}


def _scan_ai_tool_processes() -> list[dict]:
    """Detect running AI tool processes and return current snapshot."""
    import psutil
    found = []
    for proc in psutil.process_iter(['pid', 'name', 'create_time']):
        try:
            pname = (proc.info['name'] or '').lower()
            # Strip .exe on Windows
            if pname.endswith('.exe'):
                pname = pname[:-4]
            for proc_key, (tool_name, category) in _AI_TOOL_PROCESSES.items():
                if proc_key in pname:
                    found.append({
                        'pid': proc.info['pid'],
                        'tool_name': tool_name,
                        'tool_category': category,
                        'create_time': int(proc.info['create_time'] or 0),
                    })
                    break
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return found


def run_ai_session_cycle(config: dict) -> bool:
    """Track AI tool process start/stop, report completed sessions to server."""
    device_id = _device_id()
    hostname  = os.environ.get('SENTINEL_HOSTNAME', '').strip() or socket.gethostname()
    now = int(time.time())
    today = time.strftime('%Y-%m-%d', time.gmtime(now))

    try:
        current = _scan_ai_tool_processes()
    except Exception as e:
        log.warning('AI session scan error (non-fatal): %s', e)
        return True

    current_pids = {p['pid'] for p in current}

    # Detect newly started sessions
    for proc in current:
        pid = proc['pid']
        if pid not in _active_ai_sessions:
            _active_ai_sessions[pid] = {
                'tool_name': proc['tool_name'],
                'tool_category': proc['tool_category'],
                # A process can predate this tracker by days or weeks. Count
                # managed observation time, not historical process uptime.
                'start_ts': now,
                'last_report_ts': 0,
            }

    # Detect ended sessions (pid gone) — report them
    completed = []
    ended_pids = set(_active_ai_sessions.keys()) - current_pids
    for pid in ended_pids:
        sess = _active_ai_sessions.pop(pid)
        start = sess['start_ts']
        end = now
        duration = end - start
        if duration < 5:  # ignore sub-5-second blips
            continue
        completed.append({
            'device_id': device_id,
            'hostname': hostname,
            'tool_name': sess['tool_name'],
            'tool_category': sess['tool_category'],
            'start_ts': start,
            'end_ts': end,
            'duration_seconds': duration,
            'period_date': today,
        })

    # Also report still-active sessions that have been running > 60s
    # (so the dashboard shows current usage even if the tool hasn't closed)
    for pid, sess in _active_ai_sessions.items():
        start = sess['start_ts']
        duration = now - start
        if duration >= 60 and now - sess['last_report_ts'] >= 300:
            completed.append({
                'device_id': device_id,
                'hostname': hostname,
                'tool_name': sess['tool_name'],
                'tool_category': sess['tool_category'],
                'start_ts': start,
                'end_ts': now,
                'duration_seconds': duration,
                'period_date': today,
            })
            sess['last_report_ts'] = now

    if completed:
        log.info('AI sessions: %d session(s) to report', len(completed))
        _report_ai_sessions(completed, config)
    return True


def _report_ai_sessions(sessions: list, config: dict) -> bool:
    """POST AI session data to the server."""
    if not _ensure_device_credential(config):
        return False
    server = config.get('server', '').rstrip('/')
    token = config['device_token']
    if not server or not token:
        return False
    url = server + '/api/agent/ai-sessions'
    payload = json.dumps({'sessions': sessions}).encode()
    req = _urlreq.Request(url, data=payload, method='POST')
    req.add_header('Content-Type', 'application/json')
    req.add_header('Authorization', f'Bearer {token}')
    req.add_header('User-Agent', f'sentinel-agent/{VERSION}')
    try:
        with _urlopen(req, timeout=15) as resp:
            return resp.status == 200
    except Exception as e:
        log.warning('AI session report failed (non-fatal): %s', e)
        return False


# ── Endpoint shadow AI inventory ─────────────────────────────────────────────

def run_endpoint_inventory_cycle(config: dict) -> bool:
    """Discover installed and running AI tools, categorize, score, and report.

    Tier 1 capability: endpoint-based shadow AI inventory with governance
    categorization (Sanctioned / Shadow / Tolerated / Restricted) and heuristic
    control scoring across five dimensions, not measured endpoint GxP risk.
    """
    device_id = _device_id()
    hostname  = os.environ.get('SENTINEL_HOSTNAME', '').strip() or socket.gethostname()

    try:
        from shadow_ai_inventory import build_inventory_snapshot
        entries = build_inventory_snapshot(config)
    except Exception as e:
        log.warning('Endpoint AI inventory scan error (non-fatal): %s', e)
        return False

    try:
        from connectors.endpoint_technical_evidence import collect_endpoint_technical_evidence
        from connectors.endpoint_technical_assessment import validate_technical_evidence
        observations = collect_endpoint_technical_evidence(entries, observed_at=int(time.time()))
        supported = ('Ollama', 'OpenCode', 'Claude Code', 'OpenAI Codex', 'llama.cpp')
        if type(observations) is not dict:
            raise ValueError('Invalid technical evidence')
        evidence = {name: validate_technical_evidence(value)
                    for name, value in observations.items() if name in supported}
        entries = [dict(entry, technical_evidence=evidence[entry['tool_name']])
                   if entry.get('tool_name') in evidence else entry for entry in entries]
    except Exception:
        # Optional diagnostics must not block inventory; missing facts stay unknown.
        log.warning('Endpoint technical evidence unavailable (non-fatal)')

    if not entries:
        log.info('Endpoint AI inventory: no AI tools detected')
        # Still report an empty snapshot so the server marks tools as not running.
        if not _report_ai_inventory([], config, device_id, hostname):
            log.warning('Endpoint AI inventory empty-snapshot delivery failed')
            return False
        return True

    log.info('Endpoint AI inventory: %d tool(s) detected', len(entries))
    if not _report_ai_inventory(entries, config, device_id, hostname):
        log.warning('Endpoint AI inventory delivery failed')
        return False
    return True


def _report_ai_inventory(entries: list, config: dict,
                         device_id: str, hostname: str) -> bool:
    """POST endpoint AI inventory snapshot to the server."""
    if not _ensure_device_credential(config):
        return False
    server = config.get('server', '').rstrip('/')
    token = config['device_token']
    if not server or not token:
        return False
    url = server + '/api/agent/ai-inventory'
    payload = json.dumps({
        'device_id': device_id,
        'hostname': hostname,
        'platform': platform.platform(),
        'entries': entries,
    }).encode()
    req = _urlreq.Request(url, data=payload, method='POST')
    req.add_header('Content-Type', 'application/json')
    req.add_header('Authorization', f'Bearer {token}')
    req.add_header('User-Agent', f'sentinel-agent/{VERSION}')
    try:
        with _urlopen(req, timeout=20) as resp:
            return resp.status == 200
    except Exception as e:
        log.warning('Endpoint AI inventory report failed (non-fatal): %s', e)
        return False


def _merge_reports(reports: list[dict]) -> dict:
    """Select worst checks; summary.skip counts reported outcomes, not distinct IDs."""
    from copy import deepcopy

    observed_at = int(time.time())
    status_rank = {'FAIL': 4, 'WARN': 3, 'PASS': 2, 'SKIP': 1}
    severity_rank = {'CRITICAL': 5, 'HIGH': 4, 'MEDIUM': 3, 'LOW': 2, 'INFO': 1}
    selected: dict[str, dict] = {}
    selected_ranks: dict[str, tuple] = {}
    occurrences: dict[str, dict[str, dict]] = {}
    merged_inventory: list[dict] = []
    seen_inventory: set[tuple] = set()
    summary = {'total_evaluated': 0, 'pass': 0, 'warn': 0, 'fail': 0, 'skip': 0,
               'has_critical_fail': False, 'critical_count': 0}
    profile_names: list[str] = []
    modes: set[str] = set()
    subjects: dict[str, dict] = {}
    base = reports[0] if reports else {}
    for rpt in reports:
        modes.add(rpt.get('mode', 'config'))
        subject = rpt.get('scan_subject')
        if subject:
            subjects[json.dumps(subject, sort_keys=True)] = deepcopy(subject)
        pname = rpt.get('profile', '')
        if pname and pname not in profile_names:
            profile_names.append(pname)
        source_findings = rpt.get('findings', rpt.get('results', []))
        skipped_ids = {finding.get('check_id', '') for finding in source_findings
                       if finding.get('status') == 'SKIP'}
        if skipped_ids:
            summary['skip'] += len(skipped_ids)
        else:
            # JSON scanner output omits SKIP rows, retaining only their count.
            source_summary = rpt.get('summary')
            skipped = source_summary.get('skip') if isinstance(source_summary, dict) else None
            if type(skipped) is int and 0 <= skipped <= 10000:
                summary['skip'] += skipped
        for finding in source_findings:
            cid = finding.get('check_id', '')
            source = deepcopy({k: v for k, v in finding.items() if k != 'occurrences'})
            # Canonical content breaks equal-rank ties without depending on scan order.
            content_key = json.dumps(source, sort_keys=True, separators=(',', ':'))
            rank = (status_rank.get(source.get('status'), 0),
                    severity_rank.get(source.get('severity'), 0), content_key)
            if cid not in selected or rank > selected_ranks[cid]:
                selected[cid] = deepcopy(source)
                selected_ranks[cid] = rank
            source['target'] = rpt.get('target', '')
            source['profile'] = pname
            if 'mode' in rpt:
                source['mode'] = rpt['mode']
            if subject:
                source['scan_subject'] = deepcopy(subject)
            key = json.dumps(source, sort_keys=True, separators=(',', ':'))
            occurrences.setdefault(cid, {})[key] = source
        for finding in rpt.get('inventory_findings', []):
            key = (
                finding.get('check_id', ''),
                finding.get('status', ''),
                finding.get('details', ''),
                tuple(finding.get('evidence') or []),
            )
            if key not in seen_inventory:
                seen_inventory.add(key)
                merged_inventory.append(deepcopy(finding))
    merged_findings = []
    for cid in sorted(selected):
        finding = selected[cid]
        finding['occurrences'] = [occurrences[cid][key] for key in sorted(occurrences[cid])]
        merged_findings.append(finding)
        status = finding.get('status', '')
        if status in status_rank and status != 'SKIP':
            summary[status.lower()] += 1
        if status != 'SKIP':
            summary['total_evaluated'] += 1
        if status == 'FAIL' and finding.get('severity') == 'CRITICAL':
            summary['critical_count'] += 1
            summary['has_critical_fail'] = True
    merged = deepcopy(base)
    if len(modes) > 1:
        merged['mode'] = 'combined'
        merged.pop('scan_subject', None)
    if subjects:
        merged['scan_subjects'] = [subjects[key] for key in sorted(subjects)]
    merged.pop('results', None)
    merged['target'] = ', '.join(rpt.get('target', '') for rpt in reports if rpt.get('target'))
    merged['profile'] = ', '.join(profile_names)
    merged['findings'] = merged_findings
    merged['inventory_findings'] = merged_inventory
    merged['summary'] = summary
    source_times = [rpt['observed_at'] for rpt in reports
                    if type(rpt.get('observed_at')) is int]
    merged['observed_at'] = min(source_times) if source_times else observed_at
    merged['scan_coverage'] = {
        'model_version': 'scanner_coverage_v1',
        'expected_scans': len(reports),
        'completed_scans': len(reports),
        'failed_scans': 0,
        'aggregation_version': 'worst_check_v1',
    }
    return merged


def run_cycle(config: dict, *, include_subject_scans: bool = False) -> bool:
    observed_at = int(time.time())
    targets    = _scan_targets(config)
    profiles   = [p.strip() for p in config.get('profile', 'default').split(',') if p.strip()] or ['default']
    device_id  = _device_id()
    hostname   = os.environ.get('SENTINEL_HOSTNAME', '').strip() or socket.gethostname()

    log.info('Device: %s  Hostname: %s  Targets: %s  Profiles: %s',
             device_id, hostname, ', '.join(targets), ', '.join(profiles))

    reports: list[dict] = []
    tasks: list[dict] = []
    for target in targets:
        for profile in profiles:
            try:
                rpt = run_scan(target, profile)
            except Exception:
                log.warning('Host scan failed; cycle coverage is partial')
                rpt = None
            tasks.append({'kind': 'host', 'target': target, 'profile': profile,
                          'status': 'failed' if rpt is None else 'complete'})
            if rpt is None:
                log.warning('Scan failed for target %s, profile %s — skipping', target, profile)
                continue
            s = rpt.get('summary', {})
            log.info('Target %s, profile %s — FAIL:%d WARN:%d PASS:%d', target, profile,
                     s.get('fail', 0), s.get('warn', 0), s.get('pass', 0))
            rpt = {**rpt, 'target': target, 'profile': profile}
            if include_subject_scans:
                rpt['mode'] = 'config'
                rpt['scan_subject'] = {'kind': 'host', 'identifier': device_id}
            reports.append(rpt)

    if include_subject_scans:
        for kind, collect in (('kubernetes', run_k8s_cycle), ('docker', run_docker_cycle)):
            try:
                rpt = collect(config, collect_only=True)
            except Exception:
                log.warning('Subject scan failed (%s); cycle coverage is partial', kind)
                rpt = False
            if rpt is None:
                continue  # no reachable subject; not a scheduled scan task
            tasks.append({'kind': kind, 'status': 'complete' if isinstance(rpt, dict) else 'failed'})
            if isinstance(rpt, dict):
                reports.append(rpt)

    if not reports:
        return False

    report = _merge_reports(reports)
    report['observed_at'] = observed_at
    expected_scans = len(tasks)
    report['scan_coverage'].update(
        expected_scans=expected_scans,
        completed_scans=len(reports),
        failed_scans=expected_scans - len(reports),
    )
    if include_subject_scans:
        report['scan_tasks'] = tasks
    _notify_critical_findings(report)
    delivered = report_to_server(report, config, device_id, hostname)
    return delivered and (not include_subject_scans or len(reports) == expected_scans)


# ── Entry point ────────────────────────────────────────────────────────────────

_LAUNCHD_LABEL = 'com.mark.sentinel.agent'
_SYSTEMD_UNIT   = 'sentinel-agent'


def _install_service(args: argparse.Namespace, cfg: dict) -> None:
    """Install the agent as an auto-starting background service."""
    import platform as _platform
    system = _platform.system()

    # Build the daemon command from current invocation args.
    # When running as a Nuitka-compiled binary, sys.executable IS the agent
    # and there is no separate script file — use it directly.
    if os.path.basename(sys.executable).lower().startswith('agent') and not sys.argv[0].endswith('.py'):
        cmd = [sys.executable, '--daemon']
    else:
        python  = sys.executable
        script  = str(Path(__file__).resolve())
        cmd     = [python, script, '--daemon']
    if cfg.get('server'):
        cmd += ['--server', cfg['server']]
    if cfg.get('token'):
        cmd += ['--token', cfg['token']]
    if cfg.get('target'):
        cmd += ['--target', cfg['target']]
    if cfg.get('profile'):
        cmd += ['--profile', cfg['profile']]
    if cfg.get('interval'):
        cmd += ['--interval', str(cfg['interval'])]

    if system == 'Darwin':
        _install_launchd(cmd)
    elif system == 'Linux':
        _install_systemd(cmd)
    elif system == 'Windows':
        _install_windows_task(cmd)
    else:
        log.error('Service install not supported on %s — run with --daemon manually.', system)
        sys.exit(1)


def _install_windows_task(cmd: list[str]) -> None:
    """Register the agent as a Windows service, preferring NSSM with auto-download."""
    import urllib.request
    import zipfile
    task_name = _WINDOWS_SERVICE_NAME
    log_dir   = ROOT / 'logs'
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file  = log_dir / 'agent.log'

    # Try to find NSSM on PATH, or download it if missing.
    nssm_path = shutil.which('nssm')
    if not nssm_path:
        nssm_dir = Path(os.environ.get('ProgramData', 'C:\\ProgramData')) / 'Sentinel' / 'nssm'
        nssm_dir.mkdir(parents=True, exist_ok=True)
        nssm_exe = nssm_dir / 'nssm.exe'
        if not nssm_exe.exists():
            log.info('NSSM not found — downloading for proper Windows Service support...')
            tmp_zip = None
            try:
                import tempfile
                with tempfile.NamedTemporaryFile(suffix='.zip', delete=False) as tmp:
                    tmp_zip = Path(tmp.name)
                urllib.request.urlretrieve('https://nssm.cc/release/nssm-2.24.zip', str(tmp_zip))
                with zipfile.ZipFile(str(tmp_zip), 'r') as zf:
                    arch = 'win64' if os.environ.get('PROCESSOR_ARCHITECTURE', '') == 'AMD64' else 'win32'
                    for name in zf.namelist():
                        if name.endswith(f'{arch}/nssm.exe'):
                            with zf.open(name) as src, open(str(nssm_exe), 'wb') as dst:
                                dst.write(src.read())
                            break
                if nssm_exe.exists():
                    nssm_path = str(nssm_exe)
                    log.info('NSSM downloaded to %s', nssm_path)
            except Exception as e:
                log.warning('Could not download NSSM: %s — falling back to Task Scheduler', e)
            finally:
                if tmp_zip:
                    tmp_zip.unlink(missing_ok=True)

    if nssm_path:
        # NSSM creates a proper Windows Service that starts at boot (not just logon).
        log.info('Installing service via NSSM...')
        subprocess.run([nssm_path, 'stop', task_name], capture_output=True)
        subprocess.run([nssm_path, 'remove', task_name, 'confirm'], capture_output=True)
        subprocess.run([nssm_path, 'install', task_name, sys.executable], capture_output=True)
        agent_exe = str(Path(sys.argv[0]).resolve()) if sys.argv[0] else str(ROOT / 'agent.exe')
        if Path(agent_exe).suffix == '.exe':
            subprocess.run([nssm_path, 'set', task_name, 'Application', agent_exe], capture_output=True)
            subprocess.run([nssm_path, 'set', task_name, 'AppParameters', '--daemon'], capture_output=True)
        else:
            subprocess.run([nssm_path, 'set', task_name, 'AppParameters', f'"{Path(sys.argv[0])}" --daemon'], capture_output=True)
        subprocess.run([nssm_path, 'set', task_name, 'AppDirectory', str(ROOT)], capture_output=True)
        subprocess.run([nssm_path, 'set', task_name, 'DisplayName', 'Arckon Sentinel Agent'], capture_output=True)
        subprocess.run([nssm_path, 'set', task_name, 'Description', 'Distributed security audit agent'], capture_output=True)
        subprocess.run([nssm_path, 'set', task_name, 'Start', 'SERVICE_AUTO_START'], capture_output=True)
        subprocess.run([nssm_path, 'set', task_name, 'AppRestartDelay', '30000'], capture_output=True)
        pd = os.environ.get('ProgramData', 'C:\\ProgramData')
        subprocess.run([nssm_path, 'set', task_name, 'AppStdout', f'{pd}\\Sentinel\\sentinel-agent.log'], capture_output=True)
        subprocess.run([nssm_path, 'set', task_name, 'AppStderr', f'{pd}\\Sentinel\\sentinel-agent.log'], capture_output=True)
        subprocess.run([nssm_path, 'start', task_name], capture_output=True)
        log.info('Service installed and started via NSSM (starts at boot).')
        log.info('  Service: %s', task_name)
        log.info('  Logs   : %s\\Sentinel\\sentinel-agent.log', pd)
        log.info('  Stop   : nssm stop %s', task_name)
        log.info('  Remove : agent.exe --uninstall-service')
        return

    # Fallback: Task Scheduler (starts at logon, not boot)
    log.info('NSSM unavailable — installing via Task Scheduler (starts at logon)...')

    bat_path = ROOT / 'start_agent.bat'
    bat_lines = [
        '@echo off',
        f'cd /d "{ROOT}"',
        ' '.join(f'"{c}"' if ' ' in c else c for c in cmd) + f' >> "{log_file}" 2>&1',
    ]
    bat_path.write_text('\r\n'.join(bat_lines) + '\r\n', encoding='utf-8')

    vbs_path = ROOT / 'run_agent_hidden.vbs'
    vbs_path.write_text(
        f'Set sh = CreateObject("WScript.Shell")\r\n'
        f'sh.Run """{ bat_path }""", 0, False\r\n',
        encoding='utf-8',
    )

    subprocess.run(['schtasks', '/delete', '/f', '/tn', task_name],
                   capture_output=True)
    result = subprocess.run([
        'schtasks', '/create', '/f',
        '/tn', task_name,
        '/tr', f'wscript.exe "{vbs_path}"',
        '/sc', 'onlogon',
        '/rl', 'highest',
        '/delay', '0000:30',
    ], capture_output=True, text=True)

    if result.returncode != 0:
        log.error('Task Scheduler registration failed:\n%s',
                  result.stderr.strip() or result.stdout.strip())
        sys.exit(1)

    subprocess.run(['schtasks', '/run', '/tn', task_name], capture_output=True)
    log.info('Service installed and started (hidden).')
    log.info('  Task  : %s (Task Scheduler)', task_name)
    log.info('  Logs  : %s', log_file)
    log.info('  Watch : Get-Content "%s" -Wait', log_file)
    log.info('  Stop  : schtasks /end /tn %s', task_name)
    log.info('  Remove: agent.exe --uninstall-service')


def _install_launchd(cmd: list[str]) -> None:
    """Create and load a launchd user agent plist."""
    import plistlib as _plist
    plist_dir  = Path.home() / 'Library' / 'LaunchAgents'
    plist_path = plist_dir / f'{_LAUNCHD_LABEL}.plist'
    log_dir    = Path.home() / 'Library' / 'Logs' / 'sentinel'
    plist_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)

    plist = {
        'Label':             _LAUNCHD_LABEL,
        'ProgramArguments':  cmd,
        'RunAtLoad':         True,
        'KeepAlive':         True,
        'StandardOutPath':   str(log_dir / 'agent.log'),
        'StandardErrorPath': str(log_dir / 'agent.log'),
        'EnvironmentVariables': {
            'PATH': '/usr/local/bin:/usr/bin:/bin',
            'LANG': 'en_US.UTF-8',
            'LC_ALL': 'en_US.UTF-8',
            'PYTHONUTF8': '1',
        },
    }
    with open(plist_path, 'wb') as f:
        _plist.dump(plist, f)

    # Unload first in case an old version is running, then load
    subprocess.run(['launchctl', 'unload', str(plist_path)],
                   capture_output=True)
    result = subprocess.run(['launchctl', 'load', str(plist_path)],
                            capture_output=True, text=True)
    if result.returncode != 0:
        log.error('launchctl load failed: %s', result.stderr.strip())
        sys.exit(1)

    log.info('Service installed and started.')
    log.info('  Plist : %s', plist_path)
    log.info('  Logs  : %s', log_dir / 'agent.log')
    log.info('  Stop  : launchctl unload %s', plist_path)
    log.info('  Status: launchctl list %s', _LAUNCHD_LABEL)


def _install_systemd(cmd: list[str]) -> None:
    """Create and enable a systemd user unit."""
    unit_dir  = Path.home() / '.config' / 'systemd' / 'user'
    unit_path = unit_dir / f'{_SYSTEMD_UNIT}.service'
    unit_dir.mkdir(parents=True, exist_ok=True)

    exec_start = ' '.join(cmd)
    unit_text = f"""[Unit]
Description=RiskRaven Arckon Agent
After=network.target

[Service]
ExecStart={exec_start}
Restart=on-failure
RestartSec=30

[Install]
WantedBy=default.target
"""
    unit_path.write_text(unit_text)
    subprocess.run(['systemctl', '--user', 'daemon-reload'], check=True)
    subprocess.run(['systemctl', '--user', 'enable', '--now', _SYSTEMD_UNIT], check=True)

    log.info('Service installed and started.')
    log.info('  Unit  : %s', unit_path)
    log.info('  Status: systemctl --user status %s', _SYSTEMD_UNIT)
    log.info('  Logs  : journalctl --user -u %s -f', _SYSTEMD_UNIT)
    log.info('  Stop  : systemctl --user disable --now %s', _SYSTEMD_UNIT)


def _uninstall_service() -> None:
    """Stop and remove the installed service."""
    import platform as _platform
    system = _platform.system()

    if system == 'Darwin':
        plist_path = Path.home() / 'Library' / 'LaunchAgents' / f'{_LAUNCHD_LABEL}.plist'
        if plist_path.exists():
            subprocess.run(['launchctl', 'unload', str(plist_path)], capture_output=True)
            plist_path.unlink()
            log.info('Service removed: %s', plist_path)
        else:
            log.info('No service found at %s', plist_path)

    elif system == 'Linux':
        unit_path = Path.home() / '.config' / 'systemd' / 'user' / f'{_SYSTEMD_UNIT}.service'
        subprocess.run(['systemctl', '--user', 'disable', '--now', _SYSTEMD_UNIT],
                       capture_output=True)
        if unit_path.exists():
            unit_path.unlink()
        subprocess.run(['systemctl', '--user', 'daemon-reload'], capture_output=True)
        log.info('Service removed.')
    elif system == 'Windows':
        subprocess.run(['sc', 'stop', _WINDOWS_SERVICE_NAME], capture_output=True)
        subprocess.run(['sc', 'delete', _WINDOWS_SERVICE_NAME], capture_output=True)
        subprocess.run(['schtasks', '/end',   '/tn', _WINDOWS_SERVICE_NAME], capture_output=True)
        result = subprocess.run(['schtasks', '/delete', '/f', '/tn', _WINDOWS_SERVICE_NAME],
                                capture_output=True, text=True)
        if result.returncode == 0:
            log.info('Task Scheduler task removed.')
        else:
            log.warning('Could not remove task (may not exist): %s', result.stderr.strip())
        for f in ('start_agent.bat', 'run_agent_hidden.vbs'):
            p = ROOT / f
            if p.exists():
                p.unlink()
    else:
        log.error('Service uninstall not supported on %s', system)
        sys.exit(1)


def main() -> None:
    ap = argparse.ArgumentParser(
        description='RiskRaven Arckon Agent',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument('--config',    type=Path, help='Config file (default: agent_config.json)')
    ap.add_argument('--server',    help='Central server URL (e.g. http://10.0.1.50:7331)')
    ap.add_argument('--token',     help='Agent auth token (overrides SENTINEL_AGENT_TOKEN env)')
    ap.add_argument('--target',    default=None, help='Scan target directory (default: .)')
    ap.add_argument('--profile',   default=None, help='Audit profile (default: default)')
    ap.add_argument('--scan-only', action='store_true', help='Run scan but do not report to server')
    ap.add_argument('--daemon',    action='store_true', help='Run on a repeating schedule')
    ap.add_argument('--interval',  type=int, default=None,
                    help='Seconds between daemon scans (default: 7200)')
    ap.add_argument('--once',      action='store_true',
                    help='Run one scan and exit (default without --daemon)')
    ap.add_argument('--show-device-id', action='store_true',
                    help='Print the claimed device ID for an operator enrollment grant and exit')
    ap.add_argument('--verify-ai-session-runtime', action='store_true',
                    help=argparse.SUPPRESS)
    ap.add_argument('--verify-endpoint-inventory-runtime', action='store_true',
                    help=argparse.SUPPRESS)
    ap.add_argument('--verify-endpoint-technical-runtime', action='store_true',
                    help=argparse.SUPPRESS)
    ap.add_argument('--install-service',   action='store_true',
                    help='Install as a background launchd service (macOS) or systemd unit (Linux)')
    ap.add_argument('--uninstall-service', action='store_true',
                    help='Remove the installed background service')
    args = ap.parse_args()

    if args.show_device_id:
        print(_device_id())
        return

    if args.verify_endpoint_technical_runtime:
        patches = []

        def replace(obj, name, value):
            patches.append((obj, name, getattr(obj, name)))
            setattr(obj, name, value)

        try:
            from types import SimpleNamespace
            from connectors import endpoint_technical_evidence as collector
            from connectors import endpoint_technical_assessment as engine
            observed_at = 1000
            aggregation = _merge_reports([
                {'target': 'fixture-a', 'profile': 'default', 'findings': [
                    {'check_id': 'runtime-check', 'status': 'PASS', 'severity': 'LOW'}]},
                {'target': 'fixture-b', 'profile': 'default', 'findings': [
                    {'check_id': 'runtime-check', 'status': 'FAIL', 'severity': 'HIGH'}]},
            ])
            if (len(aggregation['findings']) != 1
                    or aggregation['findings'][0]['status'] != 'FAIL'
                    or aggregation['findings'][0]['severity'] != 'HIGH'
                    or len(aggregation['findings'][0]['occurrences']) != 2
                    or aggregation['summary']['total_evaluated'] != 1
                    or aggregation['scan_coverage'] != {
                        'model_version': 'scanner_coverage_v1', 'expected_scans': 2,
                        'completed_scans': 2, 'failed_scans': 0,
                        'aggregation_version': 'worst_check_v1'}):
                raise RuntimeError('unexpected scanner aggregation fixture')
            executable = 'opencode.exe' if os.name == 'nt' else 'opencode'
            process = SimpleNamespace(
                pid=7, info={'name': 'opencode'},
                as_dict=lambda **kw: {'pid': 7, 'name': executable,
                                     'exe': '/fixture/' + executable, 'create_time': 900,
                                     'uids': (1000, 1000, 1000)},
                net_connections=lambda **kw: [SimpleNamespace(
                    status=collector.psutil.CONN_LISTEN, laddr=('0.0.0.0', 1234))])
            replace(collector, '_current_context', lambda: (1000, '/fixture'))
            replace(collector, '_owner_home', lambda uid: '/fixture')
            replace(collector.psutil, 'process_iter', lambda **kw: [process])
            replace(collector.psutil, 'Process', lambda pid: process)

            def missing_file(*args, **kwargs):
                raise FileNotFoundError

            replace(collector, '_open_metadata', missing_file)
            entry = {'tool_name': 'OpenCode', 'risk_score': 80, 'risk_band': 'CRITICAL'}
            facts = collector.collect_endpoint_technical_evidence([entry], observed_at=observed_at)
            partial = engine.evaluate_technical_evidence(
                facts['OpenCode'], received_at=observed_at, now=observed_at)
            if partial['score'] != 40 or partial['coverage']['evaluated'] != 1:
                raise RuntimeError('unexpected partial technical fixture')
            replace(collector, '_credentials', lambda *args: {
                'collection_status': 'observed', 'files_checked': 1,
                'owner_only': True, 'other_readable': False,
                'acl_evaluated': True, 'context_matches': True})
            replace(collector, '_command', lambda *args: {
                'collection_status': 'observed', 'policy': 'approval_required',
                'configuration_scope': 'user_known_locations', 'complete': True})
            facts = collector.collect_endpoint_technical_evidence([entry], observed_at=observed_at)
            validated = engine.validate_technical_evidence(facts['OpenCode'])
            full = engine.evaluate_technical_evidence(
                validated, received_at=observed_at, now=observed_at)
            stale = engine.evaluate_technical_evidence(
                validated, received_at=observed_at, now=observed_at + engine.TTL_SECONDS)
            if (full['score'] != 40 or full['coverage']['evaluated'] != 3
                    or stale['status'] != 'Stale' or stale['score'] is not None):
                raise RuntimeError('unexpected full technical fixture')
            try:
                engine.validate_technical_evidence(dict(validated, evidence='forbidden'))
            except ValueError:
                pass
            else:
                raise RuntimeError('unbounded technical fixture accepted')
            payloads = []

            class Response:
                status = 200

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

            def capture(request, **kwargs):
                payloads.append(json.loads(request.data))
                return Response()

            replace(sys.modules[__name__], '_urlopen', capture)
            replace(platform, 'platform', lambda: 'runtime-fixture')
            reported = dict(entry, technical_evidence=validated)
            fixture_token = 'F' * 43
            if not _report_ai_inventory([reported], {'server': 'https://fixture.invalid',
                                                    'device_token': fixture_token,
                                                    'token': fixture_token}, 'fixture', 'fixture'):
                raise RuntimeError('technical fixture delivery failed')
            if payloads != [{'device_id': 'fixture', 'hostname': 'fixture',
                             'platform': 'runtime-fixture', 'entries': [reported]}]:
                raise RuntimeError('unexpected technical report shape')
        except Exception:
            log.error('Endpoint technical runtime check failed')
            sys.exit(1)
        finally:
            for obj, name, original in reversed(patches):
                setattr(obj, name, original)
        return

    if args.verify_endpoint_inventory_runtime:
        try:
            import shadow_ai_inventory as inventory
            installed = inventory.discover_installed_ai_tools
            running = inventory.discover_running_ai_processes
            # Exercise the packaged builder without inspecting the host or config.
            tool = {'tool_name': 'Runtime Fixture', 'tool_category': 'coding_assistant',
                    'install_path': '/runtime-fixture', 'source': 'cli_tool'}
            try:
                inventory.discover_installed_ai_tools = lambda: [dict(tool)]
                inventory.discover_running_ai_processes = lambda: [dict(tool)]
                entries = inventory.build_inventory_snapshot(
                    {'sanctioned_ai_tools': ['Runtime Fixture']})
                expected = dict(tool, running=True, governance_status='sanctioned',
                                risk_score=80, risk_band='CRITICAL', risk_dimensions={
                                    'data_sensitivity': 15, 'validation_status': 20,
                                    'regulatory_impact': 15, 'human_oversight': 10,
                                    'change_control': 20}, risk_provenance={
                                    'model_version': 'category_baseline_v2',
                                    'basis': 'category_heuristic',
                                    'source': 'category_baseline',
                                    'confidence': 'unverified',
                                    'configured_dimensions': {}})
                if entries != [expected]:
                    raise RuntimeError('unexpected inventory fixture snapshot')
                inventory.discover_installed_ai_tools = lambda: []
                inventory.discover_running_ai_processes = lambda: []
                if inventory.build_inventory_snapshot({}) != []:
                    raise RuntimeError('unexpected empty inventory snapshot')
            finally:
                inventory.discover_installed_ai_tools = installed
                inventory.discover_running_ai_processes = running
        except Exception as e:
            log.error('Endpoint inventory runtime check failed: %s', e)
            sys.exit(1)
        return

    if args.verify_ai_session_runtime:
        try:
            _scan_ai_tool_processes()
        except Exception as e:
            log.error('AI session runtime check failed: %s', e)
            sys.exit(1)
        return

    _set_process_name()
    cfg = load_config(args.config)

    if args.server:
        cfg['server'] = args.server
    if args.token:
        cfg['token'] = args.token
    if args.target:
        cfg['target'] = args.target
    if args.profile:
        cfg['profile'] = args.profile
    if args.scan_only:
        cfg.pop('server', None)
    if args.interval:
        cfg['interval'] = args.interval
    if cfg.get('device_token'):
        cfg['token'] = cfg['device_token']

    if args.install_service:
        _install_service(args, cfg)
        return
    if args.uninstall_service:
        _uninstall_service()
        return

    credential_ready = _ensure_device_credential(cfg) if cfg.get('server') else False
    interval = cfg.get('interval', 7200)
    RETRY_INTERVAL = 300  # retry failed deliveries every 5 minutes

    if args.daemon:
        import random as _random
        POLL_INTERVAL = 15    # seconds between command polls
        POLL_JITTER   = 5     # ±5 s per poll — agents drift apart over time
        SCAN_JITTER   = 120   # ±2 min per scan — prevents thundering herd on large fleets
        AI_SESSION_INTERVAL = 30  # lightweight process-only session check
        ENDPOINT_INVENTORY_INTERVAL = 300  # 5 min — shadow AI inventory + risk scoring

        device_id = _device_id()
        hostname  = os.environ.get('SENTINEL_HOSTNAME', '').strip() or socket.gethostname()

        # Self-healing: if the compiled agent binary is missing (e.g. Windows AV
        # quarantine or interrupted self-update), try to restore it before the
        # daemon loop begins. On Windows this also helps when the service is
        # restarted by NSSM and agent.exe has been stranded.
        if sys.platform == 'win32':
            if not _restore_agent_binary():
                log.error('Daemon startup: agent binary is missing and cannot be restored')
        else:
            _restore_agent_binary()

        # Startup jitter: stagger first scan across fleet so mass reboots don't
        # create a thundering herd. Capped at half the scan interval.
        STARTUP_JITTER = min(interval // 2, 300)  # up to 5 min, never > half interval
        startup_delay  = _random.uniform(0, STARTUP_JITTER)
        log.info('Daemon mode — scan interval %ds, poll every %ds, startup delay %.0fs',
                 interval, POLL_INTERVAL, startup_delay)

        last_scan = time.time() - interval + startup_delay  # first scan fires after delay
        last_success = 0.0
        last_update_check = 0.0
        last_ai_session_check = 0.0
        last_endpoint_inventory = 0.0

        # Stuck-update detector (Windows): if agent.exe.new exists from a
        # previous failed activation, retry the swap via a SYSTEM scheduled
        # task before entering the main loop. This catches the case where an
        # older agent (pre-v1.0.44) staged an update but its child-process
        # activation was killed by sc stop. Once v1.0.44+ is running, the
        # scheduled-task activation prevents this from recurring.
        if sys.platform == 'win32':
            live, staged, _ = _agent_binary_paths()
            if staged.is_file() and staged.stat().st_size > 0:
                log.warning('Staged update found at startup — retrying activation')
                _restart_windows_service_after_update(staged, live)

        # Start the protected-files access collector (if protected paths are
        # configured). Purely additive — failure doesn't affect scans.
        _access_collector, _access_queue = (start_access_collector(
            cfg, device_id, os.environ.get('SENTINEL_HOSTNAME', '').strip() or socket.gethostname())
            if credential_ready else (None, None))
        # Start the immediate access-event reporter thread so alerts fire
        # within seconds of AI access, not on the next scan cycle.
        _access_reporter = None
        if _access_queue is not None:
            _access_reporter = _start_access_event_reporter(_access_queue, cfg)

        while True:
            now = time.time()
            if _update_check_due(last_update_check, now):
                last_update_check = now
                try:
                    self_update(cfg)
                except Exception as e:
                    # A failed update check must never stop local security scans.
                    log.warning('Scheduled update check failed: %s', e)
            if not credential_ready:
                if cfg.get('server') and (cfg.get('device_enrollment_token') or cfg.get('device_token')):
                    credential_ready = _ensure_device_credential(cfg)
                if not credential_ready:
                    time.sleep(POLL_INTERVAL + _random.uniform(-POLL_JITTER, POLL_JITTER))
                    continue
                _access_collector, _access_queue = start_access_collector(cfg, device_id, hostname)
                if _access_queue is not None:
                    _access_reporter = _start_access_event_reporter(_access_queue, cfg)
            if now - last_ai_session_check >= AI_SESSION_INTERVAL:
                last_ai_session_check = now
                try:
                    run_ai_session_cycle(cfg)
                except Exception as e:
                    log.warning('AI session tracking cycle error (non-fatal): %s', e)
            if now - last_endpoint_inventory >= ENDPOINT_INVENTORY_INTERVAL:
                last_endpoint_inventory = now
                try:
                    run_endpoint_inventory_cycle(cfg)
                except Exception as e:
                    log.warning('Endpoint AI inventory cycle error (non-fatal): %s', e)
            # Apply per-scan jitter so the effective interval drifts ± SCAN_JITTER
            effective_interval = interval + _random.uniform(-SCAN_JITTER, SCAN_JITTER)
            due = (now - last_scan >= effective_interval) or (last_success < last_scan and now - last_scan >= RETRY_INTERVAL)
            if due:
                try:
                    ok = run_cycle(cfg, include_subject_scans=True)
                except Exception as e:
                    log.error('Unhandled error in scan cycle: %s', e)
                    ok = False
                last_scan = time.time()
                if ok:
                    last_success = last_scan
                try:
                    run_ai_connections_cycle(cfg)
                except Exception as e:
                    log.warning('AI connection scan cycle error (non-fatal): %s', e)
                # Access events are now posted in near-real-time by the
                # _access_reporter thread (every 3 seconds), not here.

            # Poll for on-demand command
            cmd = poll_for_command(cfg, device_id)
            if cmd == 'scan_now':
                log.info('On-demand scan triggered by server')
                try:
                    ok = run_cycle(cfg, include_subject_scans=True)
                except Exception as e:
                    log.error('Unhandled error in on-demand scan: %s', e)
                    ok = False
                last_scan = time.time()
                if ok:
                    last_success = last_scan
                try:
                    run_ai_connections_cycle(cfg)
                except Exception as e:
                    log.warning('AI connection on-demand scan error (non-fatal): %s', e)
            elif cmd and cmd.startswith('scan_profile:'):
                profile_override = cmd[len('scan_profile:'):]
                log.info('On-demand scan with profile override: %s', profile_override)
                saved_profile = cfg.get('profile', 'default')
                cfg['profile'] = profile_override
                try:
                    ok = run_cycle(cfg, include_subject_scans=True)
                except Exception as e:
                    log.error('Profile scan failed: %s', e)
                    ok = False
                finally:
                    cfg['profile'] = saved_profile
                last_scan = time.time()
                if ok:
                    last_success = last_scan
            elif cmd == 'discover_network':
                log.info('Network discovery triggered by server')
                try:
                    sys.path.insert(0, str(ROOT))
                    from discovery import discover, expand_subnets, _local_subnet_hosts
                    extra = cfg.get('extra_subnets', '').strip()
                    if extra:
                        seen: set[str] = set()
                        merged: list[str] = []
                        for h in _local_subnet_hosts() + expand_subnets(extra):
                            if h not in seen:
                                seen.add(h)
                                merged.append(h)
                        found = discover(hosts=merged)
                    else:
                        found = discover()
                    send_results = []
                    for r in found:
                        src = r.get('source', '')
                        if src == 'network_probe':
                            send_results.append({
                                'source':  'network',
                                'host':    r.get('host', ''),
                                'port':    r.get('port', 0),
                                'service': r.get('service', ''),
                                'models':  r.get('models', []),
                                'detail':  '',
                            })
                        elif src == 'env_var':
                            vendor_list = list(r.get('model_vendors', {}).keys())
                            vendor = vendor_list[0] if vendor_list else ''
                            send_results.append({
                                'source':  'cloud_api',
                                'host':    device_id,
                                'port':    0,
                                'service': r.get('service', ''),
                                'models':  r.get('models', []),
                                'detail':  f"{r.get('env_var','')}{' (' + vendor + ')' if vendor else ''}",
                            })
                        elif src == 'process_scan':
                            send_results.append({
                                'source':  'process',
                                'host':    device_id,
                                'port':    0,
                                'service': r.get('service', ''),
                                'models':  r.get('models', []),
                                'detail':  r.get('process_sig', ''),
                            })
                        elif src == 'docker_container':
                            c_ips = r.get('container_ips', [])
                            host = c_ips[0] if c_ips else device_id
                            port = r.get('port', 0)
                            send_results.append({
                                'source':  'docker',
                                'host':    host,
                                'port':    port,
                                'service': r.get('service', ''),
                                'models':  r.get('models', []),
                                'detail':  f"{r.get('container_name','')} ({r.get('container_image','')})",
                            })
                    report_discovery(send_results, cfg, device_id, hostname)
                except Exception as e:
                    log.error('Network discovery error: %s', e)
            elif cmd == 'discover_network_assets':
                log.info('Passive network asset discovery triggered by server')
                collect_and_report_passive_network_assets(cfg, device_id, hostname)
            elif cmd and cmd.startswith('discover_network_assets_active:'):
                try:
                    from network_inventory import collect_active_ai_services
                    cidr = cmd.split(':', 1)[1]
                    log.info('Authorized active AI-service discovery triggered for %s', cidr)
                    results, scan = collect_active_ai_services(cidr)
                    scan.update({'type': 'active_ai_services', 'scope': cidr})
                    report_network_assets(results, cfg, device_id, hostname, scan)
                except Exception as e:
                    log.error('Active network asset discovery error: %s', e)
            elif cmd == 'discover_mcp':
                try:
                    from discovery import discover_mcp_servers, expand_subnets, _local_subnet_hosts
                    extra = cfg.get('extra_subnets', '').strip()
                    if extra:
                        seen_h: set[str] = set()
                        merged_h: list[str] = []
                        for h in _local_subnet_hosts() + expand_subnets(extra):
                            if h not in seen_h:
                                seen_h.add(h)
                                merged_h.append(h)
                        found_mcp = discover_mcp_servers(hosts=merged_h)
                    else:
                        found_mcp = discover_mcp_servers()
                    report_mcp(found_mcp, cfg, device_id, hostname)
                except Exception as e:
                    log.error('MCP discovery error: %s', e)
            elif cmd == 'update_self':
                log.info('Remote update triggered by server')
                self_update(cfg)
            elif cmd == 'reinstall':
                log.info('Remote reinstall triggered by server')
                _reinstall_agent(cfg)
            elif cmd and cmd.startswith('set_config:'):
                try:
                    updates = json.loads(cmd[len('set_config:'):])
                    if not isinstance(updates, dict):
                        raise ValueError('invalid config update')
                    if 'token' in updates:
                        log.warning('Legacy set_config token update rejected; use operator device enrollment')
                        continue
                    if 'profile' in updates:
                        cfg['profile'] = updates['profile']
                    if 'extra_subnets' in updates:
                        cfg['extra_subnets'] = updates['extra_subnets']
                    if 'target' in updates:
                        if not isinstance(updates['target'], str) or not updates['target'].strip():
                            raise ValueError('target must be a non-empty string')
                        cfg['target'] = updates['target']
                    if 'interval' in updates:
                        new_interval = int(updates['interval'])
                        if new_interval < 60:
                            raise ValueError(f'interval must be >= 60, got {new_interval}')
                        cfg['interval'] = new_interval
                        interval = cfg['interval']
                    # Persist non-token fields directly
                    non_token = {k: v for k, v in updates.items()
                                  if k in ('profile', 'interval', 'extra_subnets', 'target')}
                    if non_token:
                        config_path = Path(cfg.get('_config_path', DEFAULT_CONFIG))
                        existing = json.loads(config_path.read_text(encoding='utf-8')) if config_path.exists() else {}
                        existing.update(non_token)
                        config_path.write_text(json.dumps(existing, indent=2), encoding='utf-8')
                    log.info('Config updated by server: %s', list(updates.keys()))
                except Exception:
                    log.error('set_config failed: invalid config update')
            elif cmd and cmd.startswith('set_protected_paths:'):
                try:
                    paths = json.loads(cmd[len('set_protected_paths:'):])
                    cfg['protected_paths'] = paths
                    # Update the live collector if it's running
                    if _access_collector:
                        _access_collector.update_protected_paths(paths)
                        log.info('Protected paths updated (%d paths)', len(paths))
                    else:
                        # Collector wasn't running (no paths before) — start it
                        _access_collector, _access_queue = start_access_collector(
                            cfg, device_id, os.environ.get('SENTINEL_HOSTNAME', '').strip() or socket.gethostname())
                        if _access_queue is not None and not _access_reporter:
                            _access_reporter = _start_access_event_reporter(_access_queue, cfg)
                    # Persist to config
                    config_path = Path(cfg.get('_config_path', DEFAULT_CONFIG))
                    existing = json.loads(config_path.read_text(encoding='utf-8')) if config_path.exists() else {}
                    existing['protected_paths'] = paths
                    config_path.write_text(json.dumps(existing, indent=2), encoding='utf-8')
                except Exception as e:
                    log.error('set_protected_paths failed: %s', e)

            # Per-poll jitter: each sleep varies slightly so agents don't re-sync
            time.sleep(POLL_INTERVAL + _random.uniform(-POLL_JITTER, POLL_JITTER))
    else:
        ok = run_cycle(cfg)
        sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
