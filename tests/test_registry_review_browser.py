"""Opt-in real Chrome test; no browser automation packages are required."""

import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

import pytest

from .test_server_security_boundaries import dashboard  # noqa: F401


def _run_browser(command, env, timeout):
    process = subprocess.Popen(command, env=env, start_new_session=True,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        stdout, stderr = process.communicate(timeout=timeout)
        if process.returncode:
            raise subprocess.CalledProcessError(process.returncode, command,
                                                output=stdout, stderr=stderr)
    finally:
        # Chrome inherits this dedicated process group, including on Node timeout.
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(process.pid, sig)
            except ProcessLookupError:
                break
            if sig == signal.SIGTERM:
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


@pytest.mark.skipif(os.name != 'posix', reason='process-group cleanup requires POSIX')
def test_browser_timeout_kills_child_process(tmp_path):
    ready, survived = tmp_path / 'ready', tmp_path / 'survived'
    child = ("import pathlib, signal, time; "
             "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
             f"pathlib.Path({str(ready)!r}).touch(); time.sleep(3); "
             f"pathlib.Path({str(survived)!r}).touch()")
    parent = ("import subprocess, sys, time; "
              f"subprocess.Popen([sys.executable, '-c', {child!r}]); time.sleep(30)")
    with pytest.raises(subprocess.TimeoutExpired):
        _run_browser([sys.executable, '-c', parent], os.environ.copy(), timeout=1)
    assert ready.exists(), 'child must have started before timeout'
    time.sleep(3)
    assert not survived.exists(), 'child survived process-group cleanup'


def test_registry_review_in_chrome(dashboard, tmp_path):  # noqa: F811
    if os.environ.get('ARCKON_RUN_CHROME_TEST') != '1':
        pytest.skip('set ARCKON_RUN_CHROME_TEST=1 to run isolated Chrome test')
    chrome = os.environ.get('CHROME_BIN', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
    node = shutil.which('node')
    if os.name != 'posix' or not node or not Path(chrome).is_file():
        pytest.skip('POSIX, Chrome and Node are required')
    probe = subprocess.run([node, '-e', "process.exit(typeof fetch === 'function' && typeof WebSocket === 'function' ? 0 : 1)"],
                           timeout=10, check=False)
    if probe.returncode:
        pytest.skip('Node with built-in fetch and WebSocket is required')
    org = dashboard.registry.create_client_org(dashboard.customer['id'], 'Browser test')['id']
    dashboard.store.upsert_report('browser-device', 'browser-device', {}, client_org_id=org)
    dashboard.store.upsert_endpoint_ai_inventory('browser-device', 'browser-device',
        [{'tool_name': 'Browser Test Tool', 'risk_score': 0}], record_snapshot=True)
    env = os.environ.copy()
    env.update(CHROME_BIN=chrome, TEST_PROFILE=str(tmp_path / 'chrome-profile'),
               TEST_URL=dashboard.origin + '/?client_org=' + org,
               TEST_COOKIE=dashboard.cookies['admin'].split('=', 1)[1])
    _run_browser([node, str(Path(__file__).with_name('registry_review_browser.cjs'))], env, timeout=60)
    rows = dashboard.store.list_agent_identity_registry(org)
    assert rows, f'expected one registry row for org {org}, found none'
    row = rows[0]
    assert row['next_review_due_date'] is None
    assert row['owner'] == 'Browser Owner'
