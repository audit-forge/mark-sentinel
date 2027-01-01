import io
import json
import stat
import sys
from unittest.mock import Mock
from urllib.error import HTTPError, URLError

import pytest

import agent


DEVICE_ID = '0123456789abcdef'
DEVICE_TOKEN = 'D' * 43
BOOTSTRAP = 'B' * 43
GRANT = 'G' * 43


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    for name in ('SENTINEL_AGENT_TOKEN', 'SENTINEL_SERVER',
                 'SENTINEL_DEVICE_ENROLLMENT_TOKEN', 'SENTINEL_ALLOW_HTTP_UPDATE'):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(agent, '_device_id', lambda: DEVICE_ID)
    monkeypatch.setattr(agent, '_urlopen', Mock(side_effect=AssertionError('ordinary network forbidden')))
    monkeypatch.setattr(agent._urlreq, 'build_opener', Mock(side_effect=AssertionError('enrollment network forbidden')))


@pytest.fixture
def config(tmp_path):
    path = tmp_path / 'agent_config.json'
    value = {'server': 'https://agent.example', 'token': BOOTSTRAP,
             'device_enrollment_token': GRANT, 'target': '~'}
    path.write_text(json.dumps(value))
    return agent.load_config(path)


def response(**updates):
    result = {'device_id': DEVICE_ID, 'customer_id': 'customer',
              'client_org_id': None, 'device_token': DEVICE_TOKEN}
    result.update(updates)
    return result


def enrollment(monkeypatch, payload):
    body = json.dumps(payload).encode() if not isinstance(payload, bytes) else payload
    resp = io.BytesIO(body)
    resp.status = 200
    resp.read = Mock(wraps=resp.read)
    opener = Mock()
    opener.open.return_value = resp
    build = Mock(return_value=opener)
    monkeypatch.setattr(agent._urlreq, 'build_opener', build)
    return build, opener, resp


def test_enroll_commits_once_and_prefers_persisted_device_token(config, monkeypatch):
    build, opener, resp = enrollment(monkeypatch, response())
    assert agent._ensure_device_credential(config) is True
    req = opener.open.call_args.args[0]
    assert req.full_url == 'https://agent.example/api/agent/enroll'
    assert req.method == 'POST'
    assert req.get_header('Authorization') == f'Bearer {GRANT}'
    assert json.loads(req.data) == {'device_id': DEVICE_ID}
    assert isinstance(build.call_args.args[0], agent._NoRedirect)
    assert build.call_args.args[1]._context is agent._HTTPS_CONTEXT
    resp.read.assert_called_once_with(65537)
    path = agent.Path(config['_config_path'])
    persisted = json.loads(path.read_text())
    assert persisted['device_token'] == persisted['token'] == DEVICE_TOKEN
    assert persisted['target'] == '~'
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert 'device_enrollment_token' not in persisted
    assert 'device_enrollment_token' not in config
    assert config['device_token'] == config['token'] == DEVICE_TOKEN
    assert not list(path.parent.glob('.agent-enrollment-*'))
    assert agent._ensure_device_credential(config) is True
    opener.open.assert_called_once()
    monkeypatch.setenv('SENTINEL_AGENT_TOKEN', BOOTSTRAP)
    restarted = agent.load_config(path)
    assert restarted['token'] == DEVICE_TOKEN
    assert agent._ensure_device_credential(restarted) is True
    opener.open.assert_called_once()


@pytest.mark.parametrize('updates', [
    {'device_id': 'other'}, {'customer_id': ''}, {'customer_id': 'x' * 257},
    {'customer_id': None}, {'client_org_id': 42}, {'client_org_id': 'x' * 257},
    {'client_org_id': ''}, {'customer_id': 'bad\nvalue'},
    {'device_token': 'short'}, {'device_token': 'x' * 257},
    {'device_token': '/' * 43}, {'device_token': None},
    {'authoritative': True}, {'client_org_token': BOOTSTRAP},
])
def test_rejects_invalid_response_without_switching_or_persisting(config, monkeypatch, updates, caplog):
    enrollment(monkeypatch, response(**updates))
    path = agent.Path(config['_config_path'])
    original = path.read_bytes()
    assert agent._ensure_device_credential(config) is False
    assert config['token'] == BOOTSTRAP
    assert 'device_token' not in config
    assert config['device_enrollment_token'] == GRANT
    assert path.read_bytes() == original
    assert 'grant may be consumed' in caplog.text
    assert all(secret not in caplog.text for secret in (GRANT, BOOTSTRAP, DEVICE_TOKEN))


@pytest.mark.parametrize('body', [b'{}', b'[]', b'not json', b'x' * 65537])
def test_enrollment_body_is_bounded_and_schema_is_exact(config, monkeypatch, body):
    _, _, resp = enrollment(monkeypatch, body)
    assert agent._ensure_device_credential(config) is False
    resp.read.assert_called_once_with(65537)
    assert config['token'] == BOOTSTRAP


@pytest.mark.parametrize('server', ['http://agent.example', 'file:///tmp/enroll',
                                   'https://user:password@agent.example',
                                   'https://agent.example/?token=secret',
                                   'https://agent.example/#fragment', 'https://'])
def test_bad_enrollment_url_never_opens_network(config, server):
    config['server'] = server
    assert agent._ensure_device_credential(config) is False
    agent._urlreq.build_opener.assert_not_called()


def test_explicit_development_http_flag(config, monkeypatch):
    config['server'] = 'http://localhost:7331'
    monkeypatch.setenv('SENTINEL_ALLOW_HTTP_UPDATE', '1')
    _, opener, _ = enrollment(monkeypatch, response(client_org_id='client'))
    assert agent._ensure_device_credential(config) is True
    assert opener.open.call_args.args[0].full_url == 'http://localhost:7331/api/agent/enroll'


def test_redirect_handler_rejects_redirects():
    assert agent._NoRedirect().redirect_request(None, None, 302, '', {}, 'https://other') is None


@pytest.mark.parametrize('failure', ['replace', 'fsync', 'lost_response', 'redirect'])
def test_failed_commit_or_lost_response_keeps_memory_and_disk(config, monkeypatch, failure, caplog):
    _, opener, _ = enrollment(monkeypatch, response())
    path = agent.Path(config['_config_path'])
    original = path.read_bytes()
    if failure in ('replace', 'fsync'):
        monkeypatch.setattr(agent.os, failure, Mock(side_effect=OSError(GRANT)))
    elif failure == 'redirect':
        opener.open.side_effect = HTTPError('https://other', 302, GRANT, {}, None)
    else:
        opener.open.side_effect = URLError(GRANT)
    assert agent._ensure_device_credential(config) is False
    assert config['token'] == BOOTSTRAP
    assert config['device_enrollment_token'] == GRANT
    assert 'device_token' not in config
    assert path.read_bytes() == original
    assert not list(path.parent.glob('.agent-enrollment-*'))
    assert 'request a new admin grant' in caplog.text
    assert GRANT not in caplog.text


def test_invalid_config_path_does_not_consume_grant(config, tmp_path):
    config['_config_path'] = str(tmp_path / 'missing' / 'config.json')
    assert agent._ensure_device_credential(config) is False
    agent._urlreq.build_opener.assert_not_called()


def test_symlink_config_is_rejected(config, tmp_path):
    link = tmp_path / 'link.json'
    link.symlink_to(config['_config_path'])
    config['_config_path'] = str(link)
    assert agent._ensure_device_credential(config) is False
    agent._urlreq.build_opener.assert_not_called()


def test_atomic_commit_fsyncs_before_replace(config, monkeypatch):
    enrollment(monkeypatch, response())
    original_fsync = agent.os.fsync
    original_replace = agent.os.replace
    committed = []

    def fsync(fd):
        original_fsync(fd)
        committed.append('fsync')

    def replace(source, destination):
        assert committed == ['fsync']
        source = agent.Path(source)
        assert source.parent == agent.Path(destination).parent
        assert stat.S_IMODE(source.stat().st_mode) == 0o600
        assert json.loads(source.read_text())['device_token'] == DEVICE_TOKEN
        assert config['token'] == BOOTSTRAP
        assert config['device_enrollment_token'] == GRANT
        original_replace(source, destination)
        committed.append('replace')

    monkeypatch.setattr(agent.os, 'fsync', fsync)
    monkeypatch.setattr(agent.os, 'replace', replace)
    assert agent._ensure_device_credential(config) is True
    assert committed == ['fsync', 'replace']


TRANSPORTS = [
    lambda cfg: agent.report_mcp([], cfg, DEVICE_ID, 'host'),
    lambda cfg: agent.report_discovery([], cfg, DEVICE_ID, 'host'),
    lambda cfg: agent.report_network_assets([], cfg, DEVICE_ID, 'host'),
    lambda cfg: agent.post_access_events([{}], cfg),
    lambda cfg: agent.report_to_server({}, cfg, DEVICE_ID, 'host'),
    lambda cfg: agent.poll_for_command(cfg, DEVICE_ID),
    lambda cfg: agent._report_ai_sessions([], cfg),
    lambda cfg: agent._report_ai_inventory([], cfg, DEVICE_ID, 'host'),
]


@pytest.mark.parametrize('transport', TRANSPORTS)
@pytest.mark.parametrize('invalid_device_token', [None, '', 'short', ' ' * 43, '/' * 43])
def test_all_ordinary_transports_deny_bootstrap(config, transport, invalid_device_token, caplog):
    config.pop('device_enrollment_token')
    config['device_token'] = invalid_device_token
    assert transport(config) in (False, None)
    agent._urlopen.assert_not_called()
    agent._urlreq.build_opener.assert_not_called()
    assert BOOTSTRAP not in caplog.text


@pytest.mark.parametrize('transport', TRANSPORTS)
def test_failed_enrollment_blocks_every_ordinary_transport(config, monkeypatch, transport):
    _, opener, _ = enrollment(monkeypatch, response(device_id='other-device'))
    assert transport(config) in (False, None)
    opener.open.assert_called_once()
    agent._urlopen.assert_not_called()
    assert config['token'] == BOOTSTRAP


@pytest.mark.parametrize('transport', TRANSPORTS)
def test_ordinary_transports_use_only_device_credential(config, monkeypatch, transport):
    config['device_token'] = DEVICE_TOKEN
    resp = io.BytesIO(b'{}')
    resp.status = 200
    network = Mock(return_value=resp)
    monkeypatch.setattr(agent, '_urlopen', network)
    transport(config)
    req = network.call_args.args[0]
    assert req.get_header('Authorization') == f'Bearer {DEVICE_TOKEN}'
    assert BOOTSTRAP.encode() not in (req.data or b'')
    agent._urlreq.build_opener.assert_not_called()


@pytest.mark.parametrize('platform', ['win32', 'darwin', 'linux'])
def test_unsigned_reinstall_is_inert(config, monkeypatch, platform, caplog):
    monkeypatch.setattr(agent.sys, 'platform', platform)
    run = Mock(side_effect=AssertionError('subprocess forbidden'))
    monkeypatch.setattr(agent.subprocess, 'run', run)
    monkeypatch.setattr(agent.subprocess, 'Popen', run)
    monkeypatch.setattr(agent, '_read_update_url', run)
    monkeypatch.setattr(agent.Path, 'write_text', run)
    monkeypatch.setattr(agent.Path, 'write_bytes', run)
    monkeypatch.setattr(agent.Path, 'chmod', run)
    assert agent._reinstall_agent(config) is False
    run.assert_not_called()
    agent._urlopen.assert_not_called()
    agent._urlreq.build_opener.assert_not_called()
    assert 'Legacy reinstall disabled; use signed self-update' in caplog.text


def test_customer_rollover_cannot_overwrite_device_token(config, caplog):
    config['device_token'] = config['token'] = DEVICE_TOKEN
    path = agent.Path(config['_config_path'])
    original = path.read_bytes()
    agent._apply_token_update(config, GRANT)
    assert config['token'] == config['device_token'] == DEVICE_TOKEN
    assert path.read_bytes() == original
    assert 'Legacy token update rejected' in caplog.text
    assert GRANT not in caplog.text


def test_show_device_id_precedes_config_service_and_network(monkeypatch, capsys):
    monkeypatch.setattr(sys, 'argv', ['agent.py', '--show-device-id', '--install-service'])
    forbidden = Mock(side_effect=AssertionError('early flag touched runtime'))
    for name in ('load_config', '_set_process_name', '_install_service', '_ensure_device_credential'):
        monkeypatch.setattr(agent, name, forbidden)
    agent.main()
    assert capsys.readouterr().out == DEVICE_ID + '\n'
    forbidden.assert_not_called()


def test_enrollment_environment_grant(config, monkeypatch):
    monkeypatch.setenv('SENTINEL_DEVICE_ENROLLMENT_TOKEN', 'operator-grant')
    assert agent.load_config(agent.Path(config['_config_path']))['device_enrollment_token'] == 'operator-grant'


class StopDaemon(Exception):
    pass


def daemon_setup(monkeypatch, config):
    monkeypatch.setattr(sys, 'argv', ['agent.py', '--daemon', '--token', BOOTSTRAP])
    monkeypatch.setattr(agent, 'load_config', lambda _: config)
    monkeypatch.setattr(agent, '_set_process_name', lambda: None)
    monkeypatch.setattr(agent, '_restore_agent_binary', lambda: True)
    monkeypatch.setattr(agent, 'start_access_collector', Mock(return_value=(None, None)))
    monkeypatch.setattr(agent.time, 'sleep', Mock(side_effect=StopDaemon))
    monkeypatch.setattr(agent, 'self_update', Mock(return_value=False))
    for name in ('run_cycle', 'run_ai_session_cycle', 'run_endpoint_inventory_cycle',
                 'run_k8s_cycle', 'run_docker_cycle', 'run_ai_connections_cycle'):
        monkeypatch.setattr(agent, name, Mock(return_value=True))


def test_unenrolled_daemon_only_checks_signed_updates(config, monkeypatch):
    config.pop('device_enrollment_token')
    daemon_setup(monkeypatch, config)
    poll = Mock(side_effect=AssertionError('poll forbidden'))
    monkeypatch.setattr(agent, 'poll_for_command', poll)
    with pytest.raises(StopDaemon):
        agent.main()
    agent.self_update.assert_called_once_with(config)
    assert config['token'] == BOOTSTRAP
    for name in ('run_cycle', 'run_ai_session_cycle', 'run_endpoint_inventory_cycle',
                 'run_k8s_cycle', 'run_docker_cycle', 'run_ai_connections_cycle',
                 'start_access_collector'):
        getattr(agent, name).assert_not_called()
    poll.assert_not_called()


def test_set_config_token_command_rejects_entire_update(config, monkeypatch, caplog):
    config['device_token'] = DEVICE_TOKEN
    daemon_setup(monkeypatch, config)
    path = agent.Path(config['_config_path'])
    original = path.read_bytes()
    poll = Mock(side_effect=['set_config:' + json.dumps({'token': GRANT, 'target': 'changed'}), StopDaemon])
    monkeypatch.setattr(agent, 'poll_for_command', poll)
    with pytest.raises(StopDaemon):
        agent.main()
    assert config['token'] == config['device_token'] == DEVICE_TOKEN
    assert config['target'] == '~'
    assert path.read_bytes() == original
    assert 'Legacy set_config token update rejected' in caplog.text
    assert GRANT not in caplog.text


def test_reinstall_dispatch_never_launches_privileged_execution(config, monkeypatch):
    config['device_token'] = DEVICE_TOKEN
    daemon_setup(monkeypatch, config)
    monkeypatch.setattr(agent, 'poll_for_command', Mock(return_value='reinstall'))
    execution = Mock(side_effect=AssertionError('privileged execution forbidden'))
    monkeypatch.setattr(agent.subprocess, 'run', execution)
    monkeypatch.setattr(agent.subprocess, 'Popen', execution)
    with pytest.raises(StopDaemon):
        agent.main()
    execution.assert_not_called()


def test_daemon_ignores_legacy_mcp_discovery_command(config, monkeypatch, caplog):
    import discovery

    config['device_token'] = DEVICE_TOKEN
    daemon_setup(monkeypatch, config)
    monkeypatch.setattr(agent, 'poll_for_command', Mock(return_value='discover_mcp'))
    scan = Mock(side_effect=AssertionError('MCP scan forbidden'))
    report = Mock(side_effect=AssertionError('MCP report forbidden'))
    monkeypatch.setattr(discovery, 'discover_mcp_servers', scan)
    monkeypatch.setattr(agent, 'report_mcp', report)
    with pytest.raises(StopDaemon):
        agent.main()
    scan.assert_not_called()
    report.assert_not_called()
    assert 'MCP discovery command ignored' in caplog.text


def test_signed_update_still_uses_bootstrap_without_enrollment(config, monkeypatch):
    config.pop('device_enrollment_token')
    read = Mock(side_effect=ValueError('stop before artifacts'))
    monkeypatch.setattr(agent, '_read_update_url', read)
    assert agent.self_update(config) is False
    assert read.call_args.args[1]['Authorization'] == f'Bearer {BOOTSTRAP}'
    agent._urlopen.assert_not_called()


@pytest.mark.parametrize('kind', ['docker', 'kubernetes'])
@pytest.mark.parametrize('hostname_override', [False, True])
def test_container_scans_report_host_identity_and_separate_subject(
        config, monkeypatch, kind, hostname_override, caplog):
    config['device_token'] = DEVICE_TOKEN
    monkeypatch.setattr(agent.socket, 'gethostname', lambda: 'reporting-host')
    if hostname_override:
        monkeypatch.setenv('SENTINEL_HOSTNAME', 'operator-hostname')
    else:
        monkeypatch.delenv('SENTINEL_HOSTNAME', raising=False)
    monkeypatch.setattr(agent, '_hardware_seed', Mock(side_effect=AssertionError('host inspection forbidden')))
    report = {'target': 'synthetic-scan-target', 'results': [{'subject': 'synthetic-container'}],
              'scan_subject': {'kind': 'device', 'identifier': 'impersonated-device'}}
    if kind == 'docker':
        monkeypatch.setattr(agent, '_docker_running', lambda: True)
        monkeypatch.setattr(agent, 'run_docker_security_scan', lambda: report)
        cycle = agent.run_docker_cycle
        subject_id = agent.hashlib.sha256(f'docker:{DEVICE_ID}'.encode()).hexdigest()[:16]
    else:
        from connectors import kubectl_connector
        monkeypatch.setattr(agent, '_k8s_cluster_context', lambda: 'synthetic-cluster')
        monkeypatch.setattr(kubectl_connector, 'cluster_server_url',
                            lambda: 'https://user:SECRET@cluster.invalid')
        monkeypatch.setattr(agent, 'run_k8s_scan', lambda ctx: report)
        cycle = agent.run_k8s_cycle
        subject_id = agent._k8s_device_id('https://user:SECRET@cluster.invalid')
    resp = io.BytesIO(b'{}')
    resp.status = 200
    network = Mock(return_value=resp)
    monkeypatch.setattr(agent, '_urlopen', network)
    assert cycle(config) is True
    network.assert_called_once()
    req = network.call_args.args[0]
    payload = json.loads(req.data)
    assert req.get_header('Authorization') == f'Bearer {DEVICE_TOKEN}'
    assert payload['device_id'] == DEVICE_ID
    assert payload['hostname'] == ('operator-hostname' if hostname_override else 'reporting-host')
    assert payload['report']['scan_subject'] == {'kind': kind, 'identifier': subject_id}
    assert len(subject_id) == 16 and subject_id.isalnum()
    assert subject_id != DEVICE_ID
    assert payload['report']['target'] == 'synthetic-scan-target'
    assert payload['report']['results'] == [{'subject': 'synthetic-container'}]
    assert b'SECRET' not in req.data and 'SECRET' not in caplog.text
    assert b'impersonated-device' not in req.data
    agent._urlreq.build_opener.assert_not_called()


def test_transient_enrollment_retries_after_backoff_and_commits_once(config, monkeypatch):
    clock = [0]
    monkeypatch.setattr(agent.time, 'monotonic', lambda: clock[0])
    _, opener, resp = enrollment(monkeypatch, response())
    opener.open.side_effect = [HTTPError('https://agent.example', 503, 'unavailable', {}, None), resp]
    assert agent._ensure_device_credential(config) is False
    assert config['_device_enrollment_state']['recovery_required'] is False
    clock[0] = 59
    assert agent._ensure_device_credential(config) is False
    opener.open.assert_called_once()
    clock[0] = 60
    assert agent._ensure_device_credential(config) is True
    assert config['token'] == DEVICE_TOKEN
    assert '_device_enrollment_state' not in config
    assert agent._ensure_device_credential(config) is True
    assert opener.open.call_count == 2


def test_enrollment_backoff_stays_between_60_and_300_seconds(config, monkeypatch):
    clock = [0]
    monkeypatch.setattr(agent.time, 'monotonic', lambda: clock[0])
    _, opener, _ = enrollment(monkeypatch, response())
    opener.open.side_effect = HTTPError('https://agent.example', 503, 'unavailable', {}, None)
    for count, delay in enumerate((60, 120, 240, 300, 300), 1):
        assert agent._ensure_device_credential(config) is False
        assert opener.open.call_count == count
        due = config['_device_enrollment_state']['retry_at']
        assert due == clock[0] + delay
        clock[0] = due - 1
        assert agent._ensure_device_credential(config) is False
        assert opener.open.call_count == count
        clock[0] = due


@pytest.mark.parametrize('status', [400, 401, 403, 409, 410])
def test_permanent_rejection_stops_retries_until_new_grant(config, monkeypatch, status, caplog):
    clock = [0]
    monkeypatch.setattr(agent.time, 'monotonic', lambda: clock[0])
    _, opener, resp = enrollment(monkeypatch, response())
    opener.open.side_effect = [HTTPError('https://agent.example', status, GRANT, {}, None), resp]
    assert agent._ensure_device_credential(config) is False
    assert config['_device_enrollment_state']['recovery_required'] is True
    clock[0] = 10000
    assert agent._ensure_device_credential(config) is False
    opener.open.assert_called_once()
    assert config['token'] == BOOTSTRAP
    config['device_enrollment_token'] = 'H' * 43
    assert agent._ensure_device_credential(config) is True
    assert opener.open.call_count == 2
    assert opener.open.call_args.args[0].get_header('Authorization') == 'Bearer ' + 'H' * 43
    assert 'automatic retries stopped' in caplog.text
    assert GRANT not in caplog.text


def test_lost_response_retries_same_grant_once_then_requires_new_approval(config, monkeypatch):
    clock = [0]
    issued = {}
    monkeypatch.setattr(agent.time, 'monotonic', lambda: clock[0])
    _, opener, resp = enrollment(monkeypatch, response())

    def enroll_once(req, **kwargs):
        grant = req.get_header('Authorization')
        if grant in issued:
            raise HTTPError(req.full_url, 401, 'consumed', {}, None)
        issued[grant] = 1
        if grant == f'Bearer {GRANT}':
            raise URLError('response lost after server commit')
        return resp

    opener.open.side_effect = enroll_once
    assert agent._ensure_device_credential(config) is False
    assert config['token'] == BOOTSTRAP
    clock[0] = 60
    assert agent._ensure_device_credential(config) is False
    assert config['_device_enrollment_state']['recovery_required'] is True
    clock[0] = 10000
    assert agent._ensure_device_credential(config) is False
    assert opener.open.call_count == 2
    assert issued == {f'Bearer {GRANT}': 1}
    config['device_enrollment_token'] = 'H' * 43
    assert agent._ensure_device_credential(config) is True
    assert issued == {f'Bearer {GRANT}': 1, 'Bearer ' + 'H' * 43: 1}
    config['device_enrollment_token'] = 'I' * 43
    assert agent._ensure_device_credential(config) is True
    assert opener.open.call_count == 3
    assert config['device_token'] == DEVICE_TOKEN


def test_failed_disk_commit_requires_recovery_without_reissuing(config, monkeypatch):
    clock = [0]
    monkeypatch.setattr(agent.time, 'monotonic', lambda: clock[0])
    _, opener, _ = enrollment(monkeypatch, response())
    monkeypatch.setattr(agent.os, 'replace', Mock(side_effect=OSError('disk unavailable')))
    assert agent._ensure_device_credential(config) is False
    assert config['_device_enrollment_state']['recovery_required'] is True
    clock[0] = 10000
    assert agent._ensure_device_credential(config) is False
    opener.open.assert_called_once()
    assert config['token'] == BOOTSTRAP
    assert config['device_enrollment_token'] == GRANT


def test_daemon_resumes_only_after_transient_enrollment_recovers(config, monkeypatch):
    daemon_setup(monkeypatch, config)
    clock = [0]
    monkeypatch.setattr(agent.time, 'monotonic', lambda: clock[0])
    monkeypatch.setattr(agent.time, 'time', lambda: 10000 + clock[0])
    import random
    monkeypatch.setattr(random, 'uniform', lambda low, high: 0)
    _, opener, resp = enrollment(monkeypatch, response())
    opener.open.side_effect = [HTTPError('https://agent.example', 503, 'unavailable', {}, None), resp]

    def sleep(seconds):
        assert config.get('device_token') is None
        for name in ('run_cycle', 'run_ai_session_cycle', 'run_endpoint_inventory_cycle',
                     'run_k8s_cycle', 'run_docker_cycle', 'run_ai_connections_cycle'):
            getattr(agent, name).assert_not_called()
        clock[0] += seconds

    monkeypatch.setattr(agent.time, 'sleep', sleep)

    def poll(cfg, device_id):
        assert clock[0] == 60
        assert device_id == DEVICE_ID
        assert cfg['token'] == cfg['device_token'] == DEVICE_TOKEN
        raise StopDaemon

    monkeypatch.setattr(agent, 'poll_for_command', poll)
    with pytest.raises(StopDaemon):
        agent.main()
    assert opener.open.call_count == 2
    agent.start_access_collector.assert_called_once()
    agent.run_ai_session_cycle.assert_called_once()
    agent.run_endpoint_inventory_cycle.assert_called_once()
    agent.self_update.assert_called_once()


def test_daemon_recovery_required_keeps_hourly_signed_updates_only(config, monkeypatch):
    daemon_setup(monkeypatch, config)
    clock = [0]
    monkeypatch.setattr(agent.time, 'monotonic', lambda: clock[0])
    monkeypatch.setattr(agent.time, 'time', lambda: 10000 + clock[0])
    import random
    monkeypatch.setattr(random, 'uniform', lambda low, high: 0)
    _, opener, _ = enrollment(monkeypatch, response())
    opener.open.side_effect = HTTPError('https://agent.example', 401, 'consumed', {}, None)

    def sleep(seconds):
        clock[0] += seconds
        if clock[0] > 3600:
            raise StopDaemon

    monkeypatch.setattr(agent.time, 'sleep', sleep)
    poll = Mock(side_effect=AssertionError('ordinary polling forbidden'))
    monkeypatch.setattr(agent, 'poll_for_command', poll)
    with pytest.raises(StopDaemon):
        agent.main()
    assert config['_device_enrollment_state']['recovery_required'] is True
    opener.open.assert_called_once()
    assert agent.self_update.call_count == 2
    for name in ('run_cycle', 'run_ai_session_cycle', 'run_endpoint_inventory_cycle',
                 'run_k8s_cycle', 'run_docker_cycle', 'run_ai_connections_cycle', 'start_access_collector'):
        getattr(agent, name).assert_not_called()
    poll.assert_not_called()
    agent._urlopen.assert_not_called()


@pytest.fixture
def combined_scans(config, monkeypatch):
    from connectors import kubectl_connector
    config['device_token'] = DEVICE_TOKEN
    monkeypatch.setenv('SENTINEL_HOSTNAME', 'reporting-host')
    monkeypatch.setattr(agent, '_scan_targets', lambda cfg: ['synthetic-target'])
    monkeypatch.setattr(agent, '_k8s_cluster_context', lambda: 'synthetic-cluster')
    monkeypatch.setattr(kubectl_connector, 'cluster_server_url', lambda: 'https://cluster.invalid')
    monkeypatch.setattr(agent, '_docker_running', lambda: True)
    monkeypatch.setattr(agent, '_hardware_seed', Mock(side_effect=AssertionError('host inspection forbidden')))
    scanners = {}
    for kind, name, status in (
            ('host', 'run_scan', 'FAIL'), ('kubernetes', 'run_k8s_scan', 'WARN'),
            ('docker', 'run_docker_security_scan', 'PASS')):
        rpt = {'target': 'synthetic-' + kind, 'findings': [
            {'check_id': kind.upper() + '-1', 'status': status, 'severity': 'HIGH'},
            {'check_id': 'SHARED-1', 'status': 'FAIL' if kind == 'host' else 'PASS',
             'severity': 'HIGH'},
        ]}
        scanners[kind] = Mock(side_effect=lambda *args, rpt=rpt: dict(rpt))
        monkeypatch.setattr(agent, name, scanners[kind])
    payloads = []

    def send(req, **kwargs):
        assert req.get_header('Authorization') == f'Bearer {DEVICE_TOKEN}'
        payloads.append(json.loads(req.data))
        resp = io.BytesIO(b'{}')
        resp.status = 200
        return resp

    network = Mock(side_effect=send)
    monkeypatch.setattr(agent, '_urlopen', network)
    return scanners, network, payloads


def test_combined_cycle_posts_all_sources_once_and_keeps_worst_findings(config, combined_scans):
    scanners, network, payloads = combined_scans
    assert agent.run_cycle(config, include_subject_scans=True) is True
    network.assert_called_once()
    payload, = payloads
    assert payload['device_id'] == DEVICE_ID
    assert payload['hostname'] == 'reporting-host'
    report = payload['report']
    assert report['mode'] == 'combined'
    assert 'scan_subject' not in report
    assert {s['kind'] for s in report['scan_subjects']} == {'host', 'docker', 'kubernetes'}
    findings = {f['check_id']: f for f in report['findings']}
    assert set(findings) == {'HOST-1', 'KUBERNETES-1', 'DOCKER-1', 'SHARED-1'}
    assert findings['SHARED-1']['status'] == 'FAIL'
    assert {o['scan_subject']['kind'] for o in findings['SHARED-1']['occurrences']} == {
        'host', 'docker', 'kubernetes'}
    assert {o['mode'] for o in findings['SHARED-1']['occurrences']} == {'config', 'docker', 'k8s'}
    assert report['summary']['fail'] == 2
    assert report['summary']['warn'] == report['summary']['pass'] == 1
    assert report['scan_coverage']['expected_scans'] == report['scan_coverage']['completed_scans'] == 3
    assert report['scan_coverage']['failed_scans'] == 0
    assert {t['kind'] for t in report['scan_tasks']} == {'host', 'docker', 'kubernetes'}
    assert all(t['status'] == 'complete' for t in report['scan_tasks'])
    for scanner in scanners.values():
        scanner.assert_called_once()


@pytest.mark.parametrize('failed', ['host', 'kubernetes', 'docker'])
@pytest.mark.parametrize('raises', [False, True])
def test_partial_combined_cycle_posts_survivors_and_returns_false_for_retry(
        config, combined_scans, failed, raises):
    scanners, network, payloads = combined_scans
    scanners[failed].side_effect = RuntimeError('scan failed') if raises else None
    scanners[failed].return_value = None
    assert agent.run_cycle(config, include_subject_scans=True) is False
    network.assert_called_once()
    report = payloads[0]['report']
    assert report['scan_coverage']['expected_scans'] == 3
    assert report['scan_coverage']['completed_scans'] == 2
    assert report['scan_coverage']['failed_scans'] == 1
    assert [t['kind'] for t in report['scan_tasks'] if t['status'] == 'failed'] == [failed]
    checks = {f['check_id'] for f in report['findings']}
    assert failed.upper() + '-1' not in checks
    assert len(checks) == 3


def test_combined_coverage_counts_target_profile_product_and_detected_subjects(
        config, combined_scans, monkeypatch):
    _, network, payloads = combined_scans
    config['profile'] = 'default,healthcare'
    monkeypatch.setattr(agent, '_scan_targets', lambda cfg: ['synthetic-a', 'synthetic-b'])
    assert agent.run_cycle(config, include_subject_scans=True) is True
    network.assert_called_once()
    report = payloads[0]['report']
    assert report['scan_coverage']['expected_scans'] == report['scan_coverage']['completed_scans'] == 6
    assert len(report['scan_tasks']) == 6
    shared = next(f for f in report['findings'] if f['check_id'] == 'SHARED-1')
    assert len(shared['occurrences']) == 6


def test_unavailable_subjects_are_not_counted_as_successful_or_failed_scans(
        config, combined_scans, monkeypatch):
    scanners, network, payloads = combined_scans
    monkeypatch.setattr(agent, '_k8s_cluster_context', lambda: '')
    monkeypatch.setattr(agent, '_docker_running', lambda: False)
    assert agent.run_cycle(config, include_subject_scans=True) is True
    network.assert_called_once()
    report = payloads[0]['report']
    assert report['scan_coverage']['expected_scans'] == report['scan_coverage']['completed_scans'] == 1
    assert len(report['scan_tasks']) == 1
    assert report['scan_tasks'][0]['kind'] == 'host'
    scanners['docker'].assert_not_called()
    scanners['kubernetes'].assert_not_called()


def test_all_failed_scans_do_not_upload_an_empty_healthy_snapshot(config, combined_scans):
    scanners, network, _ = combined_scans
    for scanner in scanners.values():
        scanner.side_effect = None
        scanner.return_value = None
    assert agent.run_cycle(config, include_subject_scans=True) is False
    network.assert_not_called()


@pytest.mark.parametrize('kind', ['docker', 'kubernetes'])
def test_collect_only_subject_scan_does_not_post(config, combined_scans, kind):
    _, network, _ = combined_scans
    collect = agent.run_docker_cycle if kind == 'docker' else agent.run_k8s_cycle
    report = collect(config, collect_only=True)
    assert report['scan_subject']['kind'] == kind
    assert report['findings'][0]['check_id'] == kind.upper() + '-1'
    network.assert_not_called()


@pytest.mark.parametrize('command', [None, 'scan_now', 'scan_profile:healthcare'])
def test_daemon_scheduled_and_on_demand_scans_each_post_one_combined_report(
        config, combined_scans, monkeypatch, command):
    _, network, payloads = combined_scans
    cycle, k8s, docker = agent.run_cycle, agent.run_k8s_cycle, agent.run_docker_cycle
    daemon_setup(monkeypatch, config)
    monkeypatch.setattr(agent, 'run_cycle', cycle)
    monkeypatch.setattr(agent, 'run_k8s_cycle', k8s)
    monkeypatch.setattr(agent, 'run_docker_cycle', docker)
    import random
    monkeypatch.setattr(random, 'uniform', lambda low, high: 300 if low == 0 and command else 0)
    monkeypatch.setattr(agent.time, 'time', lambda: 0 if command else 10000)
    monkeypatch.setattr(agent, 'poll_for_command', lambda cfg, did: command)
    with pytest.raises(StopDaemon):
        agent.main()
    network.assert_called_once()
    assert {f['check_id'] for f in payloads[0]['report']['findings']} == {
        'HOST-1', 'KUBERNETES-1', 'DOCKER-1', 'SHARED-1'}


def test_combined_report_429_retries_the_entire_snapshot_after_65_seconds(
        config, combined_scans, monkeypatch):
    _, network, payloads = combined_scans
    send = network.side_effect
    requests = []

    def throttled(req, **kwargs):
        requests.append(req.data)
        if len(requests) == 1:
            raise HTTPError(req.full_url, 429, 'rate limited', {}, None)
        return send(req, **kwargs)

    network.side_effect = throttled
    sleep = Mock()
    monkeypatch.setattr(agent.time, 'sleep', sleep)
    assert agent.run_cycle(config, include_subject_scans=True) is True
    assert len(requests) == 2 and requests[0] == requests[1]
    sleep.assert_called_once_with(65)
    assert payloads[0]['report']['mode'] == 'combined'


def test_merge_accepts_legacy_result_rows_without_losing_subject_provenance():
    report = agent._merge_reports([
        {'mode': 'config', 'findings': [{'check_id': 'HOST', 'status': 'FAIL', 'severity': 'HIGH'}]},
        {'mode': 'k8s', 'scan_subject': {'kind': 'kubernetes', 'identifier': 'a' * 16},
         'results': [{'check_id': 'CLUSTER', 'status': 'WARN', 'severity': 'HIGH'}]},
    ])
    assert report['mode'] == 'combined'
    assert {f['check_id'] for f in report['findings']} == {'HOST', 'CLUSTER'}
    cluster = next(f for f in report['findings'] if f['check_id'] == 'CLUSTER')
    assert cluster['occurrences'][0]['scan_subject']['kind'] == 'kubernetes'


@pytest.mark.parametrize('field', ['findings', 'results'])
@pytest.mark.parametrize('empty', [False, True])
def test_k8s_parser_accepts_current_and_legacy_check_lists(monkeypatch, tmp_path, field, empty):
    from types import SimpleNamespace
    report = {field: [] if empty else [{'check_id': 'K8S-1', 'status': 'FAIL', 'severity': 'HIGH'}]}
    (tmp_path / 'audit.py').write_text('# synthetic scanner fixture')
    monkeypatch.setattr(agent, 'ROOT', tmp_path)
    monkeypatch.setattr(agent, '_k8s_env', lambda: {})
    process = Mock(return_value=SimpleNamespace(returncode=0, stdout=json.dumps(report), stderr=''))
    monkeypatch.setattr(agent, '_run_scanner', process)
    assert agent.run_k8s_scan('synthetic-cluster') == report
    process.assert_called_once()
