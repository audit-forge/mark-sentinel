"""Local upgrade/privacy regressions using the actual shipped storage code.

Historical raw paths are deliberately retained to preserve audit evidence.
That remains a privacy gap, not fixed by pseudonymizing new telemetry.
Tests use only synthetic identifiers and temporary local databases/keys.
"""
import hashlib
import io
import json
import logging
import os
from pathlib import Path
import sqlite3
import subprocess
import types
from unittest.mock import Mock, patch

import pytest

import storage
from monitors import base


ROOT = Path(__file__).resolve().parents[1]
RAW = '/patients/Synthetic_Patient_827/chart.Synthetic_Patient_827'


@pytest.fixture
def local_key(tmp_path, monkeypatch):
    key = tmp_path / 'endpoint.key'
    key.touch(mode=0o600)
    key.write_bytes(os.urandom(32))
    monkeypatch.setenv('ARCKON_ACCESS_PATH_KEY_FILE', str(key))
    # Legacy server sanitization uses a separate, server-only key.
    monkeypatch.setenv('ARCKON_MASTER_KEY', 'ab' * 32)
    monkeypatch.delenv('ARCKON_MASTER_KEY_FILE', raising=False)
    return key


def event(path=RAW):
    return dict(ts=1700000000, device_id='test-device', hostname='test-host',
                platform='linux', process='claude', pid=7, path=path,
                action='read', source='auditd')


@pytest.fixture(scope='module', params=['c4014e9', 'a0087b9'])
def historical_storage(request):
    # Do not reimplement the historical writer: exercise its real migrations
    # and serialization against a temporary database, without any network.
    source = subprocess.run(
        ['git', 'show', f'{request.param}:storage.py'], cwd=ROOT,
        check=True, capture_output=True, text=True).stdout
    module = types.ModuleType(f'historical_storage_{request.param}')
    exec(compile(source, f'{request.param}:storage.py', 'exec'), module.__dict__)
    return request.param, module


def rows(path):
    with sqlite3.connect(path) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute('SELECT * FROM access_events ORDER BY id')]


def test_production_through_candidate_mixed_upgrade(tmp_path, local_key):
    db = tmp_path / 'three-generations.db'
    for revision in ('c4014e9', 'a0087b9'):
        source = subprocess.run(
            ['git', 'show', f'{revision}:storage.py'], cwd=ROOT,
            check=True, capture_output=True, text=True).stdout
        module = types.ModuleType(f'transition_{revision}')
        exec(compile(source, f'{revision}:storage.py', 'exec'), module.__dict__)
        historical = module.AgentStore(db)
        assert historical.ingest_access_events([event()]) == 1
        if revision == 'a0087b9':
            assert not historical.verify_access_event_chain()  # Reproduced defect.
    before = rows(db)
    upgraded = storage.AgentStore(db)
    assert upgraded.verify_access_event_chain()
    for old, new in zip(before, rows(db)):
        assert {key: new[key] for key in old} == old
    assert [r['hash_version'] for r in rows(db)] == [1, 2]
    assert upgraded.ingest_access_events([event('a' * 64)]) == 1
    assert [r['hash_version'] for r in rows(db)] == [1, 2, 3]
    assert upgraded.verify_access_event_chain()


@pytest.mark.parametrize('append', [False, True])
def test_actual_upgrade_preserves_payload_and_hashes(
        tmp_path, historical_storage, local_key, append):
    revision, module = historical_storage
    db = tmp_path / 'upgrade.db'
    old = module.AgentStore(db)
    assert old.ingest_access_events([event(), event('/patients/Synthetic_Other/report.pdf')]) == 2
    assert old.verify_access_event_chain()
    before = rows(db)
    upgraded = storage.AgentStore(db)
    assert upgraded.verify_access_event_chain()
    for original, migrated in zip(before, rows(db)):
        assert {key: migrated[key] for key in original} == original
        assert migrated['hash_version'] == (1 if revision == 'c4014e9' else 2)
    if revision == 'c4014e9':
        assert rows(db)[0]['path'] == RAW  # Explicit historical retention limit.
    if append:
        assert upgraded.ingest_access_events([base.format_event(
            1700000002, 'test-device', 'test-host', 'linux', 'claude', 8,
            RAW, 'read', 'auditd')]) == 1
        assert rows(db)[-1]['hash_version'] == 3
        assert upgraded.verify_access_event_chain()
    # Reopening does not reclassify events or rewrite anything.
    snapshot = rows(db)
    assert storage.AgentStore(db).verify_access_event_chain()
    assert rows(db) == snapshot


@pytest.mark.parametrize('field,value', [
    ('path', 'f' * 64), ('process', 'changed'), ('prev_hash', 'f' * 64),
    ('event_hash', 'f' * 64), ('hash_version', 99),
    ('path_ext', '.pdf'), ('path_depth', 99), ('parent_hash', 'f' * 64),
])
@pytest.mark.parametrize('target,append', [('old', False), ('old', True), ('new', True)])
def test_old_and_mixed_chain_tampering(
        tmp_path, historical_storage, local_key, field, value, target, append):
    _, module = historical_storage
    db = tmp_path / 'tamper.db'
    old = module.AgentStore(db)
    assert old.ingest_access_events([event()]) == 1
    upgraded = storage.AgentStore(db)
    if append:
        assert upgraded.ingest_access_events([event('a' * 64)]) == 1
    assert upgraded.verify_access_event_chain()
    with sqlite3.connect(db) as conn:
        conn.execute(f'UPDATE access_events SET {field}=? WHERE id=?',
                     (value, 1 if target == 'old' else 2))
    assert not upgraded.verify_access_event_chain()


@pytest.mark.parametrize('field,value', [
    ('path', 'f' * 64), ('process', 'changed'), ('prev_hash', 'f' * 64),
    ('event_hash', 'f' * 64), ('hash_version', 1), ('hash_version', 2),
    ('hash_version', 99), ('path_ext', '.pdf'), ('path_depth', 99),
    ('parent_hash', 'f' * 64),
])
def test_new_only_chain_versions_and_metadata_authenticated(tmp_path, local_key, field, value):
    store = storage.AgentStore(tmp_path / 'new.db')
    assert store.ingest_access_events([event('a' * 64), event('b' * 64)]) == 2
    assert store.verify_access_event_chain()
    with store._conn() as conn:
        conn.execute(f'UPDATE access_events SET {field}=? WHERE id=1', (value,))
    assert not store.verify_access_event_chain()


def test_endpoint_key_separation_and_private_permissions(local_key):
    first = base.redact_path(RAW)
    assert base.redact_path(RAW) == first
    assert first['path'] != hashlib.sha256(base.canonicalize_path(RAW).encode()).hexdigest()
    assert first['path_ext'] == 'unknown'
    # Domain separation even when a path itself is another event's parent.
    assert first['path'] != base.redact_path(RAW + '/child')['parent_hash']
    local_key.write_bytes(os.urandom(32))
    second = base.redact_path(RAW)
    assert first['path'] != second['path']
    assert first['parent_hash'] != second['parent_hash']
    assert local_key.stat().st_mode & 0o777 == 0o600
    local_key.chmod(0o644)
    with pytest.raises(ValueError):
        base.redact_path(RAW)


@pytest.mark.parametrize('failure', ['empty', 'missing', 'short', 'symlink', 'directory', 'windows'])
def test_key_failures_emit_nothing(tmp_path, local_key, monkeypatch, caplog, failure):
    # A cached default key must not bypass invalid explicit configuration.
    monkeypatch.setattr(base, '_PROCESS_PATH_KEY', (os.getpid(), os.urandom(32)))
    if failure == 'empty':
        monkeypatch.setenv('ARCKON_ACCESS_PATH_KEY_FILE', '')
    elif failure == 'missing':
        local_key.unlink()
    elif failure == 'short':
        local_key.write_bytes(b'short')
    elif failure == 'symlink':
        link = tmp_path / 'link.key'
        link.symlink_to(local_key)
        monkeypatch.setenv('ARCKON_ACCESS_PATH_KEY_FILE', str(link))
    elif failure == 'directory':
        monkeypatch.setenv('ARCKON_ACCESS_PATH_KEY_FILE', str(tmp_path))
    queue = base.EventQueue()
    collector = base.AccessCollector('d', 'h', 'linux', [{'path': '/patients'}], queue)
    with patch.object(base.os, 'name', 'nt' if failure == 'windows' else os.name):
        collector._emit(1700000000, 'claude', 7, RAW, 'read', 'auditd')
        with pytest.raises((OSError, ValueError)):
            base.format_event(1700000000, 'd', 'h', 'linux', 'claude', 7, RAW, 'read', 'auditd')
    assert queue.drain() == []
    assert 'Synthetic_Patient' not in caplog.text


@pytest.mark.parametrize('platform', ['linux', 'macos', 'windows'])
def test_no_configuration_collects_with_private_process_key(monkeypatch, platform):
    monkeypatch.delenv('ARCKON_ACCESS_PATH_KEY_FILE', raising=False)
    monkeypatch.delenv('ARCKON_MASTER_KEY', raising=False)
    monkeypatch.delenv('ARCKON_MASTER_KEY_FILE', raising=False)
    monkeypatch.setattr(base, '_PROCESS_PATH_KEY', None)
    queue = base.EventQueue()
    collector = base.AccessCollector('d', 'h', platform, [{'path': '/patients'}], queue)
    with patch.object(base.os, 'name', 'nt' if platform == 'windows' else 'posix'), \
            patch.object(base.os, 'open', side_effect=AssertionError('No key-file I/O')), \
            patch.object(base.os, 'fstat', side_effect=AssertionError('No POSIX fd checks')):
        collector._emit(1700000000, 'claude', 7, RAW, 'read', 'auditd')
        first = queue.drain()
        assert len(first) == 1
        collector._emit(1700000000, 'claude', 7, RAW, 'read', 'auditd')
        assert queue.drain() == first
        assert first[0]['path'] != hashlib.sha256(base.canonicalize_path(RAW).encode()).hexdigest()
        assert first[0]['path_ext'] == 'unknown'
        assert first[0]['path'] != base.redact_path(RAW + '/child')['parent_hash']
    assert 'Synthetic_Patient' not in json.dumps(first)
    assert RAW not in json.dumps(first)
    assert len(base._PROCESS_PATH_KEY[1]) == 32
    assert base._PROCESS_PATH_KEY[1].hex() not in json.dumps(first)


@pytest.mark.parametrize('reset', ['cache', 'pid'])
def test_process_key_reset_changes_both_identifiers(monkeypatch, reset):
    monkeypatch.delenv('ARCKON_ACCESS_PATH_KEY_FILE', raising=False)
    monkeypatch.setattr(base, '_PROCESS_PATH_KEY', None)
    first = base.redact_path(RAW)
    assert base.redact_path(RAW) == first
    if reset == 'cache':
        monkeypatch.setattr(base, '_PROCESS_PATH_KEY', None)
        second = base.redact_path(RAW)
    else:
        with patch.object(base.os, 'getpid', return_value=os.getpid() + 1):
            second = base.redact_path(RAW)
    assert second['path'] != first['path']
    assert second['parent_hash'] != first['parent_hash']


def test_explicit_key_survives_process_cache_reset(local_key, monkeypatch):
    first = base.redact_path(RAW)
    monkeypatch.setattr(base, '_PROCESS_PATH_KEY', None)
    with patch.object(base.secrets, 'token_bytes', side_effect=AssertionError('No fallback')):
        assert base.redact_path(RAW) == first


def test_random_key_failure_has_no_raw_fallback(monkeypatch, caplog):
    monkeypatch.delenv('ARCKON_ACCESS_PATH_KEY_FILE', raising=False)
    monkeypatch.setattr(base, '_PROCESS_PATH_KEY', None)
    queue = base.EventQueue()
    collector = base.AccessCollector('d', 'h', 'linux', [{'path': '/patients'}], queue)
    with patch.object(base.secrets, 'token_bytes', side_effect=OSError('Random source unavailable')):
        collector._emit(1700000000, 'claude', 7, RAW, 'read', 'auditd')
    assert queue.drain() == []
    assert base._PROCESS_PATH_KEY is None
    assert 'Synthetic_Patient' not in caplog.text


@pytest.mark.parametrize('field,value', [
    ('path_ext', '.Synthetic_Patient_827'), ('path_ext', {'patient': RAW}),
    ('path_depth', RAW), ('path_depth', True), ('path_depth', -1),
    ('path_depth', 1025), ('path_depth', 2.5), ('parent_hash', RAW),
    ('parent_hash', 'a' * 64 + '\n'), ('parent_hash', {'patient': RAW}),
])
def test_metadata_injection_rejected(tmp_path, local_key, field, value):
    store = storage.AgentStore(tmp_path / 'injection.db')
    payload = event('a' * 64)
    payload[field] = value
    assert store.ingest_access_events([payload]) == 0
    assert store.get_access_events() == []
    assert store.verify_access_event_chain()


def test_new_payload_and_storage_do_not_contain_path_identifiers(tmp_path, local_key):
    payload = base.format_event(1700000000, 'd', 'h', 'linux', 'claude', 7,
                                RAW, 'read', 'auditd')
    assert set(payload) == {'ts', 'device_id', 'hostname', 'platform', 'process',
                            'pid', 'path', 'path_ext', 'path_depth', 'parent_hash',
                            'action', 'source'}
    assert 'Synthetic_Patient' not in json.dumps(payload)
    assert local_key.read_bytes().hex() not in json.dumps(payload)
    store = storage.AgentStore(tmp_path / 'privacy.db')
    # Unrecognized fields are not persisted, including legacy freeform metadata.
    payload.update(metadata={'patient': RAW}, basename=RAW)
    assert store.ingest_access_events([payload, event()]) == 2
    assert 'Synthetic_Patient' not in json.dumps(store.get_access_events())
    assert store.verify_access_event_chain()


@pytest.fixture
def access_http(tmp_path, monkeypatch, local_key):
    """Run real HTTP parsing/auth/routing without opening any network socket."""
    import alerts
    import server

    monkeypatch.setattr(server, 'ROOT', tmp_path)
    registry = storage.CustomerRegistry(tmp_path / 'registry.db')
    customer = registry.create_customer('Synthetic test tenant')
    store = storage.AgentStore(tmp_path / 'http.db')
    monkeypatch.setattr(server, '_get_registry', lambda: registry)
    monkeypatch.setattr(server, '_get_store', lambda *args: store)
    config = {
        'slack_webhook': 'https://hooks.slack.com/services/T/B/test',
        'gchat_webhook': 'https://chat.googleapis.com/v1/spaces/test/messages?key=test&token=test',
        'teams_webhook': 'https://test.webhook.office.com/webhookb2/test/IncomingWebhook/test',
        'webhook_url': 'https://alerts.example.test/hook',
        'email': {'smtp_host': 'smtp.example.test', 'to': ['test@example.test']},
    }
    monkeypatch.setattr(alerts, 'load_alert_config', lambda *args: config)
    sinks = {}
    for name in ('_post_slack', '_post_gchat', '_post_teams', '_post_webhook', '_send_email'):
        sinks[name] = Mock(return_value=True)
        monkeypatch.setattr(alerts, name, sinks[name])
    dispatch = Mock(wraps=alerts._dispatch)
    monkeypatch.setattr(alerts, '_dispatch', dispatch)

    def request(events):
        body = json.dumps({'events': events}).encode()
        wire = (b'POST /api/agent/access-events HTTP/1.1\r\n'
                b'Host: localhost\r\nConnection: close\r\n'
                + f"Authorization: Bearer {customer['agent_token']}\r\n".encode()
                + f'Content-Length: {len(body)}\r\nContent-Type: application/json\r\n\r\n'.encode()
                + body)

        class Socket:
            def __init__(self):
                self.response = bytearray()

            def makefile(self, *args):
                return io.BytesIO(wire)

            def sendall(self, data):
                self.response.extend(data)

        sock = Socket()
        server._Handler(sock, ('127.0.0.1', 12345), types.SimpleNamespace())
        headers, response = bytes(sock.response).split(b'\r\n\r\n', 1)
        return int(headers.split(b' ', 2)[1]), json.loads(response)

    return types.SimpleNamespace(request=request, store=store, sinks=sinks, dispatch=dispatch)


def test_http_legacy_path_stays_pseudonymous_in_all_alert_sinks(access_http, caplog):
    caplog.set_level(logging.INFO)
    status, response = access_http.request([event()])
    assert status == 200
    assert response == {'status': 'accepted', 'stored': 1}
    stored = access_http.store.get_access_events()
    assert len(stored) == 1
    identifier = stored[0]['path']
    assert len(identifier) == 64
    history = access_http.store.get_alert_events()
    assert len(history) == 1
    assert identifier in history[0]['title']
    assert history[0]['service'] == 'claude:' + identifier
    access_http.dispatch.assert_called_once()
    assert identifier in access_http.dispatch.call_args.args[1]['title']
    for sink in access_http.sinks.values():
        sink.assert_called_once()
        assert identifier in str(sink.call_args)
    evidence = json.dumps([stored, history, response]) + str(access_http.dispatch.call_args)
    evidence += ''.join(str(sink.call_args) for sink in access_http.sinks.values()) + caplog.text
    assert RAW not in evidence
    assert 'Synthetic_Patient_827' not in evidence
    assert access_http.store.verify_access_event_chain()


def test_http_duplicates_and_invalid_events_do_not_generate_extra_alerts(access_http, caplog):
    caplog.set_level(logging.INFO)
    invalid = event('/patients/Synthetic_Rejected/report.pdf')
    invalid['path_ext'] = '.Synthetic_Rejected'
    invalid_identifier = event('f' * 64)
    invalid_identifier.update(process='must-not-alert', parent_hash=RAW)
    status, response = access_http.request([
        event(), event(), invalid, invalid_identifier, {'ts': 1}, None])
    assert status == 200
    assert response['stored'] == 2  # Repeated observations stay in the audit chain.
    assert len(access_http.store.get_access_events()) == 2
    assert len(access_http.store.get_alert_events()) == 1  # Alert cooldown dedups.
    access_http.dispatch.assert_called_once()
    assert access_http.request([event()])[0] == 200
    access_http.dispatch.assert_called_once()
    for sink in access_http.sinks.values():
        sink.assert_called_once()
    assert 'Synthetic_Rejected' not in caplog.text
    assert 'Synthetic_Patient_827' not in caplog.text


def test_http_alert_uses_exact_committed_identifier_without_reloading_key(
        access_http, monkeypatch):
    import crypto

    loader = Mock(side_effect=[b'a' * 32, b'b' * 32])
    monkeypatch.setattr(crypto, '_load_master_key', loader)
    assert access_http.request([event()])[0] == 200
    loader.assert_called_once()
    identifier = access_http.store.get_access_events()[0]['path']
    assert identifier in access_http.dispatch.call_args.args[1]['title']
    assert identifier in access_http.store.get_alert_events()[0]['title']


def test_http_alert_delivery_exception_has_no_sensitive_log_details(access_http, caplog):
    access_http.dispatch.side_effect = RuntimeError(RAW)
    assert access_http.request([event()]) == (200, {'status': 'accepted', 'stored': 1})
    assert 'Access alert delivery failed' in caplog.text
    assert RAW not in caplog.text
    assert 'Synthetic_Patient_827' not in caplog.text
    assert 'Traceback' not in caplog.text


def test_http_alerts_only_successful_inserts(access_http):
    # Exercise an actual zero-row insert, not a mock claiming acceptance.
    with access_http.store._conn() as conn:
        conn.execute("""CREATE TRIGGER skip_test BEFORE INSERT ON access_events
                        WHEN NEW.process='skip-test' BEGIN SELECT RAISE(IGNORE); END""")
    skipped = event('/patients/Synthetic_Skipped/report.pdf')
    skipped['process'] = 'skip-test'
    assert access_http.request([skipped, event()]) == (200, {'status': 'accepted', 'stored': 1})
    assert len(access_http.store.get_access_events()) == 1
    access_http.dispatch.assert_called_once()
    assert access_http.dispatch.call_args.args[1]['service'] == 'claude'
    assert access_http.store.verify_access_event_chain()


@pytest.mark.parametrize('key_failure', ['missing', 'invalid', 'unreadable'])
def test_http_privacy_key_failure_rolls_back_without_alerts(
        access_http, monkeypatch, caplog, key_failure):
    import crypto

    caplog.set_level(logging.INFO)
    monkeypatch.delenv('ARCKON_MASTER_KEY', raising=False)
    monkeypatch.delenv('ARCKON_MASTER_KEY_FILE', raising=False)
    if key_failure == 'invalid':
        monkeypatch.setenv('ARCKON_MASTER_KEY', 'invalid')
    elif key_failure == 'unreadable':
        # Even an underlying exception containing a sensitive path is not logged.
        monkeypatch.setattr(crypto, '_load_master_key', Mock(side_effect=OSError(RAW)))
    # A prior valid insert in this batch must roll back too.
    status, response = access_http.request([event('a' * 64), event()])
    assert status == 503
    assert response == {'error': 'Access-event privacy protection unavailable'}
    assert access_http.store.get_access_events() == []
    assert access_http.store.get_alert_events() == []
    access_http.dispatch.assert_not_called()
    for sink in access_http.sinks.values():
        sink.assert_not_called()
    assert 'privacy protection unavailable' in caplog.text
    assert 'Synthetic_Patient_827' not in json.dumps(response) + caplog.text
    assert RAW not in caplog.text
    assert 'Traceback' not in caplog.text
    assert access_http.store.verify_access_event_chain()


def test_accepted_events_match_committed_payload_and_not_request(tmp_path, local_key):
    store = storage.AgentStore(tmp_path / 'accepted.db')
    accepted = []
    incoming = event()
    incoming['metadata'] = {'patient': RAW}
    assert store.ingest_access_events([incoming, {'ts': 1}], accepted_events=accepted) == 1
    assert len(accepted) == 1
    persisted = store.get_access_events()[0]
    assert accepted[0] == {key: persisted[key] for key in accepted[0]}
    assert 'Synthetic_Patient_827' not in json.dumps(accepted)
    assert incoming['path'] == RAW
    assert 'metadata' not in accepted[0]


def test_privacy_error_is_typed_path_free_and_does_not_publish_aborted_batch(
        tmp_path, monkeypatch):
    store = storage.AgentStore(tmp_path / 'rollback.db')
    monkeypatch.delenv('ARCKON_MASTER_KEY', raising=False)
    monkeypatch.delenv('ARCKON_MASTER_KEY_FILE', raising=False)
    accepted = []
    with pytest.raises(storage.AccessEventPrivacyError) as raised:
        store.ingest_access_events([event('a' * 64), event()], accepted_events=accepted)
    assert str(raised.value) == 'Access-event privacy protection unavailable'
    assert accepted == []
    assert store.get_access_events() == []


def test_alert_builder_rejects_raw_path_without_logging_it(monkeypatch, caplog):
    import alerts

    dispatch = Mock()
    history = Mock()
    monkeypatch.setattr(alerts, '_dispatch', dispatch)
    alerts.fire_access_alert('d', 'h', 'claude', RAW, 'read', 'linux', {}, store=history)
    dispatch.assert_not_called()
    assert history.mock_calls == []
    assert RAW not in caplog.text
    assert 'Synthetic_Patient_827' not in caplog.text
