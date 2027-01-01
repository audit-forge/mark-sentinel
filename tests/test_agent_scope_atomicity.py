"""Authenticated scope and credential epochs are checked under SQLite's write lock."""

import io
import json
import sqlite3
import time
from http.client import HTTPMessage
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import server
from storage import AgentScopeMismatch, AgentStore


@pytest.fixture
def store(tmp_path):
    result = AgentStore(tmp_path / 'agents.db')
    result.upsert_report('a', 'host', {'findings': []}, trusted_scope=('org-a', 1))
    result.enqueue_command('a', 'scan_now')
    return result


def snapshot(store):
    with store._conn() as conn:
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        return {name: [tuple(r) for r in conn.execute('SELECT * FROM "' + name + '"')]
                for name in tables}


def test_mcp_batch_failure_rolls_back_every_finding(store):
    before = snapshot(store)
    with store._conn() as conn:
        conn.execute("""CREATE TRIGGER fail_second_mcp BEFORE INSERT ON mcp_servers
                     WHEN NEW.host='second' BEGIN SELECT RAISE(ABORT, 'injected'); END""")
    with pytest.raises(sqlite3.IntegrityError, match='injected'):
        store.upsert_mcp_batch('a', 'host', [{'host': 'first'}, {'host': 'second'}],
                               trusted_scope=('org-a', 1))
    assert snapshot(store) == before


def test_mcp_evidence_does_not_survive_reassignment_or_deletion(store):
    store.upsert_mcp_batch('a', 'host', [{'host': 'first', 'server_name': 'old',
                                          'server_version': '1'}], trusted_scope=('org-a', 1))
    store.set_device_client_org('a', 'org-b')
    assert store.list_mcp_servers() == []
    store.set_device_client_org('a', 'org-a')
    assert store.list_agent_identity_registry('org-a') == []
    store.upsert_mcp_batch('a', 'host', [{'host': 'first'}], trusted_scope=('org-a', 1))
    assert store.list_mcp_servers()[0]['server_version'] == ''
    store.delete_device('a')
    assert store.list_mcp_servers() == []


def test_mcp_change_invalidates_approval_and_processes_are_not_identities(store):
    store.upsert_mcp_batch('a', 'host', [{'host': 'first', 'server_name': 'old',
                                          'server_version': '1', 'tools': ['read']}],
                           trusted_scope=('org-a', 1))
    row = store.list_agent_identity_registry('org-a')[0]
    assert store.update_agent_identity_registry(row['id'], owner='owner', purpose='test',
        approval_status='approved', changed_by='admin', client_org_id='org-a')
    store.upsert_mcp_batch('a', 'host', [{'host': 'first', 'server_name': 'new',
                                          'server_version': '1', 'tools': ['read']}],
                           trusted_scope=('org-a', 1))
    assert store.list_agent_identity_registry('org-a')[0]['approval_status'] == 'under_review'
    store.upsert_mcp_batch('a', 'host', [{'host': 'localhost', 'source': 'mcp_process'}],
                           trusted_scope=('org-a', 1))
    assert len(store.list_agent_identity_registry('org-a')) == 1


def test_stale_mcp_observation_cannot_remain_approved(store, monkeypatch):
    clock = [100000]
    monkeypatch.setattr('storage.time.time', lambda: clock[0])
    result = {'host': 'first', 'server_name': 'mcp', 'server_version': '1'}
    store.upsert_mcp_batch('a', 'host', [result], trusted_scope=('org-a', 1))
    row = store.list_agent_identity_registry('org-a')[0]
    assert store.update_agent_identity_registry(row['id'], owner='owner', purpose='work',
        approval_status='approved', changed_by='admin', client_org_id='org-a')
    clock[0] += 86401
    stale = store.list_agent_identity_registry('org-a')[0]
    assert stale['observation_stale'] and stale['approval_status'] == 'under_review'
    assert not store.update_agent_identity_registry(row['id'], owner='owner', purpose='work',
        approval_status='approved', changed_by='admin', client_org_id='org-a')
    store.upsert_mcp_batch('a', 'host', [result], trusted_scope=('org-a', 1))
    fresh = store.list_agent_identity_registry('org-a')[0]
    assert not fresh['observation_stale'] and fresh['approval_status'] == 'under_review'


@pytest.mark.parametrize('change', ['auth', 'missing_version'])
def test_mcp_security_posture_change_invalidates_approval(store, change):
    original = {'host': 'first', 'server_name': 'mcp', 'server_version': '1', 'auth_status': 'required'}
    store.upsert_mcp_batch('a', 'host', [original], trusted_scope=('org-a', 1))
    row = store.list_agent_identity_registry('org-a')[0]
    assert store.update_agent_identity_registry(row['id'], owner='owner', purpose='work',
        approval_status='approved', changed_by='admin', client_org_id='org-a')
    changed = dict(original, **({'auth_status': 'none'} if change == 'auth' else {'server_version': ''}))
    store.upsert_mcp_batch('a', 'host', [changed], trusted_scope=('org-a', 1))
    assert store.list_agent_identity_registry('org-a')[0]['approval_status'] == 'under_review'


def test_background_mcp_expiry_is_durable_and_audited(store, monkeypatch):
    monkeypatch.setattr('storage.time.time', lambda: 100000)
    store.upsert_mcp_batch('a', 'host', [{'host': 'first'}], trusted_scope=('org-a', 1))
    row = store.list_agent_identity_registry('org-a')[0]
    assert store.update_agent_identity_registry(row['id'], owner='owner', purpose='work',
        approval_status='approved', changed_by='admin', client_org_id='org-a')
    assert store.expire_stale_mcp_approvals(now=100000 + 86401) == 1
    assert store.expire_stale_mcp_approvals(now=100000 + 86402) == 0
    with store._conn() as conn:
        assert conn.execute('SELECT approval_status FROM agent_identity_registry WHERE id=?', (row['id'],)).fetchone()[0] == 'under_review'
        assert conn.execute("SELECT COUNT(*) FROM agent_identity_registry_audit WHERE changed_by='system:mcp-expired'").fetchone()[0] == 1


def test_device_deletion_archives_mcp_expiry_before_scheduler(store):
    store.upsert_mcp_batch('a', 'host', [{'host': 'first', 'auth_status': 'required'}],
                           trusted_scope=('org-a', 1))
    row = store.list_agent_identity_registry('org-a')[0]
    assert row['mcp_servers'][0]['auth_status'] == 'required'
    assert store.update_agent_identity_registry(row['id'], owner='owner', purpose='work',
        approval_status='approved', changed_by='admin', client_org_id='org-a')
    with store._conn() as conn:
        conn.execute('UPDATE agent_identity_registry SET last_seen=? WHERE id=?',
                     (int(time.time()) - 86401, row['id']))
    store.delete_device('a')
    with store._conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM agent_identity_registry_audit_archive WHERE changed_by='system:mcp-expired'").fetchone()[0] == 1


def test_registry_approval_rejects_observation_changed_during_review(store):
    original = {'host': 'first', 'server_name': 'mcp', 'auth_status': 'required'}
    store.upsert_mcp_batch('a', 'host', [original], trusted_scope=('org-a', 1))
    reviewed = store.list_agent_identity_registry('org-a')[0]
    store.upsert_mcp_batch('a', 'host', [dict(original, auth_status='none')], trusted_scope=('org-a', 1))
    assert not store.update_agent_identity_registry(reviewed['id'], owner='owner', purpose='work',
        approval_status='approved', changed_by='admin', client_org_id='org-a',
        expected_revision=reviewed['observation_revision'])
    assert store.list_agent_identity_registry('org-a')[0]['approval_status'] == 'unapproved'


def test_mcp_freshness_is_evaluated_after_acquiring_write_lock(store, monkeypatch):
    clock = [100000]
    monkeypatch.setattr('storage.time.time', lambda: clock[0])
    store.upsert_mcp_batch('a', 'host', [{'host': 'first'}], trusted_scope=('org-a', 1))
    row = store.list_agent_identity_registry('org-a')[0]
    lock = store._lock
    class DelayedLock:
        def __enter__(self):
            lock.acquire()
            clock[0] += 86401
        def __exit__(self, *args):
            lock.release()
    monkeypatch.setattr(store, '_lock', DelayedLock())
    assert not store.update_agent_identity_registry(row['id'], owner='owner', purpose='work',
        approval_status='approved', changed_by='admin', client_org_id='org-a',
        expected_revision=row['observation_revision'])


def test_mcp_read_freshness_is_evaluated_after_acquiring_lock(store, monkeypatch):
    clock = [100000]
    monkeypatch.setattr('storage.time.time', lambda: clock[0])
    store.upsert_mcp_batch('a', 'host', [{'host': 'first'}], trusted_scope=('org-a', 1))
    row = store.list_agent_identity_registry('org-a')[0]
    assert store.update_agent_identity_registry(row['id'], owner='owner', purpose='work',
        approval_status='approved', changed_by='admin', client_org_id='org-a',
        expected_revision=row['observation_revision'])
    lock = store._lock
    class DelayedLock:
        def __enter__(self):
            lock.acquire()
            clock[0] += 86401
        def __exit__(self, *args):
            lock.release()
    monkeypatch.setattr(store, '_lock', DelayedLock())
    row = store.list_agent_identity_registry('org-a')[0]
    assert row['observation_stale'] and row['approval_status'] == 'under_review'


WRITES = [
    ('upsert_report', ('a', 'host', {'findings': []}), {}),
    ('upsert_endpoint_ai_inventory', ('a', 'host', []), {'record_snapshot': True}),
    ('upsert_shadow_device', ('a', 'host', '10.0.0.1', 80, 'ai', []), {}),
    ('upsert_network_asset', ('a', '10.0.0.1'), {}),
    ('record_network_asset_scan', ('a', 'passive', 'local', 'complete', ''), {}),
    ('upsert_mcp_server', ('a', 'host', '10.0.0.1', 80, 'mcp', []), {}),
    ('ingest_access_events', ([{'device_id': 'a', 'ts': 1, 'process': 'test',
                                'path': 'a' * 64, 'action': 'open'}],), {}),
    ('upsert_ai_sessions', ([{'device_id': 'a', 'tool_name': 'ai', 'start_ts': 1}],), {}),
    ('touch_device', ('a',), {}),
    ('claim_command', ('a',), {}),
    ('upsert_mcp_batch', ('a', 'host', [{'host': '10.0.0.1'}]), {}),
]


@pytest.mark.parametrize('name,args,kwargs', WRITES)
@pytest.mark.parametrize('change', ['move', 'epoch', 'delete'])
def test_every_write_rejects_stale_binding_without_mutation(store, name, args, kwargs, change):
    # A distinct connection models a concurrent admin or authority operation.
    with sqlite3.connect(store._path) as conn:
        if change == 'move':
            conn.execute("UPDATE devices SET client_org_id='org-b' WHERE device_id='a'")
        elif change == 'epoch':
            conn.execute("UPDATE devices SET agent_credential_generation=3 WHERE device_id='a'")
    if change == 'delete':
        store.delete_device('a', revoked_generation=2)
    before = snapshot(store)
    with pytest.raises(AgentScopeMismatch):
        getattr(store, name)(*args, **kwargs, trusted_scope=('org-a', 1))
    assert snapshot(store) == before


@pytest.mark.parametrize('name,args,kwargs', WRITES)
def test_check_holds_sqlite_write_lock_and_advances_epoch(store, monkeypatch, name, args, kwargs):
    original = store._assert_agent_scope
    calls = []

    def checked(conn, did, scope, allow_new=False):
        assert conn.in_transaction
        with sqlite3.connect(store._path, timeout=0) as rival:
            with pytest.raises(sqlite3.OperationalError, match='locked'):
                rival.execute("UPDATE devices SET client_org_id='org-b' WHERE device_id='a'")
        calls.append(did)
        return original(conn, did, scope, allow_new=allow_new)

    monkeypatch.setattr(store, '_assert_agent_scope', checked)
    getattr(store, name)(*args, **kwargs, trusted_scope=('org-a', 3))
    assert calls == ['a']
    assert store.get_device('a')['agent_credential_generation'] == 3


ROUTES = ['report', 'commands', 'discovery', 'network_assets', 'mcp',
          'access_events', 'ai_sessions', 'ai_inventory']


def handler(store, monkeypatch, route, after_auth=None):
    h = object.__new__(server._Handler)
    h.path = '/api/agent/' + route.replace('_', '-')
    h.client_address = ('127.0.0.1', 1234)
    h._json = lambda data, code=200: setattr(h, 'response', (code, data))
    h._send = lambda code, data, ct: setattr(h, 'response', (code, data))
    principal = {'id': 'customer', 'device_id': 'a', 'client_org_id': 'org-a',
                 'credential_kind': 'device', 'credential_generation': 1}
    h._get_agent_customer = lambda: principal
    monkeypatch.setattr(server, '_get_store', lambda cid: store)
    monkeypatch.setattr(server, '_report_last_seen', {})
    require = h._require_agent_device

    def authenticated(did):
        result = require(did)
        assert result is principal
        if after_auth:
            after_auth()
        return result

    h._require_agent_device = authenticated
    payload = {'device_id': 'a', 'hostname': 'host', 'report': {'findings': []},
               'credential_generation': 999, 'client_org_id': 'org-b',
               'results': [{'host': '10.0.0.1', 'ip_address': '10.0.0.1',
                            'source': 'neighbor', 'port': 80}],
               'scan': {'type': 'passive'}, 'entries': [],
               'events': [{'device_id': 'a', 'ts': 1, 'process': 'test',
                           'path': 'a' * 64, 'action': 'open'}],
               'sessions': [{'device_id': 'a', 'tool_name': 'ai', 'start_ts': 1}]}
    raw = json.dumps(payload).encode()
    h.headers = HTTPMessage()
    h.headers['Content-Length'] = str(len(raw))
    h.rfile = io.BytesIO(raw)
    return h


@pytest.mark.parametrize('route', ROUTES)
@pytest.mark.parametrize('change', ['move', 'delete'])
def test_handler_interleaving_returns_generic_403_without_writes(store, monkeypatch, route, change):
    before = []

    def interleave():
        if change == 'move':
            with sqlite3.connect(store._path) as conn:
                conn.execute("UPDATE devices SET client_org_id='org-b' WHERE device_id='a'")
        else:
            store.delete_device('a', revoked_generation=2)
        before.append(snapshot(store))

    h = handler(store, monkeypatch, route, interleave)
    method = getattr(h, '_api_agent_' + route)
    method('a') if route == 'commands' else method()
    if route == 'mcp':
        assert h.response == (503, {'error': 'MCP report ingestion disabled: assignment cannot be verified'})
    else:
        assert h.response == (403, {'error': 'forbidden'})
    assert snapshot(store) == before[0]


def test_command_move_between_touch_and_claim_does_not_claim(store, monkeypatch):
    touch = store.touch_device

    def moved_after_touch(*args, **kwargs):
        touch(*args, **kwargs)
        with sqlite3.connect(store._path) as conn:
            conn.execute("UPDATE devices SET client_org_id='org-b' WHERE device_id='a'")

    monkeypatch.setattr(store, 'touch_device', moved_after_touch)
    h = handler(store, monkeypatch, 'commands')
    h._api_agent_commands('a')
    assert h.response == (403, {'error': 'forbidden'})
    assert store.pending_command_count('a') == 1


def test_network_move_between_records_rejects_later_writes(store, monkeypatch):
    upsert = store.upsert_network_asset

    def moved_after_first(*args, **kwargs):
        upsert(*args, **kwargs)
        with sqlite3.connect(store._path) as conn:
            conn.execute("UPDATE devices SET client_org_id='org-b' WHERE device_id='a'")

    monkeypatch.setattr(store, 'upsert_network_asset', moved_after_first)
    h = handler(store, monkeypatch, 'network_assets')
    payload = json.loads(h.rfile.getvalue())
    payload['results'].append({'ip_address': '10.0.0.2', 'source': 'neighbor'})
    raw = json.dumps(payload).encode()
    h.rfile = io.BytesIO(raw)
    h.headers.replace_header('Content-Length', str(len(raw)))
    h._api_agent_network_assets()
    assert h.response == (403, {'error': 'forbidden'})
    with store._conn() as conn:
        assert [r[0] for r in conn.execute('SELECT ip_address FROM network_assets')] == ['10.0.0.1']
        assert conn.execute('SELECT COUNT(*) FROM network_asset_scans').fetchone()[0] == 0


def test_access_mismatch_does_not_publish_accepted_events_or_alerts(store, monkeypatch):
    import alerts

    alert = Mock()
    monkeypatch.setattr(alerts, 'fire_access_alert', alert)
    accepted = []
    store.set_device_client_org('a', 'org-b')
    with pytest.raises(AgentScopeMismatch):
        store.ingest_access_events(WRITES[6][1][0], accepted_events=accepted,
                                   trusted_scope=('org-a', 1))
    assert accepted == []
    store.set_device_client_org('a', 'org-a')
    h = handler(store, monkeypatch, 'access_events',
                lambda: store.set_device_client_org('a', 'org-b'))
    h._api_agent_access_events()
    assert h.response == (403, {'error': 'forbidden'})
    alert.assert_not_called()


def test_failed_report_rolls_back_epoch_and_device_metadata(store):
    before = snapshot(store)
    with pytest.raises(TypeError):
        store.upsert_report('a', 'changed', {'unserializable': object()},
                            trusted_scope=('org-a', 3))
    assert snapshot(store) == before


def test_deleted_inflight_report_cannot_resurrect_but_new_grant_can(store):
    store.delete_device('a', revoked_generation=2)
    with pytest.raises(AgentScopeMismatch):
        store.upsert_report('a', 'old', {}, client_org_id='org-b', trusted_scope=('org-a', 1))
    assert store.get_device('a') is None
    store.upsert_report('a', 'new', {}, client_org_id='attacker', trusted_scope=('org-b', 3))
    assert store.get_device('a')['client_org_id'] == 'org-b'
    assert store.get_device('a')['agent_credential_generation'] == 3
    with store._conn() as conn:
        row = conn.execute('SELECT * FROM device_credential_tombstones').fetchone()
        assert tuple(row) == ('a', 2, 'org-a')
        report = conn.execute('SELECT client_org_id FROM reports').fetchone()
        assert report[0] == 'org-b'
    with pytest.raises(AgentScopeMismatch):
        store.upsert_report('a', 'old', {}, trusted_scope=('org-b', 1))


def test_server_report_ignores_body_org_and_generation(store, monkeypatch):
    import alerts
    from connectors import siem_connector

    monkeypatch.setattr(alerts, 'load_alert_config', lambda path: {})
    monkeypatch.setattr(siem_connector, 'load_siem_config', lambda path: {})
    h = handler(store, monkeypatch, 'report')
    h._api_agent_report()
    assert h.response[0] == 200
    device = store.get_device('a')
    assert device['client_org_id'] == 'org-a'
    assert device['agent_credential_generation'] == 1


def test_first_report_unassigned_and_legacy_null_normalization(store):
    store.upsert_report('new', 'new', {}, client_org_id='attacker', trusted_scope=(None, 1))
    assert store.get_device('new')['client_org_id'] is None
    with store._conn() as conn:
        conn.execute("UPDATE devices SET client_org_id='', agent_credential_generation=NULL WHERE device_id='new'")
    store.touch_device('new', trusted_scope=(None, 3))
    assert store.get_device('new')['agent_credential_generation'] == 3


def test_internal_delete_uses_maximum_epoch_and_preserves_audit(store):
    store.ingest_access_events(WRITES[6][1][0])
    store.touch_device('a', trusted_scope=('org-a', 5))
    store.delete_device('a', revoked_generation=2)
    store.delete_device('a')
    with store._conn() as conn:
        assert conn.execute('SELECT revoked_generation FROM device_credential_tombstones').fetchone()[0] == 5
        assert conn.execute('SELECT COUNT(*) FROM access_events').fetchone()[0] == 1


def test_internal_delete_of_legacy_device_retains_zero_epoch(store):
    store.upsert_report('legacy', 'legacy', {})
    store.delete_device('legacy')
    with store._conn() as conn:
        assert tuple(conn.execute("SELECT revoked_generation, client_org_id FROM "
                                  "device_credential_tombstones WHERE device_id='legacy'").fetchone()) == (0, None)


def test_schema_upgrade_is_additive_and_idempotent(store):
    with store._conn() as conn:
        conn.execute('ALTER TABLE devices DROP COLUMN agent_credential_generation')
        conn.execute('DROP TABLE device_credential_tombstones')
    upgraded = AgentStore(store._path)
    assert upgraded.get_device('a')['agent_credential_generation'] is None
    with upgraded._conn() as conn:
        conn.execute("INSERT INTO device_credential_tombstones VALUES ('retired', 2, NULL)")
    again = AgentStore(store._path)
    with again._conn() as conn:
        assert tuple(conn.execute('SELECT * FROM device_credential_tombstones').fetchone()) == ('retired', 2, None)
    assert again.get_device('a')['hostname'] == 'host'


@pytest.mark.parametrize('values', [[], [''], ['0'], ['-1'], ['+2'], [' 2'], ['2 '],
                                  ['2.0'], ['2,3'], ['2', '3'], ['2']])
def test_removal_requires_authoritative_epoch_before_local_delete(store, monkeypatch, values):
    import urllib.request

    h = handler(store, monkeypatch, 'report')
    h._session_user = lambda: {'role': 'admin', 'customer_id': 'customer'}
    h._store = lambda: store
    h._authorized_device = lambda did, selected: store.get_device(did)
    h._browser_origin_allowed = lambda: True
    h._admin_panel_url = lambda: 'https://authority.test'
    h.headers['Cookie'] = 'token=managed.jwt.session'
    headers = HTTPMessage()
    for value in values:
        headers['X-Device-Credential-Generation'] = value
    response = Mock(status=204, headers=headers)
    response.__enter__ = Mock(return_value=response)
    response.__exit__ = Mock(return_value=False)
    monkeypatch.setattr(urllib.request, 'build_opener', lambda *args: SimpleNamespace(
        open=lambda req, timeout: response))
    before = snapshot(store)
    h._api_fleet_remove('a')
    if values == ['2']:
        assert h.response[0] == 200
        assert store.get_device('a') is None
        with store._conn() as conn:
            assert conn.execute('SELECT revoked_generation FROM device_credential_tombstones').fetchone()[0] == 2
    else:
        assert h.response == (503, {'error': 'device removal unavailable'})
        assert snapshot(store) == before
