import io
import json

import pytest

import server
from storage import AgentStore


def test_legacy_queue_is_not_delivered_and_other_commands_work(tmp_path):
    store = AgentStore(tmp_path / 'fleet.db')
    store.upsert_report('device', 'device', {}, client_org_id='a')
    with store._conn() as conn:
        conn.execute("INSERT INTO commands (device_id, command, created_at) VALUES ('device', 'discover_mcp', 1)")
    store.enqueue_command('device', 'scan_now')
    with pytest.raises(ValueError):
        store.enqueue_command('device', 'discover_mcp')
    with pytest.raises(ValueError):
        store.enqueue_mcp_discovery(client_org_id='a')
    assert store.claim_command('device', allow_mcp_discovery=True) == 'scan_now'
    assert store.claim_command('device') is None
    assert store.pending_command_count('device') == 1


def test_delayed_report_rejected_after_aba(tmp_path):
    store = AgentStore(tmp_path / 'fleet.db')
    store.upsert_report('device', 'device', {}, client_org_id='a')
    store.set_device_client_org('device', 'b')
    store.set_device_client_org('device', 'a')
    h = object.__new__(server._Handler)
    payload = json.dumps({'device_id': 'device', 'hostname': 'host',
                          'results': [{'host': 'delayed'}]}).encode()
    h.headers = {'Content-Length': str(len(payload))}
    h.rfile = io.BytesIO(payload)
    h._require_agent_device = lambda _: {'id': 'customer', 'client_org_id': 'a', 'credential_generation': 1}
    h._json = lambda data, status=200: setattr(h, 'response', (status, data))
    h._api_agent_mcp()
    assert h.response[0] == 503
    assert 'disabled' in h.response[1]['error']
    assert store.list_mcp_servers() == []


def test_previously_claimed_command_is_not_treated_as_cancelled(tmp_path):
    store = AgentStore(tmp_path / 'fleet.db')
    store.upsert_report('device', 'device', {}, client_org_id='a')
    with store._conn() as conn:
        conn.execute("INSERT INTO commands (device_id, command, created_at, claimed_at) VALUES ('device', 'discover_mcp', 1, 2)")
    store.set_device_client_org('device', 'b')
    with store._conn() as conn:
        row = conn.execute("SELECT claimed_at FROM commands WHERE device_id='device' AND command='discover_mcp'").fetchone()
    assert row['claimed_at'] == 2
    assert store.claim_command('device') is None


def test_discovery_api_fails_closed_after_scope_validation():
    h = object.__new__(server._Handler)
    h._mcp_scope = lambda **_: 'a'
    h._mcp_store = lambda _: object()
    h._json = lambda data, status=200: setattr(h, 'response', (status, data))
    h._api_fleet_mcp_discover_all()
    assert h.response[0] == 503
    assert 'disabled' in h.response[1]['error']
