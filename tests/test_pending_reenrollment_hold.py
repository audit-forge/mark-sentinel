"""Pending re-enrollment blocks authentication and automatic history deletion."""

import importlib.util
import sqlite3
from unittest.mock import Mock

import pytest

from tests.test_device_credential_authority import authority, credential, enroll, issue, lookup
from tests.test_stale_device_credential_revocation import REPO, cleanup, device


def state(a):
    with a[1].get_conn() as conn:
        return dict(conn.execute("SELECT * FROM device_credentials WHERE customer_id='acme' AND device_id='host:1'").fetchone())


def hold(a):
    response = a[2].post("/api/device-credentials/host:1/revoke?hold_cleanup=true")
    assert response.status_code == 204, response.text
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Device-Credential-Generation"] == str(state(a)["generation"])
    return state(a)


def test_hold_revokes_tokens_and_grants_until_explicit_recovery(authority):
    a = authority
    token = credential(a)
    pending = issue(a).json()["enrollment_token"]
    row = hold(a)
    assert row["active"] == 0 and row["token_hash"] is None
    assert row["cleanup_hold"] == 1 and row["hold_reason"] == "pending_reenrollment"
    assert row["generation"] == 2 and row["revoked_at"] is not None
    assert lookup(a, token).status_code == 401
    assert lookup(a, pending).status_code == 401
    assert enroll(a, pending).status_code == 401
    for suffix in ("", "?hold_cleanup=false"):
        assert a[2].post("/api/device-credentials/host:1/revoke" + suffix).status_code == 204
        assert state(a)["cleanup_hold"] == 1
        assert state(a)["hold_reason"] == "pending_reenrollment"
    before = state(a)
    grant = issue(a).json()["enrollment_token"]
    assert state(a) == before
    assert lookup(a, grant).status_code == 401
    assert enroll(a, grant, device="wrong").status_code == 401
    assert state(a) == before
    result = enroll(a, grant)
    assert result.status_code == 200
    recovered = state(a)
    assert recovered["cleanup_hold"] == 0 and recovered["hold_reason"] == ""
    assert recovered["generation"] == before["generation"] + 1
    assert recovered["active"] == 1 and recovered["revoked_at"] is None
    assert lookup(a, result.json()["device_token"]).status_code == 204
    assert lookup(a, token).status_code == 401
    assert enroll(a, grant).status_code == 401


@pytest.mark.parametrize("value", ["not-a-bool", "2", "null", ""])
def test_invalid_hold_query_is_rejected_without_mutation(authority, value):
    credential(authority)
    before = state(authority)
    response = authority[2].post("/api/device-credentials/host:1/revoke", params={"hold_cleanup": value})
    assert response.status_code == 422
    assert state(authority) == before


@pytest.mark.parametrize("scope", ["org", "customer", "viewer"])
@pytest.mark.parametrize("held", [False, True])
def test_unauthorized_admin_cannot_change_hold(authority, scope, held):
    a = authority
    credential(a, client_org_id="org-b")
    if held:
        hold(a)
    # Fleet assignment remains authoritative even if central ownership differs.
    with sqlite3.connect(a[4] / "acme" / "agents.db") as fleet:
        fleet.execute("INSERT INTO devices VALUES ('host:1', 'org-b')")
    before = state(a)
    query = "hold_cleanup=true"
    if scope == "org":
        a[3]["client_org_id"] = "org-a"
    elif scope == "customer":
        query += "&customer_id=other"
    else:
        a[3]["role"] = "viewer"
    assert a[2].post("/api/device-credentials/host:1/revoke?" + query).status_code == 403
    assert state(a) == before


def test_held_active_row_never_authenticates(authority):
    token = credential(authority)
    with authority[1].get_conn() as conn:
        conn.execute("UPDATE device_credentials SET cleanup_hold=1, hold_reason='pending_reenrollment'")
    assert lookup(authority, token).status_code == 401


@pytest.mark.parametrize("tracked", [False, True])
def test_monitor_and_direct_broker_preserve_held_device_and_reports(cleanup, monkeypatch, tracked):
    c = cleanup
    hold(c.a)
    # The existing retention policy is separate: cleanup must not cascade-delete
    # reports merely because a pending re-enrollment device has been offline.
    with sqlite3.connect(c.fleet) as fleet:
        fleet.execute("UPDATE reports SET received_at=1")
        reports = fleet.execute("SELECT * FROM reports").fetchall()
        assert reports
    grant = issue(c.a, client_org_id="org-b").json()["enrollment_token"]
    before = state(c.a)
    assert not c.a[0]._revoke_stale_device("acme", "host:1", 1)
    assert not c.broker._remove_stale_agent(c.payload)
    spec = importlib.util.spec_from_file_location("hold_monitor", REPO / "admin/monitor.py")
    monitor = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(monitor)
    broker = Mock(return_value={"agents": [{"device_id": "host:1", "hostname": "host", "last_seen": 1}]})
    notices = Mock()
    monkeypatch.setattr(monitor, "_broker_request", broker)
    monkeypatch.setattr(monitor, "_send_stale_notice", notices)
    if tracked:
        with c.a[1].get_conn() as conn:
            conn.execute("INSERT INTO stale_agent_lifecycle VALUES ('acme','host:1','host',1,'2000','2000',NULL)")
    monitor._handle_stale_agents({"id": "acme", "name": "Acme"})
    broker.assert_called_once_with("/stale/acme")
    assert all(not call.args[1] for call in notices.call_args_list)
    assert state(c.a) == before
    assert device(c) is not None
    with sqlite3.connect(c.fleet) as fleet:
        assert fleet.execute("SELECT * FROM reports").fetchall() == reports
        assert not fleet.execute("SELECT 1 FROM device_credential_tombstones").fetchone()
    with c.a[1].get_conn() as conn:
        assert conn.execute("SELECT count(*) FROM stale_agent_lifecycle WHERE removed_at IS NULL").fetchone()[0] == int(tracked)
        assert conn.execute("SELECT revoked_at FROM enrollment_grants WHERE token_hash=?", (c.a[0]._hash(grant),)).fetchone()[0] is None
    assert lookup(c.a, c.token).status_code == 401
    assert enroll(c.a, c.pending).status_code == 401
    assert lookup(c.a, grant).status_code == 401


@pytest.mark.parametrize("column", ["cleanup_hold", "hold_reason"])
@pytest.mark.parametrize("known", [False, True])
def test_missing_hold_schema_fails_closed_for_cleanup(cleanup, column, known):
    c = cleanup
    with c.a[1].get_conn() as conn:
        if not known:
            conn.execute("DELETE FROM device_credentials")
        conn.execute("ALTER TABLE device_credentials DROP COLUMN " + column)
    with pytest.raises(sqlite3.OperationalError):
        c.a[0]._revoke_stale_device("acme", "host:1", 1)
    with pytest.raises(sqlite3.OperationalError):
        c.broker._remove_stale_agent(c.payload)
    assert device(c) is not None
    with c.a[1].get_conn() as conn:
        assert conn.execute("SELECT count(*) FROM device_credentials").fetchone()[0] == int(known)
        assert conn.execute("SELECT revoked_at FROM enrollment_grants WHERE used_at IS NULL").fetchone()[0] is None


def test_idempotent_additive_migration_from_populated_93_schema(authority):
    a = authority
    token = credential(a)
    grant = issue(a).json()["enrollment_token"]
    with a[1].get_conn() as conn:
        conn.execute("ALTER TABLE device_credentials DROP COLUMN cleanup_hold")
        conn.execute("ALTER TABLE device_credentials DROP COLUMN hold_reason")
        before = dict(conn.execute("SELECT * FROM device_credentials").fetchone())
        grants = [tuple(row) for row in conn.execute("SELECT * FROM enrollment_grants")]
    for _ in range(2):
        a[0].init_device_auth_schema()
    after = state(a)
    assert after == {**before, "cleanup_hold": 0, "hold_reason": ""}
    with a[1].get_conn() as conn:
        columns = {row[1]: row for row in conn.execute("PRAGMA table_info(device_credentials)")}
        assert columns["cleanup_hold"][2:5] == ("INTEGER", 1, "0")
        assert columns["hold_reason"][2:5] == ("TEXT", 1, "''")
        assert [tuple(row) for row in conn.execute("SELECT * FROM enrollment_grants")] == grants
    assert lookup(a, token).status_code == 204
    hold(a)
    held = state(a)
    a[0].init_device_auth_schema()
    assert state(a) == held
    assert enroll(a, grant).status_code == 401


def test_failed_revoke_and_recovery_roll_back_hold_atomically(authority):
    a = authority
    token = credential(a)
    grant = issue(a).json()["enrollment_token"]
    before = state(a)
    with a[1].get_conn() as conn:
        conn.execute("CREATE TRIGGER fail_grants BEFORE UPDATE ON enrollment_grants BEGIN SELECT RAISE(ABORT, 'failure'); END")
    assert a[2].post("/api/device-credentials/host:1/revoke?hold_cleanup=true").status_code == 503
    assert state(a) == before
    assert lookup(a, token).status_code == 204
    with a[1].get_conn() as conn:
        conn.execute("DROP TRIGGER fail_grants")
    hold(a)
    grant = issue(a).json()["enrollment_token"]
    before = state(a)
    with a[1].get_conn() as conn:
        conn.execute("CREATE TRIGGER fail_consume BEFORE UPDATE ON enrollment_grants BEGIN SELECT RAISE(ABORT, 'failure'); END")
    assert enroll(a, grant).status_code == 503
    assert state(a) == before
    assert lookup(a, token).status_code == 401


def test_hold_set_between_broker_passes_prevents_deletion(cleanup, monkeypatch):
    c = cleanup
    original = c.broker._existing_data_db
    passes = 0
    held = []

    def connect(cid, filename):
        nonlocal passes
        if cid is None:
            passes += 1
            if passes == 2:
                held.append(hold(c.a))
        return original(cid, filename)

    monkeypatch.setattr(c.broker, "_existing_data_db", connect)
    assert not c.broker._remove_stale_agent(c.payload)
    assert passes == 2
    assert state(c.a) == held[0]
    assert device(c) is not None
    with sqlite3.connect(c.fleet) as fleet:
        assert fleet.execute("SELECT count(*) FROM reports").fetchone()[0] == 1
        assert not fleet.execute("SELECT 1 FROM device_credential_tombstones").fetchone()
