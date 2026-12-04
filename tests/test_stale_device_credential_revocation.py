"""Scheduled and direct broker removal must not resurrect moved-device credentials."""

import importlib.util
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
import sqlite3
import sys
import threading
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from storage import AgentScopeMismatch, AgentStore
from tests.test_device_credential_authority import authority, credential, enroll, issue, lookup


REPO = Path(__file__).resolve().parents[1]


@pytest.fixture
def cleanup(authority, monkeypatch):
    a = authority
    central = a[4] / "sentinel.db"
    with sqlite3.connect(a[1].DB_PATH) as source, sqlite3.connect(central) as target:
        source.backup(target)
    monkeypatch.setattr(a[1], "DB_PATH", str(central))
    token = credential(a, client_org_id="org-a")
    pending = issue(a, client_org_id="org-a").json()["enrollment_token"]
    fleet_path = a[4] / "acme" / "agents.db"
    with sqlite3.connect(fleet_path) as fleet:
        fleet.execute("DROP TABLE devices")
    store = AgentStore(fleet_path)
    store.upsert_report("host:1", "host", {"findings": []}, trusted_scope=("org-a", 1))
    store.set_device_client_org("host:1", "org-b")
    with sqlite3.connect(fleet_path) as fleet:
        fleet.execute("UPDATE devices SET last_seen=1 WHERE device_id='host:1'")
    spec = importlib.util.spec_from_file_location("stale_broker", REPO / "deploy/gcp/deployer/server.py")
    broker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(broker)
    monkeypatch.setattr(broker, "DATA_ROOT", str(a[4]))
    return SimpleNamespace(a=a, broker=broker, token=token, pending=pending, fleet=fleet_path, store=store,
                           payload={"customer_id": "acme", "device_id": "host:1", "last_seen": 1})


def device(c):
    with sqlite3.connect(c.fleet) as fleet:
        fleet.row_factory = sqlite3.Row
        row = fleet.execute("SELECT * FROM devices WHERE device_id='host:1'").fetchone()
        return dict(row) if row else None


def assert_revoked(c):
    assert lookup(c.a, c.token).status_code == 401
    assert enroll(c.a, c.pending).status_code == 401
    with c.a[1].get_conn() as conn:
        row = conn.execute("SELECT * FROM device_credentials WHERE customer_id='acme' AND device_id='host:1'").fetchone()
        assert row["active"] == 0 and row["token_hash"] is None and row["revoked_at"] is not None
        assert row["client_org_id"] == "org-b"
        assert not conn.execute("SELECT 1 FROM enrollment_grants WHERE used_at IS NULL AND revoked_at IS NULL").fetchone()


def test_direct_broker_revokes_moved_credential_before_delete(cleanup, monkeypatch):
    import server

    c = cleanup
    h = object.__new__(server._Handler)
    h.path = "/api/agent/report"
    h._get_agent_customer = lambda: c.a[0].resolve_device_credential(c.token)
    h._json = lambda body, status: setattr(h, "status", status)
    monkeypatch.setattr(server, "_get_store", lambda cid: SimpleNamespace(get_device=lambda did: device(c)))
    assert h._require_agent_device("host:1") is None
    assert h.status == 403
    assert c.broker._remove_stale_agent(c.payload)
    assert device(c) is None
    assert_revoked(c)
    assert h._require_agent_device("host:1") is None
    assert h.status == 401
    c.a[3]["client_org_id"] = "org-a"
    assert issue(c.a).status_code == 403


@pytest.mark.parametrize("failure", ["missing", "schema", "access"])
def test_broker_authority_unavailable_keeps_device(cleanup, monkeypatch, failure):
    c = cleanup
    if failure == "missing":
        (c.a[4] / "sentinel.db").unlink()
    elif failure == "schema":
        with c.a[1].get_conn() as conn:
            conn.execute("DROP TABLE enrollment_grants")
    else:
        original = c.broker._existing_data_db

        def denied(cid, filename):
            if cid is None:
                raise PermissionError("authority access denied")
            return original(cid, filename)

        monkeypatch.setattr(c.broker, "_existing_data_db", denied)
    with pytest.raises((sqlite3.Error, OSError)):
        c.broker._remove_stale_agent(c.payload)
    assert device(c) is not None
    if failure == "missing":
        assert not (c.a[4] / "sentinel.db").exists()


@pytest.mark.parametrize("field,value", [("customer_id", "../outside"), ("customer_id", "/tmp"),
                                         ("customer_id", None), ("device_id", "a/b"),
                                         ("device_id", "host:1\n"), ("customer_id", "acme ")])
def test_invalid_identity_does_no_database_io(cleanup, monkeypatch, field, value):
    c = cleanup
    connect = Mock(side_effect=AssertionError("unexpected database I/O"))
    monkeypatch.setattr(c.broker, "_existing_data_db", connect)
    with pytest.raises(ValueError):
        c.broker._remove_stale_agent({**c.payload, field: value})
    connect.assert_not_called()


@pytest.mark.parametrize("target", ["authority", "fleet", "customer"])
def test_symlink_database_paths_fail_closed(cleanup, target):
    c = cleanup
    path = {"authority": c.a[4] / "sentinel.db", "fleet": c.fleet,
            "customer": c.fleet.parent}[target]
    moved = path.with_name(path.name + "-real")
    path.rename(moved)
    path.symlink_to(moved, target_is_directory=target == "customer")
    with pytest.raises(sqlite3.Error):
        c.broker._remove_stale_agent(c.payload)
    # Restore the main database beside its WAL before inspecting its contents.
    path.unlink()
    moved.rename(path)
    assert device(c) is not None


def test_failed_local_delete_retains_device_and_committed_revocation(cleanup):
    c = cleanup
    with sqlite3.connect(c.fleet) as fleet:
        fleet.execute("CREATE TRIGGER refuse_delete BEFORE DELETE ON devices BEGIN SELECT RAISE(ABORT, 'failure'); END")
    with pytest.raises(sqlite3.IntegrityError):
        c.broker._remove_stale_agent(c.payload)
    assert device(c) is not None
    assert_revoked(c)
    with sqlite3.connect(c.fleet) as fleet:
        assert not fleet.execute("SELECT 1 FROM device_credential_tombstones").fetchone()


@pytest.mark.parametrize("consume_gap_grant", [False, True])
def test_gap_grant_is_revoked_and_authority_lock_held_during_delete(cleanup, monkeypatch, consume_gap_grant):
    c = cleanup
    original = c.broker._existing_data_db
    calls = 0
    gap = []

    def connect(cid, filename):
        nonlocal calls
        if cid is None:
            calls += 1
            if calls == 2:
                response = issue(c.a, client_org_id="org-b")
                assert response.status_code == 200
                gap.append(response.json()["enrollment_token"])
                if consume_gap_grant:
                    result = enroll(c.a, gap[0])
                    assert result.status_code == 200
                    gap.append(result.json()["device_token"])
        conn = original(cid, filename)
        if cid is not None:
            def deleting():
                with sqlite3.connect(c.a[4] / "sentinel.db", timeout=0) as observer:
                    tombstone = observer.execute("SELECT active, client_org_id FROM device_credentials").fetchone()
                    assert tombstone == (0, "org-b")
                    assert not observer.execute("SELECT 1 FROM enrollment_grants WHERE used_at IS NULL AND revoked_at IS NULL").fetchone()
                    with pytest.raises(sqlite3.OperationalError, match="locked"):
                        observer.execute("BEGIN IMMEDIATE")
                with sqlite3.connect(c.fleet, timeout=0) as mover:
                    with pytest.raises(sqlite3.OperationalError, match="locked"):
                        mover.execute("UPDATE devices SET client_org_id='org-a' WHERE device_id='host:1'")
                return 1
            conn.create_function("verify_authority", 0, deleting)
        return conn

    with sqlite3.connect(c.fleet) as fleet:
        fleet.execute("CREATE TRIGGER check_lock BEFORE DELETE ON devices BEGIN SELECT verify_authority(); END")
    monkeypatch.setattr(c.broker, "_existing_data_db", connect)
    assert c.broker._remove_stale_agent(c.payload)
    assert calls == 3
    assert enroll(c.a, gap[0]).status_code == 401
    if consume_gap_grant:
        assert lookup(c.a, gap[1]).status_code == 401
    assert_revoked(c)


@pytest.mark.parametrize("missing", ["table", "column"])
def test_pre_migration_fleet_fails_closed_without_schema_fallback(cleanup, missing):
    c = cleanup
    with sqlite3.connect(c.fleet) as fleet:
        if missing == "table":
            fleet.execute("DROP TABLE device_credential_tombstones")
        else:
            fleet.execute("ALTER TABLE devices DROP COLUMN agent_credential_generation")
    with pytest.raises(sqlite3.OperationalError):
        c.broker._remove_stale_agent(c.payload)
    assert device(c) is not None
    with sqlite3.connect(c.fleet) as fleet:
        if missing == "table":
            assert not fleet.execute("SELECT 1 FROM sqlite_master WHERE name='device_credential_tombstones'").fetchone()
        else:
            assert "agent_credential_generation" not in [row[1] for row in fleet.execute("PRAGMA table_info(devices)")]


@pytest.mark.parametrize("prior_epoch,local_epoch", [(None, 1), (5, 1), (5, 7)])
def test_broker_tenant_tombstone_preserves_maximum_epoch_and_current_owner(cleanup, prior_epoch, local_epoch):
    c = cleanup
    with sqlite3.connect(c.fleet) as fleet:
        fleet.execute("UPDATE devices SET agent_credential_generation=?", (local_epoch,))
        if prior_epoch is not None:
            fleet.execute("INSERT INTO device_credential_tombstones VALUES ('host:1', ?, 'org-a')", (prior_epoch,))
    assert c.broker._remove_stale_agent(c.payload)
    with c.a[1].get_conn() as conn:
        generation = conn.execute("SELECT generation FROM device_credentials").fetchone()[0]
    with sqlite3.connect(c.fleet) as fleet:
        row = fleet.execute("SELECT revoked_generation, client_org_id FROM device_credential_tombstones").fetchone()
        assert row == (max(generation, prior_epoch or 0, local_epoch), "org-b")
    assert_revoked(c)


@pytest.mark.parametrize("cached_generation", [1, 2])
@pytest.mark.parametrize("cached_org", ["org-a", "org-b"])
def test_sql_blocked_inflight_report_cannot_recreate_but_fresh_grant_can(cleanup, monkeypatch, cached_generation, cached_org):
    c = cleanup
    waiting = threading.Event()
    original_store_conn = c.store._conn

    @contextmanager
    def traced_store_conn():
        with original_store_conn() as conn:
            conn.set_trace_callback(lambda sql: waiting.set() if sql == "BEGIN IMMEDIATE" else None)
            yield conn

    monkeypatch.setattr(c.store, "_conn", traced_store_conn)
    original_connect = c.broker._existing_data_db
    inflight = []
    with ThreadPoolExecutor(max_workers=1) as pool:
        def connect(cid, filename):
            conn = original_connect(cid, filename)
            if cid is not None:
                def start_inflight():
                    inflight.append(pool.submit(c.store.upsert_report, "host:1", "stale", {},
                                                trusted_scope=(cached_org, cached_generation)))
                    assert waiting.wait(5)
                    assert not inflight[0].done()
                    # The tombstone is already visible inside the deleting transaction.
                    row = conn.execute("SELECT revoked_generation, client_org_id FROM device_credential_tombstones").fetchone()
                    assert row == (2, "org-b")
                    return 1
                conn.create_function("start_inflight", 0, start_inflight)
            return conn

        with sqlite3.connect(c.fleet) as fleet:
            fleet.execute("CREATE TRIGGER inflight BEFORE DELETE ON devices BEGIN SELECT start_inflight(); END")
        monkeypatch.setattr(c.broker, "_existing_data_db", connect)
        assert c.broker._remove_stale_agent(c.payload)
        with pytest.raises(AgentScopeMismatch):
            inflight[0].result(timeout=5)
    assert device(c) is None
    assert_revoked(c)
    fresh = credential(c.a, client_org_id="org-b")
    principal = c.a[0].resolve_device_credential(fresh)
    assert principal["credential_generation"] > 2
    c.store.upsert_report("host:1", "new", {},
                          trusted_scope=(principal["client_org_id"], principal["credential_generation"]))
    assert device(c)["client_org_id"] == "org-b"
    assert device(c)["agent_credential_generation"] == principal["credential_generation"]


def test_authority_write_failure_rolls_back_and_keeps_device(cleanup):
    c = cleanup
    with c.a[1].get_conn() as conn:
        conn.execute("CREATE TRIGGER refuse_revoke BEFORE UPDATE ON enrollment_grants BEGIN SELECT RAISE(ABORT, 'failure'); END")
    with pytest.raises(sqlite3.IntegrityError):
        c.broker._remove_stale_agent(c.payload)
    assert device(c) is not None
    assert lookup(c.a, c.token).status_code == 204
    with c.a[1].get_conn() as conn:
        row = conn.execute("SELECT active, client_org_id FROM device_credentials").fetchone()
        assert tuple(row) == (1, "org-a")


def test_repeated_new_grants_fail_closed_after_bounded_retries(cleanup, monkeypatch):
    c = cleanup
    original = c.broker._existing_data_db

    def connect(cid, filename):
        if cid is None:
            assert issue(c.a, client_org_id="org-b").status_code == 200
        return original(cid, filename)

    monkeypatch.setattr(c.broker, "_existing_data_db", connect)
    with pytest.raises(sqlite3.OperationalError, match="changed during removal"):
        c.broker._remove_stale_agent(c.payload)
    assert device(c) is not None
    assert_revoked(c)


@pytest.mark.parametrize("last_seen", [2, 9999999999])
def test_changed_or_recent_device_is_not_revoked_or_deleted(cleanup, last_seen):
    c = cleanup
    with sqlite3.connect(c.fleet) as fleet:
        fleet.execute("UPDATE devices SET last_seen=?", (last_seen,))
    assert not c.a[0]._revoke_stale_device("acme", "host:1", 1)
    assert not c.broker._remove_stale_agent(c.payload)
    assert device(c) is not None
    assert lookup(c.a, c.token).status_code == 204


@pytest.mark.parametrize("fail_revoke", [False, True])
def test_actual_scheduled_cleanup_revokes_before_broker_and_preserves_audit(cleanup, monkeypatch, fail_revoke):
    c = cleanup
    spec = importlib.util.spec_from_file_location("stale_monitor", REPO / "admin/monitor.py")
    monitor = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(monitor)
    notices = []
    monkeypatch.setattr(monitor, "_send_stale_notice", lambda customer, agents, kind: notices.append((kind, agents)))
    calls = []

    def broker(path, method="GET", payload=None):
        if method == "GET":
            return {"agents": [{"device_id": "host:1", "hostname": "host", "last_seen": 1}]}
        assert_revoked(c)
        calls.append(path)
        return {"removed": c.broker._remove_stale_agent(payload)}

    monkeypatch.setattr(monitor, "_broker_request", broker)
    with c.a[1].get_conn() as conn:
        conn.execute("INSERT INTO stale_agent_lifecycle VALUES ('acme','host:1','host',1,'2000','2000',NULL)")
    if fail_revoke:
        monkeypatch.setattr(monitor, "_revoke_stale_device", Mock(side_effect=sqlite3.OperationalError("unavailable")))
    monitor._handle_stale_agents({"id": "acme", "name": "Acme"})
    with c.a[1].get_conn() as conn:
        row = conn.execute("SELECT removed_at FROM stale_agent_lifecycle").fetchone()
        assert (row[0] is None) == fail_revoke
    assert calls == ([] if fail_revoke else ["/stale/remove"])
    assert (device(c) is not None) == fail_revoke
    assert bool(notices[-1][1]) != fail_revoke
