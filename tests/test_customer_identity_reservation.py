import concurrent.futures
import hashlib
import sqlite3
import time
from unittest.mock import Mock

import pytest

from tests.test_admin_session_status import ADMIN, admin, set_session


def post(client, path, **data):
    return client.post(path, data=data, headers={"Origin": ADMIN})


def test_retirement_preserves_data_and_revokes_authority(admin, monkeypatch, tmp_path):
    app, client = admin
    monkeypatch.setattr(app, "_lifecycle_request", Mock(return_value=True))
    monkeypatch.setattr(app, "_lifecycle_request_with_retry", Mock(return_value=True))
    app.init_device_auth_schema()
    token = "a" * 43
    with app.get_conn() as conn:
        conn.execute("INSERT INTO device_credentials(customer_id,device_id,token_hash,active,created_at) VALUES (?,?,?,?,?)",
                     ("tenant", "device", hashlib.sha256(token.encode()).hexdigest(), 1, 1))
        conn.execute("INSERT INTO enrollment_grants VALUES (?,?,?,?,?,?,NULL,NULL)",
                     ("grant", "tenant", "device", None, 1, int(time.time()) + 1000))
    data = tmp_path / "tenant"
    data.mkdir()
    (data / "retained.db").write_text("retained")
    set_session(app, client)
    assert post(client, "/customers/delete", customer_id="tenant").headers["location"].endswith("notfound")
    with app.get_conn() as conn:
        assert conn.execute("SELECT active FROM users WHERE id='customer'").fetchone()[0] == 1
    post(client, "/customers/remove", customer_id="tenant")
    post(client, "/customers/delete", customer_id="tenant")
    assert app.resolve_device_credential(token) is None
    assert (data / "retained.db").read_text() == "retained"
    with app.get_conn() as conn:
        assert tuple(conn.execute("SELECT active,token_hash,revoked_at FROM device_credentials").fetchone())[:2] == (0, None)
        assert conn.execute("SELECT revoked_at FROM enrollment_grants").fetchone()[0] is not None
    response = post(client, "/customers/add", customer_id="tenant", customer_name="New")
    assert response.headers["location"].endswith("exists")


@pytest.mark.parametrize("relative", ["old", ".field-secrets/old"])
def test_legacy_files_permanently_reserve_id(admin, tmp_path, relative, monkeypatch):
    app, client = admin
    path = tmp_path / relative
    path.mkdir(parents=True)
    monkeypatch.setenv("CUSTOMER_DATA_ROOT", str(tmp_path))
    monkeypatch.setenv("SENTINEL_FIELD_SECRET_ROOT", str(tmp_path / ".field-secrets"))
    monkeypatch.setattr(app, "_CUSTOMER_DATA_ROOT", str(tmp_path))
    set_session(app, client)
    assert post(client, "/customers/add", customer_id="old", customer_name="Old").headers["location"].endswith("exists")
    path.rmdir()
    assert post(client, "/customers/add", customer_id="old", customer_name="Old").headers["location"].endswith("exists")


@pytest.mark.parametrize("envvar", ["CUSTOMER_DATA_ROOT", "SENTINEL_FIELD_SECRET_ROOT"])
def test_configured_root_permits_creation_when_no_evidence(admin, tmp_path, monkeypatch, envvar):
    app, client = admin
    root = tmp_path / "configured"
    root.mkdir()
    monkeypatch.setenv(envvar, str(root))
    monkeypatch.setattr(app, "_CUSTOMER_DATA_ROOT", str(tmp_path))
    monkeypatch.setattr(app, "_lifecycle_request", Mock(return_value=True))
    set_session(app, client)
    response = post(client, "/customers/add", customer_id="fresh", customer_name="Fresh")
    assert response.headers["location"] == "/customers"


def test_migration_and_database_guards(admin):
    app, _ = admin
    with app.get_conn() as conn:
        conn.execute("INSERT INTO audit_log(occurred_at,customer_id) VALUES ('now','legacy')")
    app.init_db()
    app.init_db()
    with app.get_conn() as conn:
        for cid in ("legacy", "tenant"):
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute("INSERT OR REPLACE INTO customers(id,name,created_at) VALUES (?,?,?)", (cid, cid, 'now'))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE customers SET id='other' WHERE id='tenant'")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM reserved_customer_ids WHERE id='tenant'")


def test_concurrent_creation_and_delete_reservation(admin):
    app, _ = admin
    def create(_):
        try:
            with app.get_conn() as conn:
                conn.execute("INSERT INTO customers(id,name,created_at) VALUES ('race','Race','now')")
            return True
        except sqlite3.IntegrityError:
            return False
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(create, range(8))) == 1
    with app.get_conn() as conn:
        conn.execute("DELETE FROM customers WHERE id='race'")
    assert not create(0)


def test_direct_delete_revocation_rolls_back_with_transaction(admin):
    app, _ = admin
    app.init_device_auth_schema()
    with app.get_conn() as conn:
        conn.execute("INSERT INTO device_credentials(customer_id,device_id,token_hash,active,created_at) VALUES ('tenant','dev','hash',1,1)")
        conn.execute("INSERT INTO enrollment_grants VALUES ('grant','tenant','dev',NULL,1,9999999999,NULL,NULL)")
    with pytest.raises(RuntimeError):
        with app.get_conn() as conn:
            conn.execute("DELETE FROM customers WHERE id='tenant'")
            assert conn.execute("SELECT active FROM device_credentials").fetchone()[0] == 0
            raise RuntimeError("rollback")
    with app.get_conn() as conn:
        assert conn.execute("SELECT active FROM device_credentials").fetchone()[0] == 1
        assert conn.execute("SELECT revoked_at FROM enrollment_grants").fetchone()[0] is None
        conn.execute("DELETE FROM customers WHERE id='tenant'")
    with app.get_conn() as conn:
        assert conn.execute("SELECT active FROM device_credentials").fetchone()[0] == 0
        assert conn.execute("SELECT revoked_at FROM enrollment_grants").fetchone()[0] is not None


def test_lifecycle_pending_blocks_conflicting_operations(admin, monkeypatch):
    app, client = admin
    monkeypatch.setattr(app, "_lifecycle_request", Mock(return_value=False))
    set_session(app, client)
    post(client, "/customers/add", customer_id="race", customer_name="Race")
    response = post(client, "/customers/add", customer_id="race", customer_name="Race")
    assert response.headers["location"].endswith("lifecycle_pending")


def test_remove_then_restore_is_ordered_with_lifecycle_marker(admin, monkeypatch):
    app, client = admin
    monkeypatch.setattr(app, "_lifecycle_request", Mock(return_value=True))
    set_session(app, client)
    # The remove handler uses the simpler one-shot lifecycle call for archive.
    post(client, "/customers/remove", customer_id="tenant")
    # Once remove completes the marker is cleared, making restore safe.
    response = post(client, "/customers/restore", customer_id="tenant")
    assert response.headers["location"] == "/customers"
    with app.get_conn() as conn:
        assert conn.execute("SELECT active FROM customers WHERE id='tenant'").fetchone()[0] == 1


def test_permanent_delete_retries_lifecycle_cleanup(admin, monkeypatch):
    app, client = admin
    monkeypatch.setattr(app, "_lifecycle_request", Mock(return_value=True))
    monkeypatch.setattr(app, "_lifecycle_request_with_retry", Mock(return_value=False))
    set_session(app, client)
    post(client, "/customers/remove", customer_id="tenant")
    response = post(client, "/customers/delete", customer_id="tenant")
    assert response.headers["location"].endswith("lifecycle")
    with app.get_conn() as conn:
        assert conn.execute("SELECT id FROM customers WHERE id='tenant' AND active=0").fetchone() is not None
    monkeypatch.setattr(app, "_lifecycle_request_with_retry", Mock(return_value=True))
    post(client, "/customers/delete", customer_id="tenant")
    with app.get_conn() as conn:
        assert conn.execute("SELECT id FROM customers WHERE id='tenant'").fetchone() is None
        assert conn.execute("SELECT id FROM reserved_customer_ids WHERE id='tenant'").fetchone() is not None
