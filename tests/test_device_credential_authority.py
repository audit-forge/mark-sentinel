"""Real SQLite authority tests, independent of parent app/router integration."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import importlib
import importlib.util
from pathlib import Path
import secrets
import sqlite3
import sys

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest


@pytest.fixture
def authority(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "device-authority-test-secret-not-production")
    monkeypatch.setenv("CUSTOMER_DATA_ROOT", str(tmp_path))
    monkeypatch.setenv("DB_PATH", str(tmp_path / "admin.sqlite"))
    admin_dir = Path(__file__).resolve().parents[1] / "admin"
    monkeypatch.syspath_prepend(str(admin_dir))
    modules = {}
    for name in ("db", "auth", "device_auth"):
        spec = importlib.util.spec_from_file_location(name, admin_dir / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, name, module)
        spec.loader.exec_module(module)
        modules[name] = module
    db = modules["db"]
    db.init_db()
    module = modules["device_auth"]
    module.init_device_auth_schema()
    with db.get_conn() as conn:
        for cid in ("acme", "other"):
            conn.execute("INSERT INTO customers(id,name,created_at,agent_token) VALUES (?,?,?,?)",
                         (cid, cid.title(), "now", "shared-" + cid))
            directory = tmp_path / cid
            directory.mkdir()
            with sqlite3.connect(directory / "agents.db") as fleet:
                fleet.execute("CREATE TABLE devices(device_id TEXT PRIMARY KEY, client_org_id TEXT)")
            with sqlite3.connect(directory / "customers.db") as registry:
                registry.execute("CREATE TABLE client_orgs(id TEXT PRIMARY KEY, customer_id TEXT, active INTEGER)")
                registry.executemany("INSERT INTO client_orgs VALUES (?,?,?)",
                                     [("org-a", cid, 1), ("org-b", cid, 1), ("inactive", cid, 0)])
    user = {"sub": "operator", "role": "customer_admin", "customer_id": "acme", "client_org_id": None}
    app = FastAPI()
    app.include_router(module.router)
    app.dependency_overrides[module.get_current_user] = lambda: user.copy()
    with TestClient(app) as client:
        yield module, db, client, user, tmp_path


def issue(a, device="host:1", **kwargs):
    return a[2].post("/api/device-enrollments", json={"device_id": device, **kwargs})


def enroll(a, grant, device="host:1", **kwargs):
    return a[2].post("/api/agent/enroll", headers={"Authorization": "Bearer " + grant},
                     json={"device_id": device, **kwargs})


def credential(a, **kwargs):
    grant = issue(a, **kwargs)
    assert grant.status_code == 200, grant.text
    result = enroll(a, grant.json()["enrollment_token"], kwargs.get("device", "host:1"))
    assert result.status_code == 200, result.text
    return result.json()["device_token"]


def lookup(a, token):
    return a[2].get("/auth/device-lookup", headers={"Authorization": "Bearer " + token})


def test_hash_only_and_trusted_principal(authority, caplog):
    a = authority
    caplog.set_level("INFO", logger=a[0].__name__)
    grant = issue(a, client_org_id="org-a").json()["enrollment_token"]
    assert a[0].resolve_device_credential(grant) is None
    assert lookup(a, grant).status_code == 401
    result = enroll(a, grant)
    assert result.status_code == 200
    token = result.json()["device_token"]
    assert len(token) == len(grant) == 43 and token != grant
    principal = a[0].resolve_device_credential(token)
    assert principal == {"id": "acme", "name": "Acme", "device_id": "host:1", "client_org_id": "org-a",
                         "credential_kind": "device", "credential_generation": 1}
    response = lookup(a, token)
    assert response.status_code == 204 and response.content == b""
    assert response.headers["X-Customer-Id"] == "acme"
    assert response.headers["X-Device-Id"] == "host:1"
    assert response.headers["X-Client-Org-Id"] == "org-a"
    assert response.headers["X-Device-Credential-Generation"] == "1"
    with a[1].get_conn() as conn:
        rows = [dict(conn.execute("SELECT * FROM " + table).fetchone())
                for table in ("device_credentials", "enrollment_grants")]
    assert rows[0]["token_hash"] == hashlib.sha256(token.encode()).hexdigest()
    assert rows[1]["token_hash"] == hashlib.sha256(grant.encode()).hexdigest()
    assert token not in str(rows) and grant not in str(rows)
    assert token not in caplog.text and grant not in caplog.text and "host:1" not in caplog.text
    assert "enrollment_completed" in caplog.text
    assert result.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("role", ["viewer", "analyst", "customer", "", "reseller"])
def test_disallowed_roles(authority, role):
    authority[3]["role"] = role
    assert issue(authority).status_code == 403
    assert authority[2].post("/api/device-credentials/host:1/revoke").status_code == 403


@pytest.mark.parametrize("device", ["", "a" * 256, "a/b", "a b", "a\n", "a?x", 123, "caf\u00e9"])
def test_strict_device_id(authority, device):
    assert issue(authority, device=device).status_code == 422


def test_customer_forgery_and_super_admin_target(authority):
    a = authority
    assert issue(a, customer_id="other").status_code == 403
    assert a[2].post("/api/device-credentials/host:1/revoke?customer_id=other").status_code == 403
    a[3].update(role="super_admin", customer_id=None)
    assert issue(a).status_code == 403
    assert issue(a, customer_id="other").json()["customer_id"] == "other"
    a[3]["role"] = "admin"
    assert issue(a, customer_id="other").status_code == 403


def test_org_scope_and_cross_org_recovery(authority):
    a = authority
    token = credential(a, client_org_id="org-b")
    a[3]["client_org_id"] = "org-a"
    assert issue(a, client_org_id="org-b").status_code == 403
    assert issue(a).status_code == 403
    assert a[2].post("/api/device-credentials/host:1/revoke").status_code == 403
    assert lookup(a, token).status_code == 204
    assert issue(a, device="new").json()["client_org_id"] == "org-a"
    assert issue(a, device="unknown", client_org_id="missing").status_code == 403


@pytest.mark.parametrize("org", ["missing", "inactive"])
def test_invalid_org_issue(authority, org):
    assert issue(authority, client_org_id=org).status_code == 403


def test_org_must_belong_to_customer(authority):
    a = authority
    with sqlite3.connect(a[4] / "acme" / "customers.db") as conn:
        conn.execute("UPDATE client_orgs SET customer_id='other' WHERE id='org-a'")
    assert issue(a, client_org_id="org-a").status_code == 403


def test_pinned_admin_cannot_supersede_or_revoke_other_org_pending_grant(authority):
    a = authority
    grant = issue(a, client_org_id="org-b").json()["enrollment_token"]
    a[3]["client_org_id"] = "org-a"
    assert issue(a).status_code == 403
    assert a[2].post("/api/device-credentials/host:1/revoke").status_code == 403
    assert enroll(a, grant).status_code == 200


def test_one_use_mismatch_and_body_claims(authority):
    a = authority
    grant = issue(a).json()["enrollment_token"]
    assert enroll(a, grant, device="other-host").status_code == 401
    assert enroll(a, grant, customer_id="other").status_code == 422
    with a[1].get_conn() as conn:
        assert conn.execute("SELECT count(*) FROM device_credentials").fetchone()[0] == 0
        assert conn.execute("SELECT used_at FROM enrollment_grants").fetchone()[0] is None
    result = enroll(a, grant)
    assert result.status_code == 200
    retry = enroll(a, grant)
    assert retry.status_code == 401 and "device_token" not in retry.json()
    assert enroll(a, result.json()["device_token"]).status_code == 401


def test_atomic_consume_race(authority):
    a = authority
    grant = issue(a).json()["enrollment_token"]
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: enroll(a, grant), range(2)))
    assert sorted(r.status_code for r in results) == [200, 401]
    with a[1].get_conn() as conn:
        row = conn.execute("SELECT generation FROM device_credentials").fetchone()
        assert row[0] == 1


def test_expiration_and_bounded_lifetime(authority, monkeypatch):
    a = authority
    monkeypatch.setattr(a[0].time, "time", lambda: 1000)
    assert issue(a, expires_in_seconds=901).status_code == 422
    assert issue(a, expires_in_seconds=0).status_code == 422
    assert issue(a, expires_in_seconds="60").status_code == 422
    grant = issue(a, expires_in_seconds=1).json()["enrollment_token"]
    monkeypatch.setattr(a[0].time, "time", lambda: 1001)
    assert enroll(a, grant).status_code == 401
    with a[1].get_conn() as conn:
        assert conn.execute("SELECT used_at FROM enrollment_grants").fetchone()[0] is None
        assert conn.execute("SELECT count(*) FROM device_credentials").fetchone()[0] == 0


def test_revocation_tombstone_and_recovery_persist(authority):
    a = authority
    token = credential(a)
    pending = issue(a).json()["enrollment_token"]
    response = a[2].post("/api/device-credentials/host:1/revoke")
    assert response.status_code == 204
    assert response.headers["X-Device-Credential-Generation"] == "2"
    assert response.headers["Cache-Control"] == "no-store"
    assert lookup(a, token).status_code == 401
    assert enroll(a, pending).status_code == 401
    module = importlib.reload(a[0])
    module.init_device_auth_schema()
    module.init_device_auth_schema()
    assert module.resolve_device_credential(token) is None
    # Reload replaces the dependency function only if auth itself is reloaded;
    # the app's original router functions continue using this module's globals.
    recovered = credential(a)
    assert module.resolve_device_credential(recovered)["credential_generation"] == 3
    assert module.resolve_device_credential(token) is None
    with a[1].get_conn() as conn:
        assert conn.execute("SELECT count(*) FROM device_credentials").fetchone()[0] == 1
    response = a[2].post("/api/device-credentials/unseen/revoke")
    assert response.status_code == 204
    assert response.headers["X-Device-Credential-Generation"] == "1"
    with a[1].get_conn() as conn:
        row = conn.execute("SELECT * FROM device_credentials WHERE device_id='unseen'").fetchone()
        assert row["active"] == 0 and row["revoked_at"] is not None and row["token_hash"] is None


def test_concurrent_revocations_return_their_own_transaction_generation(authority):
    a = authority
    credential(a)
    with ThreadPoolExecutor(max_workers=4) as pool:
        responses = list(pool.map(lambda _: a[2].post("/api/device-credentials/host:1/revoke"), range(8)))
    assert all(response.status_code == 204 for response in responses)
    assert sorted(int(response.headers["X-Device-Credential-Generation"]) for response in responses) == list(range(2, 10))
    assert all(response.headers["Cache-Control"] == "no-store" for response in responses)
    with a[1].get_conn() as conn:
        assert conn.execute("SELECT generation FROM device_credentials").fetchone()[0] == 9


def test_replacement_requires_new_approval(authority):
    a = authority
    old = credential(a)
    earlier = issue(a).json()["enrollment_token"]
    latest = issue(a).json()["enrollment_token"]
    assert enroll(a, earlier).status_code == 401
    assert lookup(a, old).status_code == 204
    new = enroll(a, latest).json()["device_token"]
    assert lookup(a, old).status_code == 401
    assert a[0].resolve_device_credential(new)["credential_generation"] == 2


@pytest.mark.parametrize("column", ["active", "service_suspended"])
def test_customer_disabled_blocks_all_operations(authority, column):
    a = authority
    token = credential(a)
    grant = issue(a).json()["enrollment_token"]
    with a[1].get_conn() as conn:
        conn.execute("UPDATE customers SET " + column + "=? WHERE id='acme'", (0 if column == "active" else 1,))
    assert lookup(a, token).status_code == 401
    assert issue(a).status_code == 403
    assert enroll(a, grant).status_code == 403
    assert a[2].post("/api/device-credentials/host:1/revoke").status_code == 403


def test_org_deactivated_after_issue(authority):
    a = authority
    token = credential(a, client_org_id="org-a")
    grant = issue(a, client_org_id="org-a").json()["enrollment_token"]
    with sqlite3.connect(a[4] / "acme" / "customers.db") as conn:
        conn.execute("UPDATE client_orgs SET active=0 WHERE id='org-a'")
    assert lookup(a, token).status_code == 401
    assert enroll(a, grant).status_code == 403


@pytest.mark.parametrize("header", [None, "", "Basic abc", "bearer " + "a" * 43, "Bearer short",
                                    "Bearer " + "a" * 43 + " ", "Bearer  " + "a" * 43,
                                    "Bearer " + "a" * 42 + "+"])
def test_malformed_authorization_never_anonymous(authority, header):
    headers = {} if header is None else {"Authorization": header}
    assert authority[2].get("/auth/device-lookup", headers=headers).status_code == 401
    assert authority[2].post("/api/agent/enroll", headers=headers, json={"device_id": "host"}).status_code == 401


def test_duplicate_authorization_and_cookie_ignored(authority):
    a = authority
    token = credential(a)
    headers = [("Authorization", "Bearer " + token), ("Authorization", "Bearer " + token)]
    assert a[2].get("/auth/device-lookup", headers=headers).status_code == 401
    a[2].cookies.set("token", token)
    assert a[2].get("/auth/device-lookup").status_code == 401
    assert a[2].get("/auth/device-lookup?token=" + token).status_code == 401


def test_unknown_shared_and_org_tokens_never_fallback(authority):
    for token in (secrets.token_urlsafe(32), "shared-acme", "org-a", "unknown"):
        assert authority[0].resolve_device_credential(token) is None
        assert lookup(authority, token).status_code == 401
        assert enroll(authority, token).status_code == 401
    with authority[1].get_conn() as conn:
        assert conn.execute("SELECT count(*) FROM enrollment_grants").fetchone()[0] == 0


def test_database_error_is_503_no_implicit_initialization(authority):
    a = authority
    with a[1].get_conn() as conn:
        conn.execute("DROP TABLE device_credentials")
    token = secrets.token_urlsafe(32)
    assert lookup(a, token).status_code == 503
    with pytest.raises(sqlite3.OperationalError):
        a[0].resolve_device_credential(token)
    with a[1].get_conn() as conn:
        assert conn.execute("SELECT name FROM sqlite_master WHERE name='device_credentials'").fetchone() is None


def test_transaction_failure_does_not_consume_grant(authority):
    a = authority
    grant = issue(a).json()["enrollment_token"]
    with a[1].get_conn() as conn:
        conn.execute("CREATE TRIGGER fail_credential BEFORE INSERT ON device_credentials BEGIN SELECT RAISE(ABORT, 'test'); END")
    assert enroll(a, grant).status_code == 503
    with a[1].get_conn() as conn:
        assert conn.execute("SELECT used_at FROM enrollment_grants").fetchone()[0] is None
        conn.execute("DROP TRIGGER fail_credential")
    assert enroll(a, grant).status_code == 200


def test_failed_revoke_rolls_back_credential_and_grants(authority):
    a = authority
    token = credential(a)
    grant = issue(a).json()["enrollment_token"]
    with a[1].get_conn() as conn:
        conn.execute("CREATE TRIGGER fail_revoke BEFORE UPDATE ON enrollment_grants BEGIN SELECT RAISE(ABORT, 'test'); END")
    assert a[2].post("/api/device-credentials/host:1/revoke").status_code == 503
    assert lookup(a, token).status_code == 204
    with a[1].get_conn() as conn:
        assert conn.execute("SELECT generation FROM device_credentials").fetchone()[0] == 1
        conn.execute("DROP TRIGGER fail_revoke")
    assert enroll(a, grant).status_code == 200


def test_lookup_rejects_unsafe_database_binding(authority):
    a = authority
    token = credential(a)
    with a[1].get_conn() as conn:
        conn.execute("UPDATE device_credentials SET device_id='unsafe/path'")
    assert lookup(a, token).status_code == 503


def test_separate_customer_same_device_cannot_revoke_original(authority):
    a = authority
    original = credential(a)
    a[3]["customer_id"] = "other"
    other = credential(a)
    assert a[0].resolve_device_credential(other)["id"] == "other"
    assert a[2].post("/api/device-credentials/host:1/revoke").status_code == 204
    assert lookup(a, other).status_code == 401
    assert lookup(a, original).headers["X-Customer-Id"] == "acme"


def test_active_credential_survives_reimport_schema_init_and_time(authority, monkeypatch):
    a = authority
    monkeypatch.setattr(a[0].time, "time", lambda: 1000)
    token = credential(a)
    module = importlib.reload(a[0])
    module.init_device_auth_schema()
    monkeypatch.setattr(module.time, "time", lambda: 1000 + 10 * 365 * 86400)
    assert module.resolve_device_credential(token)["credential_generation"] == 1
    assert lookup(a, token).status_code == 204


def fleet_device(a, org, customer="acme", device="host:1"):
    with sqlite3.connect(a[4] / customer / "agents.db") as conn:
        conn.execute("INSERT INTO devices VALUES (?,?) ON CONFLICT(device_id) DO UPDATE SET client_org_id=excluded.client_org_id",
                     (device, org))


def authority_state(a):
    with a[1].get_conn() as conn:
        return [list(map(tuple, conn.execute("SELECT * FROM " + table + " ORDER BY rowid")))
                for table in ("device_credentials", "enrollment_grants")]


def test_fixture_binds_fresh_database_auth_and_device_modules(authority):
    module, db, _, _, _ = authority
    assert module is sys.modules["device_auth"]
    assert db is sys.modules["db"]
    assert module.get_conn is db.get_conn
    assert module.get_current_user is sys.modules["auth"].get_current_user
    assert sys.modules["auth"].get_conn is db.get_conn


def test_fleet_org_protects_device_before_central_migration(authority):
    a = authority
    fleet_device(a, "org-b")
    a[3]["client_org_id"] = "org-a"
    before = authority_state(a)
    assert issue(a).status_code == 403
    assert issue(a, client_org_id="org-b").status_code == 403
    assert a[2].post("/api/device-credentials/host:1/revoke").status_code == 403
    assert authority_state(a) == before
    a[3]["client_org_id"] = "org-b"
    token = credential(a)
    assert lookup(a, token).headers["X-Client-Org-Id"] == "org-b"


@pytest.mark.parametrize("pinned", [None, "org-a"])
@pytest.mark.parametrize("unassigned", [None, ""])
def test_existing_unassigned_fleet_device_cannot_be_pinned_by_enrollment(authority, pinned, unassigned):
    a = authority
    fleet_device(a, unassigned)
    a[3]["client_org_id"] = pinned
    assert issue(a, client_org_id="org-a").status_code == 403
    assert authority_state(a) == [[], []]
    if pinned:
        assert a[2].post("/api/device-credentials/host:1/revoke").status_code == 403
    else:
        assert lookup(a, credential(a)).status_code == 204


def test_unpinned_admin_must_request_current_fleet_org(authority):
    a = authority
    fleet_device(a, "org-b")
    assert issue(a).status_code == 403
    assert issue(a, client_org_id="org-a").status_code == 403
    assert credential(a, client_org_id="org-b")


def test_fleet_move_allows_rightful_recovery_despite_old_credential_and_pending_grant(authority):
    a = authority
    fleet_device(a, "org-a")
    a[3]["client_org_id"] = "org-a"
    old = credential(a)
    pending = issue(a).json()["enrollment_token"]
    fleet_device(a, "org-b")
    before = authority_state(a)
    assert issue(a).status_code == 403
    assert a[2].post("/api/device-credentials/host:1/revoke").status_code == 403
    assert enroll(a, pending).status_code == 403
    assert authority_state(a) == before
    a[3]["client_org_id"] = "org-b"
    new = credential(a)
    assert enroll(a, pending).status_code == 401
    assert lookup(a, old).status_code == 401
    assert lookup(a, new).headers["X-Client-Org-Id"] == "org-b"


@pytest.mark.parametrize("old_org,new_org", [("org-a", "org-b"), (None, "org-a"), ("org-a", None)])
def test_grant_consumption_rechecks_fleet_assignment_without_writing(authority, old_org, new_org):
    a = authority
    fleet_device(a, old_org)
    grant = issue(a, client_org_id=old_org).json()["enrollment_token"]
    fleet_device(a, new_org)
    before = authority_state(a)
    assert enroll(a, grant).status_code == 403
    assert authority_state(a) == before


def test_device_appearing_in_another_org_after_grant_cannot_be_enrolled(authority):
    a = authority
    grant = issue(a, client_org_id="org-a").json()["enrollment_token"]
    fleet_device(a, "org-b")
    before = authority_state(a)
    assert enroll(a, grant).status_code == 403
    assert authority_state(a) == before


def test_revoke_after_move_clears_hash_all_grants_and_retains_new_owner_after_local_delete(authority):
    a = authority
    fleet_device(a, "org-a")
    token = credential(a, client_org_id="org-a")
    pending = issue(a, client_org_id="org-a").json()["enrollment_token"]
    fleet_device(a, "org-b")
    a[3]["client_org_id"] = "org-b"
    assert a[2].post("/api/device-credentials/host:1/revoke").status_code == 204
    assert lookup(a, token).status_code == 401
    assert enroll(a, pending).status_code == 401
    with a[1].get_conn() as conn:
        row = conn.execute("SELECT * FROM device_credentials").fetchone()
        assert row["active"] == 0 and row["token_hash"] is None and row["client_org_id"] == "org-b"
        assert conn.execute("SELECT COUNT(*) FROM enrollment_grants WHERE revoked_at IS NULL").fetchone()[0] == 0
    with sqlite3.connect(a[4] / "acme" / "agents.db") as conn:
        assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 1
        conn.execute("DELETE FROM devices")
    a[3]["client_org_id"] = "org-a"
    assert issue(a).status_code == 403
    a[3]["client_org_id"] = "org-b"
    assert credential(a)


@pytest.mark.parametrize("tombstone", [False, True])
def test_absent_fleet_row_retains_central_org_even_for_unpinned_admin(authority, tombstone):
    a = authority
    credential(a, client_org_id="org-b")
    if tombstone:
        assert a[2].post("/api/device-credentials/host:1/revoke").status_code == 204
    before = authority_state(a)
    assert issue(a, client_org_id="org-a").status_code == 403
    assert issue(a).status_code == 403
    assert authority_state(a) == before
    assert credential(a, client_org_id="org-b")


def test_fleet_same_id_ownership_is_customer_isolated(authority):
    a = authority
    fleet_device(a, "org-a")
    fleet_device(a, "org-b", customer="other")
    a[3]["client_org_id"] = "org-a"
    first = credential(a)
    a[3].update(customer_id="other", client_org_id="org-b")
    second = credential(a)
    assert a[2].post("/api/device-credentials/host:1/revoke").status_code == 204
    assert lookup(a, first).status_code == 204
    assert lookup(a, second).status_code == 401


@pytest.mark.parametrize("failure", ["missing", "unreadable", "corrupt", "schema", "database-symlink", "parent-symlink", "root-symlink"])
def test_fleet_unavailable_is_503_for_all_mutations_without_creating_or_writing(authority, failure, monkeypatch):
    a = authority
    grant = issue(a).json()["enrollment_token"]
    path = a[4] / "acme" / "agents.db"
    if failure == "missing":
        path.unlink()
    elif failure == "unreadable":
        path.chmod(0)
    elif failure == "corrupt":
        path.write_bytes(b"not a SQLite database")
    elif failure == "schema":
        with sqlite3.connect(path) as conn:
            conn.execute("DROP TABLE devices")
    elif failure == "database-symlink":
        target = path.with_name("real.db")
        path.rename(target)
        path.symlink_to(target)
    elif failure == "parent-symlink":
        target = a[4] / "real-acme"
        path.parent.rename(target)
        path.parent.symlink_to(target, target_is_directory=True)
    else:
        alias = a[4] / "alias"
        alias.symlink_to(a[4], target_is_directory=True)
        monkeypatch.setenv("CUSTOMER_DATA_ROOT", str(alias))
    before = authority_state(a)
    assert issue(a).status_code == 503
    assert enroll(a, grant).status_code == 503
    assert a[2].post("/api/device-credentials/host:1/revoke").status_code == 503
    assert authority_state(a) == before
    if failure == "missing":
        assert not path.exists()


def test_fleet_reads_are_read_only_and_do_not_initialize_schema(authority, monkeypatch):
    a = authority
    connect = sqlite3.connect
    statements = []
    opens = []

    def tracked(database, *args, **kwargs):
        conn = connect(database, *args, **kwargs)
        if "agents.db" in str(database):
            opens.append((database, kwargs))
            conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(a[0].sqlite3, "connect", tracked)
    credential(a)
    assert a[2].post("/api/device-credentials/host:1/revoke").status_code == 204
    assert len(opens) == 3
    assert all(str(path).endswith("agents.db?mode=ro") and kwargs["uri"] for path, kwargs in opens)
    assert statements and all(sql.startswith("SELECT ") for sql in statements)


@pytest.mark.parametrize("invalid", ["unknown", "expired", "used", "revoked", "wrong-device"])
def test_invalid_capabilities_never_acquire_write_lock_or_write(authority, monkeypatch, invalid):
    a = authority
    grant = issue(a).json()["enrollment_token"]
    if invalid == "unknown":
        grant = secrets.token_urlsafe(32)
    elif invalid == "used":
        assert enroll(a, grant).status_code == 200
    elif invalid in ("expired", "revoked"):
        with a[1].get_conn() as conn:
            conn.execute("UPDATE enrollment_grants SET " + ("expires_at=0" if invalid == "expired" else "revoked_at=1"))
    statements = []

    @contextmanager
    def traced():
        with a[1].get_conn() as conn:
            conn.set_trace_callback(statements.append)
            yield conn

    monkeypatch.setattr(a[0], "get_conn", traced)
    before = authority_state(a)
    assert enroll(a, grant, device="other" if invalid == "wrong-device" else "host:1").status_code == 401
    assert authority_state(a) == before
    assert statements and all(sql.startswith("SELECT ") for sql in statements)
