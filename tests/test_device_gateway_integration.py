"""Device enrollment and routing through the production admin ASGI application."""

import asyncio
import hashlib
import sqlite3
import sys

import pytest

from storage import CustomerRegistry
from tests.test_browser_security import ADMIN, admin as browser_admin, login


@pytest.fixture
def admin(browser_admin, tmp_path):
    directory = tmp_path / "tenant"
    directory.mkdir()
    with sqlite3.connect(directory / "agents.db") as conn:
        conn.execute("CREATE TABLE devices(device_id TEXT PRIMARY KEY, client_org_id TEXT)")
    return browser_admin


def issue(client, **claims):
    return client.post("/api/device-enrollments", json={"device_id": "host:1", **claims},
                       headers={"Origin": ADMIN})


def enroll(client, grant):
    client.cookies.clear()
    return client.post("/api/agent/enroll", json={"device_id": "host:1"},
                       headers={"Authorization": "Bearer " + grant})


def lookup(client, path, token):
    return client.get("/auth/" + path, headers={"Authorization": "Bearer " + token})


def credential(admin, **claims):
    client = admin[1]
    assert login(client).status_code == 303
    approval = issue(client, **claims)
    assert approval.status_code == 200, approval.text
    grant = approval.json()["enrollment_token"]
    response = enroll(client, grant)
    assert response.status_code == 200, response.text
    return grant, response.json()["device_token"]


def test_persisted_login_grant_enrollment_and_gateway_contract(admin, caplog):
    app, client, _ = admin
    caplog.set_level("INFO", logger="device_auth")
    assert sys.modules["device_auth"].get_conn is app.get_conn
    assert sys.modules["device_auth"].get_current_user is app.get_current_user
    assert login(client).status_code == 303
    with app.get_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM user_sessions").fetchone()[0] == 1
    approval = issue(client)
    assert approval.status_code == 200
    assert approval.headers["Cache-Control"] == "no-store"
    grant = approval.json()["enrollment_token"]
    response = enroll(client, grant)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    token = response.json()["device_token"]
    assert not client.cookies
    assert enroll(client, grant).status_code == 401
    result = lookup(client, "device-lookup", token)
    assert result.status_code == 204 and not result.content
    assert result.headers["X-Customer-Id"] == "tenant"
    assert result.headers["X-Device-Id"] == "host:1"
    assert result.headers["Cache-Control"] == "no-store"
    result = lookup(client, "agent-lookup", token)
    assert result.status_code == 200
    assert result.headers["X-Sentinel-Credential-Kind"] == "device"
    assert result.headers["Cache-Control"] == "no-store"
    assert lookup(client, "ingest-lookup", token).status_code == 401
    with app.get_conn() as conn:
        stored = str([tuple(row) for table in ("enrollment_grants", "device_credentials")
                      for row in conn.execute("SELECT * FROM " + table)])
    assert grant not in stored and token not in stored
    assert grant not in caplog.text and token not in caplog.text


@pytest.mark.parametrize("token", ["machine-secret", "unknown", "org-enrollment-token"])
def test_report_lookup_never_accepts_shared_or_unknown_credentials(admin, token):
    assert lookup(admin[1], "device-lookup", token).status_code == 401


@pytest.mark.parametrize("path", ["device-lookup", "agent-lookup", "ingest-lookup"])
@pytest.mark.parametrize("kind", ["duplicate", "comma", "trailing-space", "lowercase", "missing"])
def test_gateway_denies_ambiguous_authorization(admin, path, kind):
    _, token = credential(admin)
    value = "Bearer " + token
    headers = {
        "duplicate": [("Authorization", value), ("Authorization", value)],
        "comma": {"Authorization": value + ", " + value},
        "trailing-space": {"Authorization": value + " "},
        "lowercase": {"Authorization": "bearer " + token},
        "missing": {},
    }[kind]
    assert admin[1].get("/auth/" + path, headers=headers).status_code == 401


def test_authority_failure_cannot_fall_back_to_matching_shared_token(admin):
    app, client, _ = admin
    _, token = credential(admin)
    with app.get_conn() as conn:
        conn.execute("UPDATE customers SET agent_token=?", (token,))
        conn.execute("DROP TABLE device_credentials")
    for path in ("device-lookup", "agent-lookup", "ingest-lookup"):
        assert lookup(client, path, token).status_code == 503
    with app.get_conn() as conn:
        assert not conn.execute("SELECT name FROM sqlite_master WHERE name='device_credentials'").fetchone()


def test_admin_mutations_require_origin_and_current_role(admin):
    app, client, _ = admin
    _, token = credential(admin)
    assert login(client).status_code == 303
    revoke = "/api/device-credentials/host:1/revoke"
    for path, body in (("/api/device-enrollments", {"device_id": "other"}), (revoke, {})):
        assert client.post(path, json=body).status_code == 403
        assert client.post(path, json=body, headers={"Origin": "https://evil.test"}).status_code == 403
    with app.get_conn() as conn:
        conn.execute("UPDATE users SET role='viewer' WHERE id='customer'")
    assert issue(client).status_code == 403
    assert client.post(revoke, headers={"Origin": ADMIN}).status_code == 403
    with app.get_conn() as conn:
        conn.execute("UPDATE users SET role='customer_admin' WHERE id='customer'")
    response = client.post(revoke, headers={"Origin": ADMIN})
    assert response.status_code == 204
    assert response.headers["X-Device-Credential-Generation"] == "2"
    assert response.headers["Cache-Control"] == "no-store"
    assert lookup(client, "device-lookup", token).status_code == 401
    client.cookies.clear()
    assert issue(client).status_code == 401
    assert client.post("/api/agent/enroll", json={"device_id": "host:1"}).status_code == 401


@pytest.fixture
def org_registry(admin, tmp_path):
    directory = tmp_path / "tenant"
    directory.mkdir(exist_ok=True)
    CustomerRegistry(directory / "customers.db")
    with sqlite3.connect(directory / "customers.db") as conn:
        # Use the production registry schema, including its customer binding.
        conn.execute("INSERT INTO client_orgs(id,customer_id,name,enroll_token,created_at) VALUES (?,?,?,?,?)",
                     ("org-a", "tenant", "Org A", "org-enrollment-token", 1))
    return directory / "customers.db"


def test_org_pinned_customer_admin_and_live_org_scope(admin, org_registry):
    app, client, _ = admin
    with app.get_conn() as conn:
        conn.execute("UPDATE users SET client_org_id='org-a' WHERE id='customer'")
    assert login(client).status_code == 303
    assert issue(client, client_org_id="other").status_code == 403
    assert issue(client, customer_id="other").status_code == 403
    grant = issue(client).json()["enrollment_token"]
    result = enroll(client, grant)
    assert result.status_code == 200
    token = result.json()["device_token"]
    assert lookup(client, "device-lookup", token).headers["X-Client-Org-Id"] == "org-a"
    with sqlite3.connect(org_registry) as conn:
        conn.execute("UPDATE client_orgs SET customer_id='other'")
    assert lookup(client, "device-lookup", token).status_code == 401
    with sqlite3.connect(org_registry) as conn:
        conn.execute("UPDATE client_orgs SET customer_id='tenant', active=0")
    assert lookup(client, "device-lookup", token).status_code == 401


def test_org_registry_failure_is_unavailable_not_shared_fallback(admin, org_registry):
    app, client, _ = admin
    _, token = credential(admin, client_org_id="org-a")
    with app.get_conn() as conn:
        conn.execute("UPDATE customers SET agent_token=?", (token,))
    with sqlite3.connect(org_registry) as conn:
        conn.execute("DROP TABLE client_orgs")
    for path in ("device-lookup", "agent-lookup", "ingest-lookup"):
        assert lookup(client, path, token).status_code == 503
    assert login(client).status_code == 303
    assert issue(client, client_org_id="org-a").status_code == 503


@pytest.mark.parametrize("column,value", [("active", 0), ("service_suspended", 1)])
def test_disabled_customer_cannot_use_device_gateway(admin, column, value):
    app, client, _ = admin
    _, token = credential(admin)
    with app.get_conn() as conn:
        conn.execute("UPDATE customers SET " + column + "=?", (value,))
    for path in ("device-lookup", "agent-lookup", "ingest-lookup"):
        assert lookup(client, path, token).status_code == 401


@pytest.mark.parametrize("component", ["database", "customer", "root"])
def test_org_registry_rejects_symlinks_even_inside_root(admin, org_registry, tmp_path, monkeypatch, component):
    if component == "database":
        target = org_registry.with_name("real.db")
        org_registry.rename(target)
        org_registry.symlink_to(target)
    elif component == "customer":
        target = tmp_path / "real-tenant"
        org_registry.parent.rename(target)
        org_registry.parent.symlink_to(target, target_is_directory=True)
    else:
        alias = tmp_path / "alias"
        alias.symlink_to(tmp_path, target_is_directory=True)
        monkeypatch.setenv("CUSTOMER_DATA_ROOT", str(alias))
    assert login(admin[1]).status_code == 303
    assert issue(admin[1], client_org_id="org-a").status_code == 403


@pytest.mark.parametrize("customer_id", ["bad_id", "../tenant", "Tenant", "a" * 64])
def test_super_admin_target_requires_strict_customer_id(admin, customer_id):
    assert login(admin[1], user="operator").status_code == 303
    assert issue(admin[1], customer_id=customer_id).status_code == 403


@pytest.mark.parametrize("length,status", [("4097", 413), ("-1", 400), ("invalid", 400), ("9" * 100, 413)])
def test_enrollment_content_length_checked_before_json(admin, length, status):
    assert admin[1].post("/api/agent/enroll", content=b"not-json",
                         headers={"Content-Length": length}).status_code == status


def test_enrollment_stream_is_bounded_without_content_length(admin):
    reads = []
    messages = []

    async def receive():
        reads.append(1)
        assert len(reads) <= 5, "Enrollment must not drain an oversized stream"
        return {"type": "http.request", "body": b"x" * 1024, "more_body": True}

    async def send(message):
        messages.append(message)

    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"},
             "http_version": "1.1", "method": "POST", "scheme": "https",
             "path": "/api/agent/enroll", "raw_path": b"/api/agent/enroll",
             "query_string": b"", "root_path": "", "headers": [],
             "client": ("testclient", 123), "server": ("admin.riskraven.ai", 443)}
    asyncio.run(admin[0].app(scope, receive, send))
    assert len(reads) == 5
    assert messages[0]["type"] == "http.response.start"
    assert messages[0]["status"] == 413


def test_duplicate_content_length_and_authorization_denied_on_enrollment(admin):
    client = admin[1]
    assert login(client).status_code == 303
    grant = issue(client).json()["enrollment_token"]
    client.cookies.clear()
    headers = [("Authorization", "Bearer " + grant)] * 2
    assert client.post("/api/agent/enroll", json={"device_id": "host:1"}, headers=headers).status_code == 401
    headers = [("Content-Length", "2")] * 2
    assert client.post("/api/agent/enroll", content=b"{}", headers=headers).status_code == 400
    assert enroll(client, grant).status_code == 200


def test_device_can_only_route_ingest_with_independent_dedicated_fingerprint(admin, tmp_path):
    _, token = credential(admin)
    directory = tmp_path / "tenant"
    directory.mkdir(exist_ok=True)
    (directory / "cloud_ingest_token.sha256").write_text(hashlib.sha256(token.encode()).hexdigest())
    result = lookup(admin[1], "ingest-lookup", token)
    assert result.status_code == 200


def test_existing_fleet_ownership_and_move_recovery_with_real_customer_admin_sessions(admin, org_registry, tmp_path):
    app, client, _ = admin
    fleet_path = tmp_path / "tenant" / "agents.db"
    with sqlite3.connect(org_registry) as conn:
        conn.execute("INSERT INTO client_orgs(id,customer_id,name,enroll_token,created_at) VALUES (?,?,?,?,?)",
                     ("org-b", "tenant", "Org B", "org-b-enrollment-token", 1))
    with sqlite3.connect(fleet_path) as conn:
        conn.execute("INSERT INTO devices VALUES ('host:1', 'org-b')")
    with app.get_conn() as conn:
        conn.execute("UPDATE users SET client_org_id='org-a' WHERE id='customer'")
    assert login(client).status_code == 303
    assert issue(client).status_code == 403
    revoke = "/api/device-credentials/host:1/revoke"
    assert client.post(revoke, headers={"Origin": ADMIN}).status_code == 403
    with app.get_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM enrollment_grants").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM device_credentials").fetchone()[0] == 0
        conn.execute("UPDATE users SET client_org_id='org-b' WHERE id='customer'")
    _, old = credential(admin)
    assert login(client).status_code == 303
    pending = issue(client).json()["enrollment_token"]
    with sqlite3.connect(fleet_path) as conn:
        conn.execute("UPDATE devices SET client_org_id='org-a'")
    assert enroll(client, pending).status_code == 403
    with app.get_conn() as conn:
        assert conn.execute("SELECT used_at FROM enrollment_grants WHERE used_at IS NULL").fetchone()[0] is None
        conn.execute("UPDATE users SET client_org_id='org-a' WHERE id='customer'")
    _, new = credential(admin)
    assert lookup(client, "device-lookup", old).status_code == 401
    assert lookup(client, "device-lookup", new).headers["X-Client-Org-Id"] == "org-a"
    assert enroll(client, pending).status_code == 401
    assert login(client).status_code == 303
    assert client.post(revoke, headers={"Origin": ADMIN}).status_code == 204
    assert lookup(client, "device-lookup", new).status_code == 401
    with sqlite3.connect(fleet_path) as conn:
        assert conn.execute("SELECT client_org_id FROM devices").fetchone()[0] == "org-a"
    with app.get_conn() as conn:
        row = conn.execute("SELECT active, token_hash, client_org_id FROM device_credentials").fetchone()
        assert tuple(row) == (0, None, "org-a")


def test_missing_fleet_fails_closed_through_production_app(admin, tmp_path):
    _, client, _ = admin
    assert login(client).status_code == 303
    grant = issue(client).json()["enrollment_token"]
    fleet_path = tmp_path / "tenant" / "agents.db"
    fleet_path.unlink()
    assert issue(client).status_code == 503
    assert client.post("/api/device-credentials/host:1/revoke", headers={"Origin": ADMIN}).status_code == 503
    assert enroll(client, grant).status_code == 503
    assert not fleet_path.exists()
