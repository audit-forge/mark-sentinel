"""Persisted ordinary sessions, revocation, and login serialization."""
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import jwt
import pytest

from tests.test_admin_session_status import admin, set_session, ADMIN
from tests.test_gateway_support_hardening import start_support


def use_token(client, token):
    client.cookies.clear()
    client.cookies.set("token", token, domain="admin.riskraven.ai", path="/")


@pytest.mark.parametrize("next_url", [None, "/dashboard", "https://evil.test"])
def test_logout_revokes_only_the_verified_login_even_with_next(admin, next_url):
    app, client = admin
    copied = set_session(app, client, "customer")
    separate = set_session(app, client, "customer")
    use_token(client, copied)
    response = client.get("/logout", params={} if next_url is None else {"next": next_url})
    assert response.status_code == 303
    assert "Max-Age=0" in response.headers["set-cookie"]
    use_token(client, copied)
    assert client.get("/auth/verify").status_code == 401
    use_token(client, separate)
    assert client.get("/auth/verify").status_code == 200


@pytest.mark.parametrize("mutation", ["missing", "unknown", "other-user", "expiry", "expired", "signature"])
def test_claims_must_match_persisted_session(admin, mutation):
    app, client = admin
    token = set_session(app, client, "customer")
    auth = __import__("auth")
    claims = jwt.decode(token, auth.SECRET_KEY, algorithms=[auth.ALGORITHM])
    if mutation == "missing":
        claims.pop("jti")
    elif mutation == "unknown":
        claims["jti"] = "not-registered"
    elif mutation == "other-user":
        claims["sub"] = "operator"
    elif mutation == "expiry":
        claims["exp"] += 60
    elif mutation == "expired":
        claims["exp"] = 1
    token = jwt.encode(claims, "wrong-signing-key-for-session-test-only" if mutation == "signature" else auth.SECRET_KEY,
                       algorithm=auth.ALGORITHM)
    use_token(client, token)
    assert client.get("/api/auth/session").status_code == 401
    assert client.get("/auth/verify").status_code == 401


@pytest.mark.parametrize("failure", ["validation", "revocation"])
def test_store_failure_is_not_successful_logout(admin, monkeypatch, failure):
    app, client = admin
    set_session(app, client, "customer")
    @contextmanager
    def unavailable():
        raise sqlite3.OperationalError("synthetic store failure")
        yield
    monkeypatch.setattr(__import__("db") if failure == "validation" else app, "get_conn", unavailable)
    if failure == "validation":
        assert client.get("/api/auth/session").status_code == 503
        assert client.get("/auth/verify").status_code == 503
    response = client.get("/logout?next=/dashboard")
    assert response.status_code == 503
    assert "set-cookie" not in response.headers


def test_invalid_logout_clears_cookie(admin):
    _, client = admin
    use_token(client, "invalid")
    response = client.get("/logout?next=/dashboard")
    assert response.status_code == 303
    assert "Max-Age=0" in response.headers["set-cookie"]


@pytest.mark.parametrize("change", ["password", "deactivate", "delete"])
def test_account_mutations_atomically_revoke_ordinary_and_actor_support(admin, change):
    app, client = admin
    ordinary, support = start_support(app, client)
    with app.get_conn() as conn:
        if change == "password":
            conn.execute("UPDATE users SET password_hash='new-hash' WHERE id='customer'")
        elif change == "deactivate":
            conn.execute("UPDATE users SET active=0 WHERE id='customer'")
            conn.execute("UPDATE users SET active=1 WHERE id='customer'")
        else:
            conn.execute("DELETE FROM users WHERE id='customer'")
        assert conn.execute("SELECT COUNT(*) FROM user_sessions WHERE user_id='customer'").fetchone()[0] == 0
        assert conn.execute("SELECT revoked_at FROM support_sessions").fetchone()[0] is not None
    for token in (ordinary, support):
        use_token(client, token)
        assert client.get("/auth/verify").status_code == 401


def test_support_logout_preserves_origin_session(admin):
    app, client = admin
    ordinary, copied = start_support(app, client)
    assert client.get("/logout?next=/dashboard").status_code == 303
    use_token(client, copied)
    assert client.get("/auth/verify").status_code == 401
    use_token(client, ordinary)
    assert client.get("/auth/verify").status_code == 200


def test_reset_endpoint_revokes_sessions_and_consumes_reset_once(admin):
    app, client = admin
    ordinary, support = start_support(app, client)
    with app.get_conn() as conn:
        conn.execute("INSERT INTO password_resets (id,user_id,token,expires_at) VALUES (?,?,?,?)",
                     ("reset", "customer", "synthetic-reset", (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()))
    response = client.post("/reset-password", data={"token": "synthetic-reset", "new_password": "new-password",
                           "confirm_password": "new-password"}, headers={"Origin": ADMIN})
    assert response.status_code == 200
    assert response.context["done"] is True
    for token in (ordinary, support):
        use_token(client, token)
        assert client.get("/auth/verify").status_code == 401
    with pytest.raises(__import__("db").StaleSessionError):
        app.create_user_session_token("customer", expected_password_hash="unused")


def test_live_authorization_and_customer_service_hold(admin):
    app, client = admin
    set_session(app, client, "customer")
    with app.get_conn() as conn:
        conn.execute("UPDATE users SET role='client_viewer', client_org_id='new-org' WHERE id='customer'")
        conn.execute("UPDATE customers SET service_suspended=1 WHERE id='tenant'")
    response = client.get("/auth/verify")
    assert response.status_code == 200
    assert response.headers["X-Arckon-User-Role"] == "client_viewer"
    assert response.headers["X-Arckon-Client-Org-ID"] == "new-org"
    with app.get_conn() as conn:
        conn.execute("UPDATE customers SET active=0 WHERE id='tenant'")
    assert client.get("/auth/verify").status_code == 401


def test_upgrade_is_idempotent_and_never_registers_legacy_tokens(admin):
    app, client = admin
    legacy = app.create_token("customer", "customer_admin", "tenant")
    db = __import__("db")
    db.init_db()
    db.init_db()
    with app.get_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM user_sessions").fetchone()[0] == 0
    use_token(client, legacy)
    assert client.get("/auth/verify").status_code == 401
    token = set_session(app, client, "customer")
    claims = jwt.decode(token, __import__("auth").SECRET_KEY, algorithms=["HS256"])
    with app.get_conn() as conn:
        row = conn.execute("SELECT * FROM user_sessions").fetchone()
        assert dict(row) == {"jti": claims["jti"], "user_id": "customer", "expires_at": claims["exp"]}
        assert all(token not in statement for statement in conn.iterdump())


def test_pre_registry_database_upgrade_preserves_users_without_fabricated_sessions(admin, tmp_path, monkeypatch):
    app, client = admin
    db = __import__("db")
    legacy_path = str(tmp_path / "legacy.db")
    with sqlite3.connect(legacy_path) as conn:
        conn.execute("CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, "
                     "password_hash TEXT NOT NULL, role TEXT NOT NULL, customer_id TEXT, "
                     "created_at TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1)")
        conn.execute("INSERT INTO users VALUES ('operator','op@example.test','unused','super_admin',NULL,'2026-01-01',1)")
    monkeypatch.setattr(db, "DB_PATH", legacy_path)
    for _ in range(2):
        db.init_db()
    with db.get_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM user_sessions").fetchone()[0] == 0
        assert conn.execute("SELECT password_hash FROM users").fetchone()[0] == "unused"
    use_token(client, app.create_token("operator", "super_admin", None))
    assert client.get("/api/auth/session").status_code == 401
    set_session(app, client)
    assert client.get("/api/auth/session").status_code == 200


@pytest.mark.parametrize("failure", ["validation", "revocation"])
def test_support_end_store_failure_returns_503(admin, monkeypatch, failure):
    app, client = admin
    start_support(app, client)
    @contextmanager
    def unavailable():
        raise sqlite3.OperationalError("synthetic store failure")
        yield
    monkeypatch.setattr(__import__("db") if failure == "validation" else app, "get_conn", unavailable)
    response = client.post("/api/reseller/impersonate/end", headers={"Origin": ADMIN})
    assert response.status_code == 503


@pytest.mark.parametrize("role", ["user", "client_viewer"])
@pytest.mark.parametrize("path", ["/users", "/users/password", "/users/remove", "/api/users"])
def test_nonadmins_cannot_manage_users(admin, role, path):
    app, client = admin
    with app.get_conn() as conn:
        conn.execute("UPDATE users SET role=? WHERE id='customer'", (role,))
    set_session(app, client, "customer")
    response = (client.post(path, data={"user_id": "operator", "new_password": "bad-change"},
                            headers={"Origin": ADMIN}) if path in ("/users/password", "/users/remove")
                else client.get(path))
    assert response.status_code == 403


def test_login_cannot_issue_against_password_hash_replaced_after_verification(admin, monkeypatch):
    app, client = admin
    def verify_then_reset(plain, hashed):
        assert hashed == "unused"
        with app.get_conn() as conn:
            conn.execute("UPDATE users SET password_hash='reset-hash' WHERE id='customer'")
        return True
    monkeypatch.setattr(app, "verify_password", verify_then_reset)
    response = client.post("/login", data={"email": "customer@example.test", "password": "old-password"},
                           headers={"Origin": ADMIN})
    assert response.status_code == 401
    assert "set-cookie" not in response.headers
    with app.get_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM user_sessions").fetchone()[0] == 0


def test_failed_password_transaction_rolls_back_revocation_too(admin):
    app, client = admin
    ordinary, support = start_support(app, client)
    with pytest.raises(RuntimeError):
        with app.get_conn() as conn:
            conn.execute("UPDATE users SET password_hash='new-hash' WHERE id='customer'")
            raise RuntimeError("synthetic transaction abort")
    for token in (ordinary, support):
        use_token(client, token)
        assert client.get("/auth/verify").status_code == 200


@pytest.mark.parametrize("path", ["/users/password", "/users/remove", "/api/users/password/operator",
                                 "/api/users/remove/operator"])
def test_customer_admin_cannot_mutate_out_of_scope_users(admin, path):
    app, client = admin
    set_session(app, client, "customer")
    response = client.post(path, headers={"Origin": ADMIN},
                           **({"json": {"new_password": "new-password"}} if path.startswith("/api/")
                              else {"data": {"user_id": "operator", "new_password": "new-password"}}))
    assert response.status_code == (403 if path.startswith("/api/") else 303)
    if response.status_code == 303:
        assert "error=forbidden" in response.headers["location"]
    with app.get_conn() as conn:
        row = conn.execute("SELECT password_hash,active FROM users WHERE id='operator'").fetchone()
        assert tuple(row) == ("unused", 1)


@pytest.mark.parametrize("path", ["/users/password", "/api/users/password/customer", "/account/password"])
def test_password_change_routes_revoke_all_logins(admin, monkeypatch, path):
    app, client = admin
    copied = set_session(app, client, "customer")
    if path == "/account/password":
        monkeypatch.setattr(app, "verify_password", lambda plain, hashed: hashed == "unused")
        payload = {"data": {"current_password": "old-password", "new_password": "new-password",
                            "confirm_password": "new-password"}}
    else:
        set_session(app, client)
        payload = ({"json": {"new_password": "new-password"}} if path.startswith("/api/")
                   else {"data": {"user_id": "customer", "new_password": "new-password"}})
    response = client.post(path, headers={"Origin": ADMIN}, **payload)
    assert response.status_code in (200, 303)
    use_token(client, copied)
    assert client.get("/auth/verify").status_code == 401


USER_ADMIN_REQUESTS = [
    ("GET", "/users"),
    ("POST", "/users/add"),
    ("POST", "/users/edit"),
    ("POST", "/users/password"),
    ("POST", "/users/remove"),
    ("GET", "/api/users"),
    ("POST", "/api/users/add"),
    ("POST", "/api/users/password/customer"),
    ("POST", "/api/users/remove/customer"),
    ("GET", "/api/reseller/customers"),
    ("POST", "/api/reseller/impersonate"),
    ("POST", "/api/reseller/impersonate/end"),
    ("GET", "/customers/tenant/installer/windows"),
]


@pytest.mark.parametrize("role,org", [("customer_admin", "org-a"), ("user", None),
                                     ("client_viewer", "org-a"), ("super_admin", "org-a")])
@pytest.mark.parametrize("method,path", USER_ADMIN_REQUESTS)
def test_central_admin_entry_requires_unscoped_admin_without_mutation(admin, role, org, method, path):
    app, client = admin
    with app.get_conn() as conn:
        conn.execute("UPDATE users SET role=?,client_org_id=? WHERE id='customer'", (role, org))
        conn.execute("UPDATE customers SET is_reseller=1 WHERE id='tenant'")
    set_session(app, client, "customer")
    with app.get_conn() as conn:
        before = list(conn.iterdump())
    payload = {"user_id": "customer", "email": "escalated@example.test", "password": "new-password",
               "new_password": "new-password", "role": "customer_admin", "client_org_id": "",
               "customer_id": "tenant"}
    kwargs = {}
    if method == "POST":
        kwargs = {"json": payload} if path.startswith("/api/") else {"data": payload}
    response = client.request(method, path, headers={"Origin": ADMIN}, **kwargs)
    assert response.status_code == 403, response.text
    with app.get_conn() as conn:
        assert list(conn.iterdump()) == before
    assert client.get("/api/auth/session").status_code == 200


def test_org_pin_added_to_live_session_cannot_be_cleared_by_self_edit(admin):
    app, client = admin
    set_session(app, client, "customer")
    with app.get_conn() as conn:
        conn.execute("UPDATE users SET client_org_id='org-a' WHERE id='customer'")
    response = client.post("/users/edit", data={"user_id": "customer", "role": "customer_admin",
                           "customer_id": "tenant", "client_org_id": ""}, headers={"Origin": ADMIN})
    assert response.status_code == 403
    assert client.get("/auth/verify").headers["X-Arckon-Client-Org-ID"] == "org-a"


def test_org_pin_on_support_actor_invalidates_existing_support_authority(admin):
    app, client = admin
    ordinary, support = start_support(app, client)
    with app.get_conn() as conn:
        conn.execute("UPDATE users SET client_org_id='org-a' WHERE id='customer'")
    assert client.get("/auth/verify").status_code == 401
    assert client.post("/api/reseller/impersonate/end", headers={"Origin": ADMIN}).status_code == 401
    use_token(client, ordinary)
    assert client.get("/api/auth/session").status_code == 200
    assert client.post("/api/reseller/impersonate", json={"customer_id": "child"},
                       headers={"Origin": ADMIN}).status_code == 403


def test_pinned_admin_can_change_own_account_password_without_clearing_scope(admin):
    app, client = admin
    hashed = app.hash_password("old-password")
    with app.get_conn() as conn:
        conn.execute("UPDATE users SET client_org_id='org-a',password_hash=? WHERE id='customer'", (hashed,))
    token = app.create_user_session_token("customer", expected_password_hash=hashed)
    use_token(client, token)
    response = client.post("/account/password", data={"current_password": "old-password",
                           "new_password": "new-password", "confirm_password": "new-password"},
                           headers={"Origin": ADMIN})
    assert response.status_code == 303
    assert "pw_changed=1" in response.headers["location"]
    with app.get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE id='customer'").fetchone()
        assert row["client_org_id"] == "org-a"
        assert app.verify_password("new-password", row["password_hash"])
    assert client.get("/api/auth/session").status_code == 401


@pytest.mark.parametrize("path", ["/users/add", "/api/users/add"])
def test_unscoped_admin_can_still_add_only_within_own_customer(admin, path):
    app, client = admin
    set_session(app, client, "customer")
    payload = {"email": "new@example.test", "password": "new-password", "role": "customer_admin",
               "customer_id": "other-tenant"}
    response = client.post(path, headers={"Origin": ADMIN},
                           **({"json": payload} if path.startswith("/api/") else {"data": payload}))
    assert response.status_code == (200 if path.startswith("/api/") else 303)
    with app.get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE email='new@example.test'").fetchone()
        assert row["customer_id"] == "tenant"


@pytest.mark.parametrize("path,payload", [
    ("/customers/seats", {"customer_id": "tenant", "max_seats": 999}),
    ("/customers/upgrade", {"customer_id": "tenant", "tier": "premium"}),
    ("/customers/set-msp", {"customer_id": "tenant", "is_msp": "1"}),
    ("/customers/rotate-token", {"customer_id": "tenant"}),
])
def test_pinned_admin_cannot_mutate_customerwide_configuration(admin, path, payload):
    app, client = admin
    with app.get_conn() as conn:
        conn.execute("UPDATE users SET client_org_id='org-a' WHERE id='customer'")
    set_session(app, client, "customer")
    with app.get_conn() as conn:
        before = list(conn.iterdump())
    response = client.post(path, data=payload, headers={"Origin": ADMIN})
    assert response.status_code in (303, 307, 403)
    if response.status_code in (303, 307):
        assert response.headers["location"] == "/login"
    with app.get_conn() as conn:
        assert list(conn.iterdump()) == before
