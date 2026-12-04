"""Focused regression tests for the security-baseline triage fixes owned by
this agent. Scope:

- admin/app.py stack-trace-exposure (#1,#3): generic error responses, no
  traceback or internal exception detail reaches the client.
- admin/app.py path-injection (#13-15): customer db path and installer path
  reject traversal / unsafe identifiers.
- connectors/key_store.py clear-text-storage (#5): secret files are 0600,
  fail-closed on chmod error, reject symlink parent dirs.
- connectors/key_store.py path-injection (#18-21): config load/save reject
  traversal and unsafe filenames.
- connectors/key_store.py weak-sensitive-data-hashing (#34): hash_key is the
  API-key lookup identifier, not a password hash.
- alerts.py clear-text-storage (#4): alert config persisted at 0600,
  fail-closed, rejects symlink parent dirs.
- storage.py path-injection (#22): AgentStore rejects traversal / unsafe db
  names and symlinked parent dirs.
"""

import importlib.util
import json
import os
import stat
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

REPO = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# admin/app.py — stack-trace-exposure (#1,#3)
# ---------------------------------------------------------------------------

@pytest.fixture
def admin_app(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(REPO / "admin"))
    monkeypatch.setenv("SECRET_KEY", "security-baseline-triage-test-key")
    monkeypatch.setenv("DB_PATH", str(tmp_path / "admin.db"))
    modules = {}
    for name in ("db", "auth", "mailer", "monitor", "aws_marketplace",
                 "browser_security", "app"):
        spec = importlib.util.spec_from_file_location(name, REPO / "admin" / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, name, module)
        spec.loader.exec_module(module)
        modules[name] = module
    from fastapi.templating import Jinja2Templates
    modules["app"].templates = Jinja2Templates(directory=str(REPO / "admin" / "templates"))
    modules["app"].PUBLIC_ADMIN_URL = "https://admin.riskraven.ai"
    modules["app"].PUBLIC_DASHBOARD_URL = "https://arckon.riskraven.ai"
    modules["db"].init_db()
    with modules["app"].get_conn() as conn:
        conn.execute(
            "INSERT INTO users (id, email, password_hash, role, customer_id, created_at) "
            "VALUES (?,?,?,?,?,?)",
            ("operator", "op@example.test", "unused", "super_admin", None, "2026-01-01"),
        )
    from fastapi.testclient import TestClient
    app = modules["app"]
    client = TestClient(app.app, base_url="https://admin.riskraven.ai", follow_redirects=False)
    token = app.create_user_session_token("operator", expected_password_hash="unused")
    client.cookies.set("token", token, domain="admin.riskraven.ai", path="/")
    yield app, client
    client.close()


def test_dns_analyze_import_error_returns_generic_message_without_detail(admin_app, monkeypatch):
    app, client = admin_app
    # Force the `from dns_connector import connect` import to fail.
    monkeypatch.setitem(sys.modules, "dns_connector", None)
    resp = client.post("/dns-inventory/analyze", data={"log_text": "something"},
                       headers={"Origin": "https://admin.riskraven.ai"})
    assert resp.status_code == 500
    body = resp.json()
    assert body["error"] == "DNS connector not available"
    # No traceback / exception detail leaked to the client.
    assert "detail" not in body
    assert "Traceback" not in json.dumps(body)
    assert "ImportError" not in json.dumps(body)


def test_dns_analyze_failure_returns_generic_message_without_traceback(admin_app, monkeypatch):
    app, client = admin_app
    import dns_connector as mod
    monkeypatch.setattr(mod, "connect", lambda **k: (_ for _ in ()).throw(RuntimeError("internal boom")))
    resp = client.post("/dns-inventory/analyze", data={"log_text": "something"},
                       headers={"Origin": "https://admin.riskraven.ai"})
    assert resp.status_code == 500
    body = resp.json()
    assert body["error"] == "Analysis failed; see server logs"
    assert "detail" not in body
    assert "boom" not in json.dumps(body)
    assert "Traceback" not in json.dumps(body)


# ---------------------------------------------------------------------------
# admin/app.py — path-injection (#13 customer db, #14/#15 installer)
# ---------------------------------------------------------------------------

def test_safe_customer_path_rejects_traversal_and_invalid_ids(admin_app):
    app, _ = admin_app
    assert app._safe_customer_path("acme", "customers.db") == "/data/acme/customers.db"
    # Invalid ids short-circuit before path construction.
    assert app._safe_customer_path("ACME", "customers.db") is None
    assert app._safe_customer_path("..", "customers.db") is None
    assert app._safe_customer_path("a/../b", "customers.db") is None
    # The strict _CUSTOMER_ID_PATTERN already forbids '/' and '.' so
    # traversal via the customer-id segment is impossible; assert it.
    assert app._CUSTOMER_ID_PATTERN.fullmatch("../etc") is None
    assert app._CUSTOMER_ID_PATTERN.fullmatch("a/b") is None


def test_installer_endpoint_rejects_traversal_filename(admin_app):
    app, client = admin_app
    # Even though the allowlist would catch these, the path-traversal regex
    # guard must reject them outright with 404 (no file read attempted).
    for bad in ("../install.sh", "..%2Finstall.sh", "install.sh/../etc/passwd"):
        resp = client.get(f"/install/{bad}")
        assert resp.status_code == 404


# ---------------------------------------------------------------------------
# connectors/key_store.py — clear-text-storage (#5) + path-injection (#18-21)
# ---------------------------------------------------------------------------

def _with_repo_on_path():
    """Context-manager-ish helper: put REPO on sys.path only if it is not already
    present, and only remove exactly the entry we added. The previous
    unconditional insert/remove could strip a pre-existing REPO entry that
    another test file relies on, breaking import resolution under combined runs.
    """
    import contextlib

    @contextlib.contextmanager
    def _cm():
        entry = str(REPO)
        added = entry not in sys.path
        if added:
            sys.path.insert(0, entry)
        try:
            yield
        finally:
            if added:
                try:
                    sys.path.remove(entry)
                except ValueError:
                    pass

    return _cm()


def _key_store():
    with _with_repo_on_path():
        import importlib
        if "connectors.key_store" in sys.modules:
            return importlib.reload(sys.modules["connectors.key_store"])
        import connectors.key_store as ks
        return ks


def test_write_secret_file_creates_0600_and_fail_closes_on_chmod_error(tmp_path):
    ks = _key_store()
    secret_dir = tmp_path / "secrets"
    path = ks.write_secret_file(secret_dir, "sk-real-secret-key-12345")
    mode = path.stat().st_mode & 0o777
    assert mode == 0o600
    assert path.read_text() == "sk-real-secret-key-12345"
    # Fail-closed when the mode cannot be pinned to 0600.
    with patch("os.fchmod", side_effect=OSError("denied")):
        with pytest.raises(OSError):
            ks.write_secret_file(secret_dir, "sk-another-secret-key-99999")


def test_write_secret_file_rejects_symlink_parent_dir(tmp_path):
    ks = _key_store()
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(ValueError):
        ks.write_secret_file(link, "sk-real-secret-key-12345")


def test_write_secret_file_rejects_symlink_target(tmp_path):
    ks = _key_store()
    secret_dir = tmp_path / "secrets"
    secret_dir.mkdir()
    full_key = "sk-real-secret-key-12345"
    target_name = ks.hash_key(full_key) + ".key"
    outside = tmp_path / "outside.txt"
    outside.write_text("stolen")
    (secret_dir / target_name).symlink_to(outside)
    with pytest.raises(ValueError):
        ks.write_secret_file(secret_dir, full_key)


def test_write_secret_file_rejects_dangling_symlink_target(tmp_path):
    ks = _key_store()
    secret_dir = tmp_path / "secrets"
    secret_dir.mkdir()
    full_key = "sk-real-secret-key-12345"
    target_name = ks.hash_key(full_key) + ".key"
    # A dangling symlink points to a path that does not exist. exists()
    # returns False for dangling symlinks, so the guard must use
    # is_symlink() without exists() and O_NOFOLLOW on the open call.
    (secret_dir / target_name).symlink_to(tmp_path / "nonexistent")
    with pytest.raises(ValueError):
        ks.write_secret_file(secret_dir, full_key)
    # The dangling symlink must not have been followed/created.
    assert not (tmp_path / "nonexistent").exists()


def test_load_config_rejects_traversal_paths(tmp_path, monkeypatch):
    ks = _key_store()
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError):
        ks.load_config(Path("../etc/passwd.json"))
    with pytest.raises(ValueError):
        ks.load_config(Path("spend_config.json/../../etc/passwd.json"))
    # Unsafe filenames are rejected too.
    with pytest.raises(ValueError):
        ks.load_config(Path("noextension"))
    with pytest.raises(ValueError):
        ks.load_config(Path("evil.json/extra"))


def test_save_config_rejects_traversal_and_writes_0600(tmp_path, monkeypatch):
    ks = _key_store()
    # _validate_config_path rejects absolute paths, so exercise the success
    # path with a relative name from within tmp_path.
    monkeypatch.chdir(tmp_path)
    cfg_path = Path("spend_config.json")
    ks.save_config(cfg_path, {"providers": {}})
    assert ((tmp_path / "spend_config.json").stat().st_mode & 0o777) == 0o600
    # Traversal rejected (relative path with parent escape).
    with pytest.raises(ValueError):
        ks.save_config(Path("../escape.json"), {"providers": {}})
    # Unsafe filename rejected.
    with pytest.raises(ValueError):
        ks.save_config(Path("notjson"), {"providers": {}})


def test_save_config_rejects_absolute_path(tmp_path):
    ks = _key_store()
    # Absolute paths bypass the ".." traversal guard (Path("/etc/x").parts has
    # no ".."), so they must be rejected explicitly.
    with pytest.raises(ValueError):
        ks.save_config(Path("/etc/agents/spend_config.json"), {"providers": {}})
    with pytest.raises(ValueError):
        ks._validate_config_path(Path("/etc/agents.db"))


def test_load_config_rejects_absolute_path(tmp_path):
    ks = _key_store()
    with pytest.raises(ValueError):
        ks.load_config(Path("/etc/agents/spend_config.json"))


def test_save_config_rejects_symlink_parent_dir(tmp_path, monkeypatch):
    ks = _key_store()
    monkeypatch.chdir(tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(ValueError):
        ks.save_config(Path("link/spend_config.json"), {"providers": {}})


def test_save_config_rejects_symlink_target(tmp_path, monkeypatch):
    ks = _key_store()
    monkeypatch.chdir(tmp_path)
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir()
    # A symlink at the target name pointing outside the config dir must be
    # rejected — including a dangling symlink, which exists() reports as
    # False and would otherwise let os.open(O_CREAT) write through the link.
    outside = tmp_path / "outside" / "stolen.json"
    (tmp_path / "cfg" / "spend_config.json").symlink_to(outside)
    assert not (tmp_path / "cfg" / "spend_config.json").exists()  # dangling
    with pytest.raises(ValueError):
        ks.save_config(Path("cfg/spend_config.json"), {"providers": {}})
    # The dangling link must not have been followed/created at the outside path.
    assert not outside.exists()


def test_hash_key_is_api_key_lookup_identifier_not_password_hash():
    ks = _key_store()
    # Deterministic, reproducible lookup identifier (required to match a
    # redacted record back to its source key at fetch time).
    assert ks.hash_key("sk-abc") == ks.hash_key("sk-abc")
    assert len(ks.hash_key("sk-abc")) == 64  # SHA-256 hex
    # Documentation must distinguish it from password hashing and reference the
    # bcrypt password path (admin/auth.py).
    doc = ks.hash_key.__doc__ or ""
    assert "NOT password" in doc or "not password" in doc.lower()
    assert "bcrypt" in doc.lower()
    assert "lookup" in doc.lower() or "identifier" in doc.lower()


# ---------------------------------------------------------------------------
# alerts.py — clear-text-storage (#4)
# ---------------------------------------------------------------------------

def test_save_alert_config_persists_at_0600(tmp_path):
    with _with_repo_on_path():
        import alerts
        cfg = tmp_path / "alerts_config.json"
        alerts.save_alert_config(cfg, {"slack_webhook": ""}, cfg)
        assert cfg.exists()
        assert (cfg.stat().st_mode & 0o777) == 0o600
        assert json.loads(cfg.read_text())["slack_webhook"] == ""


def test_save_alert_config_rejects_symlink_parent_dir(tmp_path):
    with _with_repo_on_path():
        import alerts
        real = tmp_path / "real"
        real.mkdir()
        link = tmp_path / "link"
        link.symlink_to(real)
        target = link / "alerts_config.json"
        with pytest.raises(ValueError):
            alerts.save_alert_config(target, {"slack_webhook": ""}, target)


def test_save_alert_config_rejects_dangling_symlink_target(tmp_path):
    with _with_repo_on_path():
        import alerts
        cfg_dir = tmp_path / "cfg"
        cfg_dir.mkdir()
        # A dangling symlink at the target name: exists() returns False (the
        # link target is missing), so the old `exists() and is_symlink()` guard
        # was skipped and os.open(O_CREAT) wrote through the link to the
        # attacker path. is_symlink() must be checked without exists() first,
        # and O_NOFOLLOW must reject any symlink at the target.
        outside = tmp_path / "outside" / "stolen.json"
        target = cfg_dir / "alerts_config.json"
        target.symlink_to(outside)
        assert not target.exists()  # confirms the link is dangling
        with pytest.raises(ValueError):
            alerts.save_alert_config(target, {"slack_webhook": ""}, target)
        # The dangling link must not have been followed/created at the outside path.
        assert not outside.exists()


def test_save_alert_config_fail_closes_on_chmod_error(tmp_path):
    with _with_repo_on_path():
        import alerts
        cfg = tmp_path / "alerts_config.json"
        with patch("os.fchmod", side_effect=OSError("denied")):
            with pytest.raises(OSError):
                alerts.save_alert_config(cfg, {"slack_webhook": ""}, cfg)
        # No secret-bearing config left behind in a broken state.
        assert not cfg.exists()


# ---------------------------------------------------------------------------
# storage.py — path-injection (#22)
# ---------------------------------------------------------------------------

def _storage():
    with _with_repo_on_path():
        import storage
        return storage


def test_agent_store_rejects_traversal_db_path(tmp_path, monkeypatch):
    storage = _storage()
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError):
        storage.AgentStore(Path("../escape.db"))
    with pytest.raises(ValueError):
        storage.AgentStore(Path("agents.db/../../etc.db"))


def test_agent_store_rejects_unsafe_db_filename(tmp_path, monkeypatch):
    storage = _storage()
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError):
        storage.AgentStore(Path("agents.txt"))
    with pytest.raises(ValueError):
        storage.AgentStore(Path("noextension"))


def test_agent_store_rejects_unsafe_absolute_path(tmp_path, monkeypatch):
    storage = _storage()
    # Absolute paths that escape an approved root must be rejected.
    with pytest.raises(ValueError):
        storage.AgentStore(Path("/etc/agents.db"))
    # Absolute paths under an approved data root are accepted.
    monkeypatch.setenv("SENTINEL_DATA_ROOT", str(tmp_path))
    validated = storage._validate_db_path(tmp_path / "agents.db")
    assert validated == (tmp_path / "agents.db").resolve()


def test_agent_store_rejects_symlink_parent_dir(tmp_path, monkeypatch):
    storage = _storage()
    monkeypatch.chdir(tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(ValueError):
        storage.AgentStore(Path("link/agents.db"))


def test_agent_store_accepts_normal_db_path(tmp_path, monkeypatch):
    storage = _storage()
    monkeypatch.chdir(tmp_path)
    store = storage.AgentStore(Path("agents.db"))
    assert store._path == Path("agents.db")
    assert (tmp_path / "agents.db").exists()
