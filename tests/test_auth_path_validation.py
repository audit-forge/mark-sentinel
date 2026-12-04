"""Authority and store paths are bounded before any user-derived filesystem IO."""

import importlib.util
from pathlib import Path
import sqlite3
import tempfile

import pytest

import storage
from tests.test_device_credential_authority import authority as authority


def test_operator_temp_alias_preserves_standard_temporary_directory_stores(monkeypatch):
    monkeypatch.delenv('SENTINEL_DATA_ROOT', raising=False)
    with tempfile.TemporaryDirectory() as directory:
        store = storage.AgentStore(Path(directory) / 'agents.db')
        assert store._path == (Path(directory) / 'agents.db').resolve()
        assert store.device_count() == 0


@pytest.fixture
def broker(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "path_validation_broker", Path(__file__).resolve().parents[1] / "deploy/gcp/deployer/server.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "DATA_ROOT", str(tmp_path))
    return module


@pytest.mark.parametrize("customer", ["..", "../acme", "/acme", "a/b", "a\\b", "acme\n", "ACME", "a" * 64, "", None])
def test_admin_rejects_invalid_customer_before_io(authority, monkeypatch, customer):
    module = authority[0]
    with monkeypatch.context() as patch:
        patch.setattr(Path, "is_symlink", lambda *_: pytest.fail("invalid customer reached filesystem"))
        patch.setattr(Path, "is_file", lambda *_: pytest.fail("invalid customer reached filesystem"))
        assert not module._org_valid(customer, "org-a")
        with pytest.raises(sqlite3.OperationalError):
            module._device_owner(None, customer, "host:1")


@pytest.mark.parametrize("customer", ["..", "../acme", "/acme", "a/b", "a\\b", "acme\n", "ACME", "a" * 64, ""])
def test_broker_rejects_invalid_customer_before_io(broker, monkeypatch, customer):
    monkeypatch.setattr(Path, "is_symlink", lambda *_: pytest.fail("invalid customer reached filesystem"))
    monkeypatch.setattr(Path, "is_file", lambda *_: pytest.fail("invalid customer reached filesystem"))
    with pytest.raises(sqlite3.OperationalError):
        broker._existing_data_db(customer, "agents.db")


@pytest.mark.parametrize("filename", ["../agents.db", "/agents.db", "other.db", "agents.db\n"])
def test_authority_helpers_reject_unapproved_filenames(authority, broker, monkeypatch, filename):
    with monkeypatch.context() as patch:
        patch.setattr(Path, "is_symlink", lambda *_: pytest.fail("invalid filename reached filesystem"))
        for call in (authority[0]._device_db_path, broker._existing_data_db):
            with pytest.raises(sqlite3.OperationalError):
                call("acme", filename)


@pytest.mark.parametrize("component", ["file", "directory", "root"])
def test_broker_rejects_symlinks(broker, tmp_path, component):
    directory = tmp_path / "acme"
    directory.mkdir()
    path = directory / "agents.db"
    sqlite3.connect(path).close()
    if component == "file":
        path.rename(directory / "target.db")
        path.symlink_to(directory / "target.db")
    elif component == "directory":
        directory.rename(tmp_path / "target")
        directory.symlink_to(tmp_path / "target", target_is_directory=True)
    else:
        alias = tmp_path / "alias"
        alias.symlink_to(tmp_path, target_is_directory=True)
        broker.DATA_ROOT = str(alias)
    with pytest.raises(sqlite3.OperationalError):
        broker._existing_data_db("acme", "agents.db")


def test_broker_valid_existing_and_missing_databases(broker, tmp_path):
    (tmp_path / "acme").mkdir()
    for customer, path in ((None, tmp_path / "sentinel.db"), ("acme", tmp_path / "acme/agents.db")):
        sqlite3.connect(path).close()
        broker._existing_data_db(customer, path.name).close()
    with pytest.raises(sqlite3.OperationalError):
        broker._existing_data_db("missing", "agents.db")
    assert not (tmp_path / "missing").exists()


@pytest.mark.parametrize('customer,filename', [(None, 'agents.db'), ('acme', 'sentinel.db')])
def test_broker_separates_authority_and_customer_database_roles(broker, monkeypatch, customer, filename):
    monkeypatch.setattr(Path, 'is_symlink', lambda *_: pytest.fail('invalid database role reached filesystem'))
    with pytest.raises(sqlite3.OperationalError):
        broker._existing_data_db(customer, filename)


@pytest.mark.parametrize("path", ["../escape.db", "a/../agents.db", "/etc/agents.db", "/unapproved-mount/agents.db"])
def test_store_rejects_unbounded_paths_before_io(monkeypatch, path):
    monkeypatch.delenv("SENTINEL_DATA_ROOT", raising=False)
    monkeypatch.setattr(Path, "is_symlink", lambda *_: pytest.fail("unbounded path reached filesystem"))
    with pytest.raises(ValueError):
        storage.AgentStore(Path(path))


def test_store_explicit_root_overrides_legacy_temp_root(tmp_path, monkeypatch):
    monkeypatch.delenv("SENTINEL_DATA_ROOT", raising=False)
    approved = tmp_path / "approved"
    outside = tmp_path / "approved-sibling/agents.db"
    with pytest.raises(ValueError):
        storage.AgentStore(outside, root=approved)
    monkeypatch.setenv("SENTINEL_DATA_ROOT", str(approved))
    with pytest.raises(ValueError):
        storage.AgentStore(outside)
    assert not outside.parent.exists()
    store = storage.AgentStore(approved / "tenant/agents.db")
    assert store._path == approved / "tenant/agents.db"


@pytest.mark.parametrize("dangling", [False, True])
@pytest.mark.parametrize("component", ["file", "ancestor"])
def test_store_rejects_symlink_file_and_ancestor(tmp_path, monkeypatch, dangling, component):
    monkeypatch.delenv("SENTINEL_DATA_ROOT", raising=False)
    target = tmp_path / "target"
    if not dangling:
        target.mkdir()
    if component == "ancestor":
        link = tmp_path / "link"
        link.symlink_to(target, target_is_directory=True)
        path = link / "nested/agents.db"
    else:
        path = tmp_path / "agents.db"
        path.symlink_to(target / "agents.db")
    with pytest.raises(ValueError):
        storage.AgentStore(path)
    assert not (target / "nested").exists()


def test_store_preserves_legacy_and_explicit_roots(tmp_path, monkeypatch):
    monkeypatch.delenv("SENTINEL_DATA_ROOT", raising=False)
    assert storage._validate_db_path(tmp_path / "agents.db") == tmp_path / "agents.db"
    project_data = Path(storage.__file__).resolve().parent / "data"
    assert storage._validate_db_path(project_data / "customers/acme/agents.db") == project_data / "customers/acme/agents.db"
    monkeypatch.chdir(tmp_path)
    assert storage.AgentStore(Path("agents.db"))._path == Path("agents.db")
    assert storage.AgentStore(tmp_path / "explicit/agents.db", root=tmp_path)._path.is_file()
