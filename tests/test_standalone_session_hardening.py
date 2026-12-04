"""Standalone registry sessions use durable revocation and digest-only storage."""

import hashlib
import secrets
import sqlite3
import time

import pytest

from storage import CustomerRegistry


def digest(token):
    return hashlib.sha256(token.encode('ascii')).hexdigest()


@pytest.fixture
def identity(tmp_path):
    registry = CustomerRegistry(tmp_path / 'customers.db')
    customer = registry.create_customer('Test customer')
    user = registry.create_user(customer['id'], 'user@example.test', 'original-password')
    return registry, customer, user


def issue(registry, user, **kwargs):
    return registry.create_session(user['id'], user['customer_id'], user['email'], **kwargs)


def test_digest_only_storage_and_logout(identity):
    registry, customer, user = identity
    token = issue(registry, user)
    with registry._conn() as conn:
        row = conn.execute('SELECT * FROM dashboard_sessions').fetchone()
        assert row['token'] == digest(token)
        before = dict(row)
    assert registry.get_session(token)['user_id'] == user['id']
    assert registry.get_session(digest(token)) is None
    for invalid in ('', 'x' * 42, 'x' * 44, '+' * 43, '\u00e9' * 43, None):
        assert registry.get_session(invalid) is None
        registry.delete_session(invalid)
    with registry._conn() as conn:
        assert dict(conn.execute('SELECT * FROM dashboard_sessions').fetchone()) == before
    registry.delete_session(token)
    assert registry.get_session(token) is None


def test_populated_legacy_upgrade_is_once_and_preserves_browser(identity):
    registry, customer, user = identity
    live, expired = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    now = int(time.time())
    with registry._conn() as conn:
        conn.execute("DELETE FROM registry_metadata WHERE key='session_token_version'")
        conn.executemany('INSERT INTO dashboard_sessions VALUES (?,?,?,?,?,?)', [
            (live, user['id'], customer['id'], 'old@example.test', now, now + 3600),
            (expired, user['id'], customer['id'], user['email'], now - 7200, now - 1),
        ])
    for _ in range(2):
        registry = CustomerRegistry(registry._path)
        assert registry.get_session(live)['email'] == user['email']
        assert registry.get_session(expired) is None
        with registry._conn() as conn:
            assert {r['token'] for r in conn.execute('SELECT token FROM dashboard_sessions')} == {
                digest(live), digest(expired)}
            assert conn.execute("SELECT value FROM registry_metadata WHERE key='session_token_version'").fetchone()[0] == '1'
    registry.delete_session(live)
    assert registry.get_session(live) is None


def test_password_change_revokes_and_rejects_stale_authentication(identity):
    registry, customer, user = identity
    authenticated = registry.authenticate_user(user['email'], 'original-password')
    expected = authenticated['_expected_password_hash']
    token = issue(registry, user, expected_password_hash=expected)
    assert registry.change_user_password(user['id'], customer['id'], 'new-password')
    assert registry.get_session(token) is None
    with pytest.raises(ValueError):
        issue(registry, user, expected_password_hash=expected)
    assert registry.authenticate_user(user['email'], 'original-password') is None
    current = registry.authenticate_user(user['email'], 'new-password')
    assert registry.get_session(issue(registry, user, expected_password_hash=current['_expected_password_hash']))
    assert '_expected_password_hash' not in registry.list_users(customer['id'])[0]
    assert '_expected_password_hash' not in registry.get_session(issue(registry, user))


@pytest.mark.parametrize('mutation', ['password', 'user_active', 'customer_active', 'customer_id', 'delete'])
def test_direct_db_changes_revoke_without_revival(identity, mutation):
    registry, customer, user = identity
    token = issue(registry, user)
    other = registry.create_customer('Other')
    with registry._conn() as conn:
        original = dict(conn.execute('SELECT * FROM dashboard_users WHERE id=?', (user['id'],)).fetchone())
        conn.execute('CREATE TABLE test_audit (event TEXT)')
        conn.execute("INSERT INTO test_audit VALUES ('history')")
        if mutation == 'password':
            conn.execute("UPDATE dashboard_users SET password_hash='changed' WHERE id=?", (user['id'],))
        elif mutation == 'user_active':
            conn.execute('UPDATE dashboard_users SET active=0 WHERE id=?', (user['id'],))
        elif mutation == 'customer_active':
            conn.execute('UPDATE customers SET active=0 WHERE id=?', (customer['id'],))
        elif mutation == 'customer_id':
            conn.execute('UPDATE dashboard_users SET customer_id=? WHERE id=?', (other['id'], user['id']))
        else:
            conn.execute('DELETE FROM dashboard_users WHERE id=?', (user['id'],))
        assert conn.execute('SELECT count(*) FROM dashboard_sessions').fetchone()[0] == 0
    assert registry.get_session(token) is None
    with registry._conn() as conn:
        if mutation == 'delete':
            conn.execute('INSERT INTO dashboard_users (' + ','.join(original) + ') VALUES (' + ','.join('?' for _ in original) + ')', tuple(original.values()))
        else:
            conn.execute('UPDATE dashboard_users SET password_hash=?, active=1, customer_id=? WHERE id=?',
                         (original['password_hash'], customer['id'], user['id']))
            conn.execute('UPDATE customers SET active=1 WHERE id=?', (customer['id'],))
        assert conn.execute('SELECT event FROM test_audit').fetchone()[0] == 'history'
    assert registry.get_session(token) is None


def test_create_requires_current_identity_and_active_customer(identity):
    registry, customer, user = identity
    other = registry.create_customer('Other')
    for forged in (dict(user, id='arbitrary'), dict(user, customer_id=other['id']),
                   dict(user, email='forged@example.test')):
        with pytest.raises(ValueError):
            issue(registry, forged)
    with registry._conn() as conn:
        conn.execute('UPDATE customers SET active=0 WHERE id=?', (customer['id'],))
    with pytest.raises(ValueError):
        issue(registry, user)
    with registry._conn() as conn:
        conn.execute('UPDATE customers SET active=1 WHERE id=?', (customer['id'],))
    registry.deactivate_user(user['id'], customer['id'])
    with pytest.raises(ValueError):
        issue(registry, user)


def test_live_identity_and_ownership_validation(identity):
    registry, customer, user = identity
    token = issue(registry, user)
    org = registry.create_client_org(customer['id'], 'Scoped org')
    with registry._conn() as conn:
        conn.execute('UPDATE dashboard_users SET email=?, role=?, client_org_id=? WHERE id=?',
                     ('current@example.test', 'client_viewer', org['id'], user['id']))
    assert registry.get_session(token) == dict(user_id=user['id'], customer_id=customer['id'],
        email='current@example.test', role='client_viewer', client_org_id=org['id'])
    with pytest.raises(ValueError):
        issue(registry, user)
    other = registry.create_customer('Other')
    with registry._conn() as conn:
        conn.execute('UPDATE dashboard_sessions SET customer_id=?', (other['id'],))
    assert registry.get_session(token) is None


def test_password_and_revocation_rollback_together(identity):
    registry, customer, user = identity
    token = issue(registry, user)
    with registry._conn() as conn:
        conn.execute("CREATE TRIGGER fail_revoke AFTER DELETE ON dashboard_sessions BEGIN SELECT RAISE(ABORT, 'injected failure'); END")
    with pytest.raises(sqlite3.IntegrityError, match='injected failure'):
        registry.change_user_password(user['id'], customer['id'], 'new-password')
    assert registry.authenticate_user(user['email'], 'original-password')
    assert registry.authenticate_user(user['email'], 'new-password') is None
    assert registry.get_session(token)


def test_migration_failure_rolls_back_all_tokens_and_version(identity):
    registry, customer, user = identity
    raw = [secrets.token_urlsafe(32), secrets.token_urlsafe(32)]
    with registry._conn() as conn:
        conn.execute("DELETE FROM registry_metadata WHERE key='session_token_version'")
        conn.executemany('INSERT INTO dashboard_sessions VALUES (?,?,?,?,?,?)', [
            (t, user['id'], customer['id'], user['email'], 0, int(time.time()) + 3600) for t in raw])
        conn.execute("CREATE TRIGGER fail_migration BEFORE INSERT ON dashboard_sessions BEGIN SELECT RAISE(ABORT, 'injected failure'); END")
    with pytest.raises(sqlite3.IntegrityError, match='injected failure'):
        CustomerRegistry(registry._path)
    with registry._conn() as conn:
        assert {r[0] for r in conn.execute('SELECT token FROM dashboard_sessions')} == set(raw)
        assert conn.execute("SELECT value FROM registry_metadata WHERE key='session_token_version'").fetchone() is None
        conn.execute('DROP TRIGGER fail_migration')
    upgraded = CustomerRegistry(registry._path)
    assert all(upgraded.get_session(t) for t in raw)


def test_migration_digest_collision_is_atomic(identity, monkeypatch):
    registry, customer, user = identity
    raw = [secrets.token_urlsafe(32), secrets.token_urlsafe(32)]
    with registry._conn() as conn:
        conn.execute("DELETE FROM registry_metadata WHERE key='session_token_version'")
        conn.executemany('INSERT INTO dashboard_sessions VALUES (?,?,?,?,?,?)', [
            (t, user['id'], customer['id'], user['email'], 0, int(time.time()) + 3600) for t in raw])

    class Collision:
        def hexdigest(self):
            return 'a' * 64

    with monkeypatch.context() as patch:
        patch.setattr(hashlib, 'sha256', lambda value: Collision())
        with pytest.raises(sqlite3.IntegrityError):
            CustomerRegistry(registry._path)
    with registry._conn() as conn:
        assert {r[0] for r in conn.execute('SELECT token FROM dashboard_sessions')} == set(raw)
        assert conn.execute("SELECT value FROM registry_metadata WHERE key='session_token_version'").fetchone() is None
    assert CustomerRegistry(registry._path).get_session(raw[0])


def test_no_raw_fallback_or_inactive_identity_even_for_inserted_rows(identity):
    registry, customer, user = identity
    raw = secrets.token_urlsafe(32)
    with registry._conn() as conn:
        conn.execute('INSERT INTO dashboard_sessions VALUES (?,?,?,?,?,?)',
                     (raw, user['id'], customer['id'], user['email'], 0, int(time.time()) + 3600))
    assert registry.get_session(raw) is None
    with registry._conn() as conn:
        conn.execute('DELETE FROM dashboard_sessions')
        conn.execute('UPDATE customers SET active=0 WHERE id=?', (customer['id'],))
        conn.execute('INSERT INTO dashboard_sessions VALUES (?,?,?,?,?,?)',
                     (digest(raw), user['id'], customer['id'], user['email'], 0, int(time.time()) + 3600))
    assert registry.get_session(raw) is None
    with registry._conn() as conn:
        conn.execute('UPDATE customers SET active=1 WHERE id=?', (customer['id'],))
        conn.execute('UPDATE dashboard_users SET active=0 WHERE id=?', (user['id'],))
        conn.execute('INSERT INTO dashboard_sessions VALUES (?,?,?,?,?,?)',
                     (digest(raw), user['id'], customer['id'], user['email'], 0, int(time.time()) + 3600))
    assert registry.get_session(raw) is None
