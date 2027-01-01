import sqlite3
import os
import time
from contextlib import contextmanager

DB_PATH = os.environ.get("DB_PATH", "/data/sentinel.db")


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with get_conn() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS customers (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                created_at TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                tier TEXT NOT NULL DEFAULT 'standard',
                license_expires_at TEXT,
                max_seats INTEGER NOT NULL DEFAULT 5,
                current_agents INTEGER NOT NULL DEFAULT 0
                ,marketplace_provider TEXT NOT NULL DEFAULT ''
                ,marketplace_customer_id TEXT NOT NULL DEFAULT ''
                ,marketplace_product_code TEXT NOT NULL DEFAULT ''
                ,marketplace_subscription_id TEXT NOT NULL DEFAULT ''
                ,marketplace_entitlement_status TEXT NOT NULL DEFAULT ''
                ,marketplace_entitlement_updated_at TEXT
            );
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                customer_id TEXT REFERENCES customers(id),
                created_at TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS license_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                customer_id TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                agent_count INTEGER NOT NULL,
                max_seats INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS renewal_reminders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                customer_id TEXT NOT NULL REFERENCES customers(id),
                days_before INTEGER NOT NULL,
                recipient TEXT NOT NULL,
                recipient_type TEXT NOT NULL,
                sent_at TEXT NOT NULL,
                UNIQUE(customer_id, days_before, recipient)
            );
            CREATE TABLE IF NOT EXISTS stale_agent_lifecycle (
                customer_id TEXT NOT NULL REFERENCES customers(id),
                device_id TEXT NOT NULL,
                hostname TEXT NOT NULL,
                last_seen INTEGER NOT NULL,
                notified_at TEXT NOT NULL,
                removal_due_at TEXT NOT NULL,
                removed_at TEXT,
                PRIMARY KEY (customer_id, device_id)
            );
            CREATE TABLE IF NOT EXISTS stale_agent_notifications (
                customer_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                recipient TEXT NOT NULL,
                sent_at TEXT NOT NULL,
                PRIMARY KEY (customer_id, device_id, event_type, recipient)
            );
            CREATE TABLE IF NOT EXISTS password_resets (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                token TEXT UNIQUE NOT NULL,
                expires_at TEXT NOT NULL,
                used INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS maintenance_notices (
                id TEXT PRIMARY KEY,
                message TEXT NOT NULL,
                scheduled_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                occurred_at TEXT NOT NULL,
                actor_name TEXT,
                actor_role TEXT,
                customer_id TEXT,
                action TEXT,
                target TEXT,
                details TEXT,
                ip_address TEXT
            );
            CREATE TABLE IF NOT EXISTS support_sessions (
                jti TEXT PRIMARY KEY,
                actor_id TEXT NOT NULL,
                origin_customer_id TEXT NOT NULL,
                target_customer_id TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS user_sessions (
                jti TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id);
            CREATE TRIGGER IF NOT EXISTS revoke_user_sessions_on_update
            AFTER UPDATE OF password_hash, active ON users
            WHEN OLD.password_hash IS NOT NEW.password_hash OR NEW.active=0
            BEGIN
                DELETE FROM user_sessions WHERE user_id=OLD.id;
                UPDATE support_sessions SET revoked_at=CAST(strftime('%s','now') AS INTEGER)
                    WHERE actor_id=OLD.id AND revoked_at IS NULL;
            END;
            CREATE TRIGGER IF NOT EXISTS revoke_user_sessions_on_delete
            AFTER DELETE ON users
            BEGIN
                DELETE FROM user_sessions WHERE user_id=OLD.id;
                UPDATE support_sessions SET revoked_at=CAST(strftime('%s','now') AS INTEGER)
                    WHERE actor_id=OLD.id AND revoked_at IS NULL;
            END;
            CREATE TABLE IF NOT EXISTS marketplace_fulfillment_sessions (
                id TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                marketplace_customer_id TEXT NOT NULL,
                aws_account_id TEXT NOT NULL DEFAULT '',
                product_code TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                consumed_at TEXT
            );
        """)
        for col, defn in [
            ('tier',                "TEXT NOT NULL DEFAULT 'standard'"),
            ('license_expires_at',  "TEXT"),
            ('max_seats',           "INTEGER NOT NULL DEFAULT 5"),
            ('current_agents',      "INTEGER NOT NULL DEFAULT 0"),
            ('port',                "INTEGER"),
            ('agent_token',         "TEXT"),
            ('parent_customer_id',  "TEXT"),
            ('is_reseller',         "INTEGER NOT NULL DEFAULT 0"),
            ('is_msp',              "INTEGER NOT NULL DEFAULT 0"),
            ('baseline_profile',    "TEXT NOT NULL DEFAULT 'default'"),
            # Suspension is a reversible service hold. It blocks agent tokens
            # at the shared gateway but preserves dashboards, data, and agents.
            ('service_suspended',   "INTEGER NOT NULL DEFAULT 0"),
            ('service_suspended_at', "TEXT"),
            ('service_suspended_by', "TEXT"),
            ('marketplace_provider', "TEXT NOT NULL DEFAULT ''"),
            ('marketplace_customer_id', "TEXT NOT NULL DEFAULT ''"),
            ('marketplace_product_code', "TEXT NOT NULL DEFAULT ''"),
            ('marketplace_subscription_id', "TEXT NOT NULL DEFAULT ''"),
            ('marketplace_entitlement_status', "TEXT NOT NULL DEFAULT ''"),
            ('marketplace_entitlement_updated_at', "TEXT"),
        ]:
            try:
                conn.execute(f"ALTER TABLE customers ADD COLUMN {col} {defn}")
            except Exception:
                pass
        try:
            conn.execute("ALTER TABLE users ADD COLUMN client_org_id TEXT")
        except Exception:
            pass
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_customers_marketplace_customer "
                     "ON customers(marketplace_provider, marketplace_customer_id) "
                     "WHERE marketplace_customer_id <> ''")
        # Migrate all surviving identity evidence before enforcing reservations.
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("CREATE TABLE IF NOT EXISTS reserved_customer_ids (id TEXT PRIMARY KEY NOT NULL)")
        conn.execute("""CREATE TABLE IF NOT EXISTS customer_lifecycle_pending (
            customer_id TEXT PRIMARY KEY NOT NULL,
            operation TEXT NOT NULL,
            started_at INTEGER NOT NULL
        )""")
        for table, column in (("customers", "id"), ("users", "customer_id"),
                              ("audit_log", "customer_id"), ("license_alerts", "customer_id"),
                              ("renewal_reminders", "customer_id"),
                              ("stale_agent_lifecycle", "customer_id"),
                              ("stale_agent_notifications", "customer_id"),
                              ("support_sessions", "origin_customer_id"),
                              ("support_sessions", "target_customer_id"),
                              ("device_credentials", "customer_id"),
                              ("enrollment_grants", "customer_id")):
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
                conn.execute(f"INSERT OR IGNORE INTO reserved_customer_ids SELECT {column} FROM {table} "
                             f"WHERE {column} IS NOT NULL AND {column} <> ''")
        # execute individually: executescript would commit the migration prematurely.
        for sql in (
            """CREATE TRIGGER IF NOT EXISTS customer_id_reservation_check BEFORE INSERT ON customers
               WHEN EXISTS (SELECT 1 FROM reserved_customer_ids WHERE id=NEW.id)
               BEGIN SELECT RAISE(ABORT, 'customer id reserved'); END""",
            """CREATE TRIGGER IF NOT EXISTS customer_id_reserve AFTER INSERT ON customers
               BEGIN INSERT INTO reserved_customer_ids(id) VALUES (NEW.id); END""",
            """CREATE TRIGGER IF NOT EXISTS customer_id_immutable BEFORE UPDATE OF id ON customers
               WHEN OLD.id IS NOT NEW.id
               BEGIN SELECT RAISE(ABORT, 'customer id immutable'); END""",
            """CREATE TRIGGER IF NOT EXISTS customer_id_reservation_no_delete BEFORE DELETE ON reserved_customer_ids
               BEGIN SELECT RAISE(ABORT, 'customer id reservation permanent'); END""",
            """CREATE TRIGGER IF NOT EXISTS customer_id_reservation_no_update BEFORE UPDATE ON reserved_customer_ids
               BEGIN SELECT RAISE(ABORT, 'customer id reservation permanent'); END""",
        ):
            conn.execute(sql)


class StaleSessionError(Exception):
    """A session's user row no longer backs the session's claims."""


def revalidate_user(user_id) -> dict:
    """Return the active user's current authorization attributes.

    JWT claims are snapshots; role and organization changes must apply on the
    next request rather than after the token's normal expiration.
    """
    if not user_id:
        raise StaleSessionError("session carries no user id")
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE id=?", (str(user_id),)).fetchone()
        if row is not None and row["customer_id"]:
            customer = conn.execute("SELECT active FROM customers WHERE id=?", (row["customer_id"],)).fetchone()
            if not customer or not customer["active"]:
                raise StaleSessionError("session customer is missing or inactive")
    if row is None or not row["active"]:
        raise StaleSessionError("session user is missing or inactive")
    columns = row.keys()
    return {
        "sub": row["id"],
        "email": row["email"],
        "role": row["role"],
        "customer_id": row["customer_id"],
        "client_org_id": row["client_org_id"] if "client_org_id" in columns else None,
    }


def revalidate_user_session(claims) -> dict:
    jti, expires = claims.get("jti"), claims.get("exp")
    if not isinstance(jti, str) or not jti or type(expires) is not int:
        raise StaleSessionError("invalid ordinary session claims")
    with get_conn() as conn:
        session = conn.execute(
            "SELECT 1 FROM user_sessions WHERE jti=? AND user_id=? AND expires_at=? AND expires_at>?",
            (jti, claims["sub"], expires, int(time.time())),
        ).fetchone()
    if not session:
        raise StaleSessionError("ordinary session unknown, expired or revoked")
    return revalidate_user(claims["sub"])


def revalidate_support_session(claims) -> dict:
    """Synthetic support subjects confer only the originating reseller's access."""
    subject = str(claims.get("sub", ""))
    parts = subject.split(":")
    if len(parts) != 3 or parts[0] != "impersonate" or not parts[1] or not parts[2]:
        raise StaleSessionError("invalid support subject")
    actor = revalidate_user(parts[1])
    target_id = parts[2]
    if (actor["role"] != "customer_admin" or actor.get("client_org_id") or not actor["customer_id"]
            or claims.get("customer_id") != target_id
            or claims.get("role") != "customer_admin" or not claims.get("impersonated_by")):
        raise StaleSessionError("invalid support authorization")
    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti:
        raise StaleSessionError("support session carries no id")
    with get_conn() as conn:
        session = conn.execute(
            "SELECT * FROM support_sessions WHERE jti=? AND revoked_at IS NULL AND expires_at>?",
            (jti, int(time.time())),
        ).fetchone()
        if (not session or session["actor_id"] != actor["sub"]
                or session["origin_customer_id"] != actor["customer_id"]
                or session["target_customer_id"] != target_id):
            raise StaleSessionError("support session unknown, expired or revoked")
        parent = conn.execute("SELECT active, is_reseller FROM customers WHERE id=?",
                              (actor["customer_id"],)).fetchone()
        target = conn.execute("SELECT active, parent_customer_id, port FROM customers WHERE id=?",
                              (target_id,)).fetchone()
    # Service suspension blocks machines, not legitimate dashboard support.
    if (not parent or not parent["active"] or not parent["is_reseller"]
            or not target or not target["active"] or not target["port"]
            or target["parent_customer_id"] != actor["customer_id"]):
        raise StaleSessionError("support relationship revoked")
    return {"sub": subject, "email": actor["email"], "role": "customer_admin",
            "customer_id": target_id, "client_org_id": None,
            "impersonated_by": actor["email"], "support_actor_id": actor["sub"]}


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()
