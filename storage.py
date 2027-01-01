#!/usr/bin/env python3
"""
RiskRaven Arckon — Agent storage layer (SQLite dev / PostgreSQL prod)

FedRAMP note: SQLite has no FIPS 140-2 validation. For FedRAMP Moderate
production deployments replace this backend with PostgreSQL 14+ (which
supports pg_trgm + pgcrypto for FIPS-validated at-rest encryption)
or SQLite compiled with SQLCipher. The AgentStore interface is the same
in both cases — swap _conn() and _init_db() only.
"""
import json
import hashlib
import sqlite3
import threading
import time
import os
import re
import tempfile
from datetime import date
from contextlib import closing, nullcontext
from pathlib import Path

from connectors.endpoint_ai_risk import NOT_ASSESSED, unassessed_risk_counts
from connectors.device_risk_summary import (
    SEVERITIES, STATUS_RANK, _report_findings, _scope_matches,
    present_device_risk_summary,
)


_DB_NAME_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,128}\.(db|sqlite3?)")
MCP_REGISTRY_FRESHNESS_SECONDS = 24 * 60 * 60
_UNSET = object()
_REPORT_SCOPE_SQL = """r.scope_bound = 1
    AND r.client_org_id IS d.client_org_id
    AND typeof(r.risk_scope_generation) = 'integer'
    AND r.risk_scope_generation = d.risk_scope_generation"""


class AccessEventPrivacyError(RuntimeError):
    """Access-event pseudonymization is unavailable; contains no path details."""

    def __init__(self):
        super().__init__('Access-event privacy protection unavailable')


def _assert_absolute_under_approved_root(p: Path,
                                         root: Path | None,
                                         env_var: str,
                                         label: str) -> Path:
    """Bound a path lexically before probing it; never infer trust from it."""
    configured = root if root is not None else os.environ.get(env_var)
    if configured is not None:
        roots = (Path(os.path.abspath(configured)),)
    else:
        # Existing local/container stores and temporary fixtures remain supported.
        roots = (Path(__file__).resolve().parent / "data", Path("/app/data"),
                 Path(tempfile.gettempdir()).resolve())
    normalized = os.path.abspath(p)
    if configured is None:
        # macOS exposes its trusted temp directory through the /var alias.
        # Canonicalize that fixed prefix, not an arbitrary caller-controlled path.
        temporary = os.path.abspath(tempfile.gettempdir())
        canonical_temporary = str(roots[-1])
        if temporary != canonical_temporary and normalized.startswith(temporary + os.sep):
            normalized = canonical_temporary + normalized[len(temporary):]
    for approved in roots:
        if not normalized.startswith(str(approved) + os.sep):
            continue
        relative = Path(normalized).relative_to(approved)
        if not relative.parts or ".." in relative.parts:
            raise ValueError(f"{label} must be under the approved data root")
        # Reconstruct only allowlisted components, not a user-supplied parent.
        safe_parts = [re.sub(r"[^A-Za-z0-9._-]", "", part) for part in relative.parts]
        if tuple(safe_parts) != relative.parts:
            raise ValueError(f"{label} contains unsafe path components")
        candidate = approved.joinpath(*safe_parts)
        if not candidate.is_relative_to(approved):
            raise ValueError(f"{label} must be under the approved data root")
        if any(part.is_symlink() for part in (approved, *approved.parents)):
            raise ValueError(f"{label} root must not be a symlink")
        current = approved
        for part in safe_parts:
            current = current / part
            if current.is_symlink():
                raise ValueError(f"{label} must not contain a symlink")
        return candidate
    raise ValueError(f"{label} must be under the approved data root")


def _validate_db_path(db_path: Path, root: Path | None = None) -> Path:
    """Reject traversal and symlinks under explicit or fixed legacy data roots."""
    p = Path(db_path)
    parts = p.parts
    if ".." in parts:
        raise ValueError("db path must not contain parent-directory traversal")
    if not _DB_NAME_PATTERN.fullmatch(p.name):
        raise ValueError("db filename must be a safe .db/.sqlite name")
    absolute = Path(os.path.abspath(p))
    if not p.is_absolute() and root is None and not os.environ.get("SENTINEL_DATA_ROOT"):
        root = Path.cwd()
    safe = _assert_absolute_under_approved_root(absolute, root, "SENTINEL_DATA_ROOT", "db path")
    return safe if p.is_absolute() else safe.relative_to(Path.cwd())


class AgentScopeMismatch(Exception):
    """The authenticated device binding changed before its write transaction."""


class AgentStore:
    """Thread-safe SQLite store for distributed agent scan reports."""

    def __init__(self, db_path: Path, *, root: Path | None = None):
        self._path = _validate_db_path(db_path, root)
        parent = self._path.parent
        if parent.is_symlink():
            raise ValueError("db parent directory must not be a symlink")
        parent.mkdir(parents=True, exist_ok=True)
        if parent.is_symlink():
            raise ValueError("db parent directory must not be a symlink")
        _validate_db_path(self._path, root)
        self._lock = threading.Lock()
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        # timeout=30: on Windows, a previous process may hold the WAL lock briefly
        # after a service restart; wait up to 30s rather than raising immediately.
        conn = sqlite3.connect(str(self._path), check_same_thread=False, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._conn() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS devices (
                    device_id    TEXT PRIMARY KEY,
                    hostname     TEXT NOT NULL,
                    platform     TEXT NOT NULL DEFAULT '',
                    agent_version TEXT NOT NULL DEFAULT '',
                    ip_address   TEXT NOT NULL DEFAULT '',
                    first_seen   INTEGER NOT NULL,
                    last_seen    INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS reports (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id    TEXT NOT NULL,
                    received_at  INTEGER NOT NULL,
                    scan_date    TEXT NOT NULL DEFAULT '',
                    profile      TEXT NOT NULL DEFAULT '',
                    mode         TEXT NOT NULL DEFAULT '',
                    target       TEXT NOT NULL DEFAULT '',
                    fail_count   INTEGER NOT NULL DEFAULT 0,
                    warn_count   INTEGER NOT NULL DEFAULT 0,
                    pass_count   INTEGER NOT NULL DEFAULT 0,
                    report_json  TEXT NOT NULL,
                    FOREIGN KEY (device_id) REFERENCES devices(device_id)
                );

                CREATE INDEX IF NOT EXISTS idx_reports_device_time
                    ON reports(device_id, received_at DESC);

                CREATE TABLE IF NOT EXISTS commands (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id   TEXT NOT NULL,
                    command     TEXT NOT NULL DEFAULT 'scan_now',
                    created_at  INTEGER NOT NULL,
                    claimed_at  INTEGER,
                    FOREIGN KEY (device_id) REFERENCES devices(device_id)
                );

                CREATE INDEX IF NOT EXISTS idx_commands_device
                    ON commands(device_id, claimed_at);

                CREATE TABLE IF NOT EXISTS license_events (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type   TEXT NOT NULL,
                    device_id    TEXT NOT NULL DEFAULT '',
                    hostname     TEXT NOT NULL DEFAULT '',
                    agent_count  INTEGER NOT NULL,
                    max_agents   INTEGER NOT NULL,
                    recorded_at  INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_license_events_time
                    ON license_events(recorded_at DESC);

                CREATE TABLE IF NOT EXISTS shadow_devices (
                    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                    reporter_device_id  TEXT NOT NULL,
                    reporter_hostname   TEXT NOT NULL DEFAULT '',
                    host                TEXT NOT NULL,
                    port                INTEGER NOT NULL DEFAULT 0,
                    service             TEXT NOT NULL DEFAULT '',
                    models_json         TEXT NOT NULL DEFAULT '[]',
                    source              TEXT NOT NULL DEFAULT 'network',
                    detail              TEXT NOT NULL DEFAULT '',
                    first_seen          INTEGER NOT NULL,
                    last_seen           INTEGER NOT NULL,
                    dismissed           INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(source, reporter_device_id, host, port)
                );

                CREATE INDEX IF NOT EXISTS idx_shadow_last_seen
                    ON shadow_devices(last_seen DESC);

                CREATE TABLE IF NOT EXISTS network_assets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    reporter_device_id TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    mac_address TEXT NOT NULL DEFAULT '',
                    interface TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL,
                    hostname TEXT NOT NULL DEFAULT '',
                    port INTEGER NOT NULL DEFAULT 0,
                    service TEXT NOT NULL DEFAULT '',
                    first_seen INTEGER NOT NULL,
                    last_seen INTEGER NOT NULL,
                    UNIQUE(reporter_device_id, ip_address, mac_address, interface, source)
                );
                CREATE INDEX IF NOT EXISTS idx_network_assets_reporter_seen
                    ON network_assets(reporter_device_id, last_seen DESC);

                CREATE TABLE IF NOT EXISTS network_asset_scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    reporter_device_id TEXT NOT NULL,
                    scan_type TEXT NOT NULL,
                    scope TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    completed_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS approval_events (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    shadow_id       INTEGER NOT NULL,
                    from_status     TEXT NOT NULL DEFAULT '',
                    to_status       TEXT NOT NULL,
                    changed_by      TEXT NOT NULL DEFAULT '',
                    ip_address      TEXT NOT NULL DEFAULT '',
                    changed_at      INTEGER NOT NULL,
                    FOREIGN KEY (shadow_id) REFERENCES shadow_devices(id)
                );

                CREATE INDEX IF NOT EXISTS idx_approval_events_shadow
                    ON approval_events(shadow_id, changed_at DESC);

                CREATE INDEX IF NOT EXISTS idx_approval_events_time
                    ON approval_events(changed_at DESC);

                CREATE TABLE IF NOT EXISTS mcp_servers (
                    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                    reporter_device_id  TEXT NOT NULL,
                    reporter_hostname   TEXT NOT NULL DEFAULT '',
                    host                TEXT NOT NULL,
                    port                INTEGER NOT NULL DEFAULT 0,
                    server_name         TEXT NOT NULL DEFAULT '',
                    server_version      TEXT NOT NULL DEFAULT '',
                    tools_json          TEXT NOT NULL DEFAULT '[]',
                    auth_status         TEXT NOT NULL DEFAULT 'unknown',
                    source              TEXT NOT NULL DEFAULT 'network',
                    process_info        TEXT NOT NULL DEFAULT '',
                    first_seen          INTEGER NOT NULL,
                    last_seen           INTEGER NOT NULL,
                    dismissed           INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(reporter_device_id, host, port, source)
                );

                CREATE INDEX IF NOT EXISTS idx_mcp_last_seen
                    ON mcp_servers(last_seen DESC);

                CREATE TABLE IF NOT EXISTS scan_schedules (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id  TEXT NOT NULL DEFAULT 'all',
                    cadence    TEXT NOT NULL DEFAULT 'daily',
                    hour       INTEGER NOT NULL DEFAULT 2,
                    weekday    INTEGER,
                    monthday   INTEGER,
                    profile    TEXT NOT NULL DEFAULT 'default',
                    label      TEXT NOT NULL DEFAULT '',
                    enabled    INTEGER NOT NULL DEFAULT 1,
                    created_at INTEGER NOT NULL,
                    last_fired INTEGER
                );

                CREATE TABLE IF NOT EXISTS risk_overrides (
                    check_id    TEXT PRIMARY KEY,
                    action      TEXT NOT NULL,
                    assignee    TEXT NOT NULL DEFAULT '',
                    note        TEXT NOT NULL DEFAULT '',
                    expires_at  INTEGER,
                    created_by  TEXT NOT NULL DEFAULT '',
                    created_at  INTEGER NOT NULL,
                    updated_at  INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS approved_services (
                    service     TEXT PRIMARY KEY,
                    approved_by TEXT NOT NULL DEFAULT '',
                    approved_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alert_events (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts          INTEGER NOT NULL,
                    event_type  TEXT NOT NULL,
                    severity    TEXT NOT NULL DEFAULT 'HIGH',
                    device      TEXT NOT NULL DEFAULT '',
                    service     TEXT NOT NULL DEFAULT '',
                    host        TEXT NOT NULL DEFAULT '',
                    check_id    TEXT NOT NULL DEFAULT '',
                    title       TEXT NOT NULL DEFAULT '',
                    source      TEXT NOT NULL DEFAULT '',
                    channels    TEXT NOT NULL DEFAULT '',
                    reviewed    INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS ai_spend (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider      TEXT NOT NULL,
                    model         TEXT NOT NULL DEFAULT '',
                    period_date   TEXT NOT NULL,
                    client_org_id TEXT NOT NULL DEFAULT '',
                    key_id        TEXT NOT NULL DEFAULT '',
                    key_label     TEXT NOT NULL DEFAULT '',
                    key_last4     TEXT NOT NULL DEFAULT '',
                    input_tokens  INTEGER NOT NULL DEFAULT 0,
                    output_tokens INTEGER NOT NULL DEFAULT 0,
                    total_tokens  INTEGER NOT NULL DEFAULT 0,
                    cost_usd      REAL NOT NULL DEFAULT 0.0,
                    currency      TEXT NOT NULL DEFAULT 'USD',
                    request_count INTEGER,
                    raw_snapshot  TEXT NOT NULL DEFAULT '',
                    fetched_at    INTEGER NOT NULL,
                    UNIQUE(provider, model, period_date, client_org_id, key_id)
                );

                CREATE INDEX IF NOT EXISTS idx_ai_spend_period
                    ON ai_spend(period_date DESC);
                CREATE INDEX IF NOT EXISTS idx_ai_spend_provider_period
                    ON ai_spend(provider, period_date DESC);
                CREATE INDEX IF NOT EXISTS idx_ai_spend_model
                    ON ai_spend(model);
                CREATE INDEX IF NOT EXISTS idx_ai_spend_client_org
                    ON ai_spend(client_org_id, period_date DESC);
                CREATE INDEX IF NOT EXISTS idx_ai_spend_key
                    ON ai_spend(key_id, period_date DESC);

                -- AI tool session tracking (time spent using AI tools)
                CREATE TABLE IF NOT EXISTS ai_sessions (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id     TEXT NOT NULL,
                    hostname      TEXT NOT NULL DEFAULT '',
                    tool_name     TEXT NOT NULL,
                    tool_category TEXT NOT NULL DEFAULT '',
                    start_ts      INTEGER NOT NULL,
                    end_ts        INTEGER NOT NULL,
                    duration_seconds INTEGER NOT NULL DEFAULT 0,
                    period_date   TEXT NOT NULL,
                    reported_at   INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(device_id, tool_name, start_ts)
                );
                CREATE INDEX IF NOT EXISTS idx_ai_sessions_date
                    ON ai_sessions(period_date DESC);
                CREATE INDEX IF NOT EXISTS idx_ai_sessions_tool
                    ON ai_sessions(tool_name, period_date DESC);
                CREATE INDEX IF NOT EXISTS idx_ai_sessions_device
                    ON ai_sessions(device_id, period_date DESC);

                -- Protected Files monitoring (FedRAMP-aligned AI access detection)
                -- SC-13: protected_paths.path is encrypted at rest (AES-256-GCM via crypto.py)
                CREATE TABLE IF NOT EXISTS protected_paths (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id   TEXT NOT NULL,
                    path        TEXT NOT NULL,
                    path_hash   TEXT NOT NULL,
                    recursive   INTEGER NOT NULL DEFAULT 1,
                    actions     TEXT NOT NULL DEFAULT 'read,write,open',
                    created_by  TEXT NOT NULL DEFAULT '',
                    created_at  INTEGER NOT NULL,
                    updated_at  INTEGER NOT NULL,
                    UNIQUE(device_id, path_hash)
                );
                CREATE INDEX IF NOT EXISTS idx_protected_paths_device
                    ON protected_paths(device_id);

                -- AU-2: access_events form a tamper-evident SHA-256 hash chain.
                -- New access paths are pseudonymized before persistence. Historical
                -- records are preserved for chain verification and may contain raw
                -- paths; this does not establish de-identification or HIPAA status.
                CREATE TABLE IF NOT EXISTS access_events (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts          INTEGER NOT NULL,
                    device_id   TEXT NOT NULL,
                    hostname    TEXT NOT NULL DEFAULT '',
                    platform    TEXT NOT NULL DEFAULT '',
                    process     TEXT NOT NULL,
                    pid         INTEGER NOT NULL DEFAULT 0,
                    path        TEXT NOT NULL,
                    path_ext    TEXT NOT NULL DEFAULT '',
                    path_depth  INTEGER NOT NULL DEFAULT 0,
                    parent_hash TEXT NOT NULL DEFAULT '',
                    action      TEXT NOT NULL,
                    source      TEXT NOT NULL DEFAULT '',
                    prev_hash   TEXT NOT NULL DEFAULT '',
                    event_hash  TEXT NOT NULL,
                    reviewed    INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_access_events_ts
                    ON access_events(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_access_events_device
                    ON access_events(device_id, ts DESC);
                CREATE INDEX IF NOT EXISTS idx_access_events_unreviewed
                    ON access_events(reviewed, ts DESC);

                -- CM-2/CM-6: audit log of all protected-path policy changes
                CREATE TABLE IF NOT EXISTS protected_paths_audit (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts          INTEGER NOT NULL,
                    action      TEXT NOT NULL,
                    device_id   TEXT NOT NULL,
                    path        TEXT NOT NULL,
                    changed_by  TEXT NOT NULL,
                    details     TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_protected_paths_audit_ts
                    ON protected_paths_audit(ts DESC);

                -- Protected Cloud Assets: policies are scope-constrained and
                -- event metadata is tamper-evident. No object contents or raw
                -- provider payloads are retained.
                CREATE TABLE IF NOT EXISTS protected_cloud_assets (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider        TEXT NOT NULL,
                    resource_type   TEXT NOT NULL,
                    account_id      TEXT NOT NULL DEFAULT '',
                    resource_scope  TEXT NOT NULL,
                    tag_key         TEXT NOT NULL DEFAULT '',
                    tag_value       TEXT NOT NULL DEFAULT '',
                    ai_only         INTEGER NOT NULL DEFAULT 0,
                    alert_mode      TEXT NOT NULL DEFAULT 'all',
                    created_by      TEXT NOT NULL DEFAULT '',
                    created_at      INTEGER NOT NULL,
                    updated_at      INTEGER NOT NULL,
                    UNIQUE(provider, resource_type, account_id, resource_scope, tag_key, tag_value)
                );
                CREATE TABLE IF NOT EXISTS protected_cloud_asset_events (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts              INTEGER NOT NULL,
                    provider        TEXT NOT NULL,
                    resource_type   TEXT NOT NULL,
                    account_id      TEXT NOT NULL DEFAULT '',
                    region          TEXT NOT NULL DEFAULT '',
                    resource        TEXT NOT NULL,
                    actor           TEXT NOT NULL,
                    action          TEXT NOT NULL,
                    event_name      TEXT NOT NULL,
                    external_id     TEXT NOT NULL DEFAULT '',
                    policy_id       INTEGER NOT NULL,
                    prev_hash       TEXT NOT NULL DEFAULT '',
                    event_hash      TEXT NOT NULL,
                    reviewed        INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(provider, external_id)
                );
                CREATE INDEX IF NOT EXISTS idx_cloud_asset_events_ts
                    ON protected_cloud_asset_events(ts DESC);
                CREATE TABLE IF NOT EXISTS protected_cloud_assets_audit (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts              INTEGER NOT NULL,
                    action          TEXT NOT NULL,
                    policy_id       INTEGER NOT NULL DEFAULT 0,
                    changed_by      TEXT NOT NULL,
                    details         TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_cloud_assets_audit_ts
                    ON protected_cloud_assets_audit(ts DESC);

                CREATE TABLE IF NOT EXISTS endpoint_ai_inventory (
                    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id           TEXT NOT NULL,
                    hostname            TEXT NOT NULL DEFAULT '',
                    tool_name           TEXT NOT NULL,
                    tool_category       TEXT NOT NULL DEFAULT '',
                    governance_status   TEXT NOT NULL DEFAULT 'shadow',
                    install_path        TEXT NOT NULL DEFAULT '',
                    source              TEXT NOT NULL DEFAULT '',
                    running             INTEGER NOT NULL DEFAULT 0,
                    risk_score          INTEGER NOT NULL DEFAULT 0,
                    risk_band           TEXT NOT NULL DEFAULT '',
                    risk_dimensions_json TEXT NOT NULL DEFAULT '{}',
                    risk_provenance_json TEXT,
                    first_seen          INTEGER NOT NULL,
                    last_seen           INTEGER NOT NULL,
                    UNIQUE(device_id, tool_name)
                );
                CREATE INDEX IF NOT EXISTS idx_endpoint_ai_inventory_last_seen
                    ON endpoint_ai_inventory(last_seen DESC);
                CREATE INDEX IF NOT EXISTS idx_endpoint_ai_inventory_gov
                    ON endpoint_ai_inventory(governance_status);

                CREATE TABLE IF NOT EXISTS inventory_receipts (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id       TEXT NOT NULL,
                    received_at     INTEGER NOT NULL,
                    tool_count      INTEGER NOT NULL DEFAULT 0,
                    delivery_status TEXT NOT NULL DEFAULT 'ok',
                    empty_snapshot  INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_inventory_receipts_device
                    ON inventory_receipts(device_id, received_at DESC);

                CREATE TABLE IF NOT EXISTS endpoint_ai_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    received_at INTEGER NOT NULL,
                    payload_digest TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_endpoint_ai_snapshots_device
                    ON endpoint_ai_snapshots(device_id, id DESC);
                CREATE TABLE IF NOT EXISTS endpoint_ai_technical_assessments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    inventory_id INTEGER NOT NULL REFERENCES endpoint_ai_inventory(id) ON DELETE CASCADE,
                    snapshot_id INTEGER NOT NULL REFERENCES endpoint_ai_snapshots(id) ON DELETE CASCADE,
                    client_org_id TEXT,
                    model_version TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN
                        ('NotAssessed', 'Partial', 'FindingsObserved', 'NoFindingsObserved', 'Stale')),
                    score INTEGER CHECK (score IS NULL OR score BETWEEN 0 AND 100),
                    coverage INTEGER NOT NULL CHECK (coverage BETWEEN 0 AND 3),
                    observed_at INTEGER,
                    evidence_json TEXT NOT NULL,
                    assessment_json TEXT NOT NULL,
                    UNIQUE(inventory_id, snapshot_id)
                );
                CREATE INDEX IF NOT EXISTS idx_endpoint_ai_technical_inventory
                    ON endpoint_ai_technical_assessments(inventory_id, id DESC);

                CREATE TABLE IF NOT EXISTS endpoint_ai_governance_overrides (
                    client_org_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    governance_status TEXT NOT NULL CHECK (
                        governance_status IN ('sanctioned', 'tolerated', 'shadow', 'restricted')),
                    PRIMARY KEY (client_org_id, tool_name)
                );
                CREATE TABLE IF NOT EXISTS endpoint_ai_governance_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    inventory_id INTEGER NOT NULL,
                    client_org_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    old_status TEXT,
                    new_status TEXT,
                    changed_by TEXT NOT NULL,
                    actor_role TEXT NOT NULL DEFAULT '',
                    changed_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_endpoint_ai_governance_audit_org
                    ON endpoint_ai_governance_audit(client_org_id, id DESC);

                CREATE TABLE IF NOT EXISTS agent_identity_registry (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_org_id TEXT NOT NULL DEFAULT '',
                    device_id TEXT NOT NULL,
                    identity_key TEXT NOT NULL,
                    agent_name TEXT NOT NULL,
                    agent_type TEXT NOT NULL DEFAULT '',
                    agent_version TEXT NOT NULL DEFAULT '',
                    owner TEXT NOT NULL DEFAULT '',
                    purpose TEXT NOT NULL DEFAULT '',
                    next_review_due_date TEXT,
                    endpoint_location_json TEXT NOT NULL DEFAULT '{}',
                    mcp_servers_json TEXT NOT NULL DEFAULT '[]',
                    credential_metadata_json TEXT NOT NULL DEFAULT '{}',
                    risk_tier TEXT NOT NULL DEFAULT 'NotAssessed',
                    approval_status TEXT NOT NULL DEFAULT 'unapproved'
                        CHECK (approval_status IN ('unapproved', 'under_review', 'approved')),
                    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
                    is_current INTEGER NOT NULL DEFAULT 1,
                    observation_revision INTEGER NOT NULL DEFAULT 1,
                    first_seen INTEGER NOT NULL,
                    last_seen INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    UNIQUE(client_org_id, device_id, identity_key)
                );
                CREATE INDEX IF NOT EXISTS idx_agent_identity_registry_org_seen
                    ON agent_identity_registry(client_org_id, last_seen DESC);
                CREATE TABLE IF NOT EXISTS agent_identity_registry_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    registry_id INTEGER NOT NULL REFERENCES agent_identity_registry(id) ON DELETE CASCADE,
                    field_name TEXT NOT NULL,
                    old_value TEXT NOT NULL DEFAULT '',
                    new_value TEXT NOT NULL DEFAULT '',
                    changed_by TEXT NOT NULL,
                    changed_at INTEGER NOT NULL,
                    event_seq INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS agent_identity_registry_audit_archive (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_org_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    identity_key TEXT NOT NULL,
                    field_name TEXT NOT NULL,
                    old_value TEXT NOT NULL,
                    new_value TEXT NOT NULL,
                    changed_by TEXT NOT NULL,
                    changed_at INTEGER NOT NULL,
                    archived_at INTEGER NOT NULL,
                    legal_hold INTEGER NOT NULL DEFAULT 0,
                    event_seq INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS agent_registry_audit_holds (
                    client_org_id TEXT PRIMARY KEY,
                    changed_by TEXT NOT NULL,
                    changed_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_registry_audit_hold_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_org_id TEXT NOT NULL,
                    enabled INTEGER NOT NULL,
                    changed_by TEXT NOT NULL,
                    changed_at INTEGER NOT NULL,
                    event_seq INTEGER NOT NULL DEFAULT 0
                );
                DROP TRIGGER IF EXISTS archive_agent_registry_audit_before_delete;
                CREATE TRIGGER archive_agent_registry_audit_before_delete
                BEFORE DELETE ON agent_identity_registry
                BEGIN
                    INSERT INTO agent_identity_registry_audit
                        (registry_id, field_name, old_value, new_value, changed_by, changed_at, event_seq)
                    SELECT OLD.id, 'approval_status', 'approved', 'under_review', 'system:mcp-expired',
                           CAST(strftime('%s','now') AS INTEGER),
                           (SELECT next_value FROM audit_event_seq)
                    WHERE OLD.identity_key LIKE 'mcp-server:%' AND OLD.approval_status='approved'
                      AND (OLD.last_seen < CAST(strftime('%s','now') AS INTEGER) - 86400
                           OR OLD.last_seen > CAST(strftime('%s','now') AS INTEGER));
                    UPDATE audit_event_seq SET next_value = next_value + 1
                    WHERE OLD.identity_key LIKE 'mcp-server:%' AND OLD.approval_status='approved'
                      AND (OLD.last_seen < CAST(strftime('%s','now') AS INTEGER) - 86400
                           OR OLD.last_seen > CAST(strftime('%s','now') AS INTEGER));
                    INSERT INTO agent_identity_registry_audit_archive
                        (client_org_id, device_id, identity_key, field_name, old_value,
                         new_value, changed_by, changed_at, archived_at, event_seq)
                    SELECT OLD.client_org_id, OLD.device_id, OLD.identity_key, field_name,
                           old_value, new_value, changed_by, changed_at,
                           CAST(strftime('%s','now') AS INTEGER), event_seq
                    FROM agent_identity_registry_audit WHERE registry_id=OLD.id ORDER BY id;
                    DELETE FROM agent_identity_registry_audit WHERE registry_id=OLD.id;
                END;
                CREATE TRIGGER IF NOT EXISTS retire_agent_registry_before_device_delete
                BEFORE DELETE ON devices
                BEGIN
                    DELETE FROM agent_identity_registry WHERE device_id=OLD.device_id;
                    DELETE FROM mcp_servers WHERE reporter_device_id=OLD.device_id;
                END;
                DROP TRIGGER IF EXISTS reset_agent_registry_on_org_change;
                CREATE TRIGGER reset_agent_registry_on_org_change
                AFTER UPDATE OF client_org_id ON devices
                WHEN COALESCE(OLD.client_org_id, '') != COALESCE(NEW.client_org_id, '')
                BEGIN
                    INSERT INTO agent_identity_registry_audit
                        (registry_id, field_name, old_value, new_value, changed_by, changed_at, event_seq)
                    SELECT id, 'approval_status', approval_status, 'unapproved', 'system:device-reassignment',
                           CAST(strftime('%s','now') AS INTEGER),
                           (SELECT next_value FROM audit_event_seq) + ROW_NUMBER() OVER (ORDER BY id) - 1
                    FROM agent_identity_registry WHERE device_id=OLD.device_id AND approval_status != 'unapproved';
                    UPDATE audit_event_seq SET next_value = next_value + (
                        SELECT COUNT(*) FROM agent_identity_registry
                        WHERE device_id=OLD.device_id AND approval_status != 'unapproved');
                    INSERT INTO agent_identity_registry_audit
                        (registry_id, field_name, old_value, new_value, changed_by, changed_at, event_seq)
                    SELECT id, 'owner', owner, '', 'system:device-reassignment', CAST(strftime('%s','now') AS INTEGER),
                           (SELECT next_value FROM audit_event_seq) + ROW_NUMBER() OVER (ORDER BY id) - 1
                    FROM agent_identity_registry WHERE device_id=OLD.device_id AND owner != '';
                    UPDATE audit_event_seq SET next_value = next_value + (
                        SELECT COUNT(*) FROM agent_identity_registry
                        WHERE device_id=OLD.device_id AND owner != '');
                    INSERT INTO agent_identity_registry_audit
                        (registry_id, field_name, old_value, new_value, changed_by, changed_at, event_seq)
                    SELECT id, 'purpose', purpose, '', 'system:device-reassignment', CAST(strftime('%s','now') AS INTEGER),
                           (SELECT next_value FROM audit_event_seq) + ROW_NUMBER() OVER (ORDER BY id) - 1
                    FROM agent_identity_registry WHERE device_id=OLD.device_id AND purpose != '';
                    UPDATE audit_event_seq SET next_value = next_value + (
                        SELECT COUNT(*) FROM agent_identity_registry
                        WHERE device_id=OLD.device_id AND purpose != '');
                    INSERT INTO agent_identity_registry_audit
                        (registry_id, field_name, old_value, new_value, changed_by, changed_at, event_seq)
                    SELECT id, 'is_current', '1', '0', 'system:device-reassignment', CAST(strftime('%s','now') AS INTEGER),
                           (SELECT next_value FROM audit_event_seq) + ROW_NUMBER() OVER (ORDER BY id) - 1
                    FROM agent_identity_registry WHERE device_id=OLD.device_id AND is_current=1;
                    UPDATE audit_event_seq SET next_value = next_value + (
                        SELECT COUNT(*) FROM agent_identity_registry
                        WHERE device_id=OLD.device_id AND is_current=1);
                    UPDATE agent_identity_registry SET owner='', purpose='', approval_status='unapproved', is_current=0,
                        observation_revision=observation_revision+1
                    WHERE device_id=OLD.device_id;
                    DELETE FROM mcp_servers WHERE reporter_device_id=OLD.device_id;
                    DELETE FROM commands WHERE device_id=OLD.device_id
                        AND command='discover_mcp' AND claimed_at IS NULL;
                END;
                CREATE TABLE IF NOT EXISTS etmf_documents (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    study_id        TEXT NOT NULL,
                    document_id     TEXT NOT NULL,
                    artifact_type   TEXT NOT NULL,
                    site_id         TEXT NOT NULL DEFAULT '',
                    version         TEXT NOT NULL DEFAULT '',
                    author          TEXT NOT NULL DEFAULT '',
                    approver        TEXT NOT NULL DEFAULT '',
                    approved_at     TEXT NOT NULL DEFAULT '',
                    created_at      TEXT NOT NULL,
                    status          TEXT NOT NULL DEFAULT 'draft',
                    signatures_json TEXT NOT NULL DEFAULT '[]',
                    ai_provenance_json TEXT NOT NULL DEFAULT '',
                    source_system   TEXT NOT NULL DEFAULT 'unknown',
                    metadata_json   TEXT NOT NULL DEFAULT '{}',
                    ingested_at     INTEGER NOT NULL,
                    UNIQUE(study_id, document_id)
                );
                CREATE INDEX IF NOT EXISTS idx_etmf_documents_study
                    ON etmf_documents(study_id, artifact_type);

                CREATE TABLE IF NOT EXISTS etmf_assessments (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    study_id        TEXT NOT NULL,
                    phase           TEXT NOT NULL,
                    result_json     TEXT NOT NULL,
                    assessed_at     INTEGER NOT NULL,
                    UNIQUE(study_id, phase)
                );
                CREATE INDEX IF NOT EXISTS idx_etmf_assessments_study
                    ON etmf_assessments(study_id, assessed_at DESC);

                CREATE TABLE IF NOT EXISTS model_registry (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    model_id        TEXT NOT NULL,
                    version         TEXT NOT NULL,
                    intended_use    TEXT NOT NULL,
                    approval_status TEXT NOT NULL DEFAULT 'draft',
                    approved_by     TEXT NOT NULL DEFAULT '',
                    approved_at     TEXT NOT NULL DEFAULT '',
                    baseline_json   TEXT NOT NULL DEFAULT '{}',
                    metadata_json   TEXT NOT NULL DEFAULT '{}',
                    ingested_at     INTEGER NOT NULL,
                    UNIQUE(model_id, version)
                );
                CREATE INDEX IF NOT EXISTS idx_model_registry_id
                    ON model_registry(model_id, approval_status);

                CREATE TABLE IF NOT EXISTS model_metrics (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    model_id        TEXT NOT NULL,
                    version         TEXT NOT NULL DEFAULT '',
                    metric_name     TEXT NOT NULL,
                    metric_value    REAL NOT NULL,
                    threshold       REAL,
                    baseline_value  REAL,
                    status          TEXT NOT NULL DEFAULT 'normal',
                    unit            TEXT NOT NULL DEFAULT '',
                    observed_at     TEXT NOT NULL,
                    details         TEXT NOT NULL DEFAULT '',
                    ingested_at     INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_model_metrics_model
                    ON model_metrics(model_id, observed_at DESC);

                CREATE TABLE IF NOT EXISTS dataset_registry (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    dataset_id      TEXT NOT NULL,
                    source          TEXT NOT NULL,
                    owner           TEXT NOT NULL DEFAULT '',
                    version         TEXT NOT NULL,
                    checksum        TEXT NOT NULL DEFAULT '',
                    checksum_algorithm TEXT NOT NULL DEFAULT 'sha256',
                    lineage_json    TEXT NOT NULL DEFAULT '[]',
                    access_policy   TEXT NOT NULL DEFAULT '',
                    approved        INTEGER NOT NULL DEFAULT 0,
                    registered_at   TEXT NOT NULL DEFAULT '',
                    metadata_json   TEXT NOT NULL DEFAULT '{}',
                    ingested_at     INTEGER NOT NULL,
                    UNIQUE(dataset_id, version)
                );
                CREATE INDEX IF NOT EXISTS idx_dataset_registry_id
                    ON dataset_registry(dataset_id, approved);

                CREATE TABLE IF NOT EXISTS data_pipeline_events (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    dataset_id      TEXT NOT NULL,
                    event_type      TEXT NOT NULL,
                    occurred_at     TEXT NOT NULL,
                    version         TEXT NOT NULL DEFAULT '',
                    actor           TEXT NOT NULL DEFAULT '',
                    checksum        TEXT NOT NULL DEFAULT '',
                    integrity_status TEXT NOT NULL DEFAULT 'unknown',
                    model_id        TEXT NOT NULL DEFAULT '',
                    details         TEXT NOT NULL DEFAULT '',
                    ingested_at     INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_data_pipeline_events_dataset
                    ON data_pipeline_events(dataset_id, occurred_at DESC);

            """)
            # Migrations
            conn.execute("BEGIN IMMEDIATE")
            ai_cols = {r[1] for r in conn.execute("PRAGMA table_info(endpoint_ai_inventory)")}
            if 'risk_provenance_json' not in ai_cols:
                conn.execute("ALTER TABLE endpoint_ai_inventory ADD COLUMN risk_provenance_json TEXT")
            if 'last_snapshot_id' not in ai_cols:
                conn.execute("""ALTER TABLE endpoint_ai_inventory ADD COLUMN last_snapshot_id
                    INTEGER REFERENCES endpoint_ai_snapshots(id) ON DELETE SET NULL""")
            if 'present_in_snapshot' not in ai_cols:
                conn.execute("ALTER TABLE endpoint_ai_inventory ADD COLUMN present_in_snapshot INTEGER DEFAULT 0")
            if 'technical_observed_at' not in ai_cols:
                conn.execute("ALTER TABLE endpoint_ai_inventory ADD COLUMN technical_observed_at INTEGER")
            if 'technical_expires_at' not in ai_cols:
                conn.execute("ALTER TABLE endpoint_ai_inventory ADD COLUMN technical_expires_at INTEGER")
            mcp_cols = {r[1] for r in conn.execute("PRAGMA table_info(mcp_servers)")}
            if 'server_version' not in mcp_cols:
                conn.execute("ALTER TABLE mcp_servers ADD COLUMN server_version TEXT NOT NULL DEFAULT ''")
            conn.execute("UPDATE mcp_servers SET process_info='' WHERE process_info IS NOT ''")
            registry_cols = {r[1] for r in conn.execute("PRAGMA table_info(agent_identity_registry)")}
            if 'next_review_due_date' not in registry_cols:
                conn.execute("ALTER TABLE agent_identity_registry ADD COLUMN next_review_due_date TEXT")
            if 'is_current' not in registry_cols:
                conn.execute("ALTER TABLE agent_identity_registry ADD COLUMN is_current INTEGER NOT NULL DEFAULT 1")
            if 'observation_revision' not in registry_cols:
                conn.execute("ALTER TABLE agent_identity_registry ADD COLUMN observation_revision INTEGER NOT NULL DEFAULT 1")
            archive_cols = {r[1] for r in conn.execute("PRAGMA table_info(agent_identity_registry_audit_archive)")}
            if 'archived_at' not in archive_cols:
                conn.execute("ALTER TABLE agent_identity_registry_audit_archive ADD COLUMN archived_at INTEGER NOT NULL DEFAULT 0")
            if 'legal_hold' not in archive_cols:
                conn.execute("ALTER TABLE agent_identity_registry_audit_archive ADD COLUMN legal_hold INTEGER NOT NULL DEFAULT 0")
            # Unknown legacy deletion times receive a full year from migration,
            # rather than being deleted early or retained indefinitely.
            conn.execute('UPDATE agent_identity_registry_audit_archive SET archived_at=? WHERE archived_at<=0',
                         (int(time.time()),))
            conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_registry_archive_retention ON agent_identity_registry_audit_archive(archived_at, legal_hold)")

            # Persisted global audit event sequence: a single-row counter table
            # allocates monotonically increasing event_seq values so same-second
            # events across the live, archive, and hold tables have a stable,
            # chronological total order that survives archive moves and pruning.
            conn.execute("""CREATE TABLE IF NOT EXISTS audit_event_seq (
                next_value INTEGER NOT NULL DEFAULT 1
            )""")
            audit_live_cols = {r[1] for r in conn.execute("PRAGMA table_info(agent_identity_registry_audit)")}
            audit_archive_seq_cols = {r[1] for r in conn.execute("PRAGMA table_info(agent_identity_registry_audit_archive)")}
            hold_cols = {r[1] for r in conn.execute("PRAGMA table_info(agent_registry_audit_hold_events)")}
            event_seq_is_new = 'event_seq' not in audit_live_cols
            if event_seq_is_new:
                conn.execute("ALTER TABLE agent_identity_registry_audit ADD COLUMN event_seq INTEGER NOT NULL DEFAULT 0")
            if 'event_seq' not in audit_archive_seq_cols:
                conn.execute("ALTER TABLE agent_identity_registry_audit_archive ADD COLUMN event_seq INTEGER NOT NULL DEFAULT 0")
            if 'event_seq' not in hold_cols:
                conn.execute("ALTER TABLE agent_registry_audit_hold_events ADD COLUMN event_seq INTEGER NOT NULL DEFAULT 0")
            # Ensure the single allocation row exists (default start at 1).
            if conn.execute('SELECT COUNT(*) FROM audit_event_seq').fetchone()[0] == 0:
                conn.execute('INSERT INTO audit_event_seq VALUES (1)')
            if event_seq_is_new:
                # Backfill deterministic synthetic sequences to all pre-existing
                # rows across the three audit tables, ordered by changed_at, then
                # source_table name, then id. Rows written by old-version processes
                # keep the column DEFAULT 0 and sort last; their relative order is
                # undefined. Set the counter past the highest backfilled value.
                backfill = conn.execute('''SELECT source_table, id FROM (
                    SELECT 'agent_identity_registry_audit' AS source_table, id, changed_at
                    FROM agent_identity_registry_audit
                    UNION ALL
                    SELECT 'agent_identity_registry_audit_archive' AS source_table, id, changed_at
                    FROM agent_identity_registry_audit_archive
                    UNION ALL
                    SELECT 'agent_registry_audit_hold_events' AS source_table, id, changed_at
                    FROM agent_registry_audit_hold_events
                ) ORDER BY changed_at ASC, source_table ASC, id ASC''').fetchall()
                for synthetic_seq, row in enumerate(backfill, start=1):
                    conn.execute(
                        f'UPDATE {row["source_table"]} SET event_seq=? WHERE id=?',
                        (synthetic_seq, row['id']))
                conn.execute('UPDATE audit_event_seq SET next_value=?',
                             (len(backfill) + 1,))

            conn.execute("""CREATE TRIGGER IF NOT EXISTS clear_agent_registry_review_date_on_org_change
                BEFORE UPDATE OF client_org_id ON devices
                WHEN COALESCE(OLD.client_org_id, '') != COALESCE(NEW.client_org_id, '')
                BEGIN
                    INSERT INTO agent_identity_registry_audit
                        (registry_id, field_name, old_value, new_value, changed_by, changed_at, event_seq)
                    SELECT id, 'next_review_due_date', next_review_due_date, '', 'system:device-reassignment',
                           CAST(strftime('%s','now') AS INTEGER),
                           (SELECT next_value FROM audit_event_seq) + ROW_NUMBER() OVER (ORDER BY id) - 1
                    FROM agent_identity_registry WHERE device_id=OLD.device_id AND next_review_due_date IS NOT NULL;
                    UPDATE audit_event_seq SET next_value = next_value + (
                        SELECT COUNT(*) FROM agent_identity_registry
                        WHERE device_id=OLD.device_id AND next_review_due_date IS NOT NULL);
                    UPDATE agent_identity_registry SET next_review_due_date=NULL
                    WHERE device_id=OLD.device_id AND next_review_due_date IS NOT NULL;
                END""")

            cols = {r[1] for r in conn.execute("PRAGMA table_info(devices)")}
            if 'ip_address' not in cols:
                conn.execute("ALTER TABLE devices ADD COLUMN ip_address TEXT NOT NULL DEFAULT ''")
            if 'client_org_id' not in cols:
                # Nullable — NULL means "unassigned" (pre-existing devices, or an MSP
                # that hasn't set up client orgs yet). Never enforced NOT NULL so this
                # migration can't fail against existing data.
                conn.execute("ALTER TABLE devices ADD COLUMN client_org_id TEXT DEFAULT NULL")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_devices_client_org ON devices(client_org_id)")
            if 'agent_credential_generation' not in cols:
                conn.execute("ALTER TABLE devices ADD COLUMN agent_credential_generation INTEGER")
            conn.execute("""CREATE TABLE IF NOT EXISTS device_credential_tombstones (
                device_id TEXT PRIMARY KEY,
                revoked_generation INTEGER NOT NULL,
                client_org_id TEXT
            )""")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS endpoint_ai_scope_invalidation
                AFTER UPDATE OF client_org_id ON devices
                WHEN OLD.client_org_id IS NOT NEW.client_org_id
                BEGIN
                    UPDATE endpoint_ai_inventory
                    SET last_snapshot_id=NULL, present_in_snapshot=0
                    WHERE device_id=NEW.device_id;
                END""")
            if 'risk_scope_generation' not in cols:
                conn.execute("ALTER TABLE devices ADD COLUMN risk_scope_generation INTEGER NOT NULL DEFAULT 0")
            report_cols = {r[1] for r in conn.execute("PRAGMA table_info(reports)")}
            for column, kind in (('client_org_id', 'TEXT'), ('scope_bound', 'INTEGER'),
                                 ('risk_scope_generation', 'INTEGER')):
                if column not in report_cols:
                    conn.execute(f"ALTER TABLE reports ADD COLUMN {column} {kind}")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS device_risk_scope_generation
                AFTER UPDATE OF client_org_id ON devices
                WHEN OLD.client_org_id IS NOT NEW.client_org_id
                BEGIN
                    UPDATE devices SET risk_scope_generation=OLD.risk_scope_generation+1
                    WHERE device_id=NEW.device_id;
                END""")
            # protected_cloud_assets: add ai_only column for existing tables
            pca_cols = {r[1] for r in conn.execute("PRAGMA table_info(protected_cloud_assets)")}
            if 'ai_only' not in pca_cols:
                conn.execute("ALTER TABLE protected_cloud_assets ADD COLUMN ai_only INTEGER NOT NULL DEFAULT 0")
            if 'alert_mode' not in pca_cols:
                conn.execute("ALTER TABLE protected_cloud_assets ADD COLUMN alert_mode TEXT NOT NULL DEFAULT 'all'")
                conn.execute("UPDATE protected_cloud_assets SET alert_mode='automation_only' WHERE ai_only=1")
            # ai_spend: add client_org_id to pre-existing tables (nullable→default '')
            spend_cols = {r[1] for r in conn.execute("PRAGMA table_info(ai_spend)")}
            if 'client_org_id' not in spend_cols:
                conn.execute("ALTER TABLE ai_spend ADD COLUMN client_org_id TEXT NOT NULL DEFAULT ''")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_spend_client_org ON ai_spend(client_org_id, period_date DESC)")
            sh_cols = {r[1] for r in conn.execute("PRAGMA table_info(shadow_devices)")}
            if 'approval_status' not in sh_cols:
                conn.execute(
                    "ALTER TABLE shadow_devices ADD COLUMN approval_status TEXT NOT NULL DEFAULT 'unapproved'"
                )
            if 'approved_by' not in sh_cols:
                conn.execute(
                    "ALTER TABLE shadow_devices ADD COLUMN approved_by TEXT NOT NULL DEFAULT ''"
                )
            if 'approved_at' not in sh_cols:
                conn.execute(
                    "ALTER TABLE shadow_devices ADD COLUMN approved_at INTEGER"
                )
            if 'false_positive' not in sh_cols:
                conn.execute(
                    "ALTER TABLE shadow_devices ADD COLUMN false_positive INTEGER NOT NULL DEFAULT 0"
                )
            if 'notes' not in sh_cols:
                conn.execute(
                    "ALTER TABLE shadow_devices ADD COLUMN notes TEXT NOT NULL DEFAULT ''"
                )
            sc_cols = {r[1] for r in conn.execute("PRAGMA table_info(scan_schedules)")}
            if 'interval_hours' not in sc_cols:
                conn.execute(
                    "ALTER TABLE scan_schedules ADD COLUMN interval_hours INTEGER NOT NULL DEFAULT 0"
                )
            network_cols = {r[1] for r in conn.execute("PRAGMA table_info(network_assets)")}
            if 'port' not in network_cols:
                conn.execute("ALTER TABLE network_assets ADD COLUMN port INTEGER NOT NULL DEFAULT 0")
            if 'service' not in network_cols:
                conn.execute("ALTER TABLE network_assets ADD COLUMN service TEXT NOT NULL DEFAULT ''")
            # Preserve historical payloads/hashes, including retained raw paths.
            # This migration neither deletes nor de-identifies customer history.
            ae_cols = {r[1] for r in conn.execute("PRAGMA table_info(access_events)")}
            if 'hash_version' not in ae_cols:
                # Candidate schema used metadata in hashes; production did not.
                version = 2 if 'path_ext' in ae_cols else 1
                conn.execute(f"ALTER TABLE access_events ADD COLUMN hash_version INTEGER NOT NULL DEFAULT {version}")
                if version == 2:
                    # A candidate DB may already contain untouched production
                    # rows. Identify those by their original encoding, not by
                    # the presence of newer columns. Never repair a bad hash.
                    import crypto
                    for row in conn.execute("SELECT * FROM access_events").fetchall():
                        d = dict(row)
                        legacy = {k: d[k] for k in (
                            'ts', 'device_id', 'hostname', 'platform', 'process',
                            'pid', 'path', 'action', 'source')}
                        if ((d['path_ext'], d['path_depth'], d['parent_hash']) == ('', 0, '')
                                and crypto.compute_event_hash(d['prev_hash'], legacy) == d['event_hash']):
                            conn.execute("UPDATE access_events SET hash_version=1 WHERE id=?", (d['id'],))
            if 'path_ext' not in ae_cols:
                conn.execute("ALTER TABLE access_events ADD COLUMN path_ext TEXT NOT NULL DEFAULT ''")
            if 'path_depth' not in ae_cols:
                conn.execute("ALTER TABLE access_events ADD COLUMN path_depth INTEGER NOT NULL DEFAULT 0")
            if 'parent_hash' not in ae_cols:
                conn.execute("ALTER TABLE access_events ADD COLUMN parent_hash TEXT NOT NULL DEFAULT ''")

        # Prune old reports per retention policy (env var or default 90 days)
        self.prune_old_reports(int(os.environ.get('SENTINEL_RETAIN_DAYS', '90')))
        self.prune_agent_registry_audit()

    def _assert_agent_scope(self, conn, did, trusted_scope, allow_new=False):
        """Check the authority binding while holding the SQLite write transaction."""
        if trusted_scope is None:
            return
        org, generation = trusted_scope
        if type(generation) is not int or generation <= 0:
            raise AgentScopeMismatch()
        tombstone = conn.execute("""SELECT revoked_generation
            FROM device_credential_tombstones WHERE device_id=?""", (did,)).fetchone()
        if tombstone and generation <= tombstone['revoked_generation']:
            raise AgentScopeMismatch()
        device = conn.execute("""SELECT client_org_id, agent_credential_generation
            FROM devices WHERE device_id=?""", (did,)).fetchone()
        if device is None:
            if not allow_new:
                raise AgentScopeMismatch()
            return
        if ((device['client_org_id'] or None) != (org or None)
                or generation < (device['agent_credential_generation'] or 0)):
            raise AgentScopeMismatch()
        # Remember the newest authenticated epoch for every accepted agent write.
        conn.execute("UPDATE devices SET agent_credential_generation=? WHERE device_id=?",
                     (generation, did))

    def upsert_report(self, device_id: str, hostname: str, report: dict,
                      platform: str = '', agent_version: str = '',
                      ip_address: str = '', client_org_id: str = '', *, trusted_scope=None) -> None:
        """Store a new report for a device, upserting device metadata.

        client_org_id: pass '' (default) when the agent didn't send a
        client-org token — an existing assignment is preserved rather than
        cleared. Pass an actual org id to (re)assign the device."""
        now = int(time.time())
        summary = report.get('summary', {})
        if not isinstance(summary, dict):
            summary = {}
        with self._lock, self._conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            self._assert_agent_scope(conn, device_id, trusted_scope, allow_new=True)
            if trusted_scope is not None:
                client_org_id = trusted_scope[0] or ''
            conn.execute("""
                INSERT INTO devices
                    (device_id, hostname, platform, agent_version, ip_address, client_org_id, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    hostname      = excluded.hostname,
                    platform      = excluded.platform,
                    agent_version = excluded.agent_version,
                    ip_address    = CASE WHEN excluded.ip_address != '' THEN excluded.ip_address ELSE ip_address END,
                    client_org_id = CASE WHEN excluded.client_org_id != '' THEN excluded.client_org_id ELSE client_org_id END,
                    last_seen     = excluded.last_seen
            """, (device_id, hostname, platform, agent_version, ip_address, client_org_id or None, now, now))
            if trusted_scope is not None:
                conn.execute("UPDATE devices SET agent_credential_generation=? WHERE device_id=?",
                             (trusted_scope[1], device_id))

            binding = conn.execute("""SELECT client_org_id, risk_scope_generation
                FROM devices WHERE device_id=?""", (device_id,)).fetchone()
            conn.execute("""
                INSERT INTO reports
                    (device_id, received_at, scan_date, profile, mode, target,
                     fail_count, warn_count, pass_count, report_json,
                     client_org_id, scope_bound, risk_scope_generation)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
            """, (
                device_id, now,
                report.get('scan_date', ''),
                report.get('profile', ''),
                report.get('mode', ''),
                report.get('target', ''),
                summary.get('fail', 0),
                summary.get('warn', 0),
                summary.get('pass', 0),
                json.dumps(report),
                binding['client_org_id'], binding['risk_scope_generation'],
            ))

    def list_device_risk_summaries(self, client_org_id=None, now=None) -> list[dict]:
        """All scoped devices, projected from the latest full server-bound report."""
        clause, params = '', ()
        if client_org_id == '':
            clause = " WHERE COALESCE(d.client_org_id, '') = ''"
        elif client_org_id is not None:
            clause, params = ' WHERE d.client_org_id = ?', (client_org_id,)
        with self._lock, self._conn() as conn:
            rows = conn.execute("""SELECT d.*, r.id AS report_id, r.received_at,
                r.report_json, r.client_org_id AS report_org, r.scope_bound,
                r.risk_scope_generation AS report_generation
                FROM devices d LEFT JOIN reports r ON r.id=(
                    SELECT id FROM reports WHERE device_id=d.device_id
                    ORDER BY received_at DESC, id DESC LIMIT 1)
                """ + clause + " ORDER BY d.device_id", params).fetchall()
        result = []
        for row in rows:
            device = dict(row)
            report = None if row['report_id'] is None else {
                'id': row['report_id'], 'received_at': row['received_at'],
                'report_json': row['report_json'], 'client_org_id': row['report_org'],
                'scope_bound': row['scope_bound'], 'risk_scope_generation': row['report_generation'],
            }
            result.append(present_device_risk_summary(device, report, now))
        return result

    def get_device_risk_report(self, device_id, report_id, client_org_id=None):
        """Read the exact referenced report only while its device scope still matches."""
        if type(report_id) is not int or not 0 < report_id <= 2**63 - 1:
            return None
        with self._lock, self._conn() as conn:
            device = conn.execute('SELECT * FROM devices WHERE device_id=?', (device_id,)).fetchone()
            if device is None:
                return None
            if client_org_id is not None and (device['client_org_id'] or '') != client_org_id:
                return None
            report = conn.execute('SELECT * FROM reports WHERE id=? AND device_id=?',
                                  (report_id, device_id)).fetchone()
            if report is None or not _scope_matches(dict(device), dict(report)):
                return None
        try:
            data = json.loads(report['report_json'])
        except (ValueError, TypeError, RecursionError):
            return None
        return data if isinstance(data, dict) else None

    def list_devices(self, client_org_id: str | None = None) -> list[dict]:
        """Return all devices with their latest scan summary.

        client_org_id: pass a specific org id to filter to just that org's
        devices (used by the client-viewer role and the fleet view's org
        filter); pass '' (empty string, not None) to filter to unassigned
        devices only; leave as None (default) for no filtering (MSP admin
        view — all devices across all orgs)."""
        with self._lock, self._conn() as conn:
            query = """
                SELECT
                    d.device_id, d.hostname, d.platform, d.agent_version,
                    d.first_seen, d.last_seen, d.client_org_id,
                    r.scan_date, r.profile, r.mode, r.target,
                    r.fail_count, r.warn_count, r.pass_count,
                    r.received_at AS report_time
                FROM devices d
                LEFT JOIN reports r
                    ON r.id = (
                        SELECT id FROM reports
                        WHERE device_id = d.device_id
                        ORDER BY received_at DESC, id DESC LIMIT 1
                    )
                    AND r.scope_bound = 1
                    AND r.client_org_id IS d.client_org_id
                    AND typeof(r.risk_scope_generation) = 'integer'
                    AND r.risk_scope_generation = d.risk_scope_generation
            """
            params: tuple = ()
            if client_org_id == '':
                query += " WHERE d.client_org_id IS NULL"
            elif client_org_id is not None:
                query += " WHERE d.client_org_id = ?"
                params = (client_org_id,)
            query += " ORDER BY d.last_seen DESC"
            rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def set_device_client_org(self, device_id: str, client_org_id: str | None) -> bool:
        """Manually (re)assign a device to a client org — used by the onboarding
        UI to move devices between orgs, independent of the agent's own token."""
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                "UPDATE devices SET client_org_id=? WHERE device_id=?",
                (client_org_id, device_id),
            )
            return cur.rowcount > 0

    def rollup_by_client_org(self) -> dict[str | None, dict]:
        """Aggregate list_devices() by client_org_id for the Level-1 rollup
        dashboard. Returns {client_org_id_or_None: {device_count, critical,
        warning, ok, no_data, last_scan_at, worst_severity}}. Severity per
        device: fail_count>0 -> critical, warn_count>0 -> warning,
        report_time set with no fail/warn -> ok, no report yet -> no_data.
        None key groups unassigned devices — surfaced by the caller as an
        explicit "Unassigned" row so nothing silently disappears from the
        rollup."""
        devices = self.list_devices()
        by_org: dict[str | None, dict] = {}
        for d in devices:
            org = d.get('client_org_id')
            bucket = by_org.setdefault(org, {
                'device_count': 0, 'critical': 0, 'warning': 0, 'ok': 0, 'no_data': 0,
                'last_scan_at': 0,
            })
            bucket['device_count'] += 1
            if d.get('report_time'):
                bucket['last_scan_at'] = max(bucket['last_scan_at'], d['report_time'])
            if not d.get('report_time'):
                bucket['no_data'] += 1
            elif (d.get('fail_count') or 0) > 0:
                bucket['critical'] += 1
            elif (d.get('warn_count') or 0) > 0:
                bucket['warning'] += 1
            else:
                bucket['ok'] += 1
        for bucket in by_org.values():
            if bucket['critical']:
                bucket['worst_severity'] = 'critical'
            elif bucket['warning']:
                bucket['worst_severity'] = 'warning'
            elif bucket['no_data'] == bucket['device_count']:
                bucket['worst_severity'] = 'no_data'
            else:
                bucket['worst_severity'] = 'ok'
        return by_org

    def list_agent_ips(self) -> set[str]:
        """Return the set of IP addresses for all registered agents."""
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT ip_address FROM devices WHERE ip_address != ''"
            ).fetchall()
        return {r[0] for r in rows}

    def list_devices_by_profile(self, profiles: list[str],
                                client_org_id: str | None = None) -> list[dict]:
        """Return devices with their latest scan matching any of the given profile slugs.

        Each device row includes '_report' (full parsed report JSON) keyed to
        the most recent scan that matched the requested profiles — not the
        overall latest scan, which may be a different profile.

        client_org_id: same semantics as list_devices(client_org_id=...) —
        pass a specific org id to filter to just that org's devices, pass ''
        (empty string, not None) to filter to unassigned devices only, leave
        as None (default) for no filtering (MSP admin view). Callers serving
        a client_viewer must pass a resolved org id here; None means "every
        org", which is exactly the cross-tenant read this scoping prevents."""
        _SLUG_TO_DISPLAY = {
            'default':   'default (full suite)',
            'fedramp':   'fedramp moderate',
            'cmmc':      'cmmc level 2',
            'financial': 'financial services',
        }
        terms = set()
        for p in profiles:
            p = p.lower()
            terms.add(p)
            if p in _SLUG_TO_DISPLAY:
                terms.add(_SLUG_TO_DISPLAY[p])
        term_list = list(terms)
        ph = ','.join('?' * len(term_list))

        # Org filter is bound, never interpolated — the profile placeholders
        # above are the only thing built into the SQL text.
        org_clause = ''
        org_params: list = []
        if client_org_id == '':
            org_clause = ' AND d.client_org_id IS NULL'
        elif client_org_id is not None:
            org_clause = ' AND d.client_org_id = ?'
            org_params = [client_org_id]

        with self._lock, self._conn() as conn:
            rows = conn.execute(f"""
                SELECT
                    d.device_id, d.hostname, d.platform, d.agent_version,
                    d.first_seen, d.last_seen, d.client_org_id,
                    r.scan_date, r.profile, r.mode, r.target,
                    r.fail_count, r.warn_count, r.pass_count,
                    r.received_at AS report_time,
                    r.report_json
                FROM devices d
                JOIN reports r
                    ON r.id = (
                        SELECT r2.id FROM reports r2
                        WHERE r2.device_id = d.device_id
                        AND LOWER(r2.profile) IN ({ph})
                        ORDER BY r2.received_at DESC, r2.id DESC LIMIT 1
                    )
                    AND {_REPORT_SCOPE_SQL}
                WHERE 1=1{org_clause}
                ORDER BY d.last_seen DESC
            """, term_list + org_params).fetchall()
        result = []
        for row in rows:
            d = dict(row)
            d['_report'] = json.loads(d.pop('report_json'))
            result.append(d)
        return result

    def prune_old_reports(self, retention_days: int = 90) -> int:
        """Delete reports older than retention_days. Returns count deleted."""
        cutoff = int(time.time()) - (retention_days * 86400)
        with self._lock, self._conn() as conn:
            cur = conn.execute("DELETE FROM reports WHERE received_at < ?", (cutoff,))
            pruned = cur.rowcount
        return pruned

    def get_latest_report(self, device_id: str, client_org_id: str | None = None) -> dict | None:
        """Return the latest report only if it belongs to the current device scope."""
        with self._lock, self._conn() as conn:
            row = conn.execute(f"""
                SELECT r.report_json FROM devices d JOIN reports r ON r.id=(
                    SELECT id FROM reports WHERE device_id=d.device_id
                    ORDER BY received_at DESC, id DESC LIMIT 1)
                WHERE d.device_id=? AND {_REPORT_SCOPE_SQL}
                    AND (? IS NULL OR COALESCE(d.client_org_id, '')=?)
            """, (device_id, client_org_id, client_org_id)).fetchone()
        return json.loads(row['report_json']) if row else None

    def get_risk_register(self, client_org_id=None) -> list[dict]:
        """Current bound FAIL/WARN evidence; workflow overrides never suppress it."""
        now = int(time.time())
        clause, params = '', ()
        if client_org_id == '':
            clause = " WHERE COALESCE(d.client_org_id, '') = ''"
        elif client_org_id is not None:
            clause, params = ' WHERE d.client_org_id=?', (client_org_id,)
        with self._lock, self._conn() as conn:
            devices = conn.execute('SELECT d.* FROM devices d' + clause +
                                   ' ORDER BY d.device_id', params).fetchall()
            snapshots = []
            for device in devices:
                reports = conn.execute("""SELECT * FROM reports WHERE device_id=?
                    ORDER BY received_at DESC, id DESC LIMIT 2""", (device['device_id'],)).fetchall()
                snapshots.append((dict(device), [dict(r) for r in reports]))
            # Legacy treatments are customer-wide, not org-bound evidence.
            overrides = ({r['check_id']: dict(r) for r in conn.execute('SELECT * FROM risk_overrides')}
                         if client_org_id is None else {})
        findings_map: dict[str, dict] = {}
        for device, reports in snapshots:
            if not reports or not _scope_matches(device, reports[0]):
                continue
            row = reports[0]
            received_at = row['received_at']
            _, findings, _ = _report_findings(row['report_json'])
            prev_ids = set()
            if (len(reports) > 1 and _scope_matches(device, reports[1])
                    and all(row[key] == reports[1][key] for key in ('profile', 'mode', 'target'))):
                _, previous, _ = _report_findings(reports[1]['report_json'])
                prev_ids = {f['check_id'] for f in previous if f['status'] in ('FAIL', 'WARN')}
            for f in findings:
                if f['status'] not in ('FAIL', 'WARN'):
                    continue
                check_id = f['check_id']
                if check_id not in findings_map:
                    findings_map[check_id] = {
                        'check_id': check_id,
                        'title': f.get('title', ''),
                        'severity': f.get('severity', ''),
                        'category': f.get('category', ''),
                        'status': f.get('status', ''),
                        'affected_devices': [],
                        'recurring_count': 0,
                        'first_seen_ts': received_at,
                    }
                entry = findings_map[check_id]
                # Keep status/severity paired to an actual reported result.
                def severity_rank(severity):
                    return SEVERITIES.index(severity) if severity in SEVERITIES else 99
                if ((STATUS_RANK[f['status']], -severity_rank(f['severity']))
                        > (STATUS_RANK[entry['status']], -severity_rank(entry['severity']))):
                    entry.update({key: f[key] for key in ('title', 'severity', 'category', 'status')})
                entry['affected_devices'].append(device['hostname'])
                if check_id in prev_ids:
                    entry['recurring_count'] += 1
                entry['first_seen_ts'] = min(entry['first_seen_ts'], received_at)

        result = []
        for entry in findings_map.values():
            affected_count = len(entry['affected_devices'])
            trend = 'Recurring' if entry['recurring_count'] > 0 else 'New'
            days_open = max(1, (now - entry['first_seen_ts']) // 86400)
            ov = overrides.get(entry['check_id'], {})
            if ov.get('expires_at') is not None and ov['expires_at'] <= now:
                ov = {}
            result.append({
                'check_id': entry['check_id'],
                'title': entry['title'],
                'severity': entry['severity'],
                'category': entry['category'],
                'status': entry['status'],
                'affected_count': affected_count,
                'affected_devices': entry['affected_devices'][:10],
                'trend': trend,
                'days_open': days_open,
                'override_action':   ov.get('action', ''),
                'override_assignee': ov.get('assignee', ''),
                'override_note':     ov.get('note', ''),
                'override_expires':  ov.get('expires_at'),
                'override_by':       ov.get('created_by', ''),
            })

        sev_order = {severity: index for index, severity in enumerate(SEVERITIES)}
        result.sort(key=lambda x: (sev_order.get(x['severity'], 99), -x['affected_count'], x['check_id']))
        return result

    def upsert_risk_override(self, check_id: str, action: str, assignee: str,
                             note: str, expires_at: int | None,
                             created_by: str) -> None:
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute("""
                INSERT INTO risk_overrides
                    (check_id, action, assignee, note, expires_at, created_by, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(check_id) DO UPDATE SET
                    action     = excluded.action,
                    assignee   = excluded.assignee,
                    note       = excluded.note,
                    expires_at = excluded.expires_at,
                    created_by = excluded.created_by,
                    updated_at = excluded.updated_at
            """, (check_id, action, assignee, note, expires_at, created_by, now, now))

    def delete_risk_override(self, check_id: str) -> bool:
        with self._lock, self._conn() as conn:
            cur = conn.execute("DELETE FROM risk_overrides WHERE check_id = ?", (check_id,))
            return cur.rowcount > 0

    def get_risk_overrides(self) -> list[dict]:
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM risk_overrides ORDER BY updated_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def get_device(self, device_id: str) -> dict | None:
        """Return device metadata row or None."""
        with self._lock, self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM devices WHERE device_id = ?", (device_id,)
            ).fetchone()
        return dict(row) if row else None

    def get_previous_report(self, device_id: str, client_org_id: str | None = None) -> dict | None:
        """Return the second-most-recent report for a device (used for new-finding detection)."""
        with self._lock, self._conn() as conn:
            row = conn.execute(f"""
                SELECT r.report_json FROM devices d JOIN reports r ON r.id=(
                    SELECT id FROM reports WHERE device_id=d.device_id
                    ORDER BY received_at DESC, id DESC LIMIT 1 OFFSET 1)
                WHERE d.device_id=? AND {_REPORT_SCOPE_SQL}
                    AND (? IS NULL OR COALESCE(d.client_org_id, '')=?)
            """, (device_id, client_org_id, client_org_id)).fetchone()
        return json.loads(row['report_json']) if row else None

    def get_all_latest_reports(self, client_org_id: str | None = None) -> list[dict]:
        """Return the latest report for every known device."""
        with self._lock, self._conn() as conn:
            rows = conn.execute(f"""
                SELECT r.device_id, d.hostname, r.report_json
                FROM devices d JOIN reports r ON r.id=(
                    SELECT id FROM reports WHERE device_id=d.device_id
                    ORDER BY received_at DESC, id DESC LIMIT 1)
                WHERE {_REPORT_SCOPE_SQL}
                    AND (? IS NULL OR COALESCE(d.client_org_id, '')=?)
                ORDER BY r.received_at DESC, r.id DESC
            """, (client_org_id, client_org_id)).fetchall()
        result = []
        for row in rows:
            rep = json.loads(row['report_json'])
            rep['_device_id'] = row['device_id']
            rep['_hostname']   = row['hostname']
            result.append(rep)
        return result

    def get_active_critical_high_findings(self, client_org_id: str | None = None) -> list[dict]:
        """Return CRITICAL/HIGH FAILs from the latest report per device, excluding
        overridden findings (false_positive, accepted, or resolved).

        A 'resolved' override suppresses the finding from Active Issues until
        the next scan confirms it's fixed (PASS). If the next scan still shows
        FAIL, the resolution is auto-cleared and the finding re-appears.
        """
        with self._lock, self._conn() as conn:
            overrides = {
                row['check_id']: dict(row)
                for row in conn.execute("SELECT * FROM risk_overrides").fetchall()
            } if client_org_id is None else {}
            rows = conn.execute(f"""
                SELECT r.device_id, d.hostname, r.received_at, r.report_json
                FROM devices d JOIN reports r ON r.id=(
                    SELECT id FROM reports WHERE device_id=d.device_id
                    ORDER BY received_at DESC, id DESC LIMIT 1)
                WHERE {_REPORT_SCOPE_SQL}
                    AND (? IS NULL OR COALESCE(d.client_org_id, '')=?)
                ORDER BY r.received_at DESC, r.id DESC
            """, (client_org_id, client_org_id)).fetchall()
            # Auto-clear stale 'resolved' overrides: if the finding still
            # appears as FAIL in the latest scan, the resolution was premature.
            stale_to_clear: list[str] = []
            for row in rows:
                rep = json.loads(row['report_json'])
                failing_checks = {
                    f.get('check_id', '') for f in rep.get('findings', [])
                    if f.get('status') == 'FAIL'
                    and f.get('severity', '').upper() in ('CRITICAL', 'HIGH')
                }
                for check_id, ov in overrides.items():
                    if ov.get('action') == 'resolved' and check_id in failing_checks:
                        # Only auto-clear if the scan is newer than the resolution
                        if row['received_at'] > ov.get('updated_at', 0):
                            stale_to_clear.append(check_id)
            for check_id in stale_to_clear:
                conn.execute("DELETE FROM risk_overrides WHERE check_id=? AND action='resolved'",
                             (check_id,))
                overrides.pop(check_id, None)
        issues = []
        for row in rows:
            rep = json.loads(row['report_json'])
            for f in rep.get('findings', []):
                if (f.get('status') == 'FAIL'
                        and f.get('severity', '').upper() in ('CRITICAL', 'HIGH')):
                    check_id = f.get('check_id', '')
                    ov = overrides.get(check_id, {})
                    ov_action = ov.get('action', '')
                    if ov_action in ('false_positive', 'accepted', 'resolved'):
                        continue
                    issues.append({
                        'device_id':  row['device_id'],
                        'hostname':   row['hostname'],
                        'last_seen':  row['received_at'],
                        'check_id':   check_id,
                        'title':      f.get('title', ''),
                        'severity':   f.get('severity', '').upper(),
                        'details':    f.get('details', ''),
                        'evidence':   f.get('evidence', []),
                        'remediation': f.get('remediation', ''),
                        'override_action': ov_action,
                        'override_note':   ov.get('note', ''),
                        'override_by':     ov.get('created_by', ''),
                        'override_updated': ov.get('updated_at', 0),
                    })
        issues.sort(key=lambda x: (0 if x['severity'] == 'CRITICAL' else 1, x['hostname']))
        return issues

    def device_count(self) -> int:
        with self._lock, self._conn() as conn:
            return conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]

    def touch_device(self, device_id: str, *, trusted_scope=None) -> None:
        """Update last_seen for a device without changing any other fields (heartbeat)."""
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            self._assert_agent_scope(conn, device_id, trusted_scope)
            conn.execute(
                "UPDATE devices SET last_seen = ? WHERE device_id = ?",
                (now, device_id),
            )

    def get_stale_devices(self, stale_after_seconds: int) -> list[dict]:
        """Return devices that have not reported since stale_after_seconds ago."""
        cutoff = int(time.time()) - stale_after_seconds
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                """SELECT device_id, hostname, platform, agent_version, last_seen
                   FROM devices WHERE last_seen < ?
                   ORDER BY last_seen ASC""",
                (cutoff,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_all_devices_summary(self) -> list[dict]:
        """Return lightweight device list for telemetry reporting."""
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                """SELECT device_id, hostname, platform, agent_version, last_seen
                   FROM devices ORDER BY last_seen DESC"""
            ).fetchall()
        return [dict(r) for r in rows]

    def is_known_device(self, device_id: str) -> bool:
        with self._lock, self._conn() as conn:
            row = conn.execute(
                "SELECT 1 FROM devices WHERE device_id = ? LIMIT 1", (device_id,)
            ).fetchone()
        return row is not None

    def find_devices_by_hostname(self, hostname: str) -> list[dict]:
        """Return all device_ids that share a hostname (used for duplicate detection)."""
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT device_id, hostname, platform, last_seen FROM devices WHERE hostname = ?",
                (hostname,),
            ).fetchall()
        return [dict(r) for r in rows]

    def log_license_event(self, event_type: str, device_id: str, hostname: str,
                          agent_count: int, max_agents: int) -> None:
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute(
                """INSERT INTO license_events
                   (event_type, device_id, hostname, agent_count, max_agents, recorded_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (event_type, device_id, hostname, agent_count, max_agents, now),
            )

    def get_license_events(self, limit: int = 50) -> list[dict]:
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                """SELECT event_type, device_id, hostname, agent_count, max_agents, recorded_at
                   FROM license_events ORDER BY recorded_at DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def enqueue_command(self, device_id: str, command: str = 'scan_now') -> int:
        """Queue a command for a device. Returns the new command id."""
        if command == 'discover_mcp':
            raise ValueError('MCP discovery is disabled')
        now = int(time.time())
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                "INSERT INTO commands (device_id, command, created_at) VALUES (?, ?, ?)",
                (device_id, command, now),
            )
            return cur.lastrowid

    def claim_command(self, device_id: str, *, trusted_scope=None, allow_mcp_discovery=True) -> str | None:
        """Claim the oldest permitted command; MCP remains disabled regardless of the legacy option."""
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            self._assert_agent_scope(conn, device_id, trusted_scope)
            row = conn.execute(
                """SELECT id, command FROM commands
                   WHERE device_id = ? AND claimed_at IS NULL AND command != 'discover_mcp'
                   ORDER BY created_at ASC LIMIT 1""",
                (device_id,),
            ).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE commands SET claimed_at = ? WHERE id = ?",
                (now, row['id']),
            )
            return row['command']

    def pending_command_count(self, device_id: str) -> int:
        """Return how many unclaimed commands are queued for a device."""
        with self._lock, self._conn() as conn:
            return conn.execute(
                "SELECT COUNT(*) FROM commands WHERE device_id = ? AND claimed_at IS NULL",
                (device_id,),
            ).fetchone()[0]

    def delete_device(self, device_id: str, *, revoked_generation=None) -> bool:
        """Remove a device and all its reports/commands. Returns True if found."""
        with self._lock, self._conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            if revoked_generation is not None and (type(revoked_generation) is not int
                                                    or revoked_generation <= 0):
                raise ValueError('invalid revocation generation')
            device = conn.execute("""SELECT client_org_id, agent_credential_generation
                FROM devices WHERE device_id=?""", (device_id,)).fetchone()
            generation = max(revoked_generation or 0,
                             (device['agent_credential_generation'] or 0) if device else 0)
            conn.execute("""INSERT INTO device_credential_tombstones
                (device_id, revoked_generation, client_org_id) VALUES (?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    revoked_generation=MAX(revoked_generation, excluded.revoked_generation),
                    client_org_id=COALESCE(excluded.client_org_id, client_org_id)""",
                (device_id, generation, device['client_org_id'] if device else None))
            cur = conn.execute("DELETE FROM reports WHERE device_id = ?", (device_id,))
            conn.execute("DELETE FROM commands WHERE device_id = ?", (device_id,))
            conn.execute("DELETE FROM network_assets WHERE reporter_device_id = ?", (device_id,))
            conn.execute("DELETE FROM endpoint_ai_inventory WHERE device_id = ?", (device_id,))
            conn.execute("DELETE FROM agent_identity_registry WHERE device_id = ?", (device_id,))
            conn.execute("DELETE FROM endpoint_ai_snapshots WHERE device_id = ?", (device_id,))
            conn.execute("DELETE FROM mcp_servers WHERE reporter_device_id = ?", (device_id,))
            conn.execute("DELETE FROM devices WHERE device_id = ?", (device_id,))
            return cur.rowcount > 0

    def upsert_network_asset(self, reporter_device_id: str, ip_address: str,
                              mac_address: str = '', interface: str = '', source: str = '',
                              hostname: str = '', port: int = 0, service: str = '', *, trusted_scope=None) -> None:
        """Upsert one passive neighbor-cache observation; no AI inventory overlap."""
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            self._assert_agent_scope(conn, reporter_device_id, trusted_scope)
            conn.execute("""INSERT INTO network_assets
                (reporter_device_id, ip_address, mac_address, interface, source, hostname, port, service, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(reporter_device_id, ip_address, mac_address, interface, source) DO UPDATE SET
                    hostname=excluded.hostname, service=excluded.service, last_seen=excluded.last_seen""",
                (reporter_device_id, ip_address, mac_address, interface, source, hostname, port, service, now, now))

    def list_network_assets(self, client_org_id: str | None = None) -> list[dict]:
        """List assets only through their reporting device's client-org assignment."""
        query = """SELECT n.id, n.ip_address, n.mac_address, n.interface, n.source, n.hostname, n.port, n.service,
                   n.first_seen, n.last_seen, n.reporter_device_id, d.hostname AS reporter_hostname,
                   d.client_org_id FROM network_assets n JOIN devices d ON d.device_id=n.reporter_device_id"""
        params: tuple = ()
        if client_org_id == '':
            query += ' WHERE d.client_org_id IS NULL'
        elif client_org_id is not None:
            query += ' WHERE d.client_org_id = ?'
            params = (client_org_id,)
        query += ' ORDER BY n.last_seen DESC'
        with self._lock, self._conn() as conn:
            return [dict(r) for r in conn.execute(query, params).fetchall()]

    def record_network_asset_scan(self, reporter_device_id: str, scan_type: str, scope: str,
                                  status: str, detail: str, *, trusted_scope=None) -> None:
        with self._lock, self._conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            self._assert_agent_scope(conn, reporter_device_id, trusted_scope)
            conn.execute("INSERT INTO network_asset_scans "
                         "(reporter_device_id, scan_type, scope, status, detail, completed_at) VALUES (?,?,?,?,?,?)",
                         (reporter_device_id, scan_type, scope, status, detail, int(time.time())))

    def list_network_asset_scans(self, client_org_id: str | None = None) -> list[dict]:
        query = """SELECT s.*, d.hostname AS reporter_hostname, d.client_org_id
                   FROM network_asset_scans s JOIN devices d ON d.device_id=s.reporter_device_id"""
        params: tuple = ()
        if client_org_id == '':
            query += ' WHERE d.client_org_id IS NULL'
        elif client_org_id is not None:
            query += ' WHERE d.client_org_id = ?'
            params = (client_org_id,)
        query += ' ORDER BY s.completed_at DESC LIMIT 50'
        with self._lock, self._conn() as conn:
            return [dict(r) for r in conn.execute(query, params).fetchall()]

    # ── Endpoint AI inventory (shadow AI discovery + GxP risk scoring) ──────

    def upsert_endpoint_ai_inventory(self, device_id: str, hostname: str,
                                     entries: list[dict], *, record_snapshot: bool = False,
                                     trusted_scope=None) -> int | None:
        """Upsert a batch of endpoint AI inventory entries for a device.

        Each entry must contain: tool_name, tool_category, governance_status,
        install_path, source, running, risk_score, risk_band, risk_dimensions.
        Canonical calls atomically append bounded operational snapshot history,
        receipts and assessments and return a server-owned snapshot ID. Legacy
        calls return None and invalidate current technical claims.
        Only incoming tools on registered devices earn assessment revisions;
        absent tools are invalidated by membership without cloning history.
        """
        with self._lock, self._conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            now = int(time.time())
            self._assert_agent_scope(conn, device_id, trusted_scope)
            device = conn.execute('SELECT client_org_id, platform FROM devices WHERE device_id=?',
                                  (device_id,)).fetchone()
            assessment_org = device['client_org_id'] if device else None
            registry_org = assessment_org or ''
            snapshot_id = None
            if record_snapshot:
                names = [entry['tool_name'] for entry in entries]
                if len(set(names)) != len(names):
                    raise ValueError('duplicate tool_name in canonical snapshot')
                from connectors.endpoint_technical_assessment import (
                    MODEL_VERSION, evaluate_technical_evidence,
                    empty_technical_assessment, validate_technical_evidence,
                    present_technical_assessment,
                )
                digest = hashlib.sha256(json.dumps(
                    sorted(entries, key=lambda e: e['tool_name']), sort_keys=True,
                    separators=(',', ':'), allow_nan=False).encode()).hexdigest()
                snapshot_id = conn.execute("""INSERT INTO endpoint_ai_snapshots
                    (device_id, received_at, payload_digest) VALUES (?, ?, ?)""",
                    (device_id, now, digest)).lastrowid
            conn.execute("""UPDATE endpoint_ai_inventory
                SET last_snapshot_id=?, present_in_snapshot=0 WHERE device_id=?""",
                (snapshot_id, device_id))
            current_registry_ids = set()
            if record_snapshot:
                current_registry_ids = {r['id'] for r in conn.execute(
                    """SELECT id FROM agent_identity_registry WHERE device_id=? AND client_org_id=?
                       AND identity_key LIKE 'endpoint-tool:%' AND is_current=1""",
                    (device_id, registry_org))}
                conn.execute("""UPDATE agent_identity_registry SET is_current=0
                    WHERE device_id=? AND client_org_id=? AND identity_key LIKE 'endpoint-tool:%'""",
                    (device_id, registry_org))
            seen_names = set()
            retained_registry_ids = set()
            evidence_by_name = {}
            for e in entries:
                tool_name = e['tool_name']
                seen_names.add(tool_name)
                dims_json = json.dumps(e.get('risk_dimensions', {}))
                provenance_json = (json.dumps(e['risk_provenance'])
                                   if 'risk_provenance' in e else None)
                conn.execute("""INSERT INTO endpoint_ai_inventory
                    (device_id, hostname, tool_name, tool_category, governance_status,
                     install_path, source, running, risk_score, risk_band,
                     risk_dimensions_json, risk_provenance_json, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(device_id, tool_name) DO UPDATE SET
                        hostname=excluded.hostname,
                        tool_category=excluded.tool_category,
                        governance_status=excluded.governance_status,
                        install_path=excluded.install_path,
                        source=excluded.source,
                        running=excluded.running,
                        risk_score=excluded.risk_score,
                        risk_band=excluded.risk_band,
                        risk_dimensions_json=excluded.risk_dimensions_json,
                        risk_provenance_json=excluded.risk_provenance_json,
                        last_seen=excluded.last_seen""",
                    (device_id, hostname, tool_name,
                     e.get('tool_category', ''), e.get('governance_status', 'shadow'),
                     e.get('install_path', ''), e.get('source', ''),
                     1 if e.get('running') else 0,
                      e['risk_score'], e.get('risk_band', ''),
                     dims_json, provenance_json, now, now))
                conn.execute("""UPDATE endpoint_ai_inventory
                    SET last_snapshot_id=?, present_in_snapshot=?
                    WHERE device_id=? AND tool_name=?""",
                    (snapshot_id, int(record_snapshot), device_id, tool_name))
                inventory_id = conn.execute("""SELECT id FROM endpoint_ai_inventory
                                             WHERE device_id=? AND tool_name=?""",
                                            (device_id, tool_name)).fetchone()['id']
                location = json.dumps({
                    'hostname': hostname, 'platform': device['platform'] if device else '',
                    'source': e.get('source', ''), 'install_path': e.get('install_path', ''),
                }, separators=(',', ':'))
                evidence = json.dumps([
                    {'kind': 'endpoint_ai_inventory', 'id': inventory_id},
                    *([{'kind': 'endpoint_ai_snapshot', 'id': snapshot_id}] if snapshot_id else []),
                ], separators=(',', ':'))
                previous = conn.execute('''SELECT id, agent_type, endpoint_location_json, approval_status, is_current
                    FROM agent_identity_registry WHERE client_org_id=? AND device_id=? AND identity_key=?''',
                    (registry_org, device_id, 'endpoint-tool:' + tool_name)).fetchone()
                if previous:
                    retained_registry_ids.add(previous['id'])
                reappeared = bool(previous and
                    (previous['id'] not in current_registry_ids if record_snapshot
                     else not previous['is_current']))
                if (previous and previous['approval_status'] == 'approved'
                        and (reappeared
                             or previous['agent_type'] != e.get('tool_category', '')
                             or previous['endpoint_location_json'] != location)):
                    conn.execute('''INSERT INTO agent_identity_registry_audit
                        (registry_id, field_name, old_value, new_value, changed_by, changed_at, event_seq)
                        VALUES (?, 'approval_status', 'approved', 'under_review', 'system:endpoint-change', ?, ?)''',
                        (previous['id'], now, self._allocate_audit_seq(conn)))
                    conn.execute("UPDATE agent_identity_registry SET approval_status='under_review' WHERE id=?",
                                 (previous['id'],))
                conn.execute("""INSERT INTO agent_identity_registry
                    (client_org_id, device_id, identity_key, agent_name, agent_type,
                     endpoint_location_json, evidence_refs_json, first_seen, last_seen, updated_at)
                    SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE ?
                    ON CONFLICT(client_org_id, device_id, identity_key) DO UPDATE SET
                     agent_name=excluded.agent_name, agent_type=excluded.agent_type,
                     endpoint_location_json=excluded.endpoint_location_json,
                     evidence_refs_json=excluded.evidence_refs_json,
                     last_seen=excluded.last_seen, updated_at=excluded.updated_at, is_current=1,
                     observation_revision=observation_revision+1""",
                    (registry_org, device_id, 'endpoint-tool:' + tool_name, tool_name,
                     e.get('tool_category', ''), location, evidence, now, now, now, int(device is not None)))
                if device is not None and reappeared:
                    conn.execute('''INSERT INTO agent_identity_registry_audit
                        (registry_id, field_name, old_value, new_value, changed_by, changed_at, event_seq)
                        VALUES (?, 'is_current', '0', '1', 'system:endpoint-change', ?, ?)''',
                        (previous['id'], now, self._allocate_audit_seq(conn)))
                evidence_by_name[tool_name] = e.get('technical_evidence')
            if record_snapshot:
                retired_ids = sorted(current_registry_ids - retained_registry_ids)
                if retired_ids:
                    start_seq = self._allocate_audit_seq(conn, count=len(retired_ids))
                    conn.executemany('''INSERT INTO agent_identity_registry_audit
                        (registry_id, field_name, old_value, new_value, changed_by, changed_at, event_seq)
                        VALUES (?, 'is_current', '1', '0', 'system:endpoint-change', ?, ?)''',
                        ((registry_id, now, start_seq + i)
                         for i, registry_id in enumerate(retired_ids)))
            # Mark tools not in this snapshot as not running
            if seen_names:
                placeholders = ','.join('?' * len(seen_names))
                conn.execute(
                    f"UPDATE endpoint_ai_inventory SET running=0 WHERE device_id=? AND tool_name NOT IN ({placeholders})",
                    (device_id, *seen_names))
            else:
                conn.execute(
                    "UPDATE endpoint_ai_inventory SET running=0 WHERE device_id=?",
                    (device_id,))
            if record_snapshot and device is not None and seen_names:
                for row in conn.execute(f"""SELECT id, tool_name, technical_observed_at,
                        technical_expires_at FROM endpoint_ai_inventory
                        WHERE device_id=? AND tool_name IN ({placeholders})""",
                                        (device_id, *seen_names)):
                    evidence = evidence_by_name.get(row['tool_name'])
                    # Only validated, bounded observations cross the persistence boundary.
                    if evidence is not None:
                        evidence = validate_technical_evidence(evidence)
                    observed_at = evidence.get('observed_at') if evidence else None
                    reason = None
                    if evidence is None:
                        reason = 'evidence_missing'
                    elif (row['technical_observed_at'] is not None
                          and observed_at < row['technical_observed_at']):
                        reason = 'observation_out_of_order'
                    if reason is not None:
                        assessment = empty_technical_assessment(reason=reason)
                        assessment['reason'] = reason
                    else:
                        assessment = evaluate_technical_evidence(evidence, received_at=now, now=now)
                        # Even a tolerated future clock offset must not extend a
                        # replay's original expiry. Keep this across history pruning.
                        if (observed_at == row['technical_observed_at']
                                and row['technical_expires_at'] is not None
                                and assessment.get('expires_at') is not None):
                            assessment['expires_at'] = min(
                                assessment['expires_at'], row['technical_expires_at'])
                            assessment = present_technical_assessment(assessment, now=now)
                        if (assessment.get('observed_at') is not None
                                and assessment['status'] != 'Stale'
                                and (observed_at != row['technical_observed_at']
                                     or assessment['expires_at'] != row['technical_expires_at'])):
                            conn.execute("""UPDATE endpoint_ai_inventory
                                SET technical_observed_at=?, technical_expires_at=? WHERE id=?""",
                                (observed_at, assessment['expires_at'], row['id']))
                    conn.execute("""INSERT INTO endpoint_ai_technical_assessments
                        (inventory_id, snapshot_id, client_org_id, model_version,
                         status, score, coverage, observed_at, evidence_json, assessment_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (row['id'], snapshot_id, assessment_org, MODEL_VERSION, assessment['status'],
                         assessment['score'], assessment['coverage']['evaluated'], observed_at,
                         json.dumps(evidence, separators=(',', ':')),
                         json.dumps(assessment, separators=(',', ':'))))
            if record_snapshot:
                conn.execute("""INSERT INTO inventory_receipts
                    (device_id, received_at, tool_count, delivery_status, empty_snapshot)
                    VALUES (?, ?, ?, 'ok', ?)""", (device_id, now, len(entries), int(not entries)))
                # Operational history only, pruned on ingestion, never on reads.
                conn.execute("""DELETE FROM endpoint_ai_snapshots WHERE device_id=? AND id NOT IN
                    (SELECT id FROM endpoint_ai_snapshots WHERE device_id=? ORDER BY id DESC LIMIT 100)""",
                    (device_id, device_id))
            return snapshot_id

    def get_endpoint_technical_assessments(self, *, inventory_ids=None,
                                          client_org_id=None, now=None) -> dict:
        """Present one stored current revision per scoped row; never evaluate or write."""
        return dict(self._iter_endpoint_technical_assessments(
            inventory_ids=inventory_ids, client_org_id=client_org_id, now=now))

    def _iter_endpoint_technical_assessments(self, *, inventory_ids=None,
                                            client_org_id=None, now=None):
        """Stream validated public rows; callers must fully consume the iterator."""
        from connectors.endpoint_technical_assessment import (
            empty_technical_assessment, present_technical_assessment,
        )
        ids = None if inventory_ids is None else sorted({
            value for value in inventory_ids
            if type(value) is int and 0 < value <= 9223372036854775807})
        if ids == []:
            return
        query = """SELECT e.id, e.last_snapshot_id, e.present_in_snapshot,
                   d.client_org_id AS current_org, a.client_org_id AS assessed_org,
                   a.snapshot_id, a.id AS assessment_id, a.assessment_json,
                   s.received_at AS snapshot_received_at
            FROM endpoint_ai_inventory e JOIN devices d ON d.device_id=e.device_id
            LEFT JOIN endpoint_ai_technical_assessments a ON a.id=(
                SELECT MAX(r.id) FROM endpoint_ai_technical_assessments r WHERE r.inventory_id=e.id)
            LEFT JOIN endpoint_ai_snapshots s ON s.id=a.snapshot_id AND s.device_id=e.device_id
            WHERE 1=1"""
        params = []
        if client_org_id == '':
            query += " AND COALESCE(d.client_org_id, '')=''"
        elif client_org_id is not None:
            query += ' AND d.client_org_id=?'
            params.append(client_org_id)
        now = int(time.time()) if now is None else now
        chunks = (None,) if ids is None else (ids[i:i + 500] for i in range(0, len(ids), 500))
        # A private WAL reader pins one snapshot across chunks without blocking
        # ingestion on the store mutex while presenting or yielding each row.
        with closing(self._conn()) as conn, conn:
            conn.execute('PRAGMA query_only=ON')
            conn.execute('BEGIN')
            for chunk in chunks:
                filtered_query = query
                filtered_params = params
                if chunk is not None:
                    filtered_query += ' AND e.id IN (' + ','.join('?' for _ in chunk) + ')'
                    filtered_params = [*params, *chunk]
                for row in conn.execute(filtered_query, filtered_params):
                    if row['snapshot_id'] is not None and row['current_org'] != row['assessed_org']:
                        public = empty_technical_assessment(reason='scope_mismatch')
                        public['reason'] = 'scope_mismatch'
                    elif row['present_in_snapshot'] != 1:
                        public = empty_technical_assessment(reason='not_present')
                        public['reason'] = 'not_in_snapshot'
                    elif row['assessment_json'] is None or row['last_snapshot_id'] is None:
                        public = empty_technical_assessment(reason='snapshot_mismatch')
                        public['reason'] = 'snapshot_unavailable'
                    else:
                        try:
                            stored = json.loads(row['assessment_json'])
                        except (ValueError, TypeError, RecursionError):
                            stored = {}
                        if type(stored) is not dict:
                            stored = {}
                        public = present_technical_assessment(
                            stored, now=now,
                            scope_matches=row['current_org'] == row['assessed_org'],
                            snapshot_matches=row['last_snapshot_id'] == row['snapshot_id'],
                            present=bool(row['present_in_snapshot']))
                        if row['last_snapshot_id'] != row['snapshot_id']:
                            public['reason'] = 'snapshot_mismatch'
                        elif (public['status'] == 'NotAssessed' and stored.get('reason') in (
                                'unknown_device', 'evidence_missing', 'observation_out_of_order')
                                and not any(r['code'] == 'invalid_evidence' for r in public['results'])):
                            public['reason'] = stored['reason']
                        # Trace the actual server rows, never JSON-supplied provenance.
                        public.pop('evidence_reference', None)
                        if (row['last_snapshot_id'] == row['snapshot_id']
                                and all(type(row[key]) is int and 1 <= row[key] <= 9223372036854775807
                                        for key in ('snapshot_id', 'assessment_id'))
                                and type(row['snapshot_received_at']) is int
                                and 0 <= row['snapshot_received_at'] <= 253402300799):
                            public['evidence_reference'] = {
                                'snapshot_id': row['snapshot_id'],
                                'assessment_id': row['assessment_id'],
                                'received_at': row['snapshot_received_at'],
                            }
                    yield row['id'], public

    def get_endpoint_technical_assessment_summary(self, client_org_id=None, now=None) -> dict:
        """Full-scope technical namespace, separate from overall-risk summaries."""
        summary = {'total': 0, 'by_status': dict.fromkeys(
            ('NotAssessed', 'Partial', 'FindingsObserved', 'NoFindingsObserved', 'Stale'), 0),
            'by_score_band': dict.fromkeys(('HIGH', 'MODERATE', 'LOW', 'NO_FINDINGS'), 0),
            'coverage': {'evaluated': 0, 'total': 0}}
        for _, assessment in self._iter_endpoint_technical_assessments(client_org_id=client_org_id, now=now):
            summary['total'] += 1
            summary['by_status'][assessment['status']] += 1
            band = assessment.get('band')
            if band in summary['by_score_band']:
                summary['by_score_band'][band] += 1
            coverage = assessment.get('coverage', {})
            summary['coverage']['evaluated'] += coverage.get('evaluated', 0)
            summary['coverage']['total'] += coverage['total']
        return summary

    def record_inventory_receipt(self, device_id: str, tool_count: int,
                                 delivery_status: str = 'ok',
                                 empty_snapshot: bool = False) -> None:
        """Record a device-bound delivery receipt for an accepted inventory push.

        Provides observability for inventory delivery: every accepted
        /api/agent/ai-inventory ingest writes a row bound to the reporting
        device so missing or empty snapshots are auditable over time.
        """
        if not isinstance(device_id, str) or not device_id:
            raise ValueError('device_id is required')
        if not isinstance(tool_count, int) or tool_count < 0:
            raise ValueError('tool_count must be a non-negative integer')
        if delivery_status not in ('ok', 'failed'):
            delivery_status = 'ok'
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute(
                """INSERT INTO inventory_receipts
                   (device_id, received_at, tool_count, delivery_status, empty_snapshot)
                   VALUES (?, ?, ?, ?, ?)""",
                (device_id, now, tool_count, delivery_status,
                 1 if empty_snapshot else 0))

    def list_inventory_receipts(self, device_id: str, limit: int = 50) -> list[dict]:
        """Return the most recent inventory delivery receipts for a device."""
        if not isinstance(device_id, str) or not device_id:
            return []
        if not isinstance(limit, int) or limit < 1:
            limit = 50
        if limit > 500:
            limit = 500
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                """SELECT device_id, received_at, tool_count, delivery_status, empty_snapshot
                   FROM inventory_receipts WHERE device_id = ?
                   ORDER BY received_at DESC, id DESC LIMIT ?""",
                (device_id, limit)).fetchall()
        return [dict(r) for r in rows]

    def set_endpoint_ai_governance(self, inventory_id: int, status: str | None,
                                   changed_by: str, actor_role: str = '',
                                   client_org_id: str | None = None) -> bool:
        """Set exact-name policy in the selected row's org, within read scope.

        None status removes policy; audit old/new statuses describe overrides,
        not potentially differing agent classifications on individual devices.
        """
        if type(inventory_id) is not int or not 0 < inventory_id <= 9223372036854775807:
            raise ValueError('inventory_id must be a positive SQLite integer')
        if status is not None and status not in ('sanctioned', 'tolerated', 'shadow', 'restricted'):
            raise ValueError('invalid endpoint AI governance status')
        query = """SELECT e.tool_name, COALESCE(d.client_org_id, '') AS client_org_id
                   FROM endpoint_ai_inventory e
                   JOIN devices d ON d.device_id=e.device_id
                   WHERE e.id=?"""
        params: list = [inventory_id]
        if client_org_id is not None:
            query += " AND COALESCE(d.client_org_id, '')=?"
            params.append(client_org_id)
        with self._lock, self._conn() as conn:
            # Lock before resolving the device's org, including across store instances.
            conn.execute('BEGIN IMMEDIATE')
            row = conn.execute(query, params).fetchone()
            if row is None:
                return False
            target = (row['client_org_id'], row['tool_name'])
            old = conn.execute("""SELECT governance_status
                FROM endpoint_ai_governance_overrides
                WHERE client_org_id=? AND tool_name=?""", target).fetchone()
            if status is None:
                conn.execute("""DELETE FROM endpoint_ai_governance_overrides
                    WHERE client_org_id=? AND tool_name=?""", target)
            else:
                conn.execute("""INSERT INTO endpoint_ai_governance_overrides
                    (client_org_id, tool_name, governance_status) VALUES (?, ?, ?)
                    ON CONFLICT(client_org_id, tool_name) DO UPDATE SET
                        governance_status=excluded.governance_status""", (*target, status))
            conn.execute("""INSERT INTO endpoint_ai_governance_audit
                (inventory_id, client_org_id, tool_name, old_status, new_status,
                 changed_by, actor_role, changed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (inventory_id, *target, old['governance_status'] if old else None,
                 status, changed_by, actor_role, int(time.time())))
        return True

    def list_endpoint_ai_governance_audit(self, client_org_id: str | None = None,
                                         limit: int = 100) -> list[dict]:
        """List newest policy changes, with None meaning all orgs and '' unassigned."""
        query = 'SELECT * FROM endpoint_ai_governance_audit'
        params: list = []
        if client_org_id is not None:
            query += ' WHERE client_org_id=?'
            params.append(client_org_id)
        query += ' ORDER BY id DESC LIMIT ?'
        params.append(max(1, min(limit, 500)))
        with self._lock, self._conn() as conn:
            return [dict(r) for r in conn.execute(query, params).fetchall()]

    def list_endpoint_ai_inventory(self, client_org_id: str | None = None,
                                   limit: int | None = 200, offset: int = 0) -> list[dict]:
        """List endpoint AI inventory entries, scoped by reporting device's client org.

        Integer limits default to 200 and are capped at 500 rows. Explicit None
        returns a full snapshot for internal exports, ignoring offset.
        """
        query = """SELECT e.id, e.device_id, e.hostname, e.tool_name, e.tool_category,
                          COALESCE(o.governance_status, e.governance_status) AS governance_status,
                          e.governance_status AS reported_governance_status,
                          o.governance_status AS governance_override,
                          e.install_path, e.source, e.running,
                          e.risk_score, e.risk_band, e.risk_dimensions_json, e.risk_provenance_json,
                          e.first_seen, e.last_seen,
                          d.client_org_id, d.platform
                   FROM endpoint_ai_inventory e
                   JOIN devices d ON d.device_id=e.device_id
                   LEFT JOIN endpoint_ai_governance_overrides o
                     ON o.client_org_id=COALESCE(d.client_org_id, '')
                     AND o.tool_name=e.tool_name"""
        params: list = []
        if client_org_id == '':
            query += " WHERE COALESCE(d.client_org_id, '')=''"
        elif client_org_id is not None:
            query += ' WHERE d.client_org_id = ?'
            params.append(client_org_id)
        query += ' ORDER BY e.last_seen DESC, e.tool_name ASC, e.device_id ASC, e.id ASC'
        if limit is not None:
            query += ' LIMIT ? OFFSET ?'
            params.extend([max(1, min(limit, 500)), max(0, offset)])
        with self._lock, self._conn() as conn:
            return [dict(r) for r in conn.execute(query, tuple(params)).fetchall()]

    def count_endpoint_ai_inventory(self, client_org_id: str | None = None) -> int:
        """Return total count of endpoint AI inventory entries (for pagination)."""
        query = """SELECT COUNT(*) FROM endpoint_ai_inventory e
                   JOIN devices d ON d.device_id=e.device_id"""
        params: tuple = ()
        if client_org_id == '':
            query += " WHERE COALESCE(d.client_org_id, '')=''"
        elif client_org_id is not None:
            query += ' WHERE d.client_org_id = ?'
            params = (client_org_id,)
        with self._lock, self._conn() as conn:
            return conn.execute(query, params).fetchone()[0]

    def list_endpoint_ai_inventory_summary(self, client_org_id: str | None = None) -> dict:
        """Return governance and unassessed risk counts, plus reported band context.

        Uses SQL aggregation to avoid loading all rows into memory and to
        ensure a consistent snapshot under the lock. Stored agent heuristics
        are not server-owned assessments, regardless of reported provenance.
        """
        where = ""
        params: tuple = ()
        if client_org_id == '':
            where = " WHERE COALESCE(d.client_org_id, '')=''"
        elif client_org_id is not None:
            where = ' WHERE d.client_org_id = ?'
            params = (client_org_id,)
        query = f"""SELECT
                        COUNT(*) AS total,
                        SUM(CASE WHEN e.running=1 THEN 1 ELSE 0 END) AS running,
                        SUM(CASE WHEN COALESCE(o.governance_status, e.governance_status)='sanctioned' THEN 1 ELSE 0 END) AS sanctioned,
                        SUM(CASE WHEN COALESCE(o.governance_status, e.governance_status)='tolerated' THEN 1 ELSE 0 END) AS tolerated,
                        SUM(CASE WHEN COALESCE(o.governance_status, e.governance_status)='shadow' THEN 1 ELSE 0 END) AS shadow,
                        SUM(CASE WHEN COALESCE(o.governance_status, e.governance_status)='restricted' THEN 1 ELSE 0 END) AS restricted,
                        SUM(CASE WHEN e.risk_band='CRITICAL' THEN 1 ELSE 0 END) AS critical,
                        SUM(CASE WHEN e.risk_band='HIGH' THEN 1 ELSE 0 END) AS high,
                        SUM(CASE WHEN e.risk_band='MEDIUM' THEN 1 ELSE 0 END) AS medium,
                        SUM(CASE WHEN e.risk_band='LOW' THEN 1 ELSE 0 END) AS low
                   FROM endpoint_ai_inventory e
                   JOIN devices d ON d.device_id=e.device_id
                   LEFT JOIN endpoint_ai_governance_overrides o
                     ON o.client_org_id=COALESCE(d.client_org_id, '')
                     AND o.tool_name=e.tool_name{where}"""
        with self._lock, self._conn() as conn:
            row = conn.execute(query, params).fetchone()
            return {
                'total': row['total'] or 0,
                'running': row['running'] or 0,
                'by_governance': {
                    'sanctioned': row['sanctioned'] or 0,
                    'tolerated': row['tolerated'] or 0,
                    'shadow': row['shadow'] or 0,
                    'restricted': row['restricted'] or 0,
                },
                'assessment_status': NOT_ASSESSED,
                'by_risk_band': unassessed_risk_counts(row['total'] or 0),
                'by_reported_risk_band': {
                    'CRITICAL': row['critical'] or 0,
                    'HIGH': row['high'] or 0,
                    'MEDIUM': row['medium'] or 0,
                    'LOW': row['low'] or 0,
                },
            }

    def delete_device_endpoint_ai_inventory(self, device_id: str) -> None:
        """Delete all endpoint AI inventory entries for a device (used on device removal)."""
        with self._lock, self._conn() as conn:
            conn.execute("DELETE FROM endpoint_ai_inventory WHERE device_id=?", (device_id,))
            conn.execute("DELETE FROM agent_identity_registry WHERE device_id=? AND identity_key LIKE 'endpoint-tool:%'", (device_id,))

    def list_agent_identity_registry(self, client_org_id: str | None = None,
                                     limit: int = 200, offset: int = 0) -> list[dict]:
        query = '''SELECT r.* FROM agent_identity_registry r
                   JOIN devices d ON d.device_id=r.device_id
                    AND COALESCE(d.client_org_id, '')=r.client_org_id WHERE r.is_current=1'''
        params: list = []
        if client_org_id is not None:
            query += ' AND r.client_org_id=?'
            params.append(client_org_id)
        query += ' ORDER BY r.last_seen DESC, r.agent_name ASC, r.id ASC LIMIT ? OFFSET ?'
        params.extend([max(1, min(limit, 500)), max(0, offset)])
        with self._lock, self._conn() as conn:
            rows = [dict(row) for row in conn.execute(query, params).fetchall()]
            now = int(time.time())
        for row in rows:
            row['record_kind'] = 'mcp_server' if row['identity_key'].startswith('mcp-server:') else 'endpoint_tool'
            row['observation_stale'] = bool(row['record_kind'] == 'mcp_server' and
                (row['last_seen'] > now or row['last_seen'] < now - MCP_REGISTRY_FRESHNESS_SECONDS))
            if row['observation_stale'] and row['approval_status'] == 'approved':
                row['approval_status'] = 'under_review'
            for field, fallback in (('endpoint_location_json', {}), ('mcp_servers_json', []),
                                    ('credential_metadata_json', {}), ('evidence_refs_json', [])):
                row[field.removesuffix('_json')] = json.loads(row.pop(field, '')) if row.get(field) else fallback
        return rows

    def _allocate_audit_seq(self, conn: sqlite3.Connection, count: int = 1) -> int:
        """Atomically reserve ``count`` global audit sequence values.

        Returns the first allocated value; the reserved range is
        ``[first, first + count)``. Callers assign ``first + i`` to the i-th
        row so multi-row inserts receive distinct, monotonically increasing
        sequences within the same transaction.
        """
        if count < 1:
            raise ValueError('count must be positive')
        current = conn.execute('SELECT next_value FROM audit_event_seq').fetchone()[0]
        conn.execute('UPDATE audit_event_seq SET next_value=? WHERE next_value=?',
                     (current + count, current))
        return current

    def prune_agent_registry_audit(self, *, now: int | None = None) -> int:
        """Remove unheld audit events one year after the associated identity was deleted."""
        cutoff = (int(time.time()) if now is None else now) - 365 * 86400
        with self._lock, self._conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            return conn.execute('''DELETE FROM agent_identity_registry_audit_archive
                WHERE archived_at>0 AND archived_at<? AND legal_hold=0
                  AND NOT EXISTS (SELECT 1 FROM agent_registry_audit_holds h
                                  WHERE h.client_org_id=agent_identity_registry_audit_archive.client_org_id)''',
                                (cutoff,)).rowcount

    def set_agent_registry_audit_hold(self, client_org_id: str, enabled: bool, changed_by: str) -> bool:
        """Set an organization-wide hold, serialized with archive pruning."""
        if not isinstance(client_org_id, str) or type(enabled) is not bool or not changed_by:
            raise ValueError('invalid legal hold')
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            existing = conn.execute('SELECT 1 FROM agent_registry_audit_holds WHERE client_org_id=?',
                                    (client_org_id,)).fetchone() is not None
            if existing == enabled:
                return False
            if enabled:
                conn.execute('INSERT INTO agent_registry_audit_holds VALUES (?, ?, ?)',
                             (client_org_id, changed_by, now))
            else:
                conn.execute('DELETE FROM agent_registry_audit_holds WHERE client_org_id=?', (client_org_id,))
            conn.execute('''INSERT INTO agent_registry_audit_hold_events
                (client_org_id, enabled, changed_by, changed_at, event_seq) VALUES (?, ?, ?, ?, ?)''',
                         (client_org_id, int(enabled), changed_by, now,
                          self._allocate_audit_seq(conn)))
            return True

    def list_agent_registry_audit(self, client_org_id: str, limit: int = 200, offset: int = 0,
                                  cursor: int | None = None) -> list[dict]:
        """Read scoped events ordered by the persisted global event sequence.

        Same-second events across the live, archive, and hold tables are sorted
        by ``event_seq`` (allocated atomically at insert time) so the order is
        stable across archive moves and pagination; ``changed_at DESC`` is a
        secondary tie-breaker for human readability. ``event_seq=0`` rows were
        written by old-version processes that predate the column: they sort last
        and their relative order is undefined. When ``cursor`` is provided, only
        rows with ``event_seq < cursor`` are returned, enabling stable cursor
        pagination; ``offset`` is retained for backward compatibility.
        """
        if not isinstance(client_org_id, str):
            raise ValueError('explicit organization required')
        with self._lock, self._conn() as conn:
            rows = conn.execute('''SELECT client_org_id, device_id, identity_key, field_name,
                    old_value, new_value, changed_by, changed_at, archived, event_seq FROM (
                    SELECT r.client_org_id, r.device_id, r.identity_key, a.field_name,
                           a.old_value, a.new_value, a.changed_by, a.changed_at, 0 AS archived,
                           0 AS source_order, a.id AS source_id, a.event_seq AS event_seq
                    FROM agent_identity_registry_audit a
                    JOIN agent_identity_registry r ON r.id=a.registry_id WHERE r.client_org_id=?
                    UNION ALL
                    SELECT client_org_id, device_id, identity_key, field_name,
                           old_value, new_value, changed_by, changed_at, 1 AS archived,
                           1 AS source_order, id AS source_id, event_seq AS event_seq
                    FROM agent_identity_registry_audit_archive WHERE client_org_id=?
                    UNION ALL
                    SELECT client_org_id, '', '', 'legal_hold', '',
                           CASE enabled WHEN 1 THEN 'enabled' ELSE 'released' END,
                           changed_by, changed_at, 0, 2 AS source_order, id AS source_id,
                           event_seq AS event_seq
                    FROM agent_registry_audit_hold_events WHERE client_org_id=?
                ) WHERE ? IS NULL OR event_seq < ?
                ORDER BY event_seq DESC, changed_at DESC LIMIT ? OFFSET ?''',
                (client_org_id, client_org_id, client_org_id, cursor, cursor,
                 max(1, min(limit, 500)), max(0, offset))).fetchall()
            return [dict(row) for row in rows]

    def agent_registry_audit_hold_active(self, client_org_id: str) -> bool:
        with self._lock, self._conn() as conn:
            return conn.execute('SELECT 1 FROM agent_registry_audit_holds WHERE client_org_id=?',
                                (client_org_id,)).fetchone() is not None

    def expire_stale_mcp_approvals(self, *, now: int | None = None) -> int:
        """Audit and invalidate approvals whose MCP observation is no longer fresh."""
        with self._lock, self._conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            now = int(time.time()) if now is None else now
            condition = '''identity_key LIKE 'mcp-server:%' AND is_current=1 AND approval_status='approved'
                           AND (last_seen<? OR last_seen>?)'''
            params = (now - MCP_REGISTRY_FRESHNESS_SECONDS, now)
            conn.execute('''INSERT INTO agent_identity_registry_audit
                (registry_id, field_name, old_value, new_value, changed_by, changed_at, event_seq)
                SELECT id, 'approval_status', 'approved', 'under_review', 'system:mcp-expired', ?,
                       (SELECT next_value FROM audit_event_seq) + ROW_NUMBER() OVER (ORDER BY id) - 1
                FROM agent_identity_registry WHERE ''' + condition, (now, *params))
            conn.execute('UPDATE audit_event_seq SET next_value = next_value + ('
                         'SELECT COUNT(*) FROM agent_identity_registry WHERE ' + condition + ')',
                         params)
            return conn.execute("UPDATE agent_identity_registry SET approval_status='under_review', updated_at=?, observation_revision=observation_revision+1 WHERE "
                                + condition, (now, *params)).rowcount

    def update_agent_identity_registry(self, registry_id: int, *, owner: str, purpose: str,
                                       approval_status: str, changed_by: str,
                                       client_org_id: str | None = None,
                                       expected_revision: int | None = None,
                                       next_review_due_date=_UNSET) -> bool:
        if approval_status not in ('unapproved', 'under_review', 'approved'):
            raise ValueError('invalid approval status')
        if len(owner) > 256 or len(purpose) > 1024 or not changed_by:
            raise ValueError('invalid registry update')
        if next_review_due_date is not _UNSET and next_review_due_date is not None:
            if not isinstance(next_review_due_date, str) or not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', next_review_due_date):
                raise ValueError('invalid review date')
            date.fromisoformat(next_review_due_date)
        with self._lock, self._conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            now = int(time.time())
            query = '''SELECT r.owner, r.purpose, r.approval_status, r.next_review_due_date
                       FROM agent_identity_registry r JOIN devices d ON d.device_id=r.device_id
                        AND COALESCE(d.client_org_id, '')=r.client_org_id WHERE r.id=? AND r.is_current=1
                        AND (r.identity_key NOT LIKE 'mcp-server:%' OR r.last_seen BETWEEN ? AND ?)'''
            params: list = [registry_id, now - MCP_REGISTRY_FRESHNESS_SECONDS, now]
            if client_org_id is not None:
                query += ' AND r.client_org_id=?'
                params.append(client_org_id)
            if expected_revision is not None:
                query += ' AND r.observation_revision=?'
                params.append(expected_revision)
            previous = conn.execute(query, params).fetchone()
            if not previous:
                return False
            if next_review_due_date is _UNSET:
                next_review_due_date = previous['next_review_due_date']
            conn.execute('''UPDATE agent_identity_registry SET owner=?, purpose=?, approval_status=?,
                         next_review_due_date=?, updated_at=?, observation_revision=observation_revision+1 WHERE id=?''',
                         (owner, purpose, approval_status, next_review_due_date, now, registry_id))
            for field, value in (('owner', owner), ('purpose', purpose), ('approval_status', approval_status),
                                 ('next_review_due_date', next_review_due_date)):
                if previous[field] != value:
                    conn.execute('''INSERT INTO agent_identity_registry_audit
                        (registry_id, field_name, old_value, new_value, changed_by, changed_at, event_seq)
                        VALUES (?, ?, ?, ?, ?, ?, ?)''',
                                 (registry_id, field, previous[field] or '', value or '', changed_by, now,
                                  self._allocate_audit_seq(conn)))
            return True

    def upsert_shadow_device(self, reporter_device_id: str, reporter_hostname: str,
                             host: str, port: int, service: str, models: list,
                             source: str = 'network', detail: str = '', *, trusted_scope=None) -> bool:
        """Upsert a shadow device. Returns True if this is a brand-new discovery."""
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            self._assert_agent_scope(conn, reporter_device_id, trusted_scope)
            # New entries auto-approve if the service is on the global approved list
            globally_approved = conn.execute(
                "SELECT 1 FROM approved_services WHERE service=?", (service,)
            ).fetchone() is not None
            auto_status = 'approved' if globally_approved else 'unapproved'

            existing = conn.execute(
                "SELECT id FROM shadow_devices WHERE source=? AND reporter_device_id=? AND host=? AND port=?",
                (source, reporter_device_id, host, port)
            ).fetchone()
            is_new = existing is None
            conn.execute("""
                INSERT INTO shadow_devices
                    (reporter_device_id, reporter_hostname, host, port, service,
                     models_json, source, detail, first_seen, last_seen, dismissed,
                     approval_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                ON CONFLICT(source, reporter_device_id, host, port) DO UPDATE SET
                    reporter_hostname  = excluded.reporter_hostname,
                    service            = excluded.service,
                    models_json        = excluded.models_json,
                    detail             = excluded.detail,
                    last_seen          = excluded.last_seen,
                    dismissed          = 0
            """, (reporter_device_id, reporter_hostname, host, port, service,
                  json.dumps(models), source, detail, now, now, auto_status))
        return is_new

    def list_shadow_devices(self, max_age_days: int = 90) -> list[dict]:
        cutoff = int(time.time()) - (max_age_days * 86400)
        with self._lock, self._conn() as conn:
            rows = conn.execute("""
                SELECT id, reporter_device_id, reporter_hostname, host, port,
                       service, models_json, source, detail, first_seen, last_seen
                FROM shadow_devices
                WHERE dismissed = 0 AND last_seen >= ?
                ORDER BY source ASC, last_seen DESC
            """, (cutoff,)).fetchall()
        result = []
        for row in rows:
            d = dict(row)
            d['models'] = json.loads(d.pop('models_json', '[]'))
            result.append(d)
        return result

    def dismiss_shadow_device(self, shadow_id: int) -> bool:
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                "UPDATE shadow_devices SET dismissed = 1 WHERE id = ?", (shadow_id,)
            )
            return cur.rowcount > 0

    def dismiss_all_shadow_devices(self) -> int:
        with self._lock, self._conn() as conn:
            cur = conn.execute("UPDATE shadow_devices SET dismissed = 1 WHERE dismissed = 0")
            return cur.rowcount

    def shadow_device_count(self) -> int:
        with self._lock, self._conn() as conn:
            return conn.execute(
                "SELECT COUNT(*) FROM shadow_devices WHERE dismissed = 0"
            ).fetchone()[0]

    def add_schedule(self, device_id: str, cadence: str, hour: int,
                     profile: str, label: str = '',
                     weekday: int | None = None, monthday: int | None = None,
                     interval_hours: int = 0) -> int:
        now = int(time.time())
        with self._lock, self._conn() as conn:
            cur = conn.execute("""
                INSERT INTO scan_schedules
                    (device_id, cadence, hour, weekday, monthday, profile, label, enabled, created_at, interval_hours)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            """, (device_id, cadence, hour, weekday, monthday, profile, label, now, interval_hours))
            return cur.lastrowid

    def list_schedules(self) -> list[dict]:
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM scan_schedules ORDER BY created_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def delete_schedule(self, schedule_id: int) -> bool:
        with self._lock, self._conn() as conn:
            cur = conn.execute("DELETE FROM scan_schedules WHERE id = ?", (schedule_id,))
            return cur.rowcount > 0

    def toggle_schedule(self, schedule_id: int) -> bool:
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                "UPDATE scan_schedules SET enabled = 1 - enabled WHERE id = ?", (schedule_id,)
            )
            return cur.rowcount > 0

    def get_due_schedules(self) -> list[dict]:
        """Return enabled schedules that are due to fire right now."""
        import datetime as _dt
        now_ts = int(time.time())
        now_utc = _dt.datetime.utcnow()
        h, wd, md = now_utc.hour, now_utc.weekday(), now_utc.day
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM scan_schedules WHERE enabled = 1"
            ).fetchall()
        due = []
        for row in rows:
            r = dict(row)
            last = r.get('last_fired') or 0
            cadence = r['cadence']
            elapsed = now_ts - last
            if cadence == 'hourly':
                if elapsed >= 3540:  # 59 min — fire every hour
                    due.append(r)
            elif cadence == 'interval':
                ih = max(1, int(r.get('interval_hours') or 1))
                if elapsed >= (ih * 3600 - 300):  # 5-min tolerance
                    due.append(r)
            elif cadence == 'daily':
                if r['hour'] == h and elapsed >= 82800:
                    due.append(r)
            elif cadence == 'weekly':
                if r['hour'] == h and r.get('weekday') == wd and elapsed >= 604800 - 3600:
                    due.append(r)
            elif cadence == 'monthly':
                if r['hour'] == h and r.get('monthday') == md and elapsed >= 2419200 - 3600:
                    due.append(r)
        return due

    def mark_schedule_fired(self, schedule_id: int) -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                "UPDATE scan_schedules SET last_fired = ? WHERE id = ?",
                (int(time.time()), schedule_id),
            )

    def list_inventory(self) -> list[dict]:
        """Return all shadow devices (inc. dismissed) as the formal AI asset inventory."""
        with self._lock, self._conn() as conn:
            rows = conn.execute("""
                SELECT id, reporter_hostname, host, port, service, models_json,
                       source, detail, first_seen, last_seen, dismissed,
                       approval_status, approved_by, approved_at,
                       false_positive, notes
                FROM shadow_devices
                ORDER BY false_positive ASC, approval_status ASC, last_seen DESC
            """).fetchall()
        result = []
        for row in rows:
            d = dict(row)
            d['models'] = json.loads(d.pop('models_json', '[]'))
            result.append(d)
        return result

    def set_shadow_approval(self, shadow_id: int, status: str,
                            changed_by: str = '', ip_address: str = '') -> bool:
        """Set approval_status for a shadow device and record the attribution event."""
        if status not in ('approved', 'under_review', 'unapproved'):
            return False
        now = int(time.time())
        actor = changed_by.strip() or 'Dashboard user'
        with self._lock, self._conn() as conn:
            row = conn.execute(
                "SELECT approval_status FROM shadow_devices WHERE id = ?", (shadow_id,)
            ).fetchone()
            if row is None:
                return False
            from_status = row['approval_status'] or 'unapproved'
            cur = conn.execute(
                """UPDATE shadow_devices
                   SET approval_status = ?, approved_by = ?, approved_at = ?
                   WHERE id = ?""",
                (status, actor, now, shadow_id),
            )
            if cur.rowcount == 0:
                return False
            conn.execute(
                """INSERT INTO approval_events
                       (shadow_id, from_status, to_status, changed_by, ip_address, changed_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (shadow_id, from_status, status, actor, ip_address, now),
            )
            return True

    def set_false_positive(self, shadow_id: int, is_fp: bool,
                           notes: str = '', changed_by: str = '',
                           ip_address: str = '') -> bool:
        """Mark/unmark a shadow device as a false positive with an optional note."""
        now = int(time.time())
        actor = changed_by.strip() or 'Dashboard user'
        with self._lock, self._conn() as conn:
            row = conn.execute(
                "SELECT approval_status FROM shadow_devices WHERE id = ?", (shadow_id,)
            ).fetchone()
            if row is None:
                return False
            from_status = row['approval_status'] or 'unapproved'
            conn.execute(
                """UPDATE shadow_devices
                   SET false_positive = ?, notes = ?, approved_by = ?, approved_at = ?
                   WHERE id = ?""",
                (1 if is_fp else 0, notes.strip(), actor, now, shadow_id),
            )
            conn.execute(
                """INSERT INTO approval_events
                       (shadow_id, from_status, to_status, changed_by, ip_address, changed_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (shadow_id, from_status,
                 'false_positive' if is_fp else 'fp_cleared',
                 actor, ip_address, now),
            )
            return True

    def get_approval_history(self, shadow_id: int) -> list[dict]:
        """Return full approval event history for one asset, newest first."""
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                """SELECT from_status, to_status, changed_by, ip_address, changed_at
                   FROM approval_events WHERE shadow_id = ?
                   ORDER BY changed_at DESC""",
                (shadow_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_all_approval_events(self) -> list[dict]:
        """Return all approval events across all assets for evidence export."""
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                """SELECT ae.id, ae.shadow_id, sd.host, sd.port, sd.service,
                          ae.from_status, ae.to_status, ae.changed_by,
                          ae.ip_address, ae.changed_at
                   FROM approval_events ae
                   JOIN shadow_devices sd ON sd.id = ae.shadow_id
                   ORDER BY ae.changed_at DESC""",
            ).fetchall()
        return [dict(r) for r in rows]

    def is_service_approved(self, service: str) -> bool:
        with self._lock, self._conn() as conn:
            return conn.execute(
                "SELECT 1 FROM approved_services WHERE service=?", (service,)
            ).fetchone() is not None

    def approve_service_globally(self, service: str, approved_by: str = '') -> None:
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute(
                """INSERT INTO approved_services (service, approved_by, approved_at) VALUES (?,?,?)
                   ON CONFLICT(service) DO UPDATE SET approved_by=excluded.approved_by, approved_at=excluded.approved_at""",
                (service, approved_by, now),
            )
            # Bulk-approve all existing unapproved entries for this service name
            conn.execute(
                "UPDATE shadow_devices SET approval_status='approved', approved_by=?, approved_at=? WHERE service=? AND approval_status='unapproved'",
                (approved_by, now, service),
            )

    def unapprove_service_globally(self, service: str) -> None:
        with self._lock, self._conn() as conn:
            conn.execute("DELETE FROM approved_services WHERE service=?", (service,))

    def list_approved_services(self) -> list[str]:
        with self._lock, self._conn() as conn:
            return [r[0] for r in conn.execute(
                "SELECT service FROM approved_services ORDER BY service"
            ).fetchall()]

    # ── Alert event log ───────────────────────────────────────────────────────

    def log_alert_event(self, event_type: str, severity: str, device: str,
                        service: str = '', host: str = '', check_id: str = '',
                        title: str = '', source: str = '', channels: str = '') -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                """INSERT INTO alert_events
                       (ts, event_type, severity, device, service, host,
                        check_id, title, source, channels)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (int(time.time()), event_type, severity, device,
                 service, host, check_id, title, source, channels),
            )

    def was_alert_recently_fired(self, event_type: str, device: str,
                                  dedup_key: str, within_seconds: int = 86400) -> bool:
        """Return True if the same alert already fired within the cooldown window."""
        cutoff = int(time.time()) - within_seconds
        with self._lock, self._conn() as conn:
            row = conn.execute(
                """SELECT 1 FROM alert_events
                   WHERE event_type=? AND device=? AND (service=? OR check_id=?) AND ts>?
                   LIMIT 1""",
                (event_type, device, dedup_key, dedup_key, cutoff),
            ).fetchone()
        return row is not None

    def get_alert_events(self, limit: int = 300, unreviewed_only: bool = False) -> list[dict]:
        sql = ("SELECT id, ts, event_type, severity, device, service, host, "
               "check_id, title, source, channels, reviewed FROM alert_events")
        if unreviewed_only:
            sql += " WHERE reviewed=0"
        sql += " ORDER BY ts DESC LIMIT ?"
        with self._lock, self._conn() as conn:
            rows = conn.execute(sql, (limit,)).fetchall()
        return [
            {'id': r[0], 'ts': r[1], 'event_type': r[2], 'severity': r[3],
             'device': r[4], 'service': r[5], 'host': r[6], 'check_id': r[7],
             'title': r[8], 'source': r[9], 'channels': r[10], 'reviewed': bool(r[11])}
            for r in rows
        ]

    def count_unreviewed_alerts(self) -> int:
        with self._lock, self._conn() as conn:
            return conn.execute(
                "SELECT COUNT(*) FROM alert_events WHERE reviewed=0"
            ).fetchone()[0]

    def mark_alert_reviewed(self, event_id: int) -> None:
        with self._lock, self._conn() as conn:
            conn.execute("UPDATE alert_events SET reviewed=1 WHERE id=?", (event_id,))

    def mark_all_alerts_reviewed(self) -> None:
        with self._lock, self._conn() as conn:
            conn.execute("UPDATE alert_events SET reviewed=1 WHERE reviewed=0")

    # ── Protected Files monitoring ──────────────────────────────────────────────
    #
    # FedRAMP controls: SC-13 (encryption at rest), AU-2 (audit events with
    # tamper-evident hash chain), CM-2/CM-6 (policy config management + audit).

    def add_protected_path(self, device_id: str, path: str, recursive: bool = True,
                           actions: str = 'read,write,open', created_by: str = '') -> int:
        """Add a protected path for a device. Path is encrypted at rest (SC-13).
        A policy-change audit record is written (CM-6). Returns the new row id."""
        import crypto
        canon = os.path.realpath(path)
        path_hash = crypto.hash_path(canon)
        enc_path = crypto.encrypt_field(canon)
        now = int(time.time())
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                """INSERT INTO protected_paths
                       (device_id, path, path_hash, recursive, actions, created_by, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(device_id, path_hash) DO UPDATE SET
                       recursive = excluded.recursive,
                       actions   = excluded.actions,
                       updated_at = excluded.updated_at""",
                (device_id, enc_path, path_hash, 1 if recursive else 0,
                 actions, created_by, now, now))
            row_id = cur.lastrowid
            conn.execute(
                """INSERT INTO protected_paths_audit
                       (ts, action, device_id, path, changed_by, details)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (now, 'upsert', device_id, enc_path, created_by,
                 f'recursive={recursive}, actions={actions}'))
        return row_id

    def remove_protected_path(self, path_id: int, changed_by: str = '') -> bool:
        """Remove a protected path by id. Writes an audit record. Returns True
        if a row was deleted."""
        now = int(time.time())
        with self._lock, self._conn() as conn:
            row = conn.execute(
                "SELECT device_id, path FROM protected_paths WHERE id=?",
                (path_id,)).fetchone()
            if not row:
                return False
            conn.execute("DELETE FROM protected_paths WHERE id=?", (path_id,))
            conn.execute(
                """INSERT INTO protected_paths_audit
                       (ts, action, device_id, path, changed_by, details)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (now, 'remove', row['device_id'], row['path'], changed_by, ''))
            return True

    def get_protected_paths(self, device_id: str | None = None) -> list[dict]:
        """Return protected paths (decrypted). If device_id is None, returns all.
        Includes both device-specific paths and wildcard ('*') paths."""
        import crypto
        with self._lock, self._conn() as conn:
            if device_id is None:
                rows = conn.execute(
                    "SELECT * FROM protected_paths ORDER BY device_id, path").fetchall()
            else:
                rows = conn.execute(
                    """SELECT * FROM protected_paths
                       WHERE device_id=? OR device_id='*'
                       ORDER BY path""",
                    (device_id,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d['path'] = crypto.decrypt_field(d['path'])
            except Exception:
                raise RuntimeError('Unable to decrypt protected path; policy unavailable') from None
            d['recursive'] = bool(d['recursive'])
            out.append(d)
        return out

    def get_protected_paths_for_agent(self, device_id: str) -> list[dict]:
        """Return protected paths (decrypted) for a specific agent, including
        wildcard ('*') paths. Used when pushing policy to agents via command
        poll. Returns only the fields the agent needs."""
        rows = self.get_protected_paths(device_id)
        return [{'path': r['path'], 'recursive': r['recursive'],
                 'actions': r['actions']} for r in rows]

    def get_protected_paths_audit_log(self, limit: int = 100) -> list[dict]:
        """Return the policy-change audit log (CM-6). Paths are decrypted for
        dashboard display."""
        import crypto
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                """SELECT * FROM protected_paths_audit
                   ORDER BY ts DESC LIMIT ?""",
                (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d['path'] = crypto.decrypt_field(d['path'])
            except Exception:
                raise RuntimeError('Unable to decrypt protected-path audit history') from None
            out.append(d)
        return out

    def ingest_access_events(self, events: list[dict],
                              accepted_events: list[dict] | None = None, *, trusted_scope=None) -> int:
        """Ingest a batch of access events from an agent. Each event is
        appended to the tamper-evident hash chain (AU-2). Returns the count
        stored.

        Events are validated: required fields must be present, and the hash
        chain is continued from the last stored event_hash.
        If supplied, accepted_events receives only sanitized payloads after
        successful insert and transaction commit, never rejected/rolled-back
        events. Callers must not dispatch alerts from the original request.

        New agents send endpoint-keyed pseudonyms. Legacy raw paths have
        already crossed the wire; sanitize them before storage with a separate
        server-keyed identifier. Existing raw history remains unchanged.
        Pseudonymization is not de-identification; host/process fields can
        still identify people and this does not determine legal status.
        """
        import crypto
        import hashlib as _hashlib
        import hmac
        import re as _re
        from monitors.base import _PATH_EXTENSIONS
        if not events:
            return 0
        required = {'ts', 'device_id', 'process', 'path', 'action'}
        _hex64 = _re.compile(r'^[0-9a-f]{64}$')
        stored = 0
        accepted = []
        with self._lock, self._conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            if trusted_scope is not None:
                self._assert_agent_scope(conn, events[0].get('device_id'), trusted_scope)
            # Get the last event_hash to continue the chain
            last = conn.execute(
                "SELECT event_hash FROM access_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = last['event_hash'] if last else ''
            for evt in events:
                if not isinstance(evt, dict) or not required.issubset(evt):
                    continue
                raw_path = evt['path']
                ext = evt.get('path_ext', 'unknown')
                depth = evt.get('path_depth', 0)
                parent = evt.get('parent_hash', '')
                if (not isinstance(raw_path, str) or not raw_path
                        or not isinstance(ext, str) or ext not in _PATH_EXTENSIONS | {'unknown', ''}
                        or type(depth) is not int or not 0 <= depth <= 1024
                        or not isinstance(parent, str)
                        or (parent != '' and not _hex64.fullmatch(parent))):
                    continue
                try:
                    ts = int(evt['ts'])
                    pid = int(evt.get('pid', 0))
                except (TypeError, ValueError, OverflowError):
                    continue
                # Defensive: hash any raw path a legacy agent sent in the clear.
                if not _hex64.fullmatch(raw_path):
                    try:
                        key = crypto._load_master_key()
                    except (OSError, ValueError, TypeError):
                        raise AccessEventPrivacyError() from None
                    stored_path = hmac.new(
                        key,
                        b'arckon-server-legacy-access-path-v1\0' + raw_path.encode('utf-8'),
                        _hashlib.sha256).hexdigest()
                else:
                    stored_path = raw_path
                data = {
                    'hash_version': 3,
                    'ts': ts,
                    'device_id': str(evt['device_id']),
                    'hostname': str(evt.get('hostname', '')),
                    'platform': str(evt.get('platform', '')),
                    'process': str(evt['process']),
                    'pid': pid,
                    'path': stored_path,
                    'path_ext': ext,
                    'path_depth': depth,
                    'parent_hash': parent,
                    'action': str(evt['action']),
                    'source': str(evt.get('source', '')),
                }
                event_hash = crypto.compute_event_hash(prev_hash, data)
                inserted = conn.execute(
                    """INSERT INTO access_events
                           (ts, device_id, hostname, platform, process, pid,
                            path, path_ext, path_depth, parent_hash,
                            action, source, prev_hash, event_hash, hash_version)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (data['ts'], data['device_id'], data['hostname'],
                     data['platform'], data['process'], data['pid'],
                     data['path'], data['path_ext'], data['path_depth'],
                     data['parent_hash'],
                     data['action'], data['source'],
                     prev_hash, event_hash, data['hash_version']))
                if inserted.rowcount != 1:
                    continue
                prev_hash = event_hash
                stored += 1
                if accepted_events is not None:
                    accepted.append(data)
        if accepted_events is not None:
            accepted_events.extend(accepted)
        return stored

    def get_access_events(self, limit: int = 300,
                          device_id: str | None = None,
                          unreviewed_only: bool = False) -> list[dict]:
        """Return access events (newest first). Optionally filter by device."""
        with self._lock, self._conn() as conn:
            conditions = []
            params: list = []
            if device_id:
                conditions.append("device_id=?")
                params.append(device_id)
            if unreviewed_only:
                conditions.append("reviewed=0")
            where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
            params.append(limit)
            rows = conn.execute(
                f"""SELECT * FROM access_events {where}
                    ORDER BY ts DESC LIMIT ?""",
                tuple(params)).fetchall()
        return [dict(r) for r in rows]

    def count_unreviewed_access_events(self) -> int:
        with self._lock, self._conn() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM access_events WHERE reviewed=0"
            ).fetchone()
            return row['c']

    def mark_access_event_reviewed(self, event_id: int) -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                "UPDATE access_events SET reviewed=1 WHERE id=?", (event_id,))

    def mark_all_access_events_reviewed(self) -> None:
        with self._lock, self._conn() as conn:
            conn.execute("UPDATE access_events SET reviewed=1 WHERE reviewed=0")

    def verify_access_event_chain(self) -> bool:
        """Verify the full access_events hash chain integrity (AU-2 tamper
        detection). Returns True if the chain is intact."""
        import crypto
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM access_events ORDER BY id ASC").fetchall()
        prev = ''
        for r in rows:
            d = dict(r)
            version = d['hash_version']
            if version not in (1, 2, 3) or d['prev_hash'] != prev:
                return False
            data = {
                'ts': d['ts'],
                'device_id': d['device_id'],
                'hostname': d.get('hostname', ''),
                'platform': d.get('platform', ''),
                'process': d['process'],
                'pid': d['pid'],
                'path': d['path'],
                'path_ext': d.get('path_ext', ''),
                'path_depth': d.get('path_depth', 0),
                'parent_hash': d.get('parent_hash', ''),
                'action': d['action'],
                'source': d.get('source', ''),
            }
            if version == 1:
                # These fields were absent, and must remain migration defaults.
                if (d['path_ext'], d['path_depth'], d['parent_hash']) != ('', 0, ''):
                    return False
                for key in ('path_ext', 'path_depth', 'parent_hash'):
                    del data[key]
            elif version == 3:
                data['hash_version'] = version
            expected = crypto.compute_event_hash(prev, data)
            if d.get('event_hash') != expected:
                return False
            prev = d['event_hash']
        return True

    # ── Protected Cloud Assets ────────────────────────────────────────────────

    _VALID_ALERT_MODES = frozenset(('all', 'automation_only', 'human_only'))

    def add_protected_cloud_asset(self, provider: str, resource_type: str,
                                  account_id: str, resource_scope: str,
                                  tag_key: str = '', tag_value: str = '',
                                  created_by: str = '',
                                  ai_only: bool = False,
                                  alert_mode: str = '') -> int:
        """Add an explicit cloud-resource scope, optionally requiring a tag.

        Wildcards are rejected by the API before reaching this method. The
        audit record deliberately contains only policy metadata, never a cloud
        access token or a provider event payload.

        alert_mode controls which actor types trigger alerts:
          'all'              — alert on every matching access event
          'automation_only'  — alert only when the actor is AI/automated
          'human_only'       — alert only when the actor is human

        For backward compatibility, ai_only=True maps to
        'automation_only' when alert_mode is not supplied.
        """
        if not alert_mode:
            alert_mode = 'automation_only' if ai_only else 'all'
        if alert_mode not in self._VALID_ALERT_MODES:
            raise ValueError(f'invalid alert_mode: {alert_mode}')
        now = int(time.time())
        ai_only_val = 1 if alert_mode == 'automation_only' else 0
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                """INSERT INTO protected_cloud_assets
                   (provider, resource_type, account_id, resource_scope, tag_key,
                    tag_value, ai_only, alert_mode, created_by, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(provider, resource_type, account_id, resource_scope, tag_key, tag_value)
                   DO UPDATE SET updated_at=excluded.updated_at, created_by=excluded.created_by,
                                 ai_only=excluded.ai_only, alert_mode=excluded.alert_mode""",
                (provider, resource_type, account_id, resource_scope, tag_key,
                 tag_value, ai_only_val, alert_mode, created_by, now, now))
            policy_id = cur.lastrowid
            if not policy_id:
                row = conn.execute(
                    """SELECT id FROM protected_cloud_assets WHERE provider=? AND resource_type=?
                       AND account_id=? AND resource_scope=? AND tag_key=? AND tag_value=?""",
                    (provider, resource_type, account_id, resource_scope, tag_key, tag_value)).fetchone()
                policy_id = row['id']
            conn.execute(
                """INSERT INTO protected_cloud_assets_audit
                   (ts, action, policy_id, changed_by, details) VALUES (?, ?, ?, ?, ?)""",
                (now, 'upsert', policy_id, created_by,
                 f'{provider}:{resource_type} {resource_scope}'))
        return int(policy_id)

    def remove_protected_cloud_asset(self, policy_id: int, changed_by: str = '') -> bool:
        now = int(time.time())
        with self._lock, self._conn() as conn:
            row = conn.execute("SELECT id FROM protected_cloud_assets WHERE id=?", (policy_id,)).fetchone()
            if not row:
                return False
            conn.execute("DELETE FROM protected_cloud_assets WHERE id=?", (policy_id,))
            conn.execute(
                "INSERT INTO protected_cloud_assets_audit (ts, action, policy_id, changed_by) VALUES (?, ?, ?, ?)",
                (now, 'remove', policy_id, changed_by))
        return True

    def get_protected_cloud_assets(self) -> list[dict]:
        with self._lock, self._conn() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT * FROM protected_cloud_assets ORDER BY provider, account_id, resource_scope").fetchall()]

    def get_protected_cloud_assets_audit_log(self, limit: int = 100) -> list[dict]:
        with self._lock, self._conn() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT * FROM protected_cloud_assets_audit ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()]

    def ingest_protected_cloud_event(self, event: dict, policy_id: int) -> bool:
        """Append a normalized cloud event to its tamper-evident chain.

        Duplicate external provider event IDs are rejected by SQLite's unique
        constraint, providing idempotency for at-least-once delivery.
        """
        import crypto
        now = int(time.time())
        data = {k: str(event.get(k, '')) for k in ('provider', 'resource_type', 'account_id',
                'region', 'resource', 'actor', 'action', 'event_name', 'event_id')}
        data['ts'] = int(event.get('ts', now))
        data['policy_id'] = int(policy_id)
        with self._lock, self._conn() as conn:
            last = conn.execute("SELECT event_hash FROM protected_cloud_asset_events ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = last['event_hash'] if last else ''
            event_hash = crypto.compute_event_hash(prev_hash, data)
            try:
                conn.execute(
                    """INSERT INTO protected_cloud_asset_events
                       (ts, provider, resource_type, account_id, region, resource, actor, action,
                        event_name, external_id, policy_id, prev_hash, event_hash)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (data['ts'], data['provider'], data['resource_type'], data['account_id'],
                     data['region'], data['resource'], data['actor'], data['action'],
                     data['event_name'], data['event_id'], policy_id, prev_hash, event_hash))
            except sqlite3.IntegrityError:
                return False
        return True

    def get_protected_cloud_events(self, limit: int = 300) -> list[dict]:
        with self._lock, self._conn() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT * FROM protected_cloud_asset_events ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()]

    def verify_protected_cloud_event_chain(self) -> bool:
        """Verify the immutable Protected Cloud Asset event chain."""
        import crypto
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM protected_cloud_asset_events ORDER BY id ASC").fetchall()
        prev_hash = ''
        for row in rows:
            d = dict(row)
            data = {
                'provider': d['provider'], 'resource_type': d['resource_type'],
                'account_id': d['account_id'], 'region': d['region'],
                'resource': d['resource'], 'actor': d['actor'], 'action': d['action'],
                'event_name': d['event_name'], 'event_id': d['external_id'],
                'ts': d['ts'], 'policy_id': d['policy_id'],
            }
            if d['prev_hash'] != prev_hash or d['event_hash'] != crypto.compute_event_hash(prev_hash, data):
                return False
            prev_hash = d['event_hash']
        return True

    # ── eTMF document metadata and completeness assessments ─────────────────

    def upsert_etmf_document(self, doc: dict) -> bool:
        """Upsert a normalized eTMF document metadata record.

        Returns True if a new row was inserted, False if an existing row
        was updated.
        """
        import json as _json
        now = int(time.time())
        sigs_json = _json.dumps(doc.get('signatures', []))
        ai_prov = doc.get('ai_provenance')
        ai_json = _json.dumps(ai_prov) if ai_prov else ''
        meta_json = _json.dumps(doc.get('metadata', {}))
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                """INSERT INTO etmf_documents
                   (study_id, document_id, artifact_type, site_id, version,
                    author, approver, approved_at, created_at, status,
                    signatures_json, ai_provenance_json, source_system,
                    metadata_json, ingested_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(study_id, document_id) DO UPDATE SET
                    artifact_type=excluded.artifact_type,
                    site_id=excluded.site_id,
                    version=excluded.version,
                    author=excluded.author,
                    approver=excluded.approver,
                    approved_at=excluded.approved_at,
                    status=excluded.status,
                    signatures_json=excluded.signatures_json,
                    ai_provenance_json=excluded.ai_provenance_json,
                    source_system=excluded.source_system,
                    metadata_json=excluded.metadata_json,
                    ingested_at=excluded.ingested_at""",
                (doc['study_id'], doc['document_id'], doc['artifact_type'],
                 doc.get('site_id', ''), doc.get('version', ''),
                 doc.get('author', ''), doc.get('approver', ''),
                 doc.get('approved_at', ''), doc['created_at'],
                 doc.get('status', 'draft'),
                 sigs_json, ai_json, doc.get('source_system', 'unknown'),
                 meta_json, now))
            return cur.rowcount > 0

    def get_etmf_documents(self, study_id: str, limit: int = 500) -> list[dict]:
        """Return eTMF document metadata for a study, newest first."""
        import json as _json
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM etmf_documents WHERE study_id=? ORDER BY ingested_at DESC LIMIT ?",
                (study_id, limit)).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d['signatures'] = _json.loads(d.pop('signatures_json', '[]'))
            ai = d.pop('ai_provenance_json', '')
            d['ai_provenance'] = _json.loads(ai) if ai else None
            d['metadata'] = _json.loads(d.pop('metadata_json', '{}'))
            result.append(d)
        return result

    def save_etmf_assessment(self, study_id: str, phase: str, result: dict) -> None:
        """Save a completeness assessment result for a study and phase."""
        import json as _json
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute(
                """INSERT INTO etmf_assessments
                   (study_id, phase, result_json, assessed_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(study_id, phase) DO UPDATE SET
                    result_json=excluded.result_json,
                    assessed_at=excluded.assessed_at""",
                (study_id, phase, _json.dumps(result), now))

    def get_etmf_assessment(self, study_id: str, phase: str) -> dict | None:
        """Return the latest completeness assessment for a study and phase."""
        import json as _json
        with self._lock, self._conn() as conn:
            row = conn.execute(
                "SELECT result_json FROM etmf_assessments WHERE study_id=? AND phase=?",
                (study_id, phase)).fetchone()
        if not row:
            return None
        return _json.loads(row['result_json'])

    def get_etmf_studies(self) -> list[str]:
        """Return distinct study IDs that have ingested eTMF metadata."""
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT DISTINCT study_id FROM etmf_documents ORDER BY study_id").fetchall()
        return [r['study_id'] for r in rows]

    def delete_etmf_study(self, study_id: str) -> int:
        """Delete all eTMF documents and assessments for a study. Returns deleted count."""
        with self._lock, self._conn() as conn:
            doc_count = conn.execute(
                "DELETE FROM etmf_documents WHERE study_id=?", (study_id,)).rowcount
            conn.execute("DELETE FROM etmf_assessments WHERE study_id=?", (study_id,))
            return doc_count

    # ── Model monitoring ─────────────────────────────────────────────────────

    def upsert_model_registry_entry(self, entry: dict) -> None:
        import json as _json
        now = int(time.time())
        baseline = _json.dumps(entry.get('validation_baseline') or {})
        metadata = _json.dumps(entry.get('metadata') or {})
        with self._lock, self._conn() as conn:
            conn.execute(
                """INSERT INTO model_registry
                   (model_id, version, intended_use, approval_status,
                    approved_by, approved_at, baseline_json, metadata_json, ingested_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(model_id, version) DO UPDATE SET
                    intended_use=excluded.intended_use,
                    approval_status=excluded.approval_status,
                    approved_by=excluded.approved_by,
                    approved_at=excluded.approved_at,
                    baseline_json=excluded.baseline_json,
                    metadata_json=excluded.metadata_json,
                    ingested_at=excluded.ingested_at""",
                (entry['model_id'], entry['version'], entry['intended_use'],
                 entry.get('approval_status', 'draft'), entry.get('approved_by', ''),
                 entry.get('approved_at', ''), baseline, metadata, now))

    def get_model_registry_entries(self) -> list[dict]:
        import json as _json
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM model_registry ORDER BY model_id, version DESC").fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d['validation_baseline'] = _json.loads(d.pop('baseline_json', '{}'))
            d['metadata'] = _json.loads(d.pop('metadata_json', '{}'))
            result.append(d)
        return result

    def add_model_metric(self, metric: dict) -> None:
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute(
                """INSERT INTO model_metrics
                   (model_id, version, metric_name, metric_value, threshold,
                    baseline_value, status, unit, observed_at, details, ingested_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (metric['model_id'], metric.get('version', ''), metric['metric_name'],
                 metric['metric_value'], metric.get('threshold'),
                 metric.get('baseline_value'), metric.get('status', 'normal'),
                 metric.get('unit', ''), metric['observed_at'],
                 metric.get('details', ''), now))

    def get_model_metrics(self, model_id: str = '', limit: int = 500) -> list[dict]:
        with self._lock, self._conn() as conn:
            if model_id:
                rows = conn.execute(
                    "SELECT * FROM model_metrics WHERE model_id=? ORDER BY observed_at DESC LIMIT ?",
                    (model_id, limit)).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM model_metrics ORDER BY observed_at DESC LIMIT ?",
                    (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ── Data provenance ──────────────────────────────────────────────────────

    def upsert_dataset_registry_entry(self, entry: dict) -> None:
        import json as _json
        now = int(time.time())
        lineage = _json.dumps(entry.get('lineage') or [])
        metadata = _json.dumps(entry.get('metadata') or {})
        with self._lock, self._conn() as conn:
            conn.execute(
                """INSERT INTO dataset_registry
                   (dataset_id, source, owner, version, checksum, checksum_algorithm,
                    lineage_json, access_policy, approved, registered_at, metadata_json, ingested_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(dataset_id, version) DO UPDATE SET
                    source=excluded.source, owner=excluded.owner,
                    checksum=excluded.checksum, checksum_algorithm=excluded.checksum_algorithm,
                    lineage_json=excluded.lineage_json, access_policy=excluded.access_policy,
                    approved=excluded.approved, registered_at=excluded.registered_at,
                    metadata_json=excluded.metadata_json, ingested_at=excluded.ingested_at""",
                (entry['dataset_id'], entry['source'], entry.get('owner', ''),
                 entry['version'], entry.get('checksum', ''), entry.get('checksum_algorithm', 'sha256'),
                 lineage, entry.get('access_policy', ''), 1 if entry.get('approved') else 0,
                 entry.get('registered_at', ''), metadata, now))

    def get_dataset_registry_entries(self) -> list[dict]:
        import json as _json
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM dataset_registry ORDER BY dataset_id, version DESC").fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d['lineage'] = _json.loads(d.pop('lineage_json', '[]'))
            d['metadata'] = _json.loads(d.pop('metadata_json', '{}'))
            d['approved'] = bool(d.pop('approved', 0))
            result.append(d)
        return result

    def add_data_pipeline_event(self, event: dict) -> None:
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute(
                """INSERT INTO data_pipeline_events
                   (dataset_id, event_type, occurred_at, version, actor,
                    checksum, integrity_status, model_id, details, ingested_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (event['dataset_id'], event['event_type'], event['occurred_at'],
                 event.get('version', ''), event.get('actor', ''), event.get('checksum', ''),
                 event.get('integrity_status', 'unknown'), event.get('model_id', ''),
                 event.get('details', ''), now))

    def get_data_pipeline_events(self, dataset_id: str = '', limit: int = 500) -> list[dict]:
        with self._lock, self._conn() as conn:
            if dataset_id:
                rows = conn.execute(
                    "SELECT * FROM data_pipeline_events WHERE dataset_id=? ORDER BY occurred_at DESC LIMIT ?",
                    (dataset_id, limit)).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM data_pipeline_events ORDER BY occurred_at DESC LIMIT ?",
                    (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ── AI spend tracking ─────────────────────────────────────────────────────

    def upsert_ai_spend(self, records: list) -> int:
        """Insert or replace AI spend records.  Each record may carry a
        `client_org_id` (MSP client org the key belongs to); empty string means
        unscoped/single-tenant."""
        if not records:
            return 0
        now = int(time.time())
        with self._lock, self._conn() as conn:
            for rec in records:
                conn.execute(
                    """INSERT INTO ai_spend
                           (provider, model, period_date, client_org_id, key_id, key_label, key_last4, input_tokens,
                            output_tokens, total_tokens, cost_usd, currency,
                            request_count, raw_snapshot, fetched_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(provider, model, period_date, client_org_id, key_id) DO UPDATE SET
                           input_tokens  = excluded.input_tokens,
                           output_tokens = excluded.output_tokens,
                           total_tokens  = excluded.total_tokens,
                           cost_usd      = excluded.cost_usd,
                           currency      = excluded.currency,
                           request_count = excluded.request_count,
                           raw_snapshot  = excluded.raw_snapshot,
                           fetched_at    = excluded.fetched_at""",
                    (
                        rec.get('provider', ''),
                        rec.get('model', ''),
                        rec.get('period_date', ''),
                        rec.get('client_org_id', '') or '',
                        rec.get('key_id', '') or '',
                        rec.get('key_label', '') or '',
                        rec.get('key_last4', '') or '',
                        int(rec.get('input_tokens', 0) or 0),
                        int(rec.get('output_tokens', 0) or 0),
                        int(rec.get('total_tokens', 0) or 0),
                        float(rec.get('cost_usd', 0.0) or 0.0),
                        rec.get('currency', 'USD'),
                        rec.get('request_count'),
                        rec.get('raw_snapshot', ''),
                        now,
                    ),
                )
        return len(records)

    def get_ai_spend_summary(self, days: int = 30, client_org_id: str | None = None) -> dict:
        """Return rolled-up AI spend for the last N days.

        client_org_id: pass a specific org id to filter to that client's spend
        only (used by client_viewer scoping and the MSP drill-down); pass None
        for no filtering (MSP admin aggregate view across all client orgs)."""
        cutoff = self._days_ago_iso(days)
        where = "WHERE period_date >= ?"
        params: list = [cutoff]
        if client_org_id is not None:
            where += " AND client_org_id = ?"
            params.append(client_org_id)
        with self._lock, self._conn() as conn:
            total = conn.execute(
                f"""SELECT COALESCE(SUM(cost_usd), 0), COALESCE(SUM(input_tokens), 0),
                          COALESCE(SUM(output_tokens), 0), COALESCE(SUM(total_tokens), 0)
                   FROM ai_spend {where}""",
                params,
            ).fetchone()
            by_provider = conn.execute(
                f"""SELECT provider,
                          COALESCE(SUM(cost_usd), 0) AS cost_usd,
                          COALESCE(SUM(total_tokens), 0) AS total_tokens,
                          COUNT(DISTINCT model) AS model_count
                   FROM ai_spend
                   {where}
                   GROUP BY provider
                   ORDER BY cost_usd DESC""",
                params,
            ).fetchall()
            by_model = conn.execute(
                f"""SELECT provider, model,
                          COALESCE(SUM(cost_usd), 0) AS cost_usd,
                          COALESCE(SUM(total_tokens), 0) AS total_tokens,
                          COALESCE(SUM(input_tokens), 0) AS input_tokens,
                          COALESCE(SUM(output_tokens), 0) AS output_tokens
                   FROM ai_spend
                   {where}
                   GROUP BY provider, model
                   ORDER BY cost_usd DESC""",
                params,
            ).fetchall()
            daily = conn.execute(
                f"""SELECT period_date,
                          COALESCE(SUM(cost_usd), 0) AS cost_usd,
                          COALESCE(SUM(total_tokens), 0) AS total_tokens
                   FROM ai_spend
                   {where}
                   GROUP BY period_date
                   ORDER BY period_date ASC""",
                params,
            ).fetchall()
        return {
            'period_days': days,
            'client_org_id': client_org_id,
            'total_cost_usd': total[0] if total else 0.0,
            'input_tokens': total[1] if total else 0,
            'output_tokens': total[2] if total else 0,
            'total_tokens': total[3] if total else 0,
            'by_provider': [dict(r) for r in by_provider],
            'by_model': [dict(r) for r in by_model],
            'daily': [dict(r) for r in daily],
        }

    def get_ai_spend_by_client_org(self, days: int = 30) -> list[dict]:
        """Return spend broken down by client_org_id for the last N days.

        MSP admin view: aggregates every client org under this customer. A
        client_viewer should never reach this method — the caller gates it."""
        cutoff = self._days_ago_iso(days)
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                """SELECT COALESCE(client_org_id, '') AS client_org_id,
                          COALESCE(SUM(cost_usd), 0) AS cost_usd,
                          COALESCE(SUM(total_tokens), 0) AS total_tokens,
                          COALESCE(SUM(input_tokens), 0) AS input_tokens,
                          COALESCE(SUM(output_tokens), 0) AS output_tokens,
                          COUNT(DISTINCT provider) AS provider_count,
                          COUNT(DISTINCT model) AS model_count
                   FROM ai_spend
                   WHERE period_date >= ?
                   GROUP BY client_org_id
                   ORDER BY cost_usd DESC""",
                (cutoff,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_ai_spend_by_key(self, days: int = 30) -> list[dict]:
        """Return spend grouped by the redacted key identity, never the key."""
        cutoff = self._days_ago_iso(days)
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                """SELECT provider, client_org_id, key_id, key_label, key_last4,
                          COALESCE(SUM(cost_usd), 0) AS spend_usd,
                          COALESCE(SUM(total_tokens), 0) AS total_tokens
                   FROM ai_spend WHERE period_date >= ?
                   GROUP BY provider, client_org_id, key_id, key_label, key_last4
                   ORDER BY spend_usd DESC""",
                (cutoff,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_ai_spend_by_date(self, start_date: str, end_date: str | None = None,
                             client_org_id: str | None = None) -> list[dict]:
        """Return raw ai_spend rows between two ISO dates (inclusive)."""
        end = end_date or start_date
        if end < start_date:
            start_date, end = end, start_date
        where = "WHERE period_date >= ? AND period_date <= ?"
        params: list = [start_date, end]
        if client_org_id is not None:
            where += " AND client_org_id = ?"
            params.append(client_org_id)
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                f"""SELECT id, provider, model, period_date, client_org_id,
                          input_tokens, output_tokens, total_tokens, cost_usd,
                          currency, request_count, fetched_at
                   FROM ai_spend
                   {where}
                   ORDER BY period_date DESC, cost_usd DESC""",
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    @staticmethod
    def _days_ago_iso(days: int) -> str:
        import datetime as _dt
        return (_dt.date.today() - _dt.timedelta(days=days)).isoformat()

    # ── AI session tracking ────────────────────────────────────────────────────

    def upsert_ai_sessions(self, sessions: list, *, trusted_scope=None) -> int:
        """Insert AI tool session records (one per tool-session detected by the agent)."""
        if not sessions:
            return 0
        now = int(time.time())
        count = 0
        with self._lock, self._conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            if trusted_scope is not None:
                self._assert_agent_scope(conn, sessions[0].get('device_id'), trusted_scope)
            for s in sessions:
                try:
                    conn.execute(
                        """INSERT INTO ai_sessions
                               (device_id, hostname, tool_name, tool_category,
                                start_ts, end_ts, duration_seconds, period_date, reported_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                           ON CONFLICT(device_id, tool_name, start_ts) DO UPDATE SET
                               hostname=excluded.hostname,
                               tool_category=excluded.tool_category,
                               end_ts=excluded.end_ts,
                               duration_seconds=excluded.duration_seconds,
                               period_date=excluded.period_date,
                               reported_at=excluded.reported_at""",
                        (
                            s.get('device_id', ''),
                            s.get('hostname', ''),
                            s.get('tool_name', ''),
                            s.get('tool_category', ''),
                            int(s.get('start_ts', 0)),
                            int(s.get('end_ts', 0)),
                            int(s.get('duration_seconds', 0)),
                            s.get('period_date', ''),
                            now,
                        ),
                    )
                    count += 1
                except Exception:
                    pass
        return count

    def get_ai_sessions_summary(self, days: int = 30) -> dict:
        """Return rolled-up AI session data for the last N days."""
        cutoff = self._days_ago_iso(days)
        with self._lock, self._conn() as conn:
            summary_row = conn.execute(
                """SELECT COUNT(*) as session_count,
                          COUNT(DISTINCT tool_name) as tool_count,
                          COUNT(DISTINCT device_id) as device_count
                   FROM ai_sessions WHERE period_date >= ?""",
                (cutoff,),
            ).fetchone()
            intervals = conn.execute(
                """SELECT device_id, start_ts, end_ts
                   FROM ai_sessions WHERE period_date >= ?
                   ORDER BY device_id, start_ts, end_ts""",
                (cutoff,),
            ).fetchall()
            by_tool = conn.execute(
                """SELECT tool_name,
                          COUNT(*) as session_count,
                          SUM(duration_seconds) as total_seconds
                   FROM ai_sessions WHERE period_date >= ?
                   GROUP BY tool_name ORDER BY total_seconds DESC""",
                (cutoff,),
            ).fetchall()
            by_date = conn.execute(
                """SELECT period_date,
                          COUNT(*) as session_count,
                          SUM(duration_seconds) as total_seconds
                   FROM ai_sessions WHERE period_date >= ?
                   GROUP BY period_date ORDER BY period_date ASC""",
                (cutoff,),
            ).fetchall()
            by_device = conn.execute(
                """SELECT device_id,
                          MAX(hostname) as hostname,
                          COUNT(*) as session_count,
                          SUM(duration_seconds) as total_seconds,
                          GROUP_CONCAT(DISTINCT tool_name) as tools
                   FROM ai_sessions WHERE period_date >= ?
                   GROUP BY device_id ORDER BY total_seconds DESC""",
                (cutoff,),
            ).fetchall()
            device_tools = conn.execute(
                """SELECT device_id, tool_name,
                          COUNT(*) as session_count,
                          SUM(duration_seconds) as total_seconds
                   FROM ai_sessions WHERE period_date >= ?
                   GROUP BY device_id, tool_name
                   ORDER BY device_id, total_seconds DESC, tool_name ASC""",
                (cutoff,),
            ).fetchall()
        # Multiple AI tools may run concurrently on one device. The headline
        # figure is elapsed AI-use time, so merge overlapping intervals rather
        # than summing process runtimes.
        total_seconds = 0
        active_device = None
        interval_start = interval_end = 0
        for device_id, start_ts, end_ts in intervals:
            if device_id != active_device:
                total_seconds += max(0, interval_end - interval_start)
                active_device = device_id
                interval_start, interval_end = start_ts, end_ts
            elif start_ts <= interval_end:
                interval_end = max(interval_end, end_ts)
            else:
                total_seconds += max(0, interval_end - interval_start)
                interval_start, interval_end = start_ts, end_ts
        total_seconds += max(0, interval_end - interval_start)
        tool_usage_by_device: dict[str, list[dict]] = {}
        for item in device_tools:
            row = dict(item)
            tool_usage_by_device.setdefault(row['device_id'], []).append(row)
        device_summary = []
        for item in by_device:
            device = dict(item)
            device['tools'] = (device['tools'] or '').split(',') if device['tools'] else []
            device['tool_usage'] = tool_usage_by_device.get(device['device_id'], [])
            device_summary.append(device)

        return {
            'session_count': summary_row[0],
            'total_seconds': total_seconds,
            'tool_count': summary_row[1],
            'device_count': summary_row[2],
            'by_tool': [dict(r) for r in by_tool],
            'by_date': [dict(r) for r in by_date],
            'by_device': device_summary,
        }

    def upsert_mcp_server(self, reporter_device_id: str, reporter_hostname: str,
                           host: str, port: int, server_name: str, tools: list,
                           auth_status: str = 'unknown', source: str = 'network',
                           process_info: str = '', server_version: str = '', *, trusted_scope=None,
                           _batch_conn=None) -> None:
        with (self._lock if _batch_conn is None else nullcontext()), (self._conn() if _batch_conn is None else nullcontext(_batch_conn)) as conn:
            if _batch_conn is None:
                conn.execute('BEGIN IMMEDIATE')
                self._assert_agent_scope(conn, reporter_device_id, trusted_scope)
            now = int(time.time())
            previous_mcp = conn.execute('''SELECT auth_status FROM mcp_servers
                WHERE reporter_device_id=? AND host=? AND port=? AND source=?''',
                (reporter_device_id, host, port, source)).fetchone()
            conn.execute("""
                INSERT INTO mcp_servers
                    (reporter_device_id, reporter_hostname, host, port, server_name, server_version,
                     tools_json, auth_status, source, process_info, first_seen, last_seen, dismissed)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                ON CONFLICT(reporter_device_id, host, port, source) DO UPDATE SET
                     reporter_hostname = excluded.reporter_hostname,
                     server_name  = CASE WHEN excluded.server_name != '' THEN excluded.server_name ELSE server_name END,
                     server_version = excluded.server_version,
                    tools_json   = excluded.tools_json,
                    auth_status  = excluded.auth_status,
                    process_info = excluded.process_info,
                    last_seen    = excluded.last_seen,
                    dismissed    = 0
            """, (reporter_device_id, reporter_hostname, host, port, server_name, server_version,
                  json.dumps(tools), auth_status, source, '', now, now))
            device = conn.execute('SELECT client_org_id, platform FROM devices WHERE device_id=?',
                                  (reporter_device_id,)).fetchone()
            # Process-only observations all use localhost:0 and cannot identify
            # a specific server. Do not attach a reusable approval to that slot.
            if device and source != 'process':
                mcp_id = conn.execute('''SELECT id FROM mcp_servers WHERE reporter_device_id=?
                    AND host=? AND port=? AND source=?''',
                                      (reporter_device_id, host, port, source)).fetchone()['id']
                org = device['client_org_id'] or ''
                identity_key = f'mcp-server:{host}:{port}:{source}'
                existing = conn.execute('''SELECT id, agent_name, agent_version, mcp_servers_json,
                    approval_status, last_seen FROM agent_identity_registry
                    WHERE client_org_id=? AND device_id=? AND identity_key=?''',
                    (org, reporter_device_id, identity_key)).fetchone()
                next_name = server_name or host
                if existing and existing['approval_status'] == 'approved':
                    old_tools = json.loads(existing['mcp_servers_json'])
                    previous_tools = old_tools[0].get('tools', []) if old_tools else []
                    if (existing['last_seen'] > now or existing['last_seen'] < now - MCP_REGISTRY_FRESHNESS_SECONDS
                            or next_name != existing['agent_name']
                            or server_version != existing['agent_version']
                            or previous_mcp is None or auth_status != previous_mcp['auth_status']
                            or tools != previous_tools):
                        conn.execute('''INSERT INTO agent_identity_registry_audit
                            (registry_id, field_name, old_value, new_value, changed_by, changed_at, event_seq)
                            VALUES (?, 'approval_status', 'approved', 'under_review', 'system:mcp-change', ?, ?)''',
                            (existing['id'], now, self._allocate_audit_seq(conn)))
                        conn.execute("UPDATE agent_identity_registry SET approval_status='under_review' WHERE id=?",
                                     (existing['id'],))
                location = json.dumps({'hostname': reporter_hostname, 'platform': device['platform'],
                                       'host': host, 'port': port, 'source': source}, separators=(',', ':'))
                conn.execute('''INSERT INTO agent_identity_registry
                    (client_org_id, device_id, identity_key, agent_name, agent_type, agent_version,
                     endpoint_location_json, mcp_servers_json, evidence_refs_json, first_seen, last_seen, updated_at)
                    VALUES (?, ?, ?, ?, 'mcp_server', ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(client_org_id, device_id, identity_key) DO UPDATE SET
                     agent_name=excluded.agent_name,
                     agent_version=excluded.agent_version,
                     endpoint_location_json=excluded.endpoint_location_json,
                     mcp_servers_json=excluded.mcp_servers_json, evidence_refs_json=excluded.evidence_refs_json,
                     last_seen=excluded.last_seen, updated_at=excluded.updated_at, is_current=1,
                     observation_revision=observation_revision+1''',
                    (org, reporter_device_id, identity_key, next_name,
                     server_version, location, json.dumps([{'id': mcp_id, 'tools': tools, 'auth_status': auth_status}]),
                     json.dumps([{'kind': 'mcp_server', 'id': mcp_id}]), now, now, now))

    def upsert_mcp_batch(self, reporter_device_id: str, reporter_hostname: str,
                         results: list[dict], *, trusted_scope=None) -> None:
        with self._lock, self._conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            self._assert_agent_scope(conn, reporter_device_id, trusted_scope)
            for result in results:
                self.upsert_mcp_server(reporter_device_id, reporter_hostname,
                    result['host'].strip(), result.get('port', 0), result.get('server_name', '').strip(),
                    result.get('tools', []), result.get('auth_status', 'unknown').strip(),
                    'process' if result.get('source') == 'mcp_process' else 'network',
                    result.get('process_info', '').strip(), result.get('server_version', '').strip(),
                    _batch_conn=conn)

    def list_mcp_servers(self, *, client_org_id=None) -> list[dict]:
        with self._lock, self._conn() as conn:
            scope = "" if client_org_id is None else " AND EXISTS (SELECT 1 FROM devices d WHERE d.device_id=mcp_servers.reporter_device_id AND COALESCE(d.client_org_id, '')=?)"
            rows = conn.execute("""
                SELECT id, reporter_device_id, reporter_hostname, host, port,
                       server_name, server_version, tools_json, auth_status, source, '' AS process_info,
                       first_seen, last_seen
                FROM mcp_servers
                WHERE dismissed = 0 AND source != 'process'""" + scope + """
                ORDER BY auth_status ASC, last_seen DESC
            """, () if client_org_id is None else (client_org_id,)).fetchall()
        result = []
        for row in rows:
            d = dict(row)
            d['tools'] = json.loads(d.pop('tools_json', '[]'))
            result.append(d)
        return result

    def dismiss_mcp_server(self, mcp_id: int, *, client_org_id=None) -> bool:
        with self._lock, self._conn() as conn:
            scope = "" if client_org_id is None else " AND EXISTS (SELECT 1 FROM devices d WHERE d.device_id=mcp_servers.reporter_device_id AND COALESCE(d.client_org_id, '')=?)"
            cur = conn.execute(
                "UPDATE mcp_servers SET dismissed = 1 WHERE id = ?" + scope,
                (mcp_id,) if client_org_id is None else (mcp_id, client_org_id)
            )
            return cur.rowcount > 0

    def dismiss_all_mcp_servers(self, *, client_org_id=None) -> int:
        with self._lock, self._conn() as conn:
            scope = "" if client_org_id is None else " AND EXISTS (SELECT 1 FROM devices d WHERE d.device_id=mcp_servers.reporter_device_id AND COALESCE(d.client_org_id, '')=?)"
            cur = conn.execute("UPDATE mcp_servers SET dismissed = 1 WHERE dismissed = 0" + scope,
                               () if client_org_id is None else (client_org_id,))
            return cur.rowcount

    def enqueue_mcp_discovery(self, *, client_org_id=None) -> list[str]:
        raise ValueError('MCP discovery is disabled')

    def mcp_server_count(self) -> int:
        with self._lock, self._conn() as conn:
            return conn.execute(
                "SELECT COUNT(*) FROM mcp_servers WHERE dismissed = 0"
            ).fetchone()[0]

    def get_device_timeseries(self, device_id: str, client_org_id: str | None = None) -> list[dict]:
        """Return ordered list of {t, fail, warn, pass} scan history points for a device."""
        with self._lock, self._conn() as conn:
            rows = conn.execute(f"""
                SELECT r.received_at, r.fail_count, r.warn_count, r.pass_count
                FROM devices d JOIN reports r ON r.device_id=d.device_id
                WHERE d.device_id=? AND {_REPORT_SCOPE_SQL}
                    AND (? IS NULL OR COALESCE(d.client_org_id, '')=?)
                ORDER BY r.received_at ASC, r.id ASC
            """, (device_id, client_org_id, client_org_id)).fetchall()
        return [
            {'t': int(r['received_at']), 'fail': int(r['fail_count']),
             'warn': int(r['warn_count']), 'pass': int(r['pass_count'])}
            for r in rows
        ]


# ── Customer registry + dashboard auth (central DB, one record per customer) ──

_REGISTRY_SESSION_TTL = 8 * 3600


class CustomerRegistry:
    """
    Central registry: one record per customer, all dashboard users and sessions.
    Lives at data/customers.db — separate from per-customer agents.db files.
    """

    def __init__(self, db_path: Path):
        self._path = Path(db_path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._path), check_same_thread=False, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA secure_delete=ON")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._conn() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS customers (
                    id                   TEXT PRIMARY KEY,
                    name                 TEXT NOT NULL,
                    agent_token          TEXT UNIQUE NOT NULL,
                    agent_token_prev     TEXT DEFAULT NULL,
                    token_prev_expires   INTEGER DEFAULT 0,
                    created_at           INTEGER NOT NULL,
                    active               INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS dashboard_users (
                    id            TEXT PRIMARY KEY,
                    customer_id   TEXT NOT NULL REFERENCES customers(id),
                    email         TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role          TEXT NOT NULL DEFAULT 'admin',
                    created_at    INTEGER NOT NULL,
                    active        INTEGER NOT NULL DEFAULT 1
                );

                CREATE INDEX IF NOT EXISTS idx_du_customer
                    ON dashboard_users(customer_id, active);

                CREATE TABLE IF NOT EXISTS dashboard_sessions (
                    token       TEXT PRIMARY KEY,
                    user_id     TEXT NOT NULL REFERENCES dashboard_users(id),
                    customer_id TEXT NOT NULL REFERENCES customers(id),
                    email       TEXT NOT NULL,
                    created_at  INTEGER NOT NULL,
                    expires_at  INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_ds_expires
                    ON dashboard_sessions(expires_at);

                CREATE TABLE IF NOT EXISTS registry_metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TRIGGER IF NOT EXISTS dashboard_user_revoke_sessions
                AFTER UPDATE OF password_hash, active, customer_id ON dashboard_users
                WHEN OLD.password_hash IS NOT NEW.password_hash
                     OR NEW.active = 0 OR OLD.customer_id IS NOT NEW.customer_id
                BEGIN
                    DELETE FROM dashboard_sessions WHERE user_id = OLD.id;
                END;

                CREATE TRIGGER IF NOT EXISTS dashboard_user_delete_sessions
                BEFORE DELETE ON dashboard_users
                BEGIN
                    DELETE FROM dashboard_sessions WHERE user_id = OLD.id;
                END;

                CREATE TRIGGER IF NOT EXISTS dashboard_customer_revoke_sessions
                AFTER UPDATE OF active ON customers WHEN NEW.active = 0
                BEGIN
                    DELETE FROM dashboard_sessions WHERE customer_id = OLD.id;
                END;

                CREATE TABLE IF NOT EXISTS client_orgs (
                    id           TEXT PRIMARY KEY,
                    customer_id  TEXT NOT NULL REFERENCES customers(id),
                    name         TEXT NOT NULL,
                    enroll_token TEXT UNIQUE NOT NULL,
                    created_at   INTEGER NOT NULL,
                    active       INTEGER NOT NULL DEFAULT 1
                );

                CREATE INDEX IF NOT EXISTS idx_client_orgs_customer
                    ON client_orgs(customer_id, active);
            """)
            # Migrations
            conn.execute('BEGIN IMMEDIATE')
            version = conn.execute(
                "SELECT value FROM registry_metadata WHERE key='session_token_version'"
            ).fetchone()
            if version is None:
                # Convert every legacy token, including expired ones, exactly once.
                # Rebuild within the transaction to avoid intermediate PK collisions.
                rows = conn.execute('SELECT * FROM dashboard_sessions').fetchall()
                converted = [
                    (hashlib.sha256(r['token'].encode('utf-8')).hexdigest(),
                     r['user_id'], r['customer_id'], r['email'], r['created_at'], r['expires_at'])
                    for r in rows
                ]
                conn.execute('DELETE FROM dashboard_sessions')
                conn.executemany(
                    'INSERT INTO dashboard_sessions '
                    '(token, user_id, customer_id, email, created_at, expires_at) VALUES (?,?,?,?,?,?)',
                    converted,
                )
                conn.execute(
                    "INSERT INTO registry_metadata (key, value) VALUES ('session_token_version', '1')"
                )
            elif version['value'] != '1':
                raise ValueError('Unsupported dashboard session token version')
            du_cols = {r[1] for r in conn.execute("PRAGMA table_info(dashboard_users)")}
            if 'client_org_id' not in du_cols:
                # NULL = full MSP-admin access (sees every client org for this
                # customer); non-NULL = client-viewer scoped to that one org.
                # Sessions don't need their own copy of this — get_session()
                # joins to dashboard_users and reads it from there, so it's
                # always current even if an admin changes a user's scope
                # after they've already logged in.
                conn.execute("ALTER TABLE dashboard_users ADD COLUMN client_org_id TEXT DEFAULT NULL")
            co_cols = {r[1] for r in conn.execute("PRAGMA table_info(client_orgs)")}
            if 'psa_config_json' not in co_cols:
                # NULL = this client uses the customer's default/global PSA
                # config (data/alerts_config.json) — set only when an MSP
                # wants a specific client's tickets routed to a different
                # PSA company record/board than the default.
                conn.execute("ALTER TABLE client_orgs ADD COLUMN psa_config_json TEXT DEFAULT NULL")
            if 'report_email' not in co_cols:
                conn.execute("ALTER TABLE client_orgs ADD COLUMN report_email TEXT NOT NULL DEFAULT ''")
            if 'report_cadence' not in co_cols:
                # 'off' or 'monthly' — validated in server.py before writing.
                conn.execute("ALTER TABLE client_orgs ADD COLUMN report_cadence TEXT NOT NULL DEFAULT 'off'")
            if 'last_report_sent_at' not in co_cols:
                conn.execute("ALTER TABLE client_orgs ADD COLUMN last_report_sent_at INTEGER DEFAULT NULL")

    # ── password helpers ──────────────────────────────────────────────────────

    @staticmethod
    def _hash_pw(password: str) -> str:
        import hashlib
        import secrets
        salt = secrets.token_hex(16)
        dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt.encode(), 260_000)
        return f'pbkdf2:sha256:260000:{salt}:{dk.hex()}'

    @staticmethod
    def _verify_pw(password: str, stored: str) -> bool:
        import hashlib
        import hmac as _hmac
        try:
            _, algo, iters, salt, dk_hex = stored.split(':')
            dk = hashlib.pbkdf2_hmac(algo, password.encode('utf-8'), salt.encode(), int(iters))
            return _hmac.compare_digest(dk.hex(), dk_hex)
        except Exception:
            return False

    # ── customer management ───────────────────────────────────────────────────

    def has_customers(self) -> bool:
        with self._lock, self._conn() as conn:
            return conn.execute(
                'SELECT 1 FROM customers WHERE active=1 LIMIT 1'
            ).fetchone() is not None

    def create_customer(self, name: str) -> dict:
        import uuid
        import secrets
        cid = str(uuid.uuid4())
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute(
                'INSERT INTO customers (id, name, agent_token, created_at, active) VALUES (?,?,?,?,1)',
                (cid, name.strip(), token, now),
            )
        return {'id': cid, 'name': name.strip(), 'agent_token': token}

    def list_customers(self) -> list[dict]:
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                'SELECT id, name, agent_token, created_at, active FROM customers ORDER BY created_at DESC'
            ).fetchall()
        return [dict(r) for r in rows]

    def get_by_agent_token(self, token: str) -> dict | None:
        if not token:
            return None
        with self._lock, self._conn() as conn:
            # Try current token first
            row = conn.execute(
                'SELECT id, name, agent_token FROM customers WHERE agent_token=? AND active=1',
                (token,),
            ).fetchone()
            if row:
                return {'id': row['id'], 'name': row['name'], 'using_old_token': False}
            # Try previous token within rollover window
            now = int(time.time())
            row = conn.execute(
                '''SELECT id, name, agent_token FROM customers
                   WHERE agent_token_prev=? AND active=1 AND token_prev_expires>?''',
                (token, now),
            ).fetchone()
            if row:
                return {
                    'id': row['id'],
                    'name': row['name'],
                    'new_token': row['agent_token'],
                    'using_old_token': True,
                }
        return None

    def get_by_id(self, customer_id: str) -> dict | None:
        with self._lock, self._conn() as conn:
            row = conn.execute(
                'SELECT id, name, agent_token FROM customers WHERE id=? AND active=1', (customer_id,)
            ).fetchone()
        return dict(row) if row else None

    def rotate_agent_token(self, customer_id: str, rollover_hours: int = 48) -> str:
        """Replace the agent token, keeping the old one valid for rollover_hours.
        Returns the new token. Agents still using the old token receive the new
        one in their next check-in response and self-update."""
        import secrets
        new_token = secrets.token_urlsafe(32)
        expires = int(time.time()) + rollover_hours * 3600
        with self._lock, self._conn() as conn:
            # Migrate schema if columns don't exist yet (live upgrade path)
            cols = {r[1] for r in conn.execute('PRAGMA table_info(customers)').fetchall()}
            if 'agent_token_prev' not in cols:
                conn.execute('ALTER TABLE customers ADD COLUMN agent_token_prev TEXT DEFAULT NULL')
            if 'token_prev_expires' not in cols:
                conn.execute('ALTER TABLE customers ADD COLUMN token_prev_expires INTEGER DEFAULT 0')
            # Move current token → previous, set new token
            conn.execute(
                '''UPDATE customers
                   SET agent_token_prev=agent_token, token_prev_expires=?, agent_token=?
                   WHERE id=?''',
                (expires, new_token, customer_id),
            )
        return new_token

    def token_rollout_status(self, customer_id: str) -> dict | None:
        """Return rollover state: new token expiry and whether a rollover is active."""
        with self._lock, self._conn() as conn:
            row = conn.execute(
                'SELECT agent_token_prev, token_prev_expires FROM customers WHERE id=? AND active=1',
                (customer_id,),
            ).fetchone()
        if not row:
            return None
        now = int(time.time())
        active = bool(row['agent_token_prev'] and row['token_prev_expires'] > now)
        return {
            'rollover_active': active,
            'expires_at': row['token_prev_expires'] if active else None,
            'seconds_remaining': max(0, row['token_prev_expires'] - now) if active else 0,
        }

    # ── client org management (MSP's own downstream clients) ─────────────────

    def create_client_org(self, customer_id: str, name: str) -> dict:
        """Create a new client org under an MSP customer and issue its
        enrollment token — the token an agent installer embeds so check-ins
        get tagged with this org automatically."""
        import uuid
        import secrets
        oid = str(uuid.uuid4())
        token = secrets.token_urlsafe(24)
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute(
                'INSERT INTO client_orgs (id, customer_id, name, enroll_token, created_at, active) '
                'VALUES (?,?,?,?,?,1)',
                (oid, customer_id, name.strip(), token, now),
            )
        return {'id': oid, 'customer_id': customer_id, 'name': name.strip(),
                'enroll_token': token, 'created_at': now}

    def list_client_orgs(self, customer_id: str) -> list[dict]:
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                'SELECT id, customer_id, name, enroll_token, created_at, active, '
                'report_email, report_cadence, last_report_sent_at '
                'FROM client_orgs WHERE customer_id=? ORDER BY created_at ASC',
                (customer_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_client_org(self, org_id: str) -> dict | None:
        with self._lock, self._conn() as conn:
            row = conn.execute(
                'SELECT id, customer_id, name, enroll_token, created_at, active, '
                'report_email, report_cadence, last_report_sent_at '
                'FROM client_orgs WHERE id=?',
                (org_id,),
            ).fetchone()
        return dict(row) if row else None

    def get_client_org_by_token(self, token: str) -> dict | None:
        """Resolve an agent's client-org enrollment token at check-in time."""
        if not token:
            return None
        with self._lock, self._conn() as conn:
            row = conn.execute(
                'SELECT id, customer_id, name FROM client_orgs WHERE enroll_token=? AND active=1',
                (token,),
            ).fetchone()
        return dict(row) if row else None

    def rename_client_org(self, org_id: str, customer_id: str, name: str) -> bool:
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                'UPDATE client_orgs SET name=? WHERE id=? AND customer_id=?',
                (name.strip(), org_id, customer_id),
            )
            return cur.rowcount > 0

    def deactivate_client_org(self, org_id: str, customer_id: str) -> bool:
        """Soft-delete — devices keep their client_org_id (historical data
        stays intact) but the org drops out of the active rollup/onboarding
        lists and its client-viewer logins stop working."""
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                'UPDATE client_orgs SET active=0 WHERE id=? AND customer_id=?',
                (org_id, customer_id),
            )
            return cur.rowcount > 0

    def get_client_org_psa_override(self, org_id: str) -> dict | None:
        """Return this org's PSA config override, or None if it uses the
        customer's default (data/alerts_config.json)."""
        with self._lock, self._conn() as conn:
            row = conn.execute(
                'SELECT psa_config_json FROM client_orgs WHERE id=?', (org_id,),
            ).fetchone()
        if not row or not row['psa_config_json']:
            return None
        import json
        try:
            return json.loads(row['psa_config_json'])
        except (ValueError, TypeError):
            return None

    def set_client_org_psa_override(self, org_id: str, customer_id: str, psa_cfg: dict) -> bool:
        """Store a per-client PSA override. psa_cfg shape matches the 'psa'
        key of alerts_config.json ({'provider': ..., 'connectwise': {...},
        ...}) so the same _create_psa_ticket()/create_ticket() code in
        alerts.py/psa_connector.py works unchanged for both the global
        config and a per-org override."""
        import json
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                'UPDATE client_orgs SET psa_config_json=? WHERE id=? AND customer_id=?',
                (json.dumps(psa_cfg), org_id, customer_id),
            )
            return cur.rowcount > 0

    def clear_client_org_psa_override(self, org_id: str, customer_id: str) -> bool:
        """Revert an org to the customer's default PSA config."""
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                'UPDATE client_orgs SET psa_config_json=NULL WHERE id=? AND customer_id=?',
                (org_id, customer_id),
            )
            return cur.rowcount > 0

    def set_client_org_report_config(self, org_id: str, customer_id: str,
                                      report_email: str, report_cadence: str) -> bool:
        if report_cadence not in ('off', 'monthly'):
            report_cadence = 'off'
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                'UPDATE client_orgs SET report_email=?, report_cadence=? WHERE id=? AND customer_id=?',
                (report_email.strip(), report_cadence, org_id, customer_id),
            )
            return cur.rowcount > 0

    def get_client_orgs_due_for_report(self, min_interval_days: int = 28) -> list[dict]:
        """Every active client org (across ALL customers — this registry is
        the single central db) with report_cadence='monthly', a report
        email set, and either never sent or sent >= min_interval_days ago.
        Used by the scheduler tick in server.py's main(); intentionally not
        scoped to one customer since the ticker walks every customer."""
        cutoff = int(time.time()) - min_interval_days * 86400
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT id, customer_id, name, report_email, last_report_sent_at "
                "FROM client_orgs "
                "WHERE active=1 AND report_cadence='monthly' AND report_email != '' "
                "AND (last_report_sent_at IS NULL OR last_report_sent_at < ?)",
                (cutoff,),
            ).fetchall()
        return [dict(r) for r in rows]

    def mark_client_org_report_sent(self, org_id: str) -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                'UPDATE client_orgs SET last_report_sent_at=? WHERE id=?',
                (int(time.time()), org_id),
            )

    # ── dashboard user management ─────────────────────────────────────────────

    def create_user(self, customer_id: str, email: str, password: str, role: str = 'admin',
                     client_org_id: str | None = None) -> dict:
        import uuid
        uid = str(uuid.uuid4())
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute(
                'INSERT INTO dashboard_users '
                '(id, customer_id, email, password_hash, role, client_org_id, created_at, active) '
                'VALUES (?,?,?,?,?,?,?,1)',
                (uid, customer_id, email.lower().strip(), self._hash_pw(password), role, client_org_id, now),
            )
        return {'id': uid, 'customer_id': customer_id,
                'email': email.lower().strip(), 'role': role, 'client_org_id': client_org_id}

    def authenticate_user(self, email: str, password: str) -> dict | None:
        with self._lock, self._conn() as conn:
            row = conn.execute(
                'SELECT id, customer_id, email, password_hash, role, client_org_id FROM dashboard_users '
                'WHERE email=? AND active=1',
                (email.lower().strip(),),
            ).fetchone()
        if row is None or not self._verify_pw(password, row['password_hash']):
            return None
        return {'id': row['id'], 'customer_id': row['customer_id'],
                'email': row['email'], 'role': row['role'],
                'client_org_id': row['client_org_id'],
                '_expected_password_hash': row['password_hash']}

    def list_users(self, customer_id: str) -> list[dict]:
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                'SELECT id, email, role, client_org_id, created_at, active FROM dashboard_users '
                'WHERE customer_id=? ORDER BY created_at ASC',
                (customer_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def deactivate_user(self, user_id: str, customer_id: str) -> bool:
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                'UPDATE dashboard_users SET active=0 WHERE id=? AND customer_id=?',
                (user_id, customer_id),
            )
            if cur.rowcount:
                conn.execute('DELETE FROM dashboard_sessions WHERE user_id=?', (user_id,))
            return cur.rowcount > 0

    def change_user_password(self, user_id: str, customer_id: str, new_password: str) -> bool:
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                'UPDATE dashboard_users SET password_hash=? WHERE id=? AND customer_id=? AND active=1',
                (self._hash_pw(new_password), user_id, customer_id),
            )
            return cur.rowcount > 0

    # ── session management ────────────────────────────────────────────────────

    def create_session(self, user_id: str, customer_id: str, email: str, *,
                       expected_password_hash: str | None = None) -> str:
        """Issue for a current identity; password logins must pass the verified hash.

        authenticate_user's _expected_password_hash is internal and must never
        be included in a public response. A stale identity raises ValueError.
        """
        import secrets
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute(
                'INSERT INTO dashboard_sessions '
                '(token, user_id, customer_id, email, created_at, expires_at) '
                'SELECT ?, u.id, u.customer_id, u.email, ?, ? '
                'FROM dashboard_users u JOIN customers c ON c.id=u.customer_id '
                'WHERE u.id=? AND u.customer_id=? AND u.email=? '
                'AND u.active=1 AND c.active=1 '
                'AND (? IS NULL OR u.password_hash=?)',
                (hashlib.sha256(token.encode('ascii')).hexdigest(), now, now + _REGISTRY_SESSION_TTL,
                 user_id, customer_id, email, expected_password_hash, expected_password_hash),
            )
            if conn.execute('SELECT changes()').fetchone()[0] != 1:
                raise ValueError('Invalid or stale dashboard session identity')
        return token

    def get_session(self, token: str) -> dict | None:
        if not isinstance(token, str) or re.fullmatch(r'[A-Za-z0-9_-]{43}', token) is None:
            return None
        now = int(time.time())
        with self._lock, self._conn() as conn:
            row = conn.execute(
                'SELECT s.user_id, s.customer_id, u.email, u.role, u.client_org_id '
                'FROM dashboard_sessions s '
                'JOIN dashboard_users u ON u.id = s.user_id AND u.customer_id=s.customer_id '
                'JOIN customers c ON c.id=s.customer_id '
                'WHERE s.token=? AND s.expires_at>? AND u.active=1 AND c.active=1',
                (hashlib.sha256(token.encode('ascii')).hexdigest(), now),
            ).fetchone()
        return dict(row) if row else None

    def delete_session(self, token: str) -> None:
        if not isinstance(token, str) or re.fullmatch(r'[A-Za-z0-9_-]{43}', token) is None:
            return
        with self._lock, self._conn() as conn:
            conn.execute('DELETE FROM dashboard_sessions WHERE token=?',
                         (hashlib.sha256(token.encode('ascii')).hexdigest(),))

    def prune_expired_sessions(self) -> None:
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute('DELETE FROM dashboard_sessions WHERE expires_at<?', (now,))
