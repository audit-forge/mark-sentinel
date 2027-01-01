"""Opaque, tenant/device-bound credentials and explicit admin-approved recovery.

The parent app must call init_device_auth_schema() at startup and include router.
Its existing admin origin middleware must protect the two admin POST routes.
Grants are one-use capabilities, never ordinary device credentials. If delivery of
an enrollment response fails, the secret cannot be recovered: an administrator
must issue a new grant. Credentials are long-lived until explicitly revoked or
replaced using another approved grant; there is no automatic rotation.
"""

import hashlib
import logging
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from contextlib import closing

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, StrictStr

from auth import get_current_user
from db import get_conn

class EnrollmentRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def bounded(request):
            if request.url.path.rstrip("/") == "/api/agent/enroll":
                lengths = request.headers.getlist("content-length")
                if lengths:
                    if len(lengths) != 1 or not re.fullmatch(r"[0-9]+", lengths[0]):
                        raise HTTPException(400, "Invalid content length")
                    if len(lengths[0]) > 10 or int(lengths[0]) > 4096:
                        raise HTTPException(413, "Enrollment body too large")
                body = bytearray()
                async for chunk in request.stream():
                    if len(body) + len(chunk) > 4096:
                        raise HTTPException(413, "Enrollment body too large")
                    body.extend(chunk)
                request._body = bytes(body)
            return await handler(request)

        return bounded


router = APIRouter(route_class=EnrollmentRoute)
logger = logging.getLogger(__name__)
DEVICE_PATTERN = r"^[A-Za-z0-9._:-]{1,255}$"
TOKEN_PATTERN = r"[A-Za-z0-9_-]{43}"


def init_device_auth_schema():
    """Explicit, idempotent startup migration; lookups never create tables."""
    with get_conn() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS device_credentials (
                customer_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                token_hash TEXT UNIQUE,
                active INTEGER NOT NULL DEFAULT 0,
                generation INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                revoked_at INTEGER,
                client_org_id TEXT,
                cleanup_hold INTEGER NOT NULL DEFAULT 0,
                hold_reason TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (customer_id, device_id)
            );
            CREATE TABLE IF NOT EXISTS enrollment_grants (
                token_hash TEXT PRIMARY KEY,
                customer_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                client_org_id TEXT,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                used_at INTEGER,
                revoked_at INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_enrollment_grants_device
                ON enrollment_grants(customer_id, device_id);
        """)
        conn.execute("BEGIN IMMEDIATE")
        columns = {row[1] for row in conn.execute("PRAGMA table_info(device_credentials)")}
        if "cleanup_hold" not in columns:
            conn.execute("ALTER TABLE device_credentials ADD COLUMN cleanup_hold INTEGER NOT NULL DEFAULT 0")
        if "hold_reason" not in columns:
            conn.execute("ALTER TABLE device_credentials ADD COLUMN hold_reason TEXT NOT NULL DEFAULT ''")
        conn.execute("""CREATE TRIGGER IF NOT EXISTS retire_customer_device_authority
            BEFORE DELETE ON customers BEGIN
                UPDATE device_credentials SET token_hash=NULL, active=0,
                    revoked_at=CAST(strftime('%s','now') AS INTEGER), generation=generation+1
                    WHERE customer_id=OLD.id AND (active<>0 OR token_hash IS NOT NULL);
                UPDATE enrollment_grants SET revoked_at=CAST(strftime('%s','now') AS INTEGER)
                    WHERE customer_id=OLD.id AND revoked_at IS NULL;
            END""")


class EnrollmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device_id: StrictStr = Field(min_length=1, max_length=255, pattern=DEVICE_PATTERN)


class GrantRequest(EnrollmentRequest):
    customer_id: StrictStr | None = Field(default=None, min_length=1, max_length=255)
    client_org_id: StrictStr | None = Field(default=None, min_length=1, max_length=255)
    expires_in_seconds: int = Field(default=900, ge=1, le=900, strict=True)


def _hash(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _bearer(request):
    values = request.headers.getlist("authorization")
    if len(values) != 1 or not re.fullmatch(r"Bearer " + TOKEN_PATTERN, values[0]):
        raise HTTPException(401, "Invalid bearer credential")
    return values[0][7:]


def _customer(conn, customer_id):
    row = conn.execute("SELECT id, name, active, service_suspended FROM customers WHERE id=?",
                       (customer_id,)).fetchone()
    if row is None or not row["active"] or row["service_suspended"]:
        return None
    return row


def _device_db_path(customer_id, filename):
    """Return an existing, bounded authority database without following links."""
    if not isinstance(customer_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", customer_id):
        raise sqlite3.OperationalError("Invalid fleet customer")
    customer = re.sub(r"[^a-z0-9-]", "", customer_id)
    if filename not in {"customers.db", "agents.db"}:
        raise sqlite3.OperationalError("Invalid authority database")
    root = Path(os.path.abspath(os.environ.get("CUSTOMER_DATA_ROOT", "/data")))
    directory = os.path.abspath(root / customer)
    path = os.path.abspath(os.path.join(directory, filename))
    if not directory.startswith(str(root) + os.sep) or not path.startswith(str(root) + os.sep):
        raise sqlite3.OperationalError("Authority database unavailable")
    directory, path = Path(directory), Path(path)
    if any(part.is_symlink() for part in (root, *root.parents)):
        raise sqlite3.OperationalError("Authority database unavailable")
    if directory.is_symlink() or path.is_symlink() or not path.is_file():
        raise sqlite3.OperationalError("Authority database unavailable")
    return path


def _org_valid(customer_id, org_id):
    if org_id is None:
        return True
    # Read the existing per-customer registry, never create a missing database
    # and never allow a customer id or symlink to escape the configured root.
    try:
        path = _device_db_path(customer_id, "customers.db")
    except (sqlite3.Error, OSError):
        return False
    conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    try:
        return conn.execute("SELECT 1 FROM client_orgs WHERE id=? AND customer_id=? AND active=1",
                            (org_id, customer_id)).fetchone() is not None
    finally:
        conn.close()


def _admin_customer(user, explicit=None):
    if user.get("role") not in {"admin", "customer_admin", "super_admin"}:
        raise HTTPException(403, "Administrator required")
    customer_id = user.get("customer_id")
    if customer_id:
        if explicit is not None and explicit != customer_id:
            raise HTTPException(403, "Customer scope mismatch")
    elif user.get("role") == "super_admin":
        customer_id = explicit
    if not isinstance(customer_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", customer_id):
        raise HTTPException(403, "Customer scope required")
    return customer_id


def _check_org_scope(user, org_id):
    if user.get("client_org_id") is not None and user["client_org_id"] != org_id:
        raise HTTPException(403, "Organization scope mismatch")


def _device_owner(conn, customer_id, device_id):
    """Fleet assignment wins; a deleted device retains its central ownership."""
    try:
        path = _device_db_path(customer_id, "agents.db")
    except OSError:
        raise sqlite3.OperationalError("Fleet database unavailable") from None
    fleet = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    try:
        fleet.row_factory = sqlite3.Row
        row = fleet.execute("SELECT NULLIF(client_org_id, '') AS client_org_id FROM devices WHERE device_id=?",
                            (device_id,)).fetchone()
    finally:
        fleet.close()
    if row is not None:
        return row, True
    return conn.execute("SELECT client_org_id FROM device_credentials WHERE customer_id=? AND device_id=?",
                        (customer_id, device_id)).fetchone(), False


def _enrollment_grant(conn, grant_hash, device_id):
    grant = conn.execute("SELECT * FROM enrollment_grants WHERE token_hash=?", (grant_hash,)).fetchone()
    if (grant is None or grant["used_at"] is not None or grant["revoked_at"] is not None
            or grant["expires_at"] <= int(time.time()) or grant["device_id"] != device_id):
        raise HTTPException(401, "Invalid enrollment grant")
    return grant


@router.post("/api/device-enrollments")
def issue_enrollment(body: GrantRequest, response: Response, user: dict = Depends(get_current_user)):
    customer_id = _admin_customer(user, body.customer_id)
    org_id = body.client_org_id if body.client_org_id is not None else user.get("client_org_id")
    _check_org_scope(user, org_id)
    try:
        with get_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if not _customer(conn, customer_id) or not _org_valid(customer_id, org_id):
                raise HTTPException(403, "Inactive customer or organization")
            owner, in_fleet = _device_owner(conn, customer_id, body.device_id)
            if owner is not None:
                _check_org_scope(user, owner["client_org_id"])
                if org_id != owner["client_org_id"]:
                    raise HTTPException(403, "Device organization mismatch")
            if not in_fleet:
                pending = conn.execute("SELECT client_org_id FROM enrollment_grants WHERE customer_id=? AND device_id=? AND used_at IS NULL AND revoked_at IS NULL",
                                       (customer_id, body.device_id)).fetchall()
                for grant in pending:
                    _check_org_scope(user, grant["client_org_id"])
            # A new approval supersedes outstanding approvals for this device.
            now = int(time.time())
            conn.execute("UPDATE enrollment_grants SET revoked_at=? WHERE customer_id=? AND device_id=? AND used_at IS NULL AND revoked_at IS NULL",
                         (now, customer_id, body.device_id))
            token = secrets.token_urlsafe(32)
            expires = now + body.expires_in_seconds
            conn.execute("INSERT INTO enrollment_grants VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)",
                         (_hash(token), customer_id, body.device_id, org_id, now, expires))
    except sqlite3.Error:
        raise HTTPException(503, "Credential authority unavailable") from None
    logger.info("device_security enrollment_grant_issued", extra={
        "customer_id": customer_id, "device_id": body.device_id, "actor_id": user.get("sub")})
    response.headers["Cache-Control"] = "no-store"
    return {"enrollment_token": token, "device_id": body.device_id, "customer_id": customer_id,
            "client_org_id": org_id, "expires_at": expires}


@router.post("/api/agent/enroll")
def enroll_device(body: EnrollmentRequest, request: Request, response: Response):
    grant_hash = _hash(_bearer(request))
    try:
        with get_conn() as conn:
            # Reject invalid capabilities without acquiring a SQLite write lock.
            _enrollment_grant(conn, grant_hash, body.device_id)
            conn.execute("BEGIN IMMEDIATE")
            grant = _enrollment_grant(conn, grant_hash, body.device_id)
            now = int(time.time())
            cid, org_id = grant["customer_id"], grant["client_org_id"]
            if not _customer(conn, cid) or not _org_valid(cid, org_id):
                raise HTTPException(403, "Inactive customer or organization")
            owner, _ = _device_owner(conn, cid, body.device_id)
            if owner is not None and org_id != owner["client_org_id"]:
                raise HTTPException(403, "Device organization mismatch")
            token = secrets.token_urlsafe(32)
            conn.execute("""INSERT INTO device_credentials
                (customer_id, device_id, token_hash, active, generation, created_at, revoked_at, client_org_id)
                VALUES (?, ?, ?, 1, 1, ?, NULL, ?)
                ON CONFLICT(customer_id, device_id) DO UPDATE SET
                    token_hash=excluded.token_hash, active=1, generation=generation+1,
                    revoked_at=NULL, client_org_id=excluded.client_org_id,
                    cleanup_hold=0, hold_reason=''""",
                         (cid, body.device_id, _hash(token), now, org_id))
            conn.execute("UPDATE enrollment_grants SET used_at=? WHERE token_hash=?", (now, grant_hash))
    except sqlite3.Error:
        raise HTTPException(503, "Credential authority unavailable") from None
    logger.info("device_security enrollment_completed", extra={"customer_id": cid, "device_id": body.device_id})
    response.headers["Cache-Control"] = "no-store"
    return {"device_token": token, "device_id": body.device_id, "customer_id": cid, "client_org_id": org_id}


@router.post("/api/device-credentials/{device_id}/revoke")
def revoke_device(device_id: str, customer_id: str | None = None, hold_cleanup: bool = False,
                  user: dict = Depends(get_current_user)):
    if not re.fullmatch(DEVICE_PATTERN, device_id):
        raise HTTPException(422, "Invalid device id")
    cid = _admin_customer(user, customer_id)
    try:
        with get_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if not _customer(conn, cid):
                raise HTTPException(403, "Inactive customer")
            owner, in_fleet = _device_owner(conn, cid, device_id)
            org_id = owner["client_org_id"] if owner is not None else user.get("client_org_id")
            _check_org_scope(user, org_id)
            if not _org_valid(cid, org_id):
                raise HTTPException(403, "Inactive organization")
            if not in_fleet:
                grants = conn.execute("SELECT client_org_id FROM enrollment_grants WHERE customer_id=? AND device_id=? AND used_at IS NULL AND revoked_at IS NULL",
                                      (cid, device_id)).fetchall()
                for grant in grants:
                    _check_org_scope(user, grant["client_org_id"])
            now = int(time.time())
            conn.execute("""INSERT INTO device_credentials
                (customer_id, device_id, active, generation, created_at, revoked_at, client_org_id,
                 cleanup_hold, hold_reason)
                VALUES (?, ?, 0, 1, ?, ?, ?, ?, ?)
                ON CONFLICT(customer_id, device_id) DO UPDATE SET
                    token_hash=NULL, active=0, generation=generation+1,
                    revoked_at=excluded.revoked_at, client_org_id=excluded.client_org_id,
                    cleanup_hold=MAX(cleanup_hold, excluded.cleanup_hold),
                    hold_reason=CASE WHEN excluded.cleanup_hold=1 THEN excluded.hold_reason ELSE hold_reason END""",
                         (cid, device_id, now, now, org_id, int(hold_cleanup),
                          "pending_reenrollment" if hold_cleanup else ""))
            conn.execute("UPDATE enrollment_grants SET revoked_at=? WHERE customer_id=? AND device_id=? AND revoked_at IS NULL",
                          (now, cid, device_id))
            generation = conn.execute(
                "SELECT generation FROM device_credentials WHERE customer_id=? AND device_id=?",
                (cid, device_id)).fetchone()["generation"]
    except sqlite3.Error:
        raise HTTPException(503, "Credential authority unavailable") from None
    logger.info("device_security credential_revoked", extra={
        "customer_id": cid, "device_id": device_id, "actor_id": user.get("sub")})
    return Response(status_code=204, headers={"Cache-Control": "no-store",
                    "X-Device-Credential-Generation": str(generation)})


def _revoke_stale_device(customer_id: str, device_id: str, last_seen: int) -> bool:
    """Trusted scheduled cleanup only; never an HTTP authentication fallback."""
    if (not isinstance(customer_id, str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", customer_id)
            or not isinstance(device_id, str) or not re.fullmatch(DEVICE_PATTERN, device_id)):
        raise ValueError("Invalid cleanup identity")
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        held = conn.execute(
            "SELECT cleanup_hold, hold_reason FROM device_credentials WHERE customer_id=? AND device_id=?",
            (customer_id, device_id)).fetchone()
        if held is not None and held["cleanup_hold"]:
            return False
        _, in_fleet = _device_owner(conn, customer_id, device_id)
        if not in_fleet:
            return False
        path = Path(os.path.abspath(os.environ.get("CUSTOMER_DATA_ROOT", "/data"))) / customer_id / "agents.db"
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as fleet, fleet:
            fleet.execute("BEGIN IMMEDIATE")
            owner = fleet.execute(
                "SELECT NULLIF(client_org_id, '') FROM devices WHERE device_id=? AND last_seen=? AND last_seen < ?",
                (device_id, last_seen, int(time.time()) - 30 * 24 * 3600)).fetchone()
            if owner is None:
                return False
            now = int(time.time())
            conn.execute("""INSERT INTO device_credentials
                (customer_id, device_id, active, generation, created_at, revoked_at, client_org_id)
                VALUES (?, ?, 0, 1, ?, ?, ?)
                ON CONFLICT(customer_id, device_id) DO UPDATE SET
                    token_hash=NULL, active=0, generation=generation+1,
                    revoked_at=excluded.revoked_at, client_org_id=excluded.client_org_id""",
                         (customer_id, device_id, now, now, owner[0]))
            conn.execute("UPDATE enrollment_grants SET revoked_at=? WHERE customer_id=? AND device_id=? AND revoked_at IS NULL",
                         (now, customer_id, device_id))
    logger.info("device_security credential_revoked", extra={
        "customer_id": customer_id, "device_id": device_id, "actor_id": "stale-monitor"})
    return True


def resolve_device_credential(token: str) -> dict | None:
    """Resolve only active device hashes. Database errors deliberately propagate.

    The parent must fail closed on authority errors, not try a legacy tenant
    fallback. Returned fields contain no credential or grant material.
    """
    if not isinstance(token, str) or not re.fullmatch(TOKEN_PATTERN, token):
        return None
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM device_credentials WHERE token_hash=? AND active=1 AND cleanup_hold=0",
                           (_hash(token),)).fetchone()
        if row is None:
            return None
        customer = _customer(conn, row["customer_id"])
        if customer is None or not _org_valid(row["customer_id"], row["client_org_id"]):
            return None
        return {"id": customer["id"], "name": customer["name"], "device_id": row["device_id"],
                "client_org_id": row["client_org_id"], "credential_kind": "device",
                "credential_generation": row["generation"]}


@router.get("/auth/device-lookup")
def device_lookup(request: Request):
    token = _bearer(request)
    try:
        principal = resolve_device_credential(token)
    except sqlite3.Error:
        raise HTTPException(503, "Credential authority unavailable") from None
    if principal is None:
        raise HTTPException(401, "Invalid device credential")
    if not re.fullmatch(DEVICE_PATTERN, principal["device_id"]):
        raise HTTPException(503, "Invalid authority binding")
    headers = {"X-Customer-Id": principal["id"], "X-Device-Id": principal["device_id"],
               "X-Client-Org-Id": principal["client_org_id"] or "",
               "X-Device-Credential-Generation": str(principal["credential_generation"]),
               "Cache-Control": "no-store"}
    if any(not value.isascii() or any(ord(c) < 32 or ord(c) == 127 for c in value) for value in headers.values()):
        raise HTTPException(503, "Invalid authority binding")
    return Response(status_code=204, headers=headers)
