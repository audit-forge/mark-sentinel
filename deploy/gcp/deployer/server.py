import os
import json
import re
import sqlite3
import subprocess
import time
import logging
from pathlib import Path
from hmac import compare_digest
from http.server import HTTPServer, BaseHTTPRequestHandler

STATE_DIR = "/run/deployer"
LOCK = f"{STATE_DIR}/deploy.lock"
LOG = f"{STATE_DIR}/deploy.log"
TOKEN_FILE = os.environ.get("DEPLOY_TOKEN_FILE", "/run/secrets/deploy_token")
OP_TOKEN_FILE = os.environ.get("DEPLOY_OP_TOKEN_FILE", "/run/secrets/deploy_op_token")
LIFECYCLE_DIR = os.environ.get("LIFECYCLE_DIR", "/opt/sentinel/deploy/gcp")
LICENSES_DIR = os.environ.get("LICENSES_DIR", "/opt/licenses")
PUBLIC_IP = os.environ.get("PUBLIC_IP", "")
CUSTOMER_UID = int(os.environ.get("CUSTOMER_UID", "999"))
_CUSTOMER_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\Z")
_TIERS = {"standard", "plus"}
_PROFILES = {
    "default", "iso42001", "atlas", "financial", "fedramp", "fedramp_20x",
    "cmmc", "biotech", "healthcare", "lifesciences", "owasp_agentic",
    "eu_ai_act", "professional_services",
}
STALE_AFTER_SECONDS = 26 * 3600
STALE_REMOVAL_SECONDS = 30 * 24 * 3600
DATA_ROOT = os.environ.get("CUSTOMER_DATA_ROOT", "/opt/sentinel-data")


def _read_token() -> str:
    try:
        with open(TOKEN_FILE, encoding="utf-8") as token_file:
            return token_file.read().strip()
    except OSError:
        return ""


def _read_op_token() -> str:
    try:
        with open(OP_TOKEN_FILE, encoding="utf-8") as token_file:
            return token_file.read().strip()
    except OSError:
        return ""


def _authorized(provided: str, expected: str) -> bool:
    """Constant-time check that fails closed when no token is configured."""
    return bool(expected) and compare_digest(provided, expected)


def _safe_customer_path(base: str, customer_id: str) -> str:
    """Join customer_id under base, rejecting traversal and non-conforming ids.

    customer_id is constrained to a strict lowercased slug, so '/' and '..'
    cannot appear, but we still verify the normalized path stays within base
    to defend against any future regression or environment misconfiguration.
    """
    if not _CUSTOMER_ID.fullmatch(customer_id):
        raise ValueError("invalid customer ID")
    base_abs = os.path.abspath(base)
    target = os.path.abspath(os.path.join(base_abs, customer_id))
    if target != base_abs and not target.startswith(base_abs + os.sep):
        raise ValueError("unsafe customer path")
    return target


def _write_license(payload: dict) -> None:
    customer_id = payload["customer_id"]
    customer_dir = _safe_customer_path(LICENSES_DIR, customer_id)
    os.makedirs(customer_dir, mode=0o750, exist_ok=True)
    os.chown(customer_dir, CUSTOMER_UID, CUSTOMER_UID)
    os.chmod(customer_dir, 0o700)
    license_path = os.path.join(customer_dir, "license.json")
    document = {
        "customer_id": customer_id,
        "licensed_to": payload["customer_name"],
        "max_agents": payload["max_seats"],
        "grace_pct": 10,
        "expires_at": payload["expires"],
        "issued_at": payload["issued_at"],
        "issued_by": "RiskRaven AI",
        "plan": payload["tier"],
        "telemetry_url": "http://sentinel-admin:8000/api/telemetry",
        "telemetry_interval_h": 1,
    }
    temporary_path = f"{license_path}.tmp"
    with open(temporary_path, "w", encoding="utf-8") as license_file:
        json.dump(document, license_file)
        license_file.write("\n")
    os.chown(temporary_path, CUSTOMER_UID, CUSTOMER_UID)
    os.chmod(temporary_path, 0o400)
    os.replace(temporary_path, license_path)


def _validate_payload(payload: object, operation: str) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("invalid lifecycle request")
    customer_id = str(payload.get("customer_id", "")).strip()
    if not _CUSTOMER_ID.fullmatch(customer_id):
        raise ValueError("invalid customer ID")
    if operation == "remove":
        return {"customer_id": customer_id}

    customer_name = str(payload.get("customer_name", "")).strip()
    tier = str(payload.get("tier", "")).strip()
    expires = str(payload.get("expires", "")).strip()
    issued_at = str(payload.get("issued_at", "")).strip()
    agent_token = str(payload.get("agent_token", "")).strip()
    baseline_profile = str(payload.get("baseline_profile", "default")).strip()
    try:
        max_seats = int(payload.get("max_seats", 0))
        port = int(payload.get("port", 0))
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid lifecycle numeric value") from exc
    if not customer_name or len(customer_name) > 200 or tier not in _TIERS:
        raise ValueError("invalid customer lifecycle request")
    if max_seats < 1 or max_seats > 1_000_000 or port != 80:
        raise ValueError("invalid customer lifecycle request")
    if not expires or not issued_at or baseline_profile not in _PROFILES:
        raise ValueError("invalid customer lifecycle request")
    if operation == "provision" and not agent_token:
        raise ValueError("missing agent token")
    return {
        "customer_id": customer_id,
        "customer_name": customer_name,
        "tier": tier,
        "expires": expires,
        "issued_at": issued_at,
        "max_seats": max_seats,
        "port": port,
        "agent_token": agent_token,
        "baseline_profile": baseline_profile,
    }


def _run_lifecycle(operation: str, payload: object) -> None:
    request = _validate_payload(payload, operation)
    scripts = {
        "provision": "provision_customer.sh",
        "restart": "restart_customer.sh",
        "remove": "remove_customer.sh",
    }
    script = os.path.join(LIFECYCLE_DIR, scripts[operation])
    if not os.path.isfile(script):
        raise RuntimeError("lifecycle script is unavailable")

    if operation == "remove":
        arguments = [request["customer_id"]]
    elif operation == "restart":
        _write_license(request)
        arguments = [request["customer_id"]]
    else:
        _write_license(request)
        arguments = [
            request["customer_id"], PUBLIC_IP, request["tier"], request["expires"],
            str(request["max_seats"]), request["customer_name"], str(request["port"]),
            request["agent_token"], request["baseline_profile"],
        ]
    subprocess.run(["bash", script, *arguments], check=True, timeout=90,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _agent_count(customer_id: str) -> int:
    if not _CUSTOMER_ID.fullmatch(customer_id):
        raise ValueError("invalid customer ID")
    result = subprocess.run(
        ["docker", "exec", f"sentinel-{customer_id}", "python3", "-c",
         "import sqlite3; conn=sqlite3.connect('/app/data/agents.db'); "
         "print(conn.execute('SELECT COUNT(*) FROM devices').fetchone()[0])"],
        capture_output=True, text=True, timeout=10, check=True,
    )
    return int(result.stdout.strip())


def _customer_db(customer_id: str) -> sqlite3.Connection:
    if not _CUSTOMER_ID.fullmatch(customer_id):
        raise ValueError("invalid customer ID")
    return _existing_data_db(customer_id, "agents.db")


def _existing_data_db(customer_id: str | None, filename: str) -> sqlite3.Connection:
    root = Path(os.path.abspath(DATA_ROOT))
    if customer_id is None:
        if filename != "sentinel.db":
            raise sqlite3.OperationalError("Invalid cleanup database")
        authority = root / "sentinel.db"
        if (any(part.is_symlink() for part in (root, *root.parents))
                or authority.is_symlink() or not authority.is_file()):
            raise sqlite3.OperationalError("Cleanup database unavailable")
        return sqlite3.connect(authority.as_uri() + "?mode=rw", uri=True, timeout=10)
    if filename != "agents.db":
        raise sqlite3.OperationalError("Invalid cleanup database")
    if not isinstance(customer_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", customer_id):
        raise sqlite3.OperationalError("Invalid cleanup customer")
    directory = os.path.abspath(root / re.sub(r"[^a-z0-9-]", "", customer_id))
    path = os.path.abspath(os.path.join(directory, "agents.db"))
    if not directory.startswith(str(root) + os.sep) or not path.startswith(str(root) + os.sep):
        raise sqlite3.OperationalError("Cleanup database unavailable")
    directory, path = Path(directory), Path(path)
    if any(part.is_symlink() for part in (root, *root.parents)):
        raise sqlite3.OperationalError("Cleanup database unavailable")
    if directory.is_symlink() or path.is_symlink() or not path.is_file():
        raise sqlite3.OperationalError("Cleanup database unavailable")
    return sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=10)


def _stale_agents(customer_id: str) -> list[dict]:
    cutoff = int(time.time()) - STALE_AFTER_SECONDS
    with _customer_db(customer_id) as conn:
        rows = conn.execute(
            "SELECT device_id, hostname, platform, last_seen FROM devices "
            "WHERE last_seen < ? ORDER BY last_seen ASC", (cutoff,)
        ).fetchall()
    return [dict(zip(("device_id", "hostname", "platform", "last_seen"), row)) for row in rows]


def _remove_stale_agent(payload: object) -> bool:
    if not isinstance(payload, dict):
        raise ValueError("invalid stale-agent removal request")
    customer_id = payload.get("customer_id")
    device_id = payload.get("device_id")
    try:
        last_seen = int(payload.get("last_seen"))
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid last-seen value") from exc
    if (not isinstance(customer_id, str) or not _CUSTOMER_ID.fullmatch(customer_id)
            or not isinstance(device_id, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,255}", device_id)):
        raise ValueError("invalid stale-agent removal request")
    cutoff = int(time.time()) - STALE_REMOVAL_SECONDS
    # Commit revocation before deletion, then recheck under both write locks.
    # Releasing both between passes preserves authority -> fleet lock order.
    # A grant issued in that gap is revoked on the next pass, never ignored.
    for _attempt in range(3):
        authority = _existing_data_db(None, "sentinel.db")
        fleet = None
        try:
            with authority:
                authority.execute("BEGIN IMMEDIATE")
                fleet = _customer_db(customer_id)
                with fleet:
                    fleet.execute("BEGIN IMMEDIATE")
                    owner = fleet.execute(
                        "SELECT NULLIF(client_org_id, ''), agent_credential_generation FROM devices WHERE device_id=? AND last_seen=? AND last_seen < ?",
                        (device_id, last_seen, cutoff)).fetchone()
                    if owner is None:
                        return False
                    tombstone = authority.execute(
                        "SELECT active, token_hash, revoked_at, client_org_id, generation, cleanup_hold, hold_reason FROM device_credentials WHERE customer_id=? AND device_id=?",
                        (customer_id, device_id)).fetchone()
                    if tombstone is not None and tombstone[5]:
                        return False
                    pending = authority.execute(
                        "SELECT 1 FROM enrollment_grants WHERE customer_id=? AND device_id=? AND used_at IS NULL AND revoked_at IS NULL LIMIT 1",
                        (customer_id, device_id)).fetchone()
                    if (tombstone is not None and tombstone[0] == 0 and tombstone[1] is None
                            and tombstone[2] is not None and tombstone[3] == owner[0] and pending is None):
                        if type(tombstone[4]) is not int or tombstone[4] <= 0:
                            raise sqlite3.OperationalError("Invalid revocation generation")
                        # Require the AgentStore migration; never delete without
                        # an atomic epoch barrier against in-flight agent writes.
                        fleet.execute("""INSERT INTO device_credential_tombstones
                            (device_id, revoked_generation, client_org_id) VALUES (?, ?, ?)
                            ON CONFLICT(device_id) DO UPDATE SET
                                revoked_generation=MAX(revoked_generation, excluded.revoked_generation),
                                client_org_id=excluded.client_org_id""",
                                      (device_id, max(tombstone[4], owner[1] or 0), owner[0]))
                        fleet.execute("DELETE FROM devices WHERE device_id=?", (device_id,))
                        # The fleet context commits while the authority lock is held.
                        removed = True
                    else:
                        now = int(time.time())
                        authority.execute("""INSERT INTO device_credentials
                            (customer_id, device_id, active, generation, created_at, revoked_at, client_org_id)
                            VALUES (?, ?, 0, 1, ?, ?, ?)
                            ON CONFLICT(customer_id, device_id) DO UPDATE SET
                                token_hash=NULL, active=0, generation=generation+1,
                                revoked_at=excluded.revoked_at, client_org_id=excluded.client_org_id""",
                                          (customer_id, device_id, now, now, owner[0]))
                        authority.execute("UPDATE enrollment_grants SET revoked_at=? WHERE customer_id=? AND device_id=? AND revoked_at IS NULL",
                                          (now, customer_id, device_id))
                        removed = False
            logging.getLogger(__name__).info("device_security stale_cleanup_revoked", extra={
                "customer_id": customer_id, "device_id": device_id, "actor_id": "stale-broker"})
            if removed:
                return True
        finally:
            if fleet is not None:
                fleet.close()
            authority.close()
    raise sqlite3.OperationalError("Cleanup authority changed during removal")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        provided_token = self.headers.get("X-Arckon-Deploy-Token", "")
        if self.path == "/deploy":
            if not _authorized(provided_token, _read_op_token()):
                self.send_response(403)
                self.end_headers()
                return
            # Image promotion is a signed host operation, never an API hot-patch.
            self.send_response(410)
            self.end_headers()
            self.wfile.write(b"Use the approved signed-image promotion workflow; hot-patch deployment is retired")
            return
        # All remaining POST routes (lifecycle, stale removal) require the
        # lifecycle-scoped token, not the deploy token.
        if not _authorized(provided_token, _read_token()):
            self.send_response(403)
            self.end_headers()
            return
        if self.path == "/stale/remove":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 1 or length > 16_384:
                    raise ValueError("invalid request length")
                removed = _remove_stale_agent(json.loads(self.rfile.read(length)))
            except (OSError, ValueError, sqlite3.Error):
                self.send_response(500)
                self.end_headers()
                return
            body = json.dumps({"removed": removed}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/lifecycle/"):
            operation = self.path.removeprefix("/lifecycle/")
            if operation not in {"provision", "restart", "remove"}:
                self.send_response(404)
                self.end_headers()
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 1 or length > 16_384:
                    raise ValueError("invalid request length")
                _run_lifecycle(operation, json.loads(self.rfile.read(length)))
            except (OSError, ValueError, subprocess.SubprocessError):
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b"Lifecycle operation failed")
                return
            self.send_response(204)
            self.end_headers()
            return
        self.send_response(404)
        self.end_headers()

    def do_GET(self):
        provided_token = self.headers.get("X-Arckon-Deploy-Token", "")
        if not _authorized(provided_token, _read_token()):
            self.send_response(403)
            self.end_headers()
            return
        if self.path == "/status":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"busy" if os.path.exists(LOCK) else b"idle")
        elif self.path.startswith("/stale/"):
            try:
                body = json.dumps({"agents": _stale_agents(self.path.removeprefix("/stale/"))}).encode("utf-8")
            except (OSError, ValueError, sqlite3.Error):
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/usage/"):
            try:
                count = _agent_count(self.path.removeprefix("/usage/"))
            except (OSError, ValueError, subprocess.SubprocessError):
                self.send_response(404)
                self.end_headers()
                return
            body = json.dumps({"current_agents": count}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/log":
            try:
                body = open(LOG, "rb").read()[-8192:]
            except FileNotFoundError:
                body = b"No deploy log yet."
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
