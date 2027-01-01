import os
import uuid
import json
import logging
import re
import secrets
import sqlite3
import string
import subprocess
import time
import urllib.request
import urllib.error
from urllib.parse import unquote, urlsplit
from collections import defaultdict
from datetime import datetime, date, timezone, timedelta
from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, FileResponse
from fastapi.templating import Jinja2Templates

from db import init_db, get_conn
from auth import hash_password, verify_password, create_token, create_user_session_token, get_current_user, require_super_admin
from monitor import start_monitor
from aws_marketplace import get_entitlement, resolve_customer
from browser_security import browser_mutation_allowed, safe_return_url
from device_auth import init_device_auth_schema, resolve_device_credential, router as device_auth_router

_log = logging.getLogger(__name__)

app = FastAPI(docs_url=None, redoc_url=None)
app.include_router(device_auth_router)
templates = Jinja2Templates(directory="templates")

# Brute-force protection: track failed attempts per IP
_login_attempts: dict[str, list[float]] = defaultdict(list)
_LOGIN_WINDOW   = 300   # 5 minutes
_LOGIN_MAX      = 10    # max attempts per window
_LOCKOUT_SECS   = 600   # 10 minute lockout after exceeding limit
_CUSTOMER_ID_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_marketplace_attempts: dict[str, list[float]] = defaultdict(list)
_MARKETPLACE_WINDOW = 300
_MARKETPLACE_MAX = 10


def _marketplace_request_allowed(ip: str) -> bool:
    """Limit unauthenticated AWS fulfillment resolution calls per source IP."""
    now = time.time()
    attempts = [t for t in _marketplace_attempts[ip] if now - t < _MARKETPLACE_WINDOW]
    _marketplace_attempts[ip] = attempts
    if len(attempts) >= _MARKETPLACE_MAX:
        return False
    attempts.append(now)
    return True


@app.get("/marketplace/aws/fulfillment", response_class=HTMLResponse)
async def aws_marketplace_fulfillment(request: Request):
    """AWS Marketplace SaaS landing page after a buyer subscribes.

    AWS supplies a short-lived registration token. ResolveCustomer validates it
    server-side with the seller's IAM role; the token is never stored.
    """
    registration_token = request.query_params.get('x-amzn-marketplace-token', '')
    client_ip = request.client.host if request.client else 'unknown'
    if not _marketplace_request_allowed(client_ip):
        return HTMLResponse('Too many fulfillment attempts. Retry shortly.', status_code=429)
    if not registration_token:
        return HTMLResponse('Missing AWS Marketplace registration token.', status_code=400)
    try:
        buyer = resolve_customer(registration_token)
    except Exception:
        return HTMLResponse('Could not validate the AWS Marketplace subscription. Please retry from AWS Marketplace.', status_code=400)
    session_id = secrets.token_urlsafe(32)
    expires = datetime.now(timezone.utc) + timedelta(minutes=15)
    with get_conn() as conn:
        conn.execute("""INSERT INTO marketplace_fulfillment_sessions
                     (id, provider, marketplace_customer_id, aws_account_id, product_code, expires_at)
                     VALUES (?, 'aws', ?, ?, ?, ?)""",
                     (session_id, buyer['customer_id'], buyer['account_id'],
                      buyer['product_code'], expires.isoformat()))
    return HTMLResponse(f'''<!doctype html><title>Arckon AWS Marketplace</title>
        <h1>Activate RiskRaven: Arckon</h1>
        <p>Your AWS Marketplace subscription was verified. Sign in as an Arckon administrator to complete tenant activation.</p>
        <form method="post" action="/marketplace/aws/activate">
          <input type="hidden" name="session_id" value="{session_id}">
          <label>Existing Arckon customer ID <input name="customer_id" required></label>
          <button type="submit">Activate subscription</button>
        </form>''', headers={'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer'})


@app.post("/marketplace/aws/activate")
async def aws_marketplace_activate(request: Request, session_id: str = Form(...), customer_id: str = Form(...)):
    """Bind a verified AWS Marketplace buyer to an existing Arckon tenant."""
    try:
        user = require_super_admin(request)
    except HTTPException:
        return RedirectResponse('/login', status_code=303)
    now = datetime.now(timezone.utc)
    with get_conn() as conn:
        session = conn.execute("SELECT * FROM marketplace_fulfillment_sessions WHERE id=? AND consumed_at IS NULL",
                               (session_id,)).fetchone()
        customer = conn.execute("SELECT * FROM customers WHERE id=?", (customer_id,)).fetchone()
        if not session or not customer or datetime.fromisoformat(session['expires_at']) <= now:
            return HTMLResponse('Activation session is invalid or expired.', status_code=400)
        entitlement = get_entitlement(session['marketplace_customer_id'], session['product_code'])
        if not entitlement['active']:
            return HTMLResponse('AWS Marketplace entitlement is not active.', status_code=403)
        conn.execute("""UPDATE customers SET marketplace_provider='aws', marketplace_customer_id=?,
                     marketplace_product_code=?, marketplace_entitlement_status='active', service_suspended=0,
                     marketplace_entitlement_updated_at=? WHERE id=?""",
                     (session['marketplace_customer_id'], session['product_code'], now.isoformat(), customer_id))
        conn.execute("UPDATE marketplace_fulfillment_sessions SET consumed_at=? WHERE id=?",
                     (now.isoformat(), session_id))
    return HTMLResponse('AWS Marketplace subscription activated for this Arckon tenant.')


@app.post("/api/marketplace/aws/entitlements/{customer_id}")
async def sync_aws_marketplace_entitlement(request: Request, customer_id: str):
    """Super-admin sync of a tenant's AWS Marketplace entitlement state."""
    try:
        user = require_super_admin(request)
    except HTTPException:
        return JSONResponse({'error': 'unauthorized'}, status_code=403)
    with get_conn() as conn:
        customer = conn.execute("SELECT * FROM customers WHERE id=? AND marketplace_provider='aws'",
                                (customer_id,)).fetchone()
        if not customer:
            return JSONResponse({'error': 'AWS Marketplace tenant not found'}, status_code=404)
        result = get_entitlement(customer['marketplace_customer_id'], customer['marketplace_product_code'])
        status = 'active' if result['active'] else 'suspended'
        # Marketplace sync may suspend a non-entitled tenant, but it must never
        # clear a manual suspension placed for abuse/security reasons.
        if result['active'] and customer['service_suspended'] and customer['service_suspended_by'] not in ('aws_marketplace', None, ''):
            conn.execute("UPDATE customers SET marketplace_entitlement_status=?, marketplace_entitlement_updated_at=? WHERE id=?",
                         (status, datetime.now(timezone.utc).isoformat(), customer_id))
        else:
            conn.execute("""UPDATE customers SET marketplace_entitlement_status=?,
                         marketplace_entitlement_updated_at=?, service_suspended=?, service_suspended_by=? WHERE id=?""",
                         (status, datetime.now(timezone.utc).isoformat(), 0 if result['active'] else 1,
                          None if result['active'] else 'aws_marketplace', customer_id))
        conn.execute(
            """INSERT INTO audit_log
               (occurred_at, actor_name, actor_role, customer_id, action, target, details, ip_address)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (datetime.now(timezone.utc).isoformat(), user.get('email', ''), user.get('role', ''),
             customer_id, 'marketplace_entitlement_sync', 'aws',
             f'status={status}; entitlements={len(result["entitlements"])}',
             request.client.host if request.client else ''))
    return JSONResponse({'ok': True, 'status': status, 'entitlement_count': len(result['entitlements'])})


def _is_valid_customer_id(customer_id: str) -> bool:
    return bool(_CUSTOMER_ID_PATTERN.fullmatch(customer_id))


_CUSTOMER_DATA_ROOT = "/data"


def _configured_customer_roots() -> list[tuple[str, str]]:
    """Return (label, absolute_root) for every configured/default data and secret root.

    A missing root at runtime is not an error; it simply yields no evidence.
    """
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for label, envvar in (("data", "CUSTOMER_DATA_ROOT"), ("secrets", "SENTINEL_FIELD_SECRET_ROOT")):
        root = os.environ.get(envvar)
        if root is None:
            root = _CUSTOMER_DATA_ROOT if label == "data" else os.path.join(_CUSTOMER_DATA_ROOT, ".field-secrets")
        if not root:
            continue
        abs_root = os.path.abspath(root)
        if abs_root in seen:
            continue
        seen.add(abs_root)
        pairs.append((label, abs_root))
    return pairs


def _root_contains_customer_evidence(root: tuple[str, str], customer_id: str) -> bool:
    """Return True if a customer-scoped path exists under root.

    Use lstat so operator-owned 0700 roots do not block the unprivileged admin
    UID 1000; existence is enough to fail closed. Symlinked components are not
    followed, and path traversal is rejected via the customer-id pattern.
    """
    label, base = root
    if not _is_valid_customer_id(customer_id):
        return True
    if not os.path.isdir(base):
        return False
    # Only lstat the exact customer directory, not the root, avoiding permission
    # failures on the root-owned .field-secrets parent.
    candidate = os.path.join(base, customer_id)
    if os.path.sep in customer_id:
        return True
    try:
        st = os.lstat(candidate)
    except FileNotFoundError:
        return False
    except OSError:
        # Permission or other IO error: we cannot confirm absence, so fail closed.
        return True
    return True


def _safe_customer_path(customer_id: str, *parts: str) -> str | None:
    """Build a path under /data/{customer_id}/... with traversal/symlink rejection.

    Returns the normalized absolute path, or None if customer_id is invalid or
    the resulting path escapes the customer's own directory (defence-in-depth
    on top of the strict _CUSTOMER_ID_PATTERN allowlist)."""
    if not _is_valid_customer_id(customer_id):
        return None
    # Use realpath (not normpath): normpath only collapses ".." lexically and
    # does NOT resolve symlinks, so a symlinked component under /data could
    # redirect the final path outside the customer root while still appearing
    # to start with base. realpath resolves actual symlink targets.
    base = os.path.realpath(_CUSTOMER_DATA_ROOT)
    target = os.path.realpath(os.path.join(base, customer_id, *parts))
    if target != base and not target.startswith(base + os.sep):
        return None
    return target

def _check_rate_limit(ip: str) -> bool:
    """Return True if the IP is allowed to attempt login, False if locked out."""
    now = time.time()
    attempts = [t for t in _login_attempts[ip] if now - t < _LOGIN_WINDOW]
    _login_attempts[ip] = attempts
    return len(attempts) < _LOGIN_MAX

def _record_failed_login(ip: str) -> None:
    _login_attempts[ip].append(time.time())

def _load_admin_password() -> str:
    """ADMIN_PASSWORD env, or ADMIN_PASSWORD_FILE (mounted secret — keeps the
    credential out of container env vars, same pattern as SECRET_KEY_FILE)."""
    pw = os.environ.get("ADMIN_PASSWORD", "")
    if not pw:
        path = os.environ.get("ADMIN_PASSWORD_FILE", "")
        if path:
            try:
                import pathlib
                p = pathlib.Path(path)
                pw = p.read_text().strip() if p.is_file() else ""
            except Exception:
                pw = ""
    return pw or ""


def _load_deploy_token() -> str:
    token_path = os.environ.get("DEPLOY_TOKEN_FILE", "")
    if not token_path:
        return ""
    try:
        with open(token_path, encoding="utf-8") as token_file:
            return token_file.read().strip()
    except OSError:
        return ""


def _load_deploy_op_token() -> str:
    token_path = os.environ.get("DEPLOY_OP_TOKEN_FILE", "")
    if not token_path:
        return ""
    try:
        with open(token_path, encoding="utf-8") as token_file:
            return token_file.read().strip()
    except OSError:
        return ""

ADMIN_EMAIL    = os.environ.get("ADMIN_EMAIL", "admin@sentinel.local")
MAX_CUSTOMERS  = int(os.environ.get("MAX_CUSTOMERS", "0"))  # 0 = unlimited
ADMIN_PASSWORD = _load_admin_password()
DEPLOY_TOKEN = _load_deploy_token()
DEPLOY_OP_TOKEN = _load_deploy_op_token()
PUBLIC_IP = os.environ.get("PUBLIC_IP", "")
PUBLIC_ADMIN_URL = os.environ.get("PUBLIC_ADMIN_URL", "").rstrip("/") or (f"http://admin.{PUBLIC_IP}.nip.io" if PUBLIC_IP else "")
PUBLIC_DASHBOARD_URL = os.environ.get("PUBLIC_DASHBOARD_URL", "").rstrip("/")
PUBLIC_DASHBOARD_PORT = int(os.environ.get("PUBLIC_DASHBOARD_PORT", "80"))
AUTH_COOKIE_DOMAIN = os.environ.get("AUTH_COOKIE_DOMAIN", "").strip() or None


@app.middleware("http")
async def enforce_browser_provenance(request: Request, call_next):
    if not browser_mutation_allowed(request, (PUBLIC_ADMIN_URL, PUBLIC_DASHBOARD_URL)):
        return JSONResponse({"error": "untrusted_browser_origin"}, status_code=403)
    return await call_next(request)


_WEAK_PASSWORDS = frozenset({'changeme', 'password', 'admin', 'secret', ''})


@app.on_event("startup")
def startup():
    init_db()
    init_device_auth_schema()
    if ADMIN_PASSWORD in _WEAK_PASSWORDS:
        import sys
        print('FATAL: ADMIN_PASSWORD is not set or is a known weak value. '
              'Set ADMIN_PASSWORD_FILE to a strong password and restart.',
              file=sys.stderr)
        raise SystemExit(1)
    _ensure_super_admin()
    start_monitor()


def _ensure_super_admin():
    with get_conn() as conn:
        row = conn.execute("SELECT id FROM users WHERE role='super_admin' LIMIT 1").fetchone()
        if not row:
            conn.execute(
                "INSERT INTO users (id, email, password_hash, role, customer_id, created_at) VALUES (?,?,?,?,?,?)",
                (str(uuid.uuid4()), ADMIN_EMAIL, hash_password(ADMIN_PASSWORD),
                 "super_admin", None, datetime.now(timezone.utc).isoformat())
            )


def _get_shadow_ai_devices(customer_id: str) -> list[dict]:
    """Query the Sentinel app database for detected shadow AI devices."""
    if not _is_valid_customer_id(customer_id):
        return []
    try:
        cmd = [
            "sudo", "docker", "exec", f"sentinel-{customer_id}", "python3", "-c",
            """
import sqlite3
import json
import sys
try:
    customer_id = sys.argv[1]
    db = sqlite3.connect('/app/data/agents.db')
    db.row_factory = sqlite3.Row
    rows = db.execute('SELECT reporter_hostname, host, service, models_json, source, last_seen FROM shadow_devices WHERE dismissed=0 ORDER BY last_seen DESC').fetchall()
    devices = [dict(r) for r in rows]
    print(json.dumps(devices))
except Exception as e:
    print(json.dumps([]))
""", customer_id,
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        if result.returncode == 0:
            import json
            return json.loads(result.stdout.strip() or "[]")
        else:
            return []
    except Exception as e:
        print(f"Error in _get_shadow_ai_devices: {e}")
        return []


def _get_client_orgs(customer_id: str) -> list[dict]:
    """Read the client_orgs table from a customer's own bind-mounted customers.db.

    Each customer container owns its own isolated customers.db (bind-mounted from
    /opt/sentinel-data/{customer_id}); the admin container mounts the whole parent
    dir at /data, so it can read it read-only without going through that customer's API.
    """
    if not _is_valid_customer_id(customer_id):
        return []
    db_file = _safe_customer_path(customer_id, "customers.db")
    if not db_file or not os.path.isfile(db_file):
        return []
    try:
        conn = sqlite3.connect(db_file)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, name FROM client_orgs WHERE active=1 ORDER BY name"
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception:
        return []


def _get_all_client_orgs() -> list[dict]:
    """Flat list of every client org across every customer, for the super_admin Users page."""
    results = []
    try:
        for entry in os.listdir("/data"):
            for org in _get_client_orgs(entry):
                org["customer_id"] = entry
                results.append(org)
    except Exception:
        pass
    return results


def _sentinel_url(customer_id: str | None) -> str:
    """Return the Sentinel dashboard URL for a given customer_id."""
    if not customer_id:
        return "/login"
    # All customers share arckon.riskraven.ai via the shared-hostname gateway.
    # nginx routes to the correct container based on the authenticated
    # customer_id, so the URL is the same for every tenant.
    if PUBLIC_DASHBOARD_URL:
        return PUBLIC_DASHBOARD_URL
    with get_conn() as conn:
        row = conn.execute("SELECT port FROM customers WHERE id=?", (customer_id,)).fetchone()
    if not row or not row["port"]:
        return "/login"
    return f"http://{PUBLIC_IP}:{int(row['port'])}"


# ── Auth ──────────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def root():
    return RedirectResponse("/dashboard")


def _login_return_url(value: str) -> str:
    target = safe_return_url(value, (PUBLIC_ADMIN_URL, PUBLIC_DASHBOARD_URL))
    decoded = target
    for _ in range(6):
        decoded = unquote(decoded)
    # Auth pages are valid same-origin URLs, but not post-login destinations.
    if urlsplit(decoded).path.rstrip('/') in ('/login', '/logout', '/setup'):
        return ''
    return target


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    next_url = _login_return_url(request.query_params.get("next", ""))
    try:
        user = get_current_user(request)
        # An unscoped super-admin cannot be routed through the shared customer
        # gateway. Send an already authenticated operator to the admin console
        # instead of showing another login form.
        if user.get("role") == "super_admin" and not user.get("customer_id"):
            return RedirectResponse("/dashboard", status_code=303)
        destination = next_url or ("/dashboard" if user.get("role") == "super_admin"
                                   else _sentinel_url(user.get("customer_id")))
        return RedirectResponse(destination, status_code=303)
    except HTTPException:
        pass
    return templates.TemplateResponse(request=request, name="login.html", context={"request": request, "error": None, "next": next_url})


@app.post("/login")
async def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    next: str = Form(""),
):
    next = _login_return_url(next)
    client_ip = request.client.host if request.client else "unknown"
    if not _check_rate_limit(client_ip):
        return templates.TemplateResponse(request=request, name="login.html", context={
            "request": request,
            "error": "Too many failed attempts. Try again in 10 minutes.",
            "next": next,
        }, status_code=429)
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE email=? AND active=1", (email,)
        ).fetchone()
    if not row or not verify_password(password, row["password_hash"]):
        _record_failed_login(client_ip)
        return templates.TemplateResponse(request=request, name="login.html", context={
            "request": request, "error": "Invalid credentials", "next": next
        })
    from db import StaleSessionError
    try:
        token = create_user_session_token(row["id"], expected_password_hash=row["password_hash"])
    except StaleSessionError:
        return templates.TemplateResponse(request=request, name="login.html", context={
            "request": request, "error": "Invalid credentials", "next": next
        }, status_code=401)
    is_unscoped_super_admin = row["role"] == "super_admin" and not row["customer_id"]
    if is_unscoped_super_admin:
        # The shared portal requires a customer_id to choose its upstream.
        destination = "/dashboard"
    elif not next:
        destination = "/dashboard" if row["role"] == "super_admin" else _sentinel_url(row["customer_id"])
    else:
        destination = next
    resp = RedirectResponse(destination, status_code=303)
    resp.set_cookie(
        "token",
        token,
        httponly=True,
        max_age=28800,
        samesite="lax",
        secure=bool(AUTH_COOKIE_DOMAIN),
        domain=AUTH_COOKIE_DOMAIN,
    )
    return resp


@app.get("/logout")
async def logout(request: Request, next: str = None):
    import sqlite3
    user = None
    try:
        user = get_current_user(request)
        with get_conn() as conn:
            if user.get("support_actor_id"):
                conn.execute("UPDATE support_sessions SET revoked_at=? WHERE jti=? AND actor_id=?",
                             (int(time.time()), user["jti"], user["support_actor_id"]))
            else:
                conn.execute("DELETE FROM user_sessions WHERE jti=? AND user_id=? AND expires_at=?",
                             (user["jti"], user["sub"], user["exp"]))
    except HTTPException as exc:
        if exc.status_code != 401:
            raise
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="Session store unavailable") from exc
    next = safe_return_url(next, (PUBLIC_ADMIN_URL, PUBLIC_DASHBOARD_URL))
    if next:
        dest = next
    else:
        dest = (_sentinel_url(user.get("customer_id"))
                if user and user.get("role") != "super_admin" else "/login")
    resp = RedirectResponse(dest, status_code=303)
    resp.delete_cookie("token", secure=bool(AUTH_COOKIE_DOMAIN), domain=AUTH_COOKIE_DOMAIN)
    return resp


@app.get("/api/auth/session")
async def auth_session(request: Request):
    try:
        get_current_user(request)
    except HTTPException as exc:
        if exc.status_code != 401:
            raise
        return JSONResponse({"authenticated": False}, status_code=401,
                            headers={"Cache-Control": "no-store"})
    return JSONResponse({"authenticated": True}, headers={"Cache-Control": "no-store"})


@app.get("/auth/verify")
async def auth_verify(request: Request):
    from fastapi.responses import Response
    try:
        user = get_current_user(request)
    except HTTPException as exc:
        return Response(status_code=exc.status_code)
    # The shared customer gateway can only route a session with a tenant claim.
    # Its login redirect lands on the admin console for unscoped operators.
    if user.get("role") == "super_admin" and not user.get("customer_id"):
        return Response(status_code=401)
    customer_id = request.headers.get("X-Customer-ID", "")
    if customer_id and user["role"] != "super_admin":
        if user.get("customer_id") != customer_id:
            return Response(status_code=403)
    with get_conn() as conn:
        row = conn.execute("SELECT email FROM users WHERE id=?", (user["sub"],)).fetchone()
        is_reseller = False
        is_msp      = False
        if user.get("customer_id"):
            cust = conn.execute(
                "SELECT is_reseller, is_msp FROM customers WHERE id=?", (user["customer_id"],)
            ).fetchone()
            is_reseller = bool(cust and cust["is_reseller"])
            is_msp      = bool(cust and cust["is_msp"])
    # An impersonation token's "sub" is a synthetic marker, not a real users.id row --
    # fall back to the JWT's own email claim rather than blanking it out.
    email = row["email"] if row else (user.get("email") or "")
    return Response(status_code=200, headers={
        "X-Arckon-User-Email":      email or "",
        "X-Arckon-User-Role":       user.get("role") or "",
        "X-Arckon-Customer-ID":     user.get("customer_id") or "",
        "X-Arckon-Client-Org-ID":   user.get("client_org_id") or "",
        "X-Arckon-Is-Reseller":     "1" if is_reseller else "",
        "X-Arckon-Is-MSP":          "1" if is_msp else "",
        "X-Sentinel-User-Email":    email or "",
        "X-Sentinel-User-Role":     user.get("role") or "",
        "X-Sentinel-Customer-ID":   user.get("customer_id") or "",
        "X-Sentinel-Client-Org-ID": user.get("client_org_id") or "",
        "X-Sentinel-Is-Reseller":   "1" if is_reseller else "",
        "X-Sentinel-Is-MSP":        "1" if is_msp else "",
        "X-Sentinel-Impersonated-By": user.get("impersonated_by") or "",
    })


@app.get("/auth/agent-lookup")
async def agent_lookup(request: Request):
    """Resolve an agent bearer token to a customer_id for nginx routing.

    Used by the shared-hostname gateway's unauthenticated agent/bundle/releases
    locations to route to the correct customer container. Returns 200 with
    X-Sentinel-Customer-ID if the token maps to an active customer, 401
    otherwise. Never returns the token itself or any secret."""
    from fastapi.responses import Response
    values = request.headers.getlist("authorization")
    if len(values) != 1 or not re.fullmatch(r"Bearer [A-Za-z0-9._~+/-]+=*", values[0]):
        return Response(status_code=401)
    token = values[0][7:]
    try:
        principal = resolve_device_credential(token)
    except sqlite3.Error:
        return Response(status_code=503)
    if principal is not None:
        return Response(status_code=200, headers={
            'X-Sentinel-Customer-ID': principal['id'],
            'X-Sentinel-Credential-Kind': 'device', 'Cache-Control': 'no-store'})
    try:
        with get_conn() as conn:
            row = conn.execute(
                "SELECT id FROM customers WHERE agent_token=? AND active=1 AND COALESCE(service_suspended,0)=0",
                (token,),
            ).fetchone()
            if not row:
                # Try previous token within rollover window, if the column exists.
                existing_cols = {r[1] for r in conn.execute("PRAGMA table_info(customers)").fetchall()}
                if "agent_token_prev" in existing_cols:
                    now = int(__import__("time").time())
                    row = conn.execute(
                        "SELECT id FROM customers WHERE agent_token_prev=? AND active=1 AND COALESCE(service_suspended,0)=0 AND token_prev_expires>?",
                        (token, now),
                    ).fetchone()
    except sqlite3.Error:
        return Response(status_code=503)
    if not row:
        return Response(status_code=401)
    return Response(status_code=200, headers={
        "X-Sentinel-Customer-ID": row["id"],
        "X-Sentinel-Credential-Kind": "bootstrap",
        "Cache-Control": "no-store",
    })


@app.get("/auth/ingest-lookup")
async def ingest_lookup(request: Request):
    """Route ingest credentials only; the destination still validates the bearer.

    Fingerprints are mount-local routing metadata, never replacement credentials.
    Only registry-backed, active and unsuspended customers are candidates.
    """
    import hashlib
    import stat
    from pathlib import Path
    from fastapi.responses import Response
    agent = await agent_lookup(request)
    if agent.status_code == 200 and agent.headers.get('X-Sentinel-Credential-Kind') != 'device':
        return agent
    if agent.status_code == 503:
        return agent
    values = request.headers.getlist("authorization")
    if len(values) != 1 or not re.fullmatch(r"Bearer [A-Za-z0-9._~+/-]+=*", values[0]):
        return Response(status_code=401)
    fingerprint = hashlib.sha256(values[0][7:].encode()).hexdigest()
    root = Path(os.environ.get("CUSTOMER_DATA_ROOT", "/data"))
    try:
        with get_conn() as conn:
            customers = conn.execute(
                "SELECT id FROM customers WHERE active=1 AND COALESCE(service_suspended,0)=0"
            ).fetchall()
    except sqlite3.Error:
        return Response(status_code=503)
    matches = []
    for customer in customers:
        cid = customer["id"]
        if not _CUSTOMER_ID_PATTERN.fullmatch(cid):
            continue
        try:
            fd = os.open(root / cid / "cloud_ingest_token.sha256",
                         os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    continue
                # A fingerprint is 64 ASCII hex bytes, optionally with one LF.
                # Bound reads and reject malformed tenants without affecting others.
                raw = stream.read(66)
        except OSError:
            continue
        if not re.fullmatch(rb"[0-9a-fA-F]{64}\n?", raw):
            continue
        stored = raw[:64].decode("ascii").lower()
        if secrets.compare_digest(stored, fingerprint):
            matches.append(cid)
    if len(matches) != 1:
        return Response(status_code=401)
    return Response(status_code=200, headers={"X-Sentinel-Customer-ID": matches[0], "Cache-Control": "no-store"})


# ── Dashboard ─────────────────────────────────────────────────────────────────

@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    try:
        user = get_current_user(request)
    except HTTPException:
        return RedirectResponse("/login")
    if user.get("role") != "super_admin":
        return RedirectResponse(_sentinel_url(user.get("customer_id")))
    with get_conn() as conn:
        customer_count = conn.execute(
            "SELECT COUNT(*) FROM customers WHERE active=1"
        ).fetchone()[0]
        user_count = conn.execute(
            "SELECT COUNT(*) FROM users WHERE active=1 AND role != 'super_admin'"
        ).fetchone()[0]
        seat_rows = conn.execute(
            "SELECT id, name, tier, max_seats, current_agents FROM customers WHERE active=1 ORDER BY name"
        ).fetchall()
        alert_rows = conn.execute(
            "SELECT a.*, c.name as customer_name FROM license_alerts a "
            "JOIN customers c ON a.customer_id = c.id "
            "ORDER BY a.created_at DESC LIMIT 20"
        ).fetchall()
        marketplace_rows = conn.execute(
            """SELECT id, name, tier, max_seats, marketplace_provider,
                      marketplace_customer_id, marketplace_product_code,
                      marketplace_entitlement_status, marketplace_entitlement_updated_at,
                      service_suspended, service_suspended_by
               FROM customers WHERE marketplace_provider <> '' ORDER BY name"""
        ).fetchall()
    seats = [dict(r) for r in seat_rows]
    overages = sum(1 for s in seats if s["current_agents"] > s["max_seats"])
    return templates.TemplateResponse(request=request, name="dashboard.html", context={
        "request": request, "user": user,
        "customer_count": customer_count, "user_count": user_count,
        "admin_url": PUBLIC_ADMIN_URL,
        "dashboard_url": PUBLIC_DASHBOARD_URL or f"http://{PUBLIC_IP}:[port]",
        "seats": seats,
        "overages": overages,
        "alerts": [dict(r) for r in alert_rows],
        "marketplace_subscriptions": [dict(r) for r in marketplace_rows],
        "shadow_ai_devices": _get_shadow_ai_devices(user["customer_id"]) if user.get("customer_id") else []})


# ── Deploy ────────────────────────────────────────────────────────────────────

@app.post("/admin/dismiss-alert")
async def dismiss_alert(request: Request, alert_id: int = Form(...)):
    try:
        require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    with get_conn() as conn:
        conn.execute("DELETE FROM license_alerts WHERE id=?", (alert_id,))
    return RedirectResponse("/dashboard", status_code=303)


@app.post("/admin/refresh-seats")
async def refresh_seats(request: Request):
    try:
        require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    import threading
    from monitor import _check_all_customers
    threading.Thread(target=_check_all_customers, daemon=True).start()
    return RedirectResponse("/dashboard?seats_refreshed=1", status_code=303)


@app.post("/admin/deploy")
async def deploy(request: Request):
    try:
        require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    import urllib.request as urlreq
    try:
        if not DEPLOY_OP_TOKEN:
            raise RuntimeError("deployment token is not configured")
        req = urlreq.Request(
            "http://sentinel-deployer:9000/deploy",
            method="POST",
            data=b"",
            headers={"X-Arckon-Deploy-Token": DEPLOY_OP_TOKEN},
        )
        with urlreq.urlopen(req, timeout=5) as r:
            code = r.status
        result = "started" if code == 202 else "busy" if code == 409 else "failed"
    except Exception:
        result = "failed"
    return RedirectResponse(f"/dashboard?deploy={result}", status_code=303)


# ── Test email ────────────────────────────────────────────────────────────────

@app.post("/admin/test-email")
async def test_email(request: Request):
    try:
        require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    from mailer import send_alert
    ok = send_alert(
        subject="[Arckon] Test alert — email is working",
        body_text="This is a test alert from the RiskRaven Arckon admin panel.\n\nIf you received this, email alerts are configured correctly.",
        body_html="""
<div style="font-family:monospace;background:#0a0a0a;color:#e0e0e0;padding:24px;max-width:520px">
  <div style="color:#00ff88;font-weight:bold;letter-spacing:3px;margin-bottom:16px">RISKRAVEN ARCKON</div>
  <div style="font-size:15px;color:#fff;margin-bottom:12px">Test Alert</div>
  <div style="font-size:13px;color:#aaa">Email alerts are configured correctly.</div>
</div>
""",
    )
    result = "ok" if ok else "fail"
    return RedirectResponse(f"/dashboard?email_test={result}", status_code=303)


# ── Customer communications ──────────────────────────────────────────────────

@app.get("/communications", response_class=HTMLResponse)
async def communications_page(request: Request):
    try:
        user = require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    with get_conn() as conn:
        customers = [dict(r) for r in conn.execute(
            "SELECT id, name, license_expires_at FROM customers WHERE active=1 ORDER BY name"
        ).fetchall()]
    return templates.TemplateResponse(request=request, name="communications.html", context={
        "request": request, "user": user, "customers": customers,
    })


def _communication_recipients(customer_id: str) -> list[str]:
    """Return active customer-admin addresses without exposing addresses to the UI."""
    with get_conn() as conn:
        if customer_id == "all":
            rows = conn.execute(
                "SELECT DISTINCT email FROM users WHERE role='customer_admin' AND active=1 ORDER BY email"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT DISTINCT email FROM users WHERE customer_id=? AND role='customer_admin' AND active=1 ORDER BY email",
                (customer_id,),
            ).fetchall()
    return [row["email"] for row in rows]


@app.post("/communications/send")
async def send_customer_communication(
    request: Request,
    customer_id: str = Form(...),
    template: str = Form("general"),
    subject: str = Form(...),
    message: str = Form(...),
    copy_internal: str = Form(""),
):
    try:
        user = require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    customer_id = customer_id.strip()
    subject = subject.strip()
    message = message.strip()
    if customer_id != "all" and not _is_valid_customer_id(customer_id):
        return RedirectResponse("/communications?error=invalid_customer", status_code=303)
    if template not in {"general", "maintenance", "renewal"}:
        return RedirectResponse("/communications?error=invalid_template", status_code=303)
    if not subject or not message or len(subject) > 200 or len(message) > 10_000 or "\n" in subject or "\r" in subject:
        return RedirectResponse("/communications?error=invalid_message", status_code=303)
    if customer_id != "all":
        with get_conn() as conn:
            exists = conn.execute("SELECT 1 FROM customers WHERE id=? AND active=1", (customer_id,)).fetchone()
        if not exists:
            return RedirectResponse("/communications?error=invalid_customer", status_code=303)

    from mailer import ALERT_TO, send_communication
    recipients = _communication_recipients(customer_id)
    if copy_internal and ALERT_TO and ALERT_TO not in recipients:
        recipients.append(ALERT_TO)
    if not recipients:
        return RedirectResponse("/communications?error=no_recipients", status_code=303)

    sent = sum(1 for recipient in recipients if send_communication(recipient, subject, message))
    client_ip = request.client.host if request.client else ""
    # Older production databases require audit_log.customer_id to be non-null.
    # Store a stable scope marker for fleet-wide communications.
    target = "all customers" if customer_id == "all" else customer_id
    audit_customer_id = "all" if customer_id == "all" else customer_id
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO audit_log (occurred_at, actor_name, actor_role, customer_id, action, target, details, ip_address) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), user.get("email", ""), "super_admin", audit_customer_id,
             "customer_communication_sent", target,
             f"template={template}; subject={subject!r}; delivered={sent}/{len(recipients)}", client_ip),
        )
    return RedirectResponse(f"/communications?sent={sent}&total={len(recipients)}", status_code=303)


@app.post("/communications/test-email")
async def communications_test_email(request: Request):
    try:
        require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    from mailer import send_alert
    ok = send_alert(
        subject="[Arckon] Test email - outbound mail is working",
        body_text="This is a test email from the RiskRaven Arckon Communications page.",
    )
    return RedirectResponse("/communications?test=" + ("ok" if ok else "fail"), status_code=303)


# ── Installer scripts (served publicly — no secrets embedded) ─────────────────

@app.get("/install/{filename}")
async def serve_installer(filename: str):
    from fastapi.responses import PlainTextResponse
    allowed = {
        "install.sh", "install.ps1", "install.bat", "uninstall.ps1",
        "install-intune.ps1", "detect-intune.ps1", "uninstall-intune.ps1",
        "install-intune.sh", "detect-intune.sh", "uninstall-intune.sh",
    }
    if filename not in allowed:
        raise HTTPException(404)
    # Defence-in-depth: reject any path-traversal characters even though the
    # allowlist above already pins filename to a fixed set of literals.
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", filename) or ".." in filename:
        raise HTTPException(404)
    _installers_root = os.path.realpath("/installers")
    # Canonical root installers are copied to /installers during the admin
    # image build. Do not serve legacy admin-local installer copies.
    for candidate in [f"/installers/{filename}"]:
        if os.path.exists(candidate):
            real = os.path.realpath(candidate)
            if real != _installers_root and not real.startswith(_installers_root + os.sep):
                raise HTTPException(404)
            data = open(candidate, "rb").read()
            # Strip UTF-8 BOM so Invoke-WebRequest + [scriptblock]::Create works in PS 5.1
            if data[:3] == b"\xef\xbb\xbf":
                data = data[3:]
            return PlainTextResponse(data.decode("utf-8"), media_type="text/plain; charset=utf-8")
    raise HTTPException(404)


# ── Customers ─────────────────────────────────────────────────────────────────

@app.get("/customers", response_class=HTMLResponse)
async def customers_page(request: Request):
    try:
        user = require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    status = request.query_params.get("status", "active")
    parent_filter = request.query_params.get("parent", "").strip()
    with get_conn() as conn:
        if status == "inactive":
            rows = conn.execute("SELECT * FROM customers WHERE active=0 ORDER BY created_at DESC").fetchall()
        elif status == "all":
            rows = conn.execute("SELECT * FROM customers ORDER BY created_at DESC").fetchall()
        else:
            rows = conn.execute("SELECT * FROM customers WHERE active=1 ORDER BY created_at DESC").fetchall()
        all_names = {r["id"]: r["name"] for r in conn.execute("SELECT id, name FROM customers").fetchall()}
        resellers = conn.execute(
            "SELECT id, name FROM customers WHERE is_reseller=1 AND active=1 ORDER BY name"
        ).fetchall()
    customers = []
    for r in rows:
        c = dict(r)
        try:
            c["days_remaining"] = (date.fromisoformat(c["license_expires_at"]) - date.today()).days
        except (TypeError, ValueError):
            c["days_remaining"] = None
        c["parent_name"] = all_names.get(c.get("parent_customer_id")) if c.get("parent_customer_id") else None
        c["dashboard_url"] = _sentinel_url(c["id"]) if c.get("active") and c.get("port") else None
        customers.append(c)
    if parent_filter:
        customers = [c for c in customers if c.get("parent_customer_id") == parent_filter]
    return templates.TemplateResponse(request=request, name="customers.html", context={
        "request": request, "user": user,
        "customers": customers, "ip": PUBLIC_IP, "status": status,
        "public_dashboard_url": PUBLIC_DASHBOARD_URL,
        "resellers": [dict(r) for r in resellers],
        "parent_filter": parent_filter,
        "parent_filter_name": all_names.get(parent_filter, parent_filter) if parent_filter else None,
    })


@app.post("/customers/add")
async def add_customer(
    request: Request,
    customer_id: str = Form(...),
    customer_name: str = Form(...),
    customer_email: str = Form(""),
    tier: str = Form("standard"),
    max_seats: int = Form(5),
    parent_customer_id: str = Form(""),
    baseline_profile: str = Form("default"),
):
    try:
        require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    cid = customer_id.strip().replace(" ", "-")
    if not _is_valid_customer_id(cid):
        return RedirectResponse("/customers?error=invalid_id", status_code=303)
    if tier not in ("standard", "plus"):
        tier = "standard"
    valid_profiles = {"default", "iso42001", "atlas", "financial", "fedramp", "fedramp_20x", "cmmc", "biotech", "healthcare", "lifesciences", "owasp_agentic", "eu_ai_act", "professional_services"}
    if baseline_profile not in valid_profiles:
        baseline_profile = "default"
    expires = (date.today() + timedelta(days=365)).isoformat()
    agent_token = secrets.token_urlsafe(32)
    parent_customer_id = parent_customer_id.strip() or None
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if _lifecycle_operation_is_pending(conn, cid):
            return RedirectResponse("/customers?error=lifecycle_pending", status_code=303)
        reserved = conn.execute("SELECT id FROM reserved_customer_ids WHERE id=?", (cid,)).fetchone()
        if reserved:
            return RedirectResponse("/customers?error=exists", status_code=303)
        # A filesystem probe cannot prove an identity is unused across all roots.
        # Treat any visible configured/default key or data root as fail-closed
        # evidence that the identity may have existed, except when the admin is
        # explicitly restoring the same customer row already recorded here.
        has_filesystem_evidence = False
        for root in _configured_customer_roots():
            if _root_contains_customer_evidence(root, cid):
                has_filesystem_evidence = True
                break
        if has_filesystem_evidence:
            # Do not leak existence to non-admins; use the same redirect code as
            # a duplicate ID. The audit log records the true reason.
            conn.execute(
                "INSERT INTO reserved_customer_ids(id) VALUES (?)",
                (cid,)
            )
            conn.execute(
                "INSERT INTO audit_log (occurred_at, actor_name, actor_role, customer_id, action, target, details, ip_address) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (datetime.now(timezone.utc).isoformat(), "system", "system", cid,
                 "customer_id_reserved", cid,
                 "Reserved customer id from filesystem evidence; creation rejected.",
                 request.client.host if request.client else "")
            )
            return RedirectResponse("/customers?error=exists", status_code=303)
        if MAX_CUSTOMERS > 0:
            active_count = conn.execute(
                "SELECT COUNT(*) FROM customers WHERE active=1"
            ).fetchone()[0]
            if active_count >= MAX_CUSTOMERS:
                return RedirectResponse("/customers?error=cap", status_code=303)
        if parent_customer_id:
            parent = conn.execute(
                "SELECT id FROM customers WHERE id=? AND is_reseller=1", (parent_customer_id,)
            ).fetchone()
            if not parent:
                return RedirectResponse("/customers?error=badparent", status_code=303)
        port = PUBLIC_DASHBOARD_PORT
        conn.execute(
            "INSERT INTO customers (id, name, created_at, active, tier, license_expires_at, max_seats, port, agent_token, parent_customer_id, baseline_profile) "
            "VALUES (?,?,?,1,?,?,?,?,?,?,?)",
            (cid, customer_name.strip(), datetime.now(timezone.utc).isoformat(), tier, expires, max_seats, port,
              agent_token, parent_customer_id, baseline_profile)
        )
        _set_lifecycle_pending(conn, cid, "provision")
        if customer_email.strip():
            email = customer_email.strip().lower()
            existing = conn.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
            if existing:
                conn.execute("UPDATE users SET active=1, customer_id=?, role='customer_admin' WHERE email=?",
                             (cid, email))
            else:
                temp_password = _generate_temp_password()
                conn.execute(
                    "INSERT INTO users (id, email, password_hash, role, customer_id, created_at) VALUES (?,?,?,?,?,?)",
                    (str(uuid.uuid4()), email, hash_password(temp_password),
                     "customer_admin", cid, datetime.now(timezone.utc).isoformat())
                )
                login_url = PUBLIC_DASHBOARD_URL or _sentinel_url(cid)
                from mailer import send_welcome_email
                send_welcome_email(email, customer_name.strip(), login_url, temp_password,
                                   dashboard_url=PUBLIC_DASHBOARD_URL or _sentinel_url(cid))
    if not _lifecycle_request("provision", _customer_lifecycle_payload(
        cid, customer_name.strip(), tier, expires, max_seats, port, agent_token, baseline_profile
    )):
        return RedirectResponse("/customers?error=lifecycle", status_code=303)
    with get_conn() as conn:
        _clear_lifecycle_pending(conn, cid)
    return RedirectResponse("/customers", status_code=303)


@app.post("/customers/set-reseller")
async def set_reseller(request: Request, customer_id: str = Form(...), is_reseller: str = Form("0")):
    try:
        require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    flag = 1 if is_reseller in ("1", "true", "on") else 0
    with get_conn() as conn:
        if not flag:
            # Refuse to unflag a reseller that still has children -- would silently
            # orphan their parent link rather than something the owner clearly intended.
            children = conn.execute(
                "SELECT COUNT(*) FROM customers WHERE parent_customer_id=?", (customer_id,)
            ).fetchone()[0]
            if children:
                return RedirectResponse("/customers?error=hasresold", status_code=303)
        conn.execute("UPDATE customers SET is_reseller=? WHERE id=?", (flag, customer_id))
    return RedirectResponse("/customers", status_code=303)


@app.post("/customers/set-msp")
async def set_msp(request: Request, customer_id: str = Form(...), is_msp: str = Form("0")):
    try:
        require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    flag = 1 if is_msp in ("1", "true", "on") else 0
    with get_conn() as conn:
        conn.execute("UPDATE customers SET is_msp=? WHERE id=?", (flag, customer_id))
    return RedirectResponse("/customers?msp_updated=1", status_code=303)


@app.post("/customers/renew")
async def renew_customer(request: Request, customer_id: str = Form(...)):
    try:
        require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM customers WHERE id=?", (customer_id,)).fetchone()
        if not row:
            return RedirectResponse("/customers", status_code=303)
        current_expiry = row["license_expires_at"]
        try:
            base = max(date.fromisoformat(current_expiry), date.today())
        except (TypeError, ValueError):
            base = date.today()
        new_expiry = (base + timedelta(days=365)).isoformat()
        conn.execute(
            "UPDATE customers SET license_expires_at=? WHERE id=?",
            (new_expiry, customer_id)
        )
        tier = row["tier"]
        max_seats = row["max_seats"]
        name = row["name"]
    if not _lifecycle_request("restart", _customer_lifecycle_payload(
        customer_id, name, tier, new_expiry, max_seats
    )):
        return RedirectResponse("/customers?error=lifecycle", status_code=303)
    return RedirectResponse("/customers", status_code=303)


@app.post("/customers/seats")
async def update_seats(request: Request, customer_id: str = Form(...), max_seats: int = Form(...)):
    try:
        require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    if max_seats < 1:
        return RedirectResponse("/customers?error=invalid_seats", status_code=303)
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM customers WHERE id=?", (customer_id,)).fetchone()
        if not row:
            return RedirectResponse("/customers?error=notfound", status_code=303)
        conn.execute("UPDATE customers SET max_seats=? WHERE id=?", (max_seats, customer_id))
        name    = row["name"]
        tier    = row["tier"]
        expires = row["license_expires_at"]
    if not _lifecycle_request("restart", _customer_lifecycle_payload(
        customer_id, name, tier, expires, max_seats
    )):
        return RedirectResponse("/customers?error=lifecycle", status_code=303)
    return RedirectResponse("/customers?seats_updated=" + customer_id, status_code=303)


@app.post("/customers/upgrade")
async def upgrade_customer(request: Request, customer_id: str = Form(...), tier: str = Form(...)):
    try:
        require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    if tier not in ("standard", "plus"):
        return RedirectResponse("/customers?error=invalid_tier", status_code=303)
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM customers WHERE id=?", (customer_id,)).fetchone()
        if not row:
            return RedirectResponse("/customers?error=notfound", status_code=303)
        conn.execute("UPDATE customers SET tier=? WHERE id=?", (tier, customer_id))
        name    = row["name"]
        expires = row["license_expires_at"]
        max_seats = row["max_seats"]
    if not _lifecycle_request("restart", _customer_lifecycle_payload(
        customer_id, name, tier, expires, max_seats
    )):
        return RedirectResponse("/customers?error=lifecycle", status_code=303)
    return RedirectResponse("/customers?plan_updated=" + customer_id, status_code=303)


@app.post("/customers/remove")
async def remove_customer(request: Request, customer_id: str = Form(...)):
    """Archive a customer and schedule host removal, but keep the central record.

    The customer row stays inactive until an admin explicitly deletes it after
    confirming host cleanup. This makes archive reversible and lets the delete
    route retry lifecycle cleanup without losing identity history.
    """
    try:
        require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    if not _is_valid_customer_id(customer_id):
        return RedirectResponse("/customers?error=invalid_id", status_code=303)
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM customers WHERE id=? AND active=1", (customer_id,)).fetchone()
        if not row:
            return RedirectResponse("/customers?error=notfound", status_code=303)
        if _lifecycle_operation_is_pending(conn, customer_id):
            return RedirectResponse("/customers?error=lifecycle_pending", status_code=303)
        conn.execute("UPDATE customers SET active=0 WHERE id=?", (customer_id,))
        conn.execute("UPDATE users SET active=0 WHERE customer_id=?", (customer_id,))
        _set_lifecycle_pending(conn, customer_id, "remove")
    if not _lifecycle_request("remove", {"customer_id": customer_id}):
        return RedirectResponse("/customers?error=lifecycle", status_code=303)
    with get_conn() as conn:
        _clear_lifecycle_pending(conn, customer_id)
    return RedirectResponse("/customers?status=inactive", status_code=303)


@app.post("/customers/suspend")
async def suspend_customer_service(request: Request, customer_id: str = Form(...)):
    """Temporarily block every agent for one customer at the gateway."""
    try:
        user = require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    if not _is_valid_customer_id(customer_id):
        return RedirectResponse("/customers?error=invalid_id", status_code=303)
    with get_conn() as conn:
        row = conn.execute("SELECT name FROM customers WHERE id=? AND active=1", (customer_id,)).fetchone()
        if not row:
            return RedirectResponse("/customers?error=notfound", status_code=303)
        conn.execute(
            "UPDATE customers SET service_suspended=1, service_suspended_at=?, service_suspended_by=? WHERE id=?",
            (datetime.now(timezone.utc).isoformat(), user.get("email", ""), customer_id),
        )
        conn.execute(
            "INSERT INTO audit_log (occurred_at, actor_name, actor_role, customer_id, action, target, details, ip_address) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), user.get("email", ""), "super_admin", customer_id,
             "customer_service_suspended", customer_id,
             f"Suspended agent service for {row['name']}", request.client.host if request.client else ""),
        )
    return RedirectResponse("/customers?service_suspended=" + customer_id, status_code=303)


@app.post("/customers/resume-service")
async def resume_customer_service(request: Request, customer_id: str = Form(...)):
    """Restore a customer's existing agents without reprovisioning them."""
    try:
        user = require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    if not _is_valid_customer_id(customer_id):
        return RedirectResponse("/customers?error=invalid_id", status_code=303)
    with get_conn() as conn:
        row = conn.execute("SELECT name FROM customers WHERE id=? AND active=1", (customer_id,)).fetchone()
        if not row:
            return RedirectResponse("/customers?error=notfound", status_code=303)
        conn.execute(
            "UPDATE customers SET service_suspended=0, service_suspended_at=NULL, service_suspended_by=NULL WHERE id=?",
            (customer_id,),
        )
        conn.execute(
            "INSERT INTO audit_log (occurred_at, actor_name, actor_role, customer_id, action, target, details, ip_address) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), user.get("email", ""), "super_admin", customer_id,
             "customer_service_resumed", customer_id,
             f"Resumed agent service for {row['name']}", request.client.host if request.client else ""),
        )
    return RedirectResponse("/customers?service_resumed=" + customer_id, status_code=303)


@app.post("/customers/restore")
async def restore_customer(request: Request, customer_id: str = Form(...)):
    """Restore a previously archived customer only when no newer incarnation exists.

    Restore is authorized only if the customer row already owns the identity
    reservation; otherwise the reservation from filesystem evidence would block
    reuse and this route would conflict with a new tenant.
    """
    try:
        require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    if not _is_valid_customer_id(customer_id):
        return RedirectResponse("/customers?error=invalid_id", status_code=303)
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM customers WHERE id=?", (customer_id,)).fetchone()
        if not row:
            return RedirectResponse("/customers?error=notfound", status_code=303)
        if _lifecycle_operation_is_pending(conn, customer_id):
            return RedirectResponse("/customers?error=lifecycle_pending", status_code=303)
        owns_reservation = conn.execute(
            "SELECT 1 FROM reserved_customer_ids WHERE id=?", (customer_id,)
        ).fetchone() is not None
        # A different incarnation with the same ID may have left files after the
        # archived row was created. Fail closed unless we can verify the row is
        # the only source of reservation (central record) and no conflicting
        # filesystem evidence exists.
        if owns_reservation:
            for root in _configured_customer_roots():
                if _root_contains_customer_evidence(root, customer_id):
                    return RedirectResponse("/customers?error=identity_unavailable", status_code=303)
        conn.execute("UPDATE customers SET active=1 WHERE id=?", (customer_id,))
        _set_lifecycle_pending(conn, customer_id, "provision")
    if not _lifecycle_request("provision", _customer_lifecycle_payload(
        customer_id, row["name"], row["tier"], row["license_expires_at"],
        row["max_seats"], row["port"], row["agent_token"],
        row["baseline_profile"] or "default",
    )):
        return RedirectResponse("/customers?error=lifecycle", status_code=303)
    with get_conn() as conn:
        _clear_lifecycle_pending(conn, customer_id)
    return RedirectResponse("/customers", status_code=303)


@app.post("/customers/delete")
async def delete_customer(request: Request, customer_id: str = Form(...)):
    """Permanently delete an already archived customer.

    Deletion must be idempotent and retryable: the remove lifecycle call is
    attempted with cleanup retries, and the central record is only removed after
    host resources are reported gone or a configured deadline passes.
    """
    try:
        require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    if not _is_valid_customer_id(customer_id):
        return RedirectResponse("/customers?error=invalid_id", status_code=303)
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT id FROM customers WHERE id=? AND active=0", (customer_id,)).fetchone()
        if not row:
            return RedirectResponse("/customers?error=notfound", status_code=303)
        if _lifecycle_operation_is_pending(conn, customer_id, allow_same_operation="delete"):
            return RedirectResponse("/customers?error=lifecycle_pending", status_code=303)
        now = int(time.time())
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if 'device_credentials' in tables:
            conn.execute("UPDATE device_credentials SET token_hash=NULL, active=0, revoked_at=?, generation=generation+1 WHERE customer_id=? AND (active<>0 OR token_hash IS NOT NULL)",
                         (now, customer_id))
        if 'enrollment_grants' in tables:
            conn.execute("UPDATE enrollment_grants SET revoked_at=? WHERE customer_id=? AND revoked_at IS NULL",
                         (now, customer_id))
        conn.execute("UPDATE support_sessions SET revoked_at=? WHERE revoked_at IS NULL AND (origin_customer_id=? OR target_customer_id=?)",
                     (now, customer_id, customer_id))
        _set_lifecycle_pending(conn, customer_id, "delete")
    if not _lifecycle_request_with_retry("remove", {"customer_id": customer_id}):
        return RedirectResponse("/customers?error=lifecycle", status_code=303)
    _finalize_customer_removal(customer_id)
    return RedirectResponse("/customers?status=inactive", status_code=303)


@app.post("/customers/rotate-token")
async def rotate_customer_token(request: Request):
    """Rotate agent token with 48h rollover window.
    Old token stays valid while agents self-update via in-band delivery and set_config push."""
    try:
        require_super_admin(request)
    except HTTPException:
        return JSONResponse({"error": "unauthorized"}, status_code=403)
    try:
        body = await request.json()
        customer_id = str(body.get("customer_id", "")).strip()
    except Exception:
        return JSONResponse({"error": "invalid_request"}, status_code=400)
    if not customer_id:
        return JSONResponse({"error": "customer_id required"}, status_code=400)

    new_token = secrets.token_urlsafe(32)
    rollover_hours = 48
    expires_at = int(__import__("time").time()) + rollover_hours * 3600

    with get_conn() as conn:
        row = conn.execute(
            "SELECT id, name, port FROM customers WHERE id=? AND active=1", (customer_id,)
        ).fetchone()
        if not row:
            return JSONResponse({"error": "customer not found"}, status_code=404)
        # Migrate columns if needed
        existing_cols = {r[1] for r in conn.execute("PRAGMA table_info(customers)").fetchall()}
        if "agent_token_prev" not in existing_cols:
            conn.execute("ALTER TABLE customers ADD COLUMN agent_token_prev TEXT DEFAULT NULL")
        if "token_prev_expires" not in existing_cols:
            conn.execute("ALTER TABLE customers ADD COLUMN token_prev_expires INTEGER DEFAULT 0")
        conn.execute(
            "UPDATE customers SET agent_token_prev=agent_token, token_prev_expires=?, agent_token=? WHERE id=?",
            (expires_at, new_token, customer_id),
        )

    # This rotates bootstrap/integration access only, never per-device credentials.
    push_count = 0

    return JSONResponse({
        "token": new_token,
        "customer_id": customer_id,
        "name": row["name"],
        "rollover_hours": rollover_hours,
        "expires_at": expires_at,
        "push_queued": push_count,
    })


# ── Per-customer installer downloads ──────────────────────────────────────────

@app.get("/customers/{customer_id}/installer/{platform}")
async def download_customer_installer(request: Request, customer_id: str, platform: str):
    """Generate and serve a Windows installer with the customer's
    server URL and agent token baked in.

    Accessible to super_admin (any customer) and customer_admin (their own
    customer_id only) so customers can download from the dashboard without
    an admin login."""
    try:
        user = get_current_user(request)
    except HTTPException:
        return RedirectResponse("/login")
    is_super = user.get("role") == "super_admin"
    # Dashboard sessions created before the role migration still identify a
    # tenant administrator as `admin`; retain the same tenant-only scope.
    is_self = user.get("role") in ("customer_admin", "admin") and user.get("customer_id") == customer_id
    if user.get("client_org_id") or not (is_super or is_self):
        raise HTTPException(status_code=403)
    if platform != "windows":
        raise HTTPException(status_code=404)
    with get_conn() as conn:
        row = conn.execute(
            "SELECT id, name, agent_token FROM customers WHERE id=?", (customer_id,)
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404)
    agent_token = row["agent_token"] or ""
    if not agent_token:
        raise HTTPException(status_code=400, detail="No agent token set for this customer")
    server_url = _sentinel_url(customer_id)
    from installer_gen import INSTALLER_VERSION, generate_windows_installer
    output_dir = "/tmp/arckon-installers"
    os.makedirs(output_dir, exist_ok=True)
    try:
        installer_path = generate_windows_installer(
            server_url, agent_token, row["name"],
            "/installers/install.ps1", output_dir,
        )
        return FileResponse(
            installer_path,
            media_type="application/vnd.microsoft.portable-executable",
            filename=f"ArckonAgentSetup-{INSTALLER_VERSION}-{customer_id}.exe",
        )
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))


# ── Agent update push ─────────────────────────────────────────────────────────
#
# Each customer's own Sentinel server already has a working, tested
# POST /api/fleet/update/all that queues the (also already-working) agent
# 'update_self' command for every device it knows about (server.py's
# _api_fleet_update_all + agent.py's self_update()). What's missing is a
# super-admin action that triggers that across every customer at once —
# this endpoint is just the fan-out.
#
# NOTE on auth: unlike rotate_customer_token's push above (which calls this
# same style of endpoint with no auth headers at all — that call is
# silently swallowed by _require_dashboard_auth() on the receiving end,
# saved only by the documented in-band-delivery fallback), this sends the
# customer server's own trusted-proxy headers so the call actually
# authenticates instead of quietly 401'ing.

async def _push_customer_update_all(customer_id: str, port: int, actor_email: str) -> dict:
    url = f"http://sentinel-{customer_id}:7331/api/fleet/update/all"
    try:
        req = urllib.request.Request(url, method='POST', headers={
            "X-Sentinel-User-Email": actor_email or "super_admin@system",
            "X-Sentinel-User-Role": "admin",
            "X-Sentinel-Customer-ID": customer_id,
        })
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode())
                return {"customer_id": customer_id, "ok": True, "device_count": data.get("count", 0)}
            return {"customer_id": customer_id, "ok": False, "error": f"HTTP {resp.status}"}
    except urllib.error.HTTPError as e:
        return {"customer_id": customer_id, "ok": False, "error": f"HTTP {e.code}"}
    except Exception as e:
        return {"customer_id": customer_id, "ok": False, "error": str(e)}


@app.post("/api/agents/update-all")
async def push_agent_updates_all_customers(request: Request):
    """Super-admin action: queue the update_self command for every device,
    across every active customer. Fans out to each customer's own already-
    working /api/fleet/update/all."""
    try:
        user = require_super_admin(request)
    except HTTPException:
        return JSONResponse({"error": "unauthorized"}, status_code=403)

    with get_conn() as conn:
        customers = conn.execute(
            "SELECT id, name, port FROM customers WHERE active=1"
        ).fetchall()

    results = []
    for cust in customers:
        results.append(await _push_customer_update_all(cust["id"], cust["port"] or 80, user.get("email", "")))

    total_devices = sum(r.get("device_count", 0) for r in results if r["ok"])
    return JSONResponse({
        "customers_attempted": len(results),
        "customers_succeeded": sum(1 for r in results if r["ok"]),
        "total_devices_queued": total_devices,
        "results": [{**r, "name": next((c["name"] for c in customers if c["id"] == r["customer_id"]), r["customer_id"])} for r in results],
    })


# ── Maintenance notices ────────────────────────────────────────────────────────
#
# Super-admin schedules a maintenance window; every customer dashboard polls
# /api/maintenance/active (proxied through their own server.py, since
# customer browsers can't reach this admin service directly — see the
# _api_maintenance_notice relay added in server.py) and shows a banner if a
# notice is currently active or upcoming.

@app.post("/api/maintenance/schedule")
async def schedule_maintenance(request: Request):
    try:
        user = require_super_admin(request)
    except HTTPException:
        return JSONResponse({"error": "unauthorized"}, status_code=403)
    try:
        body = await request.json()
        message = str(body.get("message", "")).strip()
        scheduled_at = str(body.get("scheduled_at", "")).strip()  # ISO 8601
        expires_at = str(body.get("expires_at", "")).strip()      # ISO 8601
    except Exception:
        return JSONResponse({"error": "invalid_request"}, status_code=400)
    if not message or not scheduled_at or not expires_at:
        return JSONResponse({"error": "message, scheduled_at, and expires_at are required"}, status_code=400)
    try:
        datetime.fromisoformat(scheduled_at)
        datetime.fromisoformat(expires_at)
    except ValueError:
        return JSONResponse({"error": "scheduled_at/expires_at must be ISO 8601 timestamps"}, status_code=400)

    notice_id = str(uuid.uuid4())
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO maintenance_notices (id, message, scheduled_at, expires_at, created_by, created_at, active) "
            "VALUES (?,?,?,?,?,?,1)",
            (notice_id, message, scheduled_at, expires_at, user.get("email", ""), datetime.now(timezone.utc).isoformat()),
        )
    return JSONResponse({"ok": True, "id": notice_id})


@app.get("/api/maintenance/list")
async def list_maintenance_notices(request: Request):
    try:
        require_super_admin(request)
    except HTTPException:
        return JSONResponse({"error": "unauthorized"}, status_code=403)
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, message, scheduled_at, expires_at, created_by, created_at, active "
            "FROM maintenance_notices ORDER BY scheduled_at DESC"
        ).fetchall()
    return JSONResponse({"notices": [dict(r) for r in rows]})


@app.post("/api/maintenance/cancel/{notice_id}")
async def cancel_maintenance_notice(notice_id: str, request: Request):
    try:
        require_super_admin(request)
    except HTTPException:
        return JSONResponse({"error": "unauthorized"}, status_code=403)
    with get_conn() as conn:
        cur = conn.execute("UPDATE maintenance_notices SET active=0 WHERE id=?", (notice_id,))
    return JSONResponse({"ok": cur.rowcount > 0})


@app.get("/api/maintenance/active")
async def get_active_maintenance_notice():
    """No auth — every customer server.py instance relays this to its own
    browser clients. Returns the single most-relevant active notice: an
    in-progress one if any, otherwise the soonest upcoming one. None if
    nothing is currently active or upcoming within the next 14 days (so a
    long-forgotten notice a super-admin never cancelled doesn't linger
    forever)."""
    now = datetime.now(timezone.utc).isoformat()
    horizon = (datetime.now(timezone.utc) + timedelta(days=14)).isoformat()
    with get_conn() as conn:
        row = conn.execute(
            "SELECT id, message, scheduled_at, expires_at FROM maintenance_notices "
            "WHERE active=1 AND expires_at > ? AND scheduled_at < ? "
            "ORDER BY scheduled_at ASC LIMIT 1",
            (now, horizon),
        ).fetchone()
    if not row:
        return JSONResponse({"notice": None})
    in_progress = row["scheduled_at"] <= now <= row["expires_at"]
    return JSONResponse({"notice": {**dict(row), "in_progress": in_progress}})


# ── Forgot / Reset password ───────────────────────────────────────────────────

@app.get("/forgot-password", response_class=HTMLResponse)
async def forgot_password_page(request: Request):
    return templates.TemplateResponse(request=request, name="forgot_password.html", context={"request": request, "sent": False})


@app.post("/forgot-password", response_class=HTMLResponse)
async def forgot_password_submit(request: Request, email: str = Form(...)):
    client_ip = request.client.host if request.client else "unknown"
    if not _check_rate_limit(client_ip):
        return templates.TemplateResponse(request=request, name="forgot_password.html", context={
            "request": request, "sent": True,
        }, status_code=429)
    _record_failed_login(client_ip)
    with get_conn() as conn:
        row = conn.execute(
            "SELECT id FROM users WHERE email=? AND active=1", (email.strip().lower(),)
        ).fetchone()
        if row:
            token = secrets.token_urlsafe(32)
            expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
            conn.execute(
                "INSERT INTO password_resets (id, user_id, token, expires_at) VALUES (?,?,?,?)",
                (str(uuid.uuid4()), row["id"], token, expires)
            )
            reset_url = f"{PUBLIC_ADMIN_URL}/reset-password?token={token}"
            from mailer import send_password_reset_email
            send_password_reset_email(email.strip().lower(), reset_url)
    return templates.TemplateResponse(request=request, name="forgot_password.html", context={"request": request, "sent": True})


@app.get("/reset-password", response_class=HTMLResponse)
async def reset_password_page(request: Request, token: str = ""):
    valid = False
    if token:
        with get_conn() as conn:
            row = conn.execute(
                "SELECT * FROM password_resets WHERE token=? AND used=0", (token,)
            ).fetchone()
            if row:
                expires = datetime.fromisoformat(row["expires_at"])
                if expires > datetime.now(timezone.utc):
                    valid = True
    return templates.TemplateResponse(request=request, name="reset_password.html", context={
        "request": request, "token": token, "valid": valid, "done": False, "error": None
    })


@app.post("/reset-password", response_class=HTMLResponse)
async def reset_password_submit(
    request: Request,
    token: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
):
    if new_password != confirm_password:
        return templates.TemplateResponse(request=request, name="reset_password.html", context={
            "request": request, "token": token, "valid": True,
            "done": False, "error": "Passwords do not match"
        })
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT * FROM password_resets WHERE token=? AND used=0", (token,)
        ).fetchone()
        if not row:
            return templates.TemplateResponse(request=request, name="reset_password.html", context={
                "request": request, "token": token, "valid": False, "done": False, "error": None
            })
        expires = datetime.fromisoformat(row["expires_at"])
        if expires <= datetime.now(timezone.utc):
            return templates.TemplateResponse(request=request, name="reset_password.html", context={
                "request": request, "token": token, "valid": False, "done": False, "error": None
            })
        conn.execute("UPDATE users SET password_hash=? WHERE id=?",
                     (hash_password(new_password), row["user_id"]))
        conn.execute("UPDATE password_resets SET used=1 WHERE token=?", (token,))
    return templates.TemplateResponse(request=request, name="reset_password.html", context={
        "request": request, "token": "", "valid": False, "done": True, "error": None
    })


# ── Account ───────────────────────────────────────────────────────────────────

@app.get("/account", response_class=HTMLResponse)
async def account_page(request: Request):
    try:
        user = get_current_user(request)
    except HTTPException:
        return RedirectResponse("/login")
    return templates.TemplateResponse(request=request, name="account.html", context={"request": request, "user": user})


@app.post("/account/password")
async def account_change_password(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
):
    try:
        user = get_current_user(request)
    except HTTPException:
        return RedirectResponse("/login")
    if new_password != confirm_password:
        return RedirectResponse("/account?error=mismatch", status_code=303)
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM users WHERE id=?", (user["sub"],)).fetchone()
        if not row or not verify_password(current_password, row["password_hash"]):
            return RedirectResponse("/account?error=wrong_password", status_code=303)
        conn.execute(
            "UPDATE users SET password_hash=? WHERE id=?",
            (hash_password(new_password), user["sub"])
        )
    return RedirectResponse("/account?pw_changed=1", status_code=303)


# ── Users ─────────────────────────────────────────────────────────────────────

def _require_unscoped_user_admin(user: dict) -> None:
    """Org-pinned authority cannot administer customer-wide users or support."""
    if user["role"] not in ("customer_admin", "super_admin") or user.get("client_org_id"):
        raise HTTPException(status_code=403)


@app.get("/users", response_class=HTMLResponse)
async def users_page(request: Request):
    try:
        user = get_current_user(request)
    except HTTPException:
        return RedirectResponse("/login")
    _require_unscoped_user_admin(user)
    with get_conn() as conn:
        if user["role"] == "super_admin":
            rows = conn.execute("""
                SELECT u.*, c.name as customer_name
                FROM users u LEFT JOIN customers c ON u.customer_id = c.id
                WHERE u.active=1
                ORDER BY u.role='super_admin' DESC, u.created_at DESC
            """).fetchall()
            customers = conn.execute(
                "SELECT id, name FROM customers WHERE active=1 ORDER BY name"
            ).fetchall()
        else:
            rows = conn.execute("""
                SELECT u.*, c.name as customer_name
                FROM users u LEFT JOIN customers c ON u.customer_id = c.id
                WHERE u.active=1 AND u.customer_id=? AND u.role != 'super_admin'
                ORDER BY u.created_at DESC
            """, (user["customer_id"],)).fetchall()
            customers = []
    with get_conn() as conn:
        if user["role"] == "super_admin":
            all_users = conn.execute("""
                SELECT u.*, c.name as customer_name
                FROM users u LEFT JOIN customers c ON u.customer_id = c.id
                WHERE u.active=1 ORDER BY u.email
            """).fetchall()
        else:
            all_users = conn.execute("""
                SELECT u.*, c.name as customer_name
                FROM users u LEFT JOIN customers c ON u.customer_id = c.id
                WHERE u.active=1 AND u.customer_id=? AND u.role != 'super_admin'
                ORDER BY u.email
            """, (user["customer_id"],)).fetchall()
    if user["role"] == "super_admin":
        client_orgs = _get_all_client_orgs()
        cust_names = {c["id"]: c["name"] for c in [dict(r) for r in customers]}
        for org in client_orgs:
            org["customer_name"] = cust_names.get(org["customer_id"], org["customer_id"])
    else:
        client_orgs = _get_client_orgs(user["customer_id"])

    org_names = {o["id"]: o["name"] for o in client_orgs}
    users_out = []
    for r in rows:
        d = dict(r)
        d["client_org_name"] = org_names.get(d.get("client_org_id")) if d.get("client_org_id") else None
        users_out.append(d)
    all_users_out = []
    for r in all_users:
        d = dict(r)
        d["client_org_name"] = org_names.get(d.get("client_org_id")) if d.get("client_org_id") else None
        all_users_out.append(d)

    return templates.TemplateResponse(request=request, name="users.html", context={
        "request": request, "user": user,
        "current_user_id": user["sub"],
        "users": users_out,
        "all_users": all_users_out,
        "customers": [dict(r) for r in customers],
        "client_orgs": client_orgs,
    })


@app.post("/users/add")
async def add_user(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    role: str = Form(...),
    customer_id: str = Form(None),
    client_org_id: str = Form(None),
):
    try:
        user = get_current_user(request)
    except HTTPException:
        return RedirectResponse("/login")
    _require_unscoped_user_admin(user)
    if user["role"] == "customer_admin":
        customer_id = user["customer_id"]
        if role not in ("customer_admin", "user", "client_viewer"):
            return RedirectResponse("/users?error=forbidden", status_code=303)
    elif user["role"] != "super_admin":
        return RedirectResponse("/users?error=forbidden", status_code=303)

    if role == "client_viewer":
        valid_orgs = {o["id"] for o in _get_client_orgs(customer_id)} if customer_id else set()
        if not client_org_id or client_org_id not in valid_orgs:
            return RedirectResponse("/users?error=noclientorg", status_code=303)
    else:
        client_org_id = None

    with get_conn() as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE email=?", (email.strip().lower(),)
        ).fetchone()
        if existing:
            return RedirectResponse("/users?error=exists", status_code=303)
        conn.execute(
            "INSERT INTO users (id, email, password_hash, role, customer_id, client_org_id, created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (str(uuid.uuid4()), email.strip().lower(), hash_password(password),
             role, customer_id or None, client_org_id, datetime.now(timezone.utc).isoformat())
        )
    return RedirectResponse("/users", status_code=303)


@app.post("/users/edit")
async def edit_user(
    request: Request,
    user_id: str = Form(...),
    role: str = Form(...),
    customer_id: str = Form(None),
    client_org_id: str = Form(None),
):
    try:
        user = get_current_user(request)
    except HTTPException:
        return RedirectResponse("/login")
    _require_unscoped_user_admin(user)

    with get_conn() as conn:
        target = conn.execute("SELECT * FROM users WHERE id=? AND active=1", (user_id,)).fetchone()
    if not target:
        return RedirectResponse("/users?error=notfound", status_code=303)

    if user["role"] == "customer_admin":
        # Scoped to their own customer, can't touch a super_admin account,
        # can't grant super_admin, and can't reassign to a different customer —
        # same containment rules already applied to /users/remove and /users/password.
        if target["customer_id"] != user["customer_id"] or target["role"] == "super_admin":
            return RedirectResponse("/users?error=forbidden", status_code=303)
        customer_id = user["customer_id"]
        if role not in ("customer_admin", "user", "client_viewer"):
            return RedirectResponse("/users?error=forbidden", status_code=303)
    elif user["role"] != "super_admin":
        return RedirectResponse("/users?error=forbidden", status_code=303)
    elif role not in ("super_admin", "customer_admin", "user", "client_viewer"):
        role = "user"

    if role == "client_viewer":
        valid_orgs = {o["id"] for o in _get_client_orgs(customer_id)} if customer_id else set()
        if not client_org_id or client_org_id not in valid_orgs:
            return RedirectResponse("/users?error=noclientorg", status_code=303)
    else:
        client_org_id = None
    with get_conn() as conn:
        conn.execute(
            "UPDATE users SET role=?, customer_id=?, client_org_id=? WHERE id=?",
            (role, customer_id or None, client_org_id, user_id)
        )
    return RedirectResponse("/users?edited=1", status_code=303)


@app.post("/users/password")
async def change_password(
    request: Request,
    user_id: str = Form(...),
    new_password: str = Form(...),
):
    try:
        user = get_current_user(request)
    except HTTPException:
        return RedirectResponse("/login")
    _require_unscoped_user_admin(user)
    with get_conn() as conn:
        target = conn.execute("SELECT * FROM users WHERE id=? AND active=1", (user_id,)).fetchone()
        if not target:
            return RedirectResponse("/users?error=notfound", status_code=303)
        if user["role"] != "super_admin":
            if target["customer_id"] != user["customer_id"]:
                return RedirectResponse("/users?error=forbidden", status_code=303)
            if target["role"] == "super_admin":
                return RedirectResponse("/users?error=forbidden", status_code=303)
        conn.execute(
            "UPDATE users SET password_hash=? WHERE id=?",
            (hash_password(new_password), user_id)
        )
    return RedirectResponse("/users?pw_changed=1", status_code=303)


@app.post("/users/remove")
async def remove_user(request: Request, user_id: str = Form(...)):
    try:
        user = get_current_user(request)
    except HTTPException:
        return RedirectResponse("/login")
    _require_unscoped_user_admin(user)
    with get_conn() as conn:
        target = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            return RedirectResponse("/users", status_code=303)
        if target["id"] == user["sub"]:
            return RedirectResponse("/users?error=forbidden", status_code=303)
        if user["role"] == "customer_admin" and target["customer_id"] != user["customer_id"]:
            return RedirectResponse("/users?error=forbidden", status_code=303)
        if user["role"] != "super_admin" and target["role"] == "super_admin":
            return RedirectResponse("/users?error=forbidden", status_code=303)
        conn.execute("UPDATE users SET active=0 WHERE id=?", (user_id,))
    return RedirectResponse("/users", status_code=303)


# ── JSON API for the customer-dashboard-embedded Users tab ────────────────────
# server.py's own "Users" nav item proxies here (via _proxy_to_admin) when
# SENTINEL_TRUSTED_PROXY is set, i.e. on every real production deployment.
# Mirrors the same permission/scoping rules as the HTML routes above.

@app.get("/api/users")
async def api_users_list(request: Request):
    try:
        user = get_current_user(request)
    except HTTPException:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    _require_unscoped_user_admin(user)
    with get_conn() as conn:
        if user["role"] == "super_admin":
            rows = conn.execute(
                "SELECT * FROM users WHERE active=1 ORDER BY created_at DESC"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM users WHERE active=1 AND customer_id=? AND role != 'super_admin' "
                "ORDER BY created_at DESC",
                (user["customer_id"],)
            ).fetchall()
    users_out = [
        {
            "id": r["id"], "email": r["email"], "role": r["role"],
            "client_org_id": r["client_org_id"] if "client_org_id" in r.keys() else None,
            "active": bool(r["active"]), "created_at": r["created_at"],
        }
        for r in rows
    ]
    return JSONResponse({"users": users_out, "current_user": user.get("email", "")})


@app.post("/api/users/add")
async def api_users_add(request: Request):
    try:
        user = get_current_user(request)
    except HTTPException:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    _require_unscoped_user_admin(user)
    try:
        body = await request.json()
    except Exception:
        body = {}
    email = str(body.get("email", "")).strip().lower()
    password = str(body.get("password", ""))
    role = str(body.get("role", "user"))
    if role == "admin":
        # The customer-dashboard-embedded Users tab (server.py) predates the
        # customer_admin/user/client_viewer naming and still sends "admin".
        role = "customer_admin"
    client_org_id = body.get("client_org_id") or None

    if not email or "@" not in email or len(password) < 8:
        return JSONResponse({"error": "invalid email or password"}, status_code=400)

    if user["role"] == "customer_admin":
        customer_id = user["customer_id"]
        if role not in ("customer_admin", "user", "client_viewer"):
            return JSONResponse({"error": "forbidden"}, status_code=403)
    elif user["role"] != "super_admin":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    else:
        customer_id = body.get("customer_id") or None

    if role == "client_viewer":
        valid_orgs = {o["id"] for o in _get_client_orgs(customer_id)} if customer_id else set()
        if not client_org_id or client_org_id not in valid_orgs:
            return JSONResponse({"error": "select a valid client org for the client viewer role"}, status_code=400)
    else:
        client_org_id = None

    with get_conn() as conn:
        existing = conn.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
        if existing:
            return JSONResponse({"error": "a user with that email already exists"}, status_code=409)
        new_id = str(uuid.uuid4())
        conn.execute(
            "INSERT INTO users (id, email, password_hash, role, customer_id, client_org_id, created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (new_id, email, hash_password(password), role, customer_id, client_org_id,
             datetime.now(timezone.utc).isoformat())
        )
    return JSONResponse({"ok": True, "user": {"id": new_id, "email": email, "role": role}})


@app.post("/api/users/remove/{user_id}")
async def api_users_remove(request: Request, user_id: str):
    try:
        user = get_current_user(request)
    except HTTPException:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    _require_unscoped_user_admin(user)
    with get_conn() as conn:
        target = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            return JSONResponse({"ok": True})
        if target["id"] == user["sub"]:
            return JSONResponse({"error": "cannot remove your own account"}, status_code=403)
        if user["role"] == "customer_admin" and target["customer_id"] != user["customer_id"]:
            return JSONResponse({"error": "forbidden"}, status_code=403)
        if user["role"] != "super_admin" and target["role"] == "super_admin":
            return JSONResponse({"error": "forbidden"}, status_code=403)
        conn.execute("UPDATE users SET active=0 WHERE id=?", (user_id,))
    return JSONResponse({"ok": True})


@app.post("/api/users/password/{user_id}")
async def api_users_password(request: Request, user_id: str):
    try:
        user = get_current_user(request)
    except HTTPException:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    _require_unscoped_user_admin(user)
    try:
        body = await request.json()
    except Exception:
        body = {}
    new_password = str(body.get("new_password", ""))
    if len(new_password) < 8:
        return JSONResponse({"error": "password must be at least 8 characters"}, status_code=400)
    with get_conn() as conn:
        target = conn.execute("SELECT * FROM users WHERE id=? AND active=1", (user_id,)).fetchone()
        if not target:
            return JSONResponse({"error": "not found"}, status_code=404)
        if user["role"] != "super_admin" and (target["customer_id"] != user["customer_id"]
                                              or target["role"] == "super_admin"):
            return JSONResponse({"error": "forbidden"}, status_code=403)
        conn.execute(
            "UPDATE users SET password_hash=? WHERE id=?",
            (hash_password(new_password), user_id)
        )
    return JSONResponse({"ok": True})


# ── Telemetry — receives usage heartbeats from running customer containers ─────

@app.post("/api/telemetry")
async def receive_telemetry(request: Request):
    from fastapi.responses import JSONResponse
    # Telemetry is machine-to-machine from customer containers, so it cannot
    # present a browser session. Authenticate it with the caller's per-customer
    # agent token and reject any mismatch between the token's tenant and the
    # customer_id in the body — otherwise any container on the shared network
    # could overwrite another tenant's seat count.
    submitted = request.headers.get("X-Sentinel-Agent-Token", "")
    if not submitted:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    import hmac as _hmac
    import time as _time
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse({"error": "bad_request"}, status_code=400)
    customer_id    = payload.get("customer_id")
    current_agents = payload.get("current_agents")
    if not customer_id or current_agents is None:
        return JSONResponse({"error": "missing_fields"}, status_code=400)
    try:
        current_agents = int(current_agents)
    except (TypeError, ValueError):
        return JSONResponse({"error": "invalid_agent_count"}, status_code=400)
    with get_conn() as conn:
        row = conn.execute(
            "SELECT id, max_seats, agent_token FROM customers WHERE id=? AND active=1",
            (customer_id,),
        ).fetchone()
        if not row:
            return JSONResponse({"error": "unknown_customer"}, status_code=404)
        stored = row["agent_token"] or ""
        if not stored or not _hmac.compare_digest(submitted, stored):
            # Honor the previous token during the 48h rollover window so a
            # rolling agent update does not drop telemetry mid-rotation.
            prev_ok = False
            existing_cols = {r[1] for r in conn.execute("PRAGMA table_info(customers)").fetchall()}
            if "agent_token_prev" in existing_cols:
                prev = conn.execute(
                    "SELECT token_prev_expires FROM customers WHERE id=?", (customer_id,)
                ).fetchone()
                if prev and prev["token_prev_expires"] and prev["token_prev_expires"] > int(_time.time()):
                    prev_row = conn.execute(
                        "SELECT 1 FROM customers WHERE id=? AND agent_token_prev=?",
                        (customer_id, submitted),
                    ).fetchone()
                    prev_ok = prev_row is not None
            if not prev_ok:
                return JSONResponse({"error": "unauthorized"}, status_code=401)
        conn.execute("UPDATE customers SET current_agents=? WHERE id=?", (current_agents, customer_id))
    return JSONResponse({"status": "ok", "current_agents": current_agents, "max_seats": row["max_seats"]})


# ── Reseller view ─────────────────────────────────────────────────────────────
# server.py's own dashboard proxies here (via _proxy_to_admin) so a reseller
# MSP's customer_admin sees their resold customers natively in their own
# dashboard, without needing separate admin-panel credentials.

@app.get("/api/reseller/customers")
async def api_reseller_customers(request: Request):
    try:
        user = get_current_user(request)
    except HTTPException:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    _require_unscoped_user_admin(user)
    if user["role"] not in ("customer_admin", "super_admin") or not user.get("customer_id"):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    with get_conn() as conn:
        me = conn.execute("SELECT is_reseller FROM customers WHERE id=?", (user["customer_id"],)).fetchone()
        if not me or not me["is_reseller"]:
            return JSONResponse({"error": "this account is not flagged as a reseller MSP"}, status_code=403)
        rows = conn.execute(
            "SELECT * FROM customers WHERE parent_customer_id=? ORDER BY created_at DESC",
            (user["customer_id"],)
        ).fetchall()
    customers_out = []
    for r in rows:
        d = dict(r)
        customers_out.append({
            "id": d["id"], "name": d["name"], "active": bool(d["active"]),
            "tier": d["tier"], "max_seats": d["max_seats"], "current_agents": d["current_agents"],
            "license_expires_at": d["license_expires_at"],
            "dashboard_url": _sentinel_url(d["id"]) if d.get("port") and d["active"] else None,
        })
    return JSONResponse({"customers": customers_out})


@app.post("/api/reseller/impersonate")
async def reseller_impersonate(request: Request):
    """Mint a short-lived, single-purpose session for a reseller MSP's
    customer_admin to enter one of their resold customers' dashboards without
    re-authenticating. Every start/end is written to audit_log."""
    try:
        user = get_current_user(request)
    except HTTPException:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    _require_unscoped_user_admin(user)
    if user["role"] != "customer_admin" or not user.get("customer_id") or user.get("impersonated_by"):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    try:
        body = await request.json()
    except Exception:
        body = {}
    target_id = str(body.get("customer_id", "")).strip()
    if not target_id:
        return JSONResponse({"error": "customer_id is required"}, status_code=400)
    client_ip = request.client.host if request.client else ""
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        # A reset between authentication and issuance must not create a new
        # support session from an already revoked ordinary login.
        session = conn.execute(
            "SELECT 1 FROM user_sessions s JOIN users u ON u.id=s.user_id "
            "WHERE s.jti=? AND s.user_id=? AND s.expires_at=? AND s.expires_at>? "
            "AND u.active=1 AND u.role='customer_admin' AND u.customer_id=? "
            "AND (u.client_org_id IS NULL OR u.client_org_id='')",
            (user["jti"], user["sub"], user["exp"], int(time.time()), user["customer_id"]),
        ).fetchone()
        if not session:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        me = conn.execute("SELECT is_reseller, port FROM customers WHERE id=? AND active=1", (user["customer_id"],)).fetchone()
        if not me or not me["is_reseller"]:
            return JSONResponse({"error": "this account is not flagged as a reseller MSP"}, status_code=403)
        target = conn.execute(
            "SELECT * FROM customers WHERE id=? AND parent_customer_id=? AND active=1",
            (target_id, user["customer_id"])
        ).fetchone()
        if not target or not target["port"]:
            return JSONResponse({"error": "customer not found or not resold by this account"}, status_code=404)
        actor_row = conn.execute("SELECT email FROM users WHERE id=?", (user["sub"],)).fetchone()
        actor_email = actor_row["email"] if actor_row else (user.get("email") or "")
        now = int(time.time())
        # Expired sessions cannot authorize requests; retain their audit history.
        conn.execute("DELETE FROM support_sessions WHERE expires_at<=?", (now,))
        session_id = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO support_sessions (jti, actor_id, origin_customer_id, target_customer_id, expires_at) "
            "VALUES (?,?,?,?,?)",
            (session_id, user["sub"], user["customer_id"], target_id, now + 1800),
        )
        conn.execute(
            "INSERT INTO audit_log (occurred_at, actor_name, actor_role, customer_id, action, target, details, ip_address) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), actor_email, "customer_admin", user["customer_id"],
             "impersonate_start", target_id, f"Started support session in {target['name']}", client_ip)
        )
    impersonation_token = create_token(
        user_id=f"impersonate:{user['sub']}:{target_id}", role="customer_admin", customer_id=target_id,
        email=actor_email, impersonated_by=actor_email, expire_minutes=30, jti=session_id,
    )
    return JSONResponse({
        "ok": True,
        "token": impersonation_token,
        "dashboard_url": _sentinel_url(target_id),
        "return_url": _sentinel_url(user["customer_id"]) if me["port"] else "",
        "customer_name": target["name"],
    })


@app.post("/api/reseller/impersonate/end")
async def reseller_impersonate_end(request: Request):
    """Revoke and audit the authenticated support session. Called with its
    token still active, before server.py swaps the browser's cookie back."""
    try:
        user = get_current_user(request)
    except HTTPException as exc:
        if exc.status_code != 401:
            raise
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    _require_unscoped_user_admin(user)
    impersonated_by = user.get("impersonated_by")
    if impersonated_by:
        import sqlite3
        client_ip = request.client.host if request.client else ""
        try:
            with get_conn() as conn:
                revoked = conn.execute(
                    "UPDATE support_sessions SET revoked_at=? WHERE jti=? AND actor_id=? "
                    "AND target_customer_id=? AND revoked_at IS NULL AND expires_at>?",
                    (int(time.time()), user["jti"], user["support_actor_id"],
                     user["customer_id"], int(time.time())),
                )
                if revoked.rowcount != 1:
                    return JSONResponse({"error": "unauthorized"}, status_code=401)
                target = conn.execute("SELECT name FROM customers WHERE id=?", (user.get("customer_id"),)).fetchone()
                conn.execute(
                    "INSERT INTO audit_log (occurred_at, actor_name, actor_role, customer_id, action, target, details, ip_address) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (datetime.now(timezone.utc).isoformat(), impersonated_by, "customer_admin", user.get("customer_id"),
                     "impersonate_end", user.get("customer_id"),
                     f"Ended support session in {target['name'] if target else user.get('customer_id')}", client_ip)
                )
        except sqlite3.Error as exc:
            raise HTTPException(status_code=503, detail="Session store unavailable") from exc
    return JSONResponse({"ok": True})


# ── Audit Log ─────────────────────────────────────────────────────────────────

@app.get("/audit-log", response_class=HTMLResponse)
async def audit_log_page(request: Request):
    try:
        user = require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    customer_id = request.query_params.get("customer_id", "")
    action      = request.query_params.get("action", "")
    with get_conn() as conn:
        customers = [dict(r) for r in conn.execute(
            "SELECT id, name FROM customers WHERE active=1 ORDER BY name"
        ).fetchall()]
        actions = [r[0] for r in conn.execute(
            "SELECT DISTINCT action FROM audit_log WHERE action IS NOT NULL ORDER BY action"
        ).fetchall()]
        q = "SELECT * FROM audit_log"
        params, clauses = [], []
        if customer_id:
            clauses.append("customer_id=?"); params.append(customer_id)
        if action:
            clauses.append("action=?"); params.append(action)
        if clauses:
            q += " WHERE " + " AND ".join(clauses)
        q += " ORDER BY occurred_at DESC LIMIT 500"
        raw = conn.execute(q, params).fetchall()
    entries = []
    for r in raw:
        e = dict(r)
        try:
            from datetime import datetime as _dt
            ts = _dt.fromisoformat(e["occurred_at"].replace("Z", "+00:00"))
            e["occurred_at_display"] = ts.strftime("%Y-%m-%d %H:%M UTC")
        except Exception:
            e["occurred_at_display"] = e.get("occurred_at", "")
        entries.append(e)
    return templates.TemplateResponse(request=request, name="audit_log.html", context={
        "request": request, "user": user,
        "entries": entries, "customers": customers,
        "actions": actions, "customer_id": customer_id, "action": action,
    })


@app.get("/audit-log/csv")
async def audit_log_csv(request: Request):
    try:
        require_super_admin(request)
    except HTTPException:
        return RedirectResponse("/login")
    import csv
    import io as _io
    customer_id = request.query_params.get("customer_id", "")
    action      = request.query_params.get("action", "")
    with get_conn() as conn:
        q = "SELECT occurred_at,actor_name,actor_role,customer_id,action,target,details,ip_address FROM audit_log"
        params, clauses = [], []
        if customer_id:
            clauses.append("customer_id=?"); params.append(customer_id)
        if action:
            clauses.append("action=?"); params.append(action)
        if clauses:
            q += " WHERE " + " AND ".join(clauses)
        q += " ORDER BY occurred_at DESC"
        rows = conn.execute(q, params).fetchall()
    buf = _io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Time", "Actor", "Role", "Customer", "Action", "Target", "Details", "IP Address"])
    for r in rows:
        w.writerow(list(r))
    from fastapi.responses import Response as _Resp
    return _Resp(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=audit_log.csv"},
    )


# ── DNS Inventory ─────────────────────────────────────────────────────────────

@app.get("/dns-inventory", response_class=HTMLResponse)
async def dns_inventory_page(request: Request):
    try:
        user = get_current_user(request)
    except HTTPException:
        return RedirectResponse("/login")
    return templates.TemplateResponse(request=request, name="dns_inventory.html", context={"request": request, "user": user})


@app.post("/dns-inventory/analyze")
async def dns_inventory_analyze(request: Request):
    try:
        get_current_user(request)
    except HTTPException:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    import sys
    import os as _os
    _base = _os.path.dirname(_os.path.abspath(__file__))
    _connector_path = _os.path.join(_base, "dns_connector.py")
    if _os.path.isfile(_connector_path) and _base not in sys.path:
        sys.path.insert(0, _base)
    try:
        from dns_connector import connect as dns_connect
    except ImportError:
        _log.exception("dns_connector import failed for /dns-inventory/analyze")
        return JSONResponse({"error": "DNS connector not available"}, status_code=500)
    form = await request.form(max_part_size=200*1024*1024)
    log_content = ""
    upload = form.get("log_file")
    if upload and hasattr(upload, "read"):
        raw = await upload.read()
        log_content = raw.decode("utf-8", errors="replace")
        del raw
    else:
        log_content = form.get("log_text", "")
    if not log_content or not log_content.strip():
        return JSONResponse({"error": "No log content provided."}, status_code=400)
    approved_raw = form.get("approved_domains", "")
    approved = [d.strip() for d in approved_raw.replace(",", "\n").splitlines() if d.strip()] or None
    try:
        result = dns_connect(log_content=log_content, approved_domains=approved)
        return JSONResponse(result)
    except Exception:
        _log.exception("dns_inventory analyze failed")
        return JSONResponse({"error": "Analysis failed; see server logs"}, status_code=500)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _generate_temp_password(length: int = 14) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.isupper() for c in pw) and any(c.islower() for c in pw)
                and any(c.isdigit() for c in pw)):
            return pw


def _customer_lifecycle_payload(customer_id: str, customer_name: str, tier: str,
                                expires: str, max_seats: int, port: int = 80,
                                agent_token: str = "", baseline_profile: str = "default") -> dict:
    return {
        "customer_id": customer_id,
        "customer_name": customer_name,
        "tier": tier,
        "expires": expires,
        "max_seats": max_seats,
        "port": port,
        "agent_token": agent_token,
        "baseline_profile": baseline_profile,
        "issued_at": date.today().isoformat(),
    }


def _set_lifecycle_pending(conn, customer_id: str, operation: str) -> None:
    conn.execute(
        "INSERT INTO customer_lifecycle_pending(customer_id, operation, started_at) VALUES (?, ?, ?) "
        "ON CONFLICT(customer_id) DO UPDATE SET operation=excluded.operation, started_at=excluded.started_at",
        (customer_id, operation, int(time.time()))
    )


def _clear_lifecycle_pending(conn, customer_id: str) -> None:
    conn.execute("DELETE FROM customer_lifecycle_pending WHERE customer_id=?", (customer_id,))


def _lifecycle_operation_is_pending(conn, customer_id: str, *, allow_same_operation: str | None = None) -> bool:
    row = conn.execute(
        "SELECT operation, started_at FROM customer_lifecycle_pending WHERE customer_id=?", (customer_id,)
    ).fetchone()
    if row is None:
        return False
    # Operations older than five minutes are considered stale; rely on the
    # admin to reconcile the actual host state rather than blocking forever.
    if allow_same_operation is not None and row["operation"] == allow_same_operation:
        return False
    return int(time.time()) - int(row["started_at"]) < 300


def _lifecycle_request(operation: str, payload: dict) -> bool:
    """Delegate host/Docker work to the internal, token-authenticated broker."""
    if not DEPLOY_TOKEN:
        print("[lifecycle] deploy token is not configured", flush=True)
        return False
    import urllib.error
    try:
        request = urllib.request.Request(
            f"http://sentinel-deployer:9000/lifecycle/{operation}",
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Arckon-Deploy-Token": DEPLOY_TOKEN,
            },
        )
        with urllib.request.urlopen(request, timeout=100) as response:
            return response.status == 204
    except urllib.error.HTTPError as e:
        print(f"[lifecycle] broker rejected {operation}: HTTP {e.code}", flush=True)
        return False
    except Exception as e:
        print(f"[lifecycle] broker unreachable for {operation}: {e}", flush=True)
        return False


def _lifecycle_request_with_retry(operation: str, payload: dict, *, attempts: int = 3, delay: float = 2.0) -> bool:
    """Retry lifecycle requests so host cleanup can converge before final deletion."""
    for attempt in range(attempts):
        if _lifecycle_request(operation, payload):
            return True
        if attempt < attempts - 1:
            time.sleep(delay * (attempt + 1))
    return False


def _finalize_customer_removal(customer_id: str) -> None:
    """Remove the central record after lifecycle removal is reported successful.

    This function is intentionally separate from the initial archive step so
    that host cleanup can be retried while the customer row remains in the
    inactive state.
    """
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        _clear_lifecycle_pending(conn, customer_id)
        conn.execute("DELETE FROM customers WHERE id=? AND active=0", (customer_id,))
        conn.execute("DELETE FROM users WHERE customer_id=?", (customer_id,))
