import os
import jwt
from datetime import datetime, timedelta, timezone
from passlib.context import CryptContext
from fastapi import Request, HTTPException

from db import StaleSessionError, revalidate_user, revalidate_support_session

def _load_secret_key() -> str:
    key = os.environ.get("SECRET_KEY", "")
    if not key:
        key_file = os.environ.get("SECRET_KEY_FILE", "")
        if key_file:
            try:
                import pathlib
                p = pathlib.Path(key_file)
                key = p.read_text().strip() if p.is_file() else ""
            except Exception:
                key = ""
    if not key:
        raise RuntimeError(
            "SECRET_KEY is not set. Provide it via SECRET_KEY env var "
            "or SECRET_KEY_FILE pointing to a file containing the key."
        )
    return key

SECRET_KEY = _load_secret_key()
ALGORITHM = "HS256"
TOKEN_EXPIRE_HOURS = 8

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


def create_token(user_id: str, role: str, customer_id: str | None, email: str = "",
                  client_org_id: str | None = None, impersonated_by: str | None = None,
                  expire_minutes: int | None = None, jti: str | None = None) -> str:
    payload = {
        "sub": user_id,
        "role": role,
        "customer_id": customer_id,
        "client_org_id": client_org_id,
        "email": email,
        "exp": datetime.now(timezone.utc) + (
            timedelta(minutes=expire_minutes) if expire_minutes else timedelta(hours=TOKEN_EXPIRE_HOURS)
        ),
    }
    if impersonated_by:
        payload["impersonated_by"] = impersonated_by
    if jti:
        payload["jti"] = jti
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user(request: Request) -> dict:
    """Authenticate a token, then re-read its current authorization state."""
    token = request.cookies.get("token")
    if not token:
        raise HTTPException(status_code=401)
    try:
        claims = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM], options={"require": ["exp", "sub"]})
    except jwt.PyJWTError:
        raise HTTPException(status_code=401)
    try:
        if str(claims.get("sub", "")).startswith("impersonate:") or claims.get("impersonated_by"):
            current = revalidate_support_session(claims)
        else:
            current = revalidate_user(claims.get("sub"))
    except StaleSessionError:
        raise HTTPException(status_code=401)
    return {**claims, **current}


def require_super_admin(request: Request) -> dict:
    user = get_current_user(request)
    if user["role"] != "super_admin":
        raise HTTPException(status_code=403)
    return user
