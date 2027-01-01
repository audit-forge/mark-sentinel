"""
RiskRaven Arckon — Report signing utilities.

Signs report content with HMAC-SHA256 using a server-local key.
The signature proves the report came from this Sentinel instance
and has not been altered since it was generated.

The key path is configurable via the SENTINEL_SIGNING_KEY_PATH environment
variable. The default persistent location is the Sentinel data directory
(/app/data in production), which survives container recreation.
For backward compatibility, a legacy key at the module directory is
loaded and migrated to the persistent path if found. A new key is generated
only on first run; an existing key is never overwritten.
"""
import hashlib
import hmac
import os
import secrets
import uuid
from pathlib import Path

_LEGACY_KEY_PATH = Path(__file__).parent / 'sentinel_signing_key.txt'


def _key_path() -> Path:
    configured = os.environ.get('SENTINEL_SIGNING_KEY_PATH')
    if configured:
        return Path(configured)
    data_root = os.environ.get('SENTINEL_DATA_ROOT', '/app/data')
    return Path(data_root) / 'sentinel_signing_key.txt'


def get_signing_key() -> bytes:
    """Load the HMAC signing key from the persistent or legacy path.

    On first run with no existing key, either location, generate one at
    the persistent path. An existing key is never overwritten.
    """
    path = _key_path()
    if path.exists():
        try:
            return bytes.fromhex(path.read_text().strip())
        except (ValueError, OSError):
            raise RuntimeError(f'Signing key at {path} is unreadable or corrupt')
    if _LEGACY_KEY_PATH.exists():
        try:
            key = bytes.fromhex(_LEGACY_KEY_PATH.read_text().strip())
        except (ValueError, OSError):
            raise RuntimeError(f'Legacy signing key at {_LEGACY_KEY_PATH} is unreadable or corrupt')
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(key.hex())
        path.chmod(0o600)
        return key
    key = secrets.token_bytes(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(key.hex())
    path.chmod(0o600)
    return key


def key_fingerprint() -> str:
    """Return first 8 hex chars of the SHA-256 of the signing key (safe to publish)."""
    k = get_signing_key()
    return hashlib.sha256(k).hexdigest()[:16]


def sign_content(content: str | bytes) -> tuple[str, str]:
    """Return (report_id, signature_hex) for the given content."""
    if isinstance(content, str):
        content = content.encode('utf-8')
    report_id = uuid.uuid4().hex[:12].upper()
    key = get_signing_key()
    sig = hmac.new(key, content, hashlib.sha256).hexdigest()
    return report_id, sig


def verify_content(content: str | bytes, sig_hex: str) -> bool:
    """Return True if sig_hex is a valid HMAC-SHA256 signature of content."""
    if isinstance(content, str):
        content = content.encode('utf-8')
    key = get_signing_key()
    expected = hmac.new(key, content, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig_hex)
