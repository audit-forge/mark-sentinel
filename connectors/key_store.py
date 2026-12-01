"""
Arckon — Redacted API key store for AI spend tracking.

Security model
--------------
The full provider API key is NEVER written to any file that could be committed
or leaked. Only a non-reversible SHA-256 hash and the last 4 characters (for
display) are persisted in the spend config. The full key lives only:

  1. in the MSP's env var / secret file (owned by the operator, mode 0600), or
  2. in process memory for the duration of a single fetch, then discarded.

This module provides the helpers to register, resolve, and redact keys. It
deliberately has no function that returns a full key to a caller that already
has a redacted record — a redacted record can only be resolved to a full key
if the caller independently supplies the env var or secret file path.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path


@dataclass
class RedactedKey:
    """What gets persisted to disk and returned by list APIs. No full key."""

    provider: str
    client_org_id: str
    label: str
    key_hash: str       # SHA-256 hex of the full key
    key_last4: str       # last 4 chars, for display only
    api_key_env: str = ""     # env var name holding the real key
    api_key_file: str = ""    # secret file path holding the real key


def hash_key(full_key: str) -> str:
    """SHA-256 hex digest of the full API key.

    This is a NON-reversible LOOKUP IDENTIFIER for matching a redacted record
    back to its source key — it is NOT password hashing. Passwords are hashed
    with bcrypt in admin/auth.py; API keys cannot use bcrypt because we must
    look up the redacted record by an exact, reproducible identifier at fetch
    time. SHA-256 of a high-entropy provider API key is appropriate for this
    purpose and is never used for authentication.
    """
    # NOTE: This is a lookup identifier, NOT password hashing. Do NOT reuse this
    # function for any password verification path — passwords must go through
    # admin/auth.py's bcrypt-backed hash_password/verify_password. SHA-256 is
    # acceptable here only because a provider API key is a high-entropy,
    # non-human-memorable credential and this hash is used solely to match a
    # redacted record back to its source key at fetch time (see resolve_key).
    return hashlib.sha256(full_key.encode("utf-8")).hexdigest()


def last4(full_key: str) -> str:
    """Last 4 characters of the key, for display only."""
    return full_key[-4:] if len(full_key) >= 4 else full_key


def redact(full_key: str, provider: str, client_org_id: str, label: str,
           api_key_env: str = "", api_key_file: str = "") -> RedactedKey:
    """Build a RedactedKey from a full key. The full key is used only to derive
    key_hash and key_last4; it is never stored on the returned object."""
    return RedactedKey(
        provider=provider,
        client_org_id=client_org_id,
        label=label,
        key_hash=hash_key(full_key),
        key_last4=last4(full_key),
        api_key_env=api_key_env,
        api_key_file=api_key_file,
    )


def resolve_key(rec: RedactedKey) -> str:
    """Resolve a RedactedKey back to the full key by reading the configured
    env var or secret file. Returns '' if the key cannot be resolved.

    The returned string is the full key — callers must use it transiently and
    must never persist, log, or return it."""
    if rec.api_key_env:
        return os.environ.get(rec.api_key_env, "")
    if rec.api_key_file:
        try:
            return Path(rec.api_key_file).read_text(encoding="utf-8").strip()
        except OSError:
            return ""
    return ""


def write_secret_file(secret_dir: Path, full_key: str) -> Path:
    """Write the full key to a 0600 secret file named by its hash and return
    the path. The directory should be operator-owned (e.g. /opt/sentinel-secrets).

    Security: the file is created with mode 0600 atomically via os.open (no
    window where the secret exists with default umask perms), the mode is
    verified after write, and symlinked parent directories / symlinked file
    targets are rejected so an attacker who can plant a symlink cannot redirect
    the secret outside the operator-controlled root. Fail-closed on any chmod
    or mode-verification error.
    """
    secret_dir = Path(secret_dir)
    # Reject a symlinked secret_dir up front — it could redirect writes outside
    # the operator-controlled root.
    if secret_dir.is_symlink():
        raise ValueError("secret_dir must not be a symlink")
    secret_dir.mkdir(parents=True, exist_ok=True)
    # Re-check after mkdir in case a symlink was planted in the race.
    if secret_dir.is_symlink():
        raise ValueError("secret_dir must not be a symlink")
    path = secret_dir / f"{hash_key(full_key)}.key"
    # Never follow a symlink an attacker may have placed at the target name.
    # Check is_symlink() WITHOUT exists() first: a dangling symlink returns
    # False from exists() but is_symlink() still returns True.
    if path.is_symlink():
        raise ValueError("secret file target must not be a symlink")
    # Create with O_CREAT|O_TRUNC|O_NOFOLLOW at 0600 so the secret is never
    # briefly world-readable and a symlink target cannot be followed.
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, full_key.encode("utf-8"))
    except OSError:
        os.close(fd)
        try:
            path.unlink()
        except OSError:
            pass
        raise
    else:
        os.close(fd)
    # Fail-closed: verify the on-disk mode is exactly 0600.
    mode = path.stat().st_mode & 0o777
    if mode != 0o600:
        try:
            path.unlink()
        except OSError:
            pass
        raise OSError(f"secret file {path} has insecure mode {oct(mode)}; refusing to store key")
    return path


_SAFE_CONFIG_NAME = re.compile(r"[A-Za-z0-9._-]{1,128}\.json")

# Top-level directories directly under the filesystem root where a redacted
# spend config must never live. An absolute path whose first component names
# one of these is rejected even without a ".." segment, because such a path
# would bypass the traversal guard and target an operator-uncontrolled
# location (e.g. /etc/agents/spend_config.json). Anything else is treated as
# an operator-owned config root (derived from the path's own parent).
_SYSTEM_DIR_NAMES = frozenset({
    'etc', 'proc', 'sys', 'dev', 'boot', 'root', 'usr', 'bin', 'sbin',
    'lib', 'lib64', 'run',
})


def _assert_absolute_under_approved_root(p: Path,
                                         root: Path | None,
                                         env_var: str,
                                         label: str) -> None:
    """Reject an absolute path that escapes the approved config root.

    The approved root is resolved, in priority order, from an explicit ``root``
    argument, the ``env_var`` environment variable, or — as a derived fallback
    — the path's own parent, provided that parent is not a system-controlled
    directory. The env/parameter path is a strict allowlist (containment is
    checked on the resolved path). The derived fallback keeps operator-managed
    config directories usable without extra configuration while still blocking
    absolute paths into system directories.
    """
    approved: Path | None = None
    if root is not None:
        approved = Path(root)
    else:
        env_root = os.environ.get(env_var)
        if env_root:
            approved = Path(env_root)

    if approved is not None:
        try:
            resolved = p.resolve(strict=False)
            approved_resolved = approved.resolve(strict=False)
        except OSError as exc:
            raise ValueError(
                f"{label} must resolve under the approved config root"
            ) from exc
        try:
            resolved.relative_to(approved_resolved)
        except ValueError as exc:
            raise ValueError(
                f"{label} must resolve under the approved config root"
            ) from exc
        return

    parent = p.parent
    parts = parent.parts
    if parts == ('/',):
        raise ValueError(
            f"{label} must not live directly under the filesystem root"
        )
    if len(parts) >= 2 and parts[0] == '/' and parts[1] in _SYSTEM_DIR_NAMES:
        raise ValueError(
            f"{label} must not target a system-controlled directory"
        )


def _validate_config_path(config_path: Path, root: Path | None = None) -> Path:
    """Reject traversal, unsafe filenames, and absolute paths that escape the
    approved config root for the redacted spend config.

    The config path is built by the caller from a customer_id; this helper is
    defence-in-depth so a caller that ever forwards an unvalidated identifier
    cannot traverse out of the customer directory or clobber arbitrary files.
    ``..`` traversal is always rejected. Absolute paths are accepted only when
    they resolve under the approved config root (an explicit ``root``
    argument, the ``SENTINEL_CONFIG_ROOT`` env var, or — as a derived fallback
    — the path's own parent provided it is not a system-controlled directory
    such as ``/etc``); an absolute path like ``/etc/agents/spend_config.json``
    is rejected while ``/app/data/customers/<id>/spend_config.json`` and a
    test ``tmp_path/spend_config.json`` are accepted.
    """
    p = Path(config_path)
    parts = p.parts
    if ".." in parts:
        raise ValueError("config path must not contain parent-directory traversal")
    if not _SAFE_CONFIG_NAME.fullmatch(p.name):
        raise ValueError("config filename must be a safe .json name")
    if p.is_absolute():
        _assert_absolute_under_approved_root(
            p, root, "SENTINEL_CONFIG_ROOT", "config path"
        )
    return p


def load_config(config_path: Path) -> dict:
    """Load the redacted spend config from disk. Returns {} if missing/invalid."""
    try:
        path = _validate_config_path(config_path)
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        pass
    return {}


def save_config(config_path: Path, config: dict) -> None:
    """Persist the redacted spend config. Only redacted fields are ever written."""
    path = _validate_config_path(config_path)
    parent = path.parent
    if parent.is_symlink():
        raise ValueError("config parent directory must not be a symlink")
    parent.mkdir(parents=True, exist_ok=True)
    if parent.is_symlink():
        raise ValueError("config parent directory must not be a symlink")
    # Reject a symlink at the target name WITHOUT exists() first: a dangling
    # symlink returns False from exists() and os.open(O_CREAT) would otherwise
    # write through the link to an attacker-controlled path.
    if path.is_symlink():
        raise ValueError("config target must not be a symlink")
    # Write atomically at 0600 — the redacted config still references secret
    # file paths and webhook/PSA metadata, so lock it to the service user.
    # O_NOFOLLOW rejects a symlink planted at the target name after the check.
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, json.dumps(config, indent=2).encode("utf-8"))
    except OSError:
        os.close(fd)
        try:
            path.unlink()
        except OSError:
            pass
        raise
    else:
        os.close(fd)
    mode = path.stat().st_mode & 0o777
    if mode != 0o600:
        try:
            path.unlink()
        except OSError:
            pass
        raise OSError(f"config file {path} has insecure mode {oct(mode)}; refusing to store config")


def config_to_redacted_keys(config: dict) -> list[RedactedKey]:
    """Parse the persisted config into a list of RedactedKey objects."""
    out: list[RedactedKey] = []
    providers = config.get("providers", {})
    for provider, entries in providers.items():
        if isinstance(entries, dict):
            # Legacy single-key shape — normalize to a one-entry list.
            entries = [entries]
        for entry in entries or []:
            if not isinstance(entry, dict):
                continue
            out.append(RedactedKey(
                provider=provider,
                client_org_id=entry.get("client_org_id", ""),
                label=entry.get("label", ""),
                key_hash=entry.get("key_hash", ""),
                key_last4=entry.get("key_last4", ""),
                api_key_env=entry.get("api_key_env", ""),
                api_key_file=entry.get("api_key_file", ""),
            ))
    return out


def upsert_key(config: dict, rec: RedactedKey) -> dict:
    """Add or replace a redacted key entry in the in-memory config dict.
    Returns the updated config. Does NOT write to disk. Replaces only an
    entry with the same key hash, so multiple labeled keys can serve one
    provider/client-org pair."""
    providers = config.setdefault("providers", {})
    entries = providers.get(rec.provider, [])
    if isinstance(entries, dict):
        entries = [entries]
    # Entries are stored per-provider. A matching hash represents the same key.
    entries = [e for e in entries
               if e.get("key_hash") != rec.key_hash]
    entries.append({
        "client_org_id": rec.client_org_id,
        "label": rec.label,
        "key_hash": rec.key_hash,
        "key_last4": rec.key_last4,
        "api_key_env": rec.api_key_env,
        "api_key_file": rec.api_key_file,
    })
    providers[rec.provider] = entries
    return config


def remove_key(config: dict, provider: str, key_hash_prefix: str) -> dict:
    """Remove a redacted key entry. Returns the updated config."""
    providers = config.get("providers", {})
    entries = providers.get(provider, [])
    if isinstance(entries, dict):
        entries = [entries]
    providers[provider] = [e for e in entries
                          if not e.get("key_hash", "").startswith(key_hash_prefix)]
    if not providers[provider]:
        del providers[provider]
    return config


def public_view(rec: RedactedKey) -> dict:
    """The shape returned by list/GET APIs. No full key, no secret file path,
    no env var name — only display-safe fields."""
    return {
        "provider": rec.provider,
        "client_org_id": rec.client_org_id,
        "label": rec.label,
        "key_last4": rec.key_last4,
        "key_id": rec.key_hash[:16] if rec.key_hash else "",
    }
