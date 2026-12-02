"""Narrow, observational endpoint evidence; no probes or policy changes.

This is agent-reported metadata, not device attestation. Only fixed locations in
a non-root agent's home or a root-observed unambiguous process owner's home are
inspected. Root never falls back to its own home without a matched process.
Plaintext credential paths are metadata-only;
keychains, remote services, effective project policy and network reachability are
not assessed. Process names are attribution hints, not executable attestation.
The internal monotonic budget is soft: checks between operations cannot preempt
an in-flight OS syscall, including metadata access on a stalled filesystem/NFS.
"""

from __future__ import annotations

from contextvars import ContextVar
import ipaddress
import json
import math
import os
import stat
import sys
import time

import psutil

from connectors.endpoint_technical_assessment import SCHEMA_VERSION


_IDENTITIES = {
    "Ollama": ("ollama",),
    "OpenCode": ("opencode",),
    "Claude Code": ("claude",),
    "OpenAI Codex": ("codex",),
    "llama.cpp": ("llama-server", "llama-cli"),
}
_CREDENTIALS = {
    "Ollama": (".ollama/id_ed25519",),
    "OpenCode": (".local/share/opencode/auth.json",),
    "Claude Code": (".claude/.credentials.json",),
    "OpenAI Codex": (".codex/auth.json",),
    "llama.cpp": (),
}
_CONFIGS = {
    "OpenCode": (".config/opencode/opencode.json", ".config/opencode/opencode.jsonc"),
    "Claude Code": (".claude/settings.json", ".claude/settings.local.json"),
}
_MAX_CONFIG = 128 * 1024
_SOFT_BUDGET_SECONDS = 8.0
_DEADLINE = ContextVar("endpoint_technical_deadline", default=None)


def _check_budget():
    deadline = _DEADLINE.get()
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError("Technical collection budget exhausted")


def _listener_empty(status="not_observed"):
    return {"collection_status": status, "attribution": "unknown", "processes": [],
            "binding_scopes": [], "complete": False}


def _owner_home(uid):
    # Resolve only an already attributed UID, never enumerate profiles or trust HOME.
    try:
        import pwd
        _check_budget()
        before = pwd.getpwuid(uid)
        _check_budget()
        after = pwd.getpwuid(uid)
        if (before.pw_uid == after.pw_uid == uid and before.pw_dir == after.pw_dir
                and isinstance(before.pw_dir, str) and os.path.isabs(before.pw_dir)):
            # Strip trailing separators only; do not resolve links or collapse '..'.
            return before.pw_dir.rstrip(os.sep) or os.sep
    except Exception:
        pass
    return None


def _current_context():
    # Native Windows identity/ACL collection is unsupported and remains unknown.
    if os.name != "posix":
        return None, None
    try:
        uid = os.getuid()
        if uid != os.geteuid():
            return None, None
        return uid, _owner_home(uid)
    except Exception:
        return None, None


def _identity(proc, names, uid):
    # psutil caches create_time on Process instances, including process_iter's
    # instances. Fresh instances are essential for the PID-reuse check.
    info = psutil.Process(proc.pid).as_dict(attrs=["pid", "name", "exe", "create_time", "uids"])
    expected = names if os.name != "nt" else tuple(n + ".exe" for n in names)
    if info["name"] not in expected or os.path.basename(info["exe"] or "") != info["name"]:
        return None
    uids = info["uids"]
    if (uid is None or uids is None or len(uids) != 3
            or not all(type(value) is int and value >= 0 and value == uids[0] for value in uids)
            or (uid != 0 and uids[0] != uid)):
        return None
    started = info["create_time"]
    pid = info["pid"]
    if (type(pid) is not int or pid != proc.pid or not 0 < pid <= 2147483647 or type(started) not in (int, float)
            or not math.isfinite(started) or started < 0):
        return None
    return pid, started, info["name"], info["exe"], tuple(uids)


def _listeners(tools, uid, observed_at):
    results = {tool: _listener_empty() for tool in tools}
    incomplete = set()
    owners = {tool: set() for tool in tools}
    matched_counts = dict.fromkeys(tools, 0)
    uncertain_owners = set()
    failed_status = {}
    if uid is None:
        return {tool: _listener_empty("ambiguous_identity") for tool in tools}, owners, set(tools)
    try:
        _check_budget()
        iterator = iter(psutil.process_iter(attrs=["pid", "name", "exe", "create_time", "uids"]))
        while True:
            _check_budget()
            try:
                proc = next(iterator)
            except StopIteration:
                break
            _check_budget()
            # Cached metadata is only a prefilter; re-read identity around sockets.
            info = proc.info
            if not info.get("name"):
                incomplete.update(tools)
                uncertain_owners.update(tools)
                failed_status.update(dict.fromkeys(tools, "ambiguous_identity"))
                continue
            candidates = [tool for tool in tools if info.get("name") in _IDENTITIES[tool]]
            for tool in candidates:
                try:
                    before = _identity(proc, _IDENTITIES[tool], uid)
                    if before is None or int(before[1]) > observed_at:
                        incomplete.add(tool)
                        uncertain_owners.add(tool)
                        failed_status[tool] = "ambiguous_identity"
                        continue
                    if matched_counts[tool] >= 16:
                        incomplete.add(tool)
                        uncertain_owners.add(tool)
                        continue
                    matched_counts[tool] += 1
                    connection_error = None
                    _check_budget()
                    try:
                        connections = proc.net_connections(kind="tcp")
                    except Exception as exc:
                        connection_error = exc
                    after = _identity(proc, _IDENTITIES[tool], uid)
                    if after != before:
                        incomplete.add(tool)
                        uncertain_owners.add(tool)
                        failed_status[tool] = "ambiguous_identity"
                        continue
                    owners[tool].add(before[-1][0])
                    if connection_error is not None:
                        incomplete.add(tool)
                        failed_status[tool] = "access_denied" if isinstance(connection_error, (PermissionError, psutil.AccessDenied)) else "collection_failed"
                        continue
                    scopes = set()
                    for connection in connections:
                        if connection.status != psutil.CONN_LISTEN:
                            continue
                        try:
                            ip = ipaddress.ip_address(connection.laddr[0])
                        except (ValueError, IndexError, TypeError):
                            incomplete.add(tool)
                            continue
                        # IPv4-mapped IPv6 loopback/wildcard has IPv4 semantics.
                        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
                            ip = ip.ipv4_mapped
                        scopes.add("wildcard" if ip.is_unspecified else
                                   "loopback" if ip.is_loopback else "non_loopback")
                    result = results[tool]
                    result["processes"].append({"pid": before[0], "started_at": int(before[1])})
                    result["binding_scopes"] = sorted(set(result["binding_scopes"]) | scopes)
                    attribution = ("exact_process_owner" if before[-1][0] != uid
                                   or result["attribution"] == "exact_process_owner" else "exact_process_current_user")
                    result.update(collection_status="observed", attribution=attribution)
                except Exception as exc:
                    incomplete.add(tool)
                    uncertain_owners.add(tool)
                    failed_status[tool] = "access_denied" if isinstance(exc, (PermissionError, psutil.AccessDenied)) else "collection_failed"
        _check_budget()
    except Exception as exc:
        incomplete.update(tools)
        uncertain_owners.update(tools)
        status = "access_denied" if isinstance(exc, (PermissionError, psutil.AccessDenied)) else "collection_failed"
        failed_status.update(dict.fromkeys(tools, status))
    for tool, result in results.items():
        if result["processes"]:
            result["complete"] = tool not in incomplete
            if any(owner != uid for owner in owners[tool]):
                result["attribution"] = "exact_process_owner"
        else:
            results[tool] = _listener_empty(failed_status.get(tool, "not_observed"))
    return results, owners, uncertain_owners


def _open_metadata(home, relative, uid):
    """Return ancestor descriptors and file stat without opening the file.

    Descriptor-relative traversal also prevents a replaced parent redirecting a
    config read. Callers close every returned descriptor, including on failure.
    """
    descriptors = []
    try:
        if (not home or not os.path.isabs(home) or os.name != "posix"
                or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY")):
            raise NotImplementedError
        parts = home.split(os.sep)[1:] + relative.split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise ValueError
        _check_budget()
        descriptors.append(os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW))
        home_depth = len(home.split(os.sep)[1:])
        for index, part in enumerate(parts):
            _check_budget()
            final = index == len(parts) - 1
            if final:
                metadata = os.stat(part, dir_fd=descriptors[-1], follow_symlinks=False)
                if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != uid:
                    raise ValueError
                return descriptors, metadata
            else:
                flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            descriptor = os.open(part, flags, dir_fd=descriptors[-1])
            descriptors.append(descriptor)
            _check_budget()
            metadata_after = os.fstat(descriptor)
            if index + 1 >= home_depth and metadata_after.st_uid != uid:
                raise ValueError
    except Exception:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
        raise


def _acl_checked(descriptors, relative, metadata):
    # macOS extended ACLs and Windows DACLs need native evaluation. Linux
    # nonempty POSIX ACLs also remain unknown rather than approximating masks.
    if not sys.platform.startswith("linux") or not hasattr(os, "listxattr"):
        return False
    try:
        # Linux /proc descriptor traversal pins the parent without opening a
        # credential file. Recheck stat after xattr inspection for replacement.
        file_path = f"/proc/self/fd/{descriptors[-1]}/{relative.rsplit('/', 1)[-1]}"
        attributes = []
        for fd in descriptors:
            _check_budget()
            attributes.append(os.listxattr(fd))
        _check_budget()
        attributes.append(os.listxattr(file_path, follow_symlinks=False))
        _check_budget()
        after = os.stat(relative.rsplit("/", 1)[-1], dir_fd=descriptors[-1], follow_symlinks=False)
        return (metadata == after and all(not any(name.startswith("system.posix_acl_")
                                                  for name in names) for names in attributes))
    except Exception:
        return False


def _credentials(tool, uid, home):
    result = {"collection_status": "not_observed", "files_checked": 0,
              "owner_only": None, "other_readable": None, "acl_evaluated": False,
              "context_matches": False}
    if uid is None or home is None:
        result["collection_status"] = "ambiguous_identity"
        return result
    observations = []
    failure = None
    for relative in _CREDENTIALS[tool]:
        descriptors = []
        try:
            descriptors, file_metadata = _open_metadata(home, relative, uid)
            metadata = []
            for fd in descriptors:
                _check_budget()
                metadata.append(os.fstat(fd))
            metadata.append(file_metadata)
            acl = _acl_checked(descriptors, relative, file_metadata)
            _check_budget()
            mode = metadata[-1].st_mode
            traversable = all(item.st_mode & stat.S_IXOTH for item in metadata[:-1])
            protected = not mode & 0o077 and all(not item.st_mode & 0o022 for item in metadata[:-1])
            observations.append((acl, bool(protected), bool(mode & stat.S_IROTH and traversable)))
        except FileNotFoundError:
            pass
        except Exception as exc:
            failure = "access_denied" if isinstance(exc, PermissionError) else "unsupported" if isinstance(exc, NotImplementedError) else "collection_failed"
        finally:
            for descriptor in reversed(descriptors):
                os.close(descriptor)
    try:
        _check_budget()
    except TimeoutError:
        failure = "collection_failed"
    if observations and not failure:
        acl = all(item[0] for item in observations)
        result.update(collection_status="observed", files_checked=len(observations),
                      acl_evaluated=acl, context_matches=True,
                      owner_only=all(item[1] for item in observations) if acl else None,
                      other_readable=any(item[2] for item in observations) if acl else None)
    elif failure:
        result["collection_status"] = failure
    return result


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _strip_jsonc(text):
    """Two bounded linear lexical passes; JSON decoding still validates grammar.

    Whitespace replaces comments so tokens cannot merge. Strings are opaque in
    both passes, including escaped quotes, URLs and literal comment delimiters.
    """
    if len(text) > _MAX_CONFIG:
        raise ValueError
    characters = list(text)
    index = 0
    quoted = False
    escaped = False
    while index < len(text):
        char = text[index]
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char == "/" and index + 1 < len(text) and text[index + 1] in ("/", "*"):
            block = text[index + 1] == "*"
            characters[index] = characters[index + 1] = " "
            index += 2
            while index < len(text):
                if block and text[index] == "*" and index + 1 < len(text) and text[index + 1] == "/":
                    characters[index] = characters[index + 1] = " "
                    index += 2
                    break
                if not block and text[index] in "\r\n":
                    break
                if text[index] not in "\r\n":
                    characters[index] = " "
                index += 1
            else:
                if block:
                    raise ValueError
            continue
        index += 1
    if quoted:
        raise ValueError
    previous = None
    comma_after_value = False
    quoted = escaped = False
    for index, char in enumerate(characters):
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
                previous = index
        elif char not in " \t\r\n":
            if char in "}]" and previous is not None and characters[previous] == "," and comma_after_value:
                characters[previous] = " "
            if char == ",":
                comma_after_value = previous is not None and characters[previous] in '\"}]0123456789el'
            quoted = char == '"'
            previous = index
    return "".join(characters)


def _policy(tool, config):
    """Read known local user fields, not effective project/runtime policy."""
    if not isinstance(config, dict):
        raise ValueError
    policies = []
    mapping = {"allow": "broad_allow", "ask": "approval_required", "deny": "deny"}
    if tool == "OpenCode":
        if "permission" in config:
            permission = config["permission"]
            if not isinstance(permission, dict):
                raise ValueError
            value = permission.get("bash")
            if value == ["*"]:
                value = "allow"
            policies.append(mapping.get(value, "unknown") if isinstance(value, str) else "unknown")
            if "*" in permission and permission["*"] != value:
                policies.append("unknown")
        if "permissions" in config:
            rules = config["permissions"]
            if not isinstance(rules, list):
                raise ValueError
            effects = set()
            for rule in rules:
                if (not isinstance(rule, dict) or set(rule) != {"action", "resource", "effect"}
                        or not isinstance(rule["action"], str) or not isinstance(rule["resource"], str)
                        or rule["effect"] not in mapping):
                    raise ValueError
                # Whole-value '*'/'?' matching against the fixed action 'shell'.
                # Five columns keep this linear; brackets have no glob semantics.
                matches = [True] + [False] * 5
                for char in rule["action"]:
                    if char == "*":
                        for index in range(1, 6):
                            matches[index] = matches[index] or matches[index - 1]
                    else:
                        matches = [False] + [matches[index] and char in ("?", "shell"[index])
                                             for index in range(5)]
                if not matches[5]:
                    continue
                if rule["resource"] != "*":
                    effects.add("unknown")
                else:
                    # V2 uses the last matching rule, for every effect.
                    effects = {mapping[rule["effect"]]}
            policies.append(next(iter(effects)) if len(effects) == 1 else "unknown")
    elif tool == "Claude Code":
        permission = config.get("permissions", {})
        if not isinstance(permission, dict):
            raise ValueError
        for source in (config, permission):
            if "defaultMode" in source:
                mode = source["defaultMode"]
                policies.append("broad_allow" if mode == "bypassPermissions" else "unknown")
        for key, policy in (("allow", "broad_allow"), ("ask", "approval_required"), ("deny", "deny")):
            if key in permission:
                values = permission[key]
                if not isinstance(values, list) or any(not isinstance(v, str) for v in values):
                    raise ValueError
                if "Bash(*)" in values or "Bash" in values:
                    policies.append(policy)
                elif any(v.startswith("Bash(") for v in values):
                    policies.append("unknown")
    return policies[0] if policies and len(set(policies)) == 1 else "unknown"


def _command(tool, uid, home):
    result = {"collection_status": "not_observed", "policy": "unknown",
              "configuration_scope": "unknown", "complete": False}
    policies = []
    if uid is None or home is None:
        result["collection_status"] = "ambiguous_identity"
        return result
    for relative in _CONFIGS.get(tool, ()):
        descriptors = []
        reader = None
        try:
            descriptors, pinned = _open_metadata(home, relative, uid)
            if pinned.st_size > _MAX_CONFIG:
                raise ValueError
            # Only permission configs are opened, relative to the pinned parent.
            _check_budget()
            reader = os.open(relative.rsplit("/", 1)[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                              dir_fd=descriptors[-1])
            _check_budget()
            opened = os.fstat(reader)
            if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != uid
                    or (pinned.st_dev, pinned.st_ino) != (opened.st_dev, opened.st_ino)):
                raise ValueError
            data = bytearray()
            while len(data) <= _MAX_CONFIG:
                _check_budget()
                chunk = os.read(reader, min(8192, _MAX_CONFIG + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            if len(data) > _MAX_CONFIG:
                raise ValueError
            _check_budget()
            if opened != os.fstat(reader):
                raise ValueError
            text = data.decode("utf-8")
            _check_budget()
            if relative.endswith(".jsonc"):
                text = _strip_jsonc(text)
            _check_budget()
            config = json.loads(text, object_pairs_hook=_unique_object,
                                parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
            policies.append(_policy(tool, config))
            _check_budget()
        except TimeoutError:
            result["collection_status"] = "collection_failed"
            return result
        except FileNotFoundError:
            if descriptors:
                result["collection_status"] = "collection_failed"
                return result
            continue
        except Exception as exc:
            result["collection_status"] = "access_denied" if isinstance(exc, PermissionError) else "unsupported" if isinstance(exc, NotImplementedError) else "invalid_configuration"
            return result
        finally:
            if reader is not None:
                os.close(reader)
            for descriptor in reversed(descriptors):
                os.close(descriptor)
    try:
        _check_budget()
    except TimeoutError:
        result["collection_status"] = "collection_failed"
        return result
    if policies:
        policy = policies[0] if len(set(policies)) == 1 else "unknown"
        result.update(collection_status="observed", policy=policy,
                      configuration_scope="user_known_locations", complete=policy != "unknown")
    return result


def collect_endpoint_technical_evidence(entries: list[dict], *, observed_at: int | None = None) -> dict:
    """Collect bounded local observations for exact canonical inventory names.

    No inventory path, process command line, credential content, environment key,
    raw address or configuration value is returned or logged. Entries are not
    modified. Unsupported tools are omitted; absence never proves protection.
    """
    if observed_at is None:
        observed_at = int(time.time())
    if type(observed_at) is not int or not 0 <= observed_at <= 253402300799:
        raise ValueError("Invalid observation time")
    tools = sorted({entry.get("tool_name") for entry in entries
                    if isinstance(entry, dict) and isinstance(entry.get("tool_name"), str)
                    and entry["tool_name"] in _IDENTITIES})
    if not tools:
        return {}
    token = _DEADLINE.set(time.monotonic() + _SOFT_BUDGET_SECONDS)
    try:
        uid, home = _current_context()
        listeners, owners, uncertain_owners = _listeners(tools, uid, observed_at)
        contexts = dict.fromkeys(tools, (uid, home))
        if uid == 0:
            for tool in tools:
                if tool in uncertain_owners or len(owners[tool]) != 1:
                    contexts[tool] = (None, None)
                else:
                    owner = next(iter(owners[tool]))
                    contexts[tool] = (owner, _owner_home(owner))
        return {tool: {"schema_version": SCHEMA_VERSION, "observed_at": observed_at,
                       "listener_binding": listeners[tool],
                       "credential_permissions": _credentials(tool, *contexts[tool]),
                       "command_approval": _command(tool, *contexts[tool])} for tool in tools}
    finally:
        _DEADLINE.reset(token)
