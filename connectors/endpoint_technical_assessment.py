"""Bounded technical findings, not endpoint risk or device attestation.

The presenter accepts only server-owned records. Its validation and projection
are defense in depth, not a way to authenticate agent-supplied assessments.
"""

import time


SCHEMA_VERSION = "endpoint_technical_observation_v1"
MODEL_VERSION = "endpoint_technical_findings_v1"
TTL_SECONDS = 900
CHECK_IDS = ("listener_binding", "credential_permissions", "command_approval")

_INVALID = "Invalid technical evidence"
_MAX_TIME = 253402300799
_STATUSES = (
    "observed", "not_observed", "access_denied", "unsupported",
    "invalid_configuration", "collection_failed", "ambiguous_identity",
)
_LIMITATIONS = (
    "Technical findings only; not overall endpoint risk, legal applicability, or compliance.",
    "Authenticated customer agent report; source is unattested and matched process identity is agent-reported, not independently verified or device-cryptographically attested.",
    "Per-tool observations may aggregate processes from multiple users; credential and configuration context is unknown without an unambiguous process owner.",
    "Observation time is agent-reported; coverage describes only these three scoped checks.",
    "Listener bindings do not establish Internet reachability or absence of authentication.",
    "Permission and policy observations do not prove execution; credential contents are not assessed.",
)
_REASONS = (
    "evidence_missing", "invalid_evidence", "future_observation", "stale",
    "scope_mismatch", "snapshot_mismatch", "not_present", "observation_out_of_order",
)
_RULES = {
    "listener_binding": {
        "wildcard_binding": ("fail", 40),
        "non_loopback_binding": ("fail", 30),
        "loopback_only": ("pass", 0),
    },
    "credential_permissions": {
        "other_readable_credentials": ("fail", 60),
        "owner_only_credentials": ("pass", 0),
    },
    "command_approval": {
        "broad_command_execution": ("fail", 40),
        "approval_required": ("pass", 0),
        "command_denied": ("pass", 0),
    },
}
_UNKNOWN_CODES = _REASONS + _STATUSES[1:] + ("incomplete", "insufficient_context")
_METADATA = {
    "listener_binding": {"process_count": 16, "scope_count": 3},
    "credential_permissions": {"files_checked": 8},
    "command_approval": {},
}


def _integer(value, maximum=_MAX_TIME, minimum=0):
    return type(value) is int and minimum <= value <= maximum


def _keys(value, keys):
    return type(value) is dict and value.keys() == set(keys)


def _choice(value, choices):
    return type(value) is str and value in choices


def validate_technical_evidence(value):
    """Return a fresh strict JSON-shaped fact object, or one fixed ValueError.

    Unknown collection results must use neutral fields, so a failure cannot
    smuggle positive facts or a successful control into the finding model.
    """
    if not _keys(value, ("schema_version", "observed_at", *CHECK_IDS)):
        raise ValueError(_INVALID)
    if not _choice(value["schema_version"], (SCHEMA_VERSION,)) or not _integer(value["observed_at"]):
        raise ValueError(_INVALID)
    listener, credentials, command = (value[key] for key in CHECK_IDS)
    if not _keys(listener, ("collection_status", "attribution", "processes", "binding_scopes", "complete")):
        raise ValueError(_INVALID)
    if not _keys(credentials, ("collection_status", "files_checked", "owner_only", "other_readable", "acl_evaluated", "context_matches")):
        raise ValueError(_INVALID)
    if not _keys(command, ("collection_status", "policy", "configuration_scope", "complete")):
        raise ValueError(_INVALID)
    for check in (listener, credentials, command):
        if not _choice(check["collection_status"], _STATUSES):
            raise ValueError(_INVALID)

    if (not _choice(listener["attribution"], ("exact_process_current_user", "exact_process_owner", "unknown"))
            or type(listener["complete"]) is not bool
            or type(listener["processes"]) is not list
            or len(listener["processes"]) > 16
            or type(listener["binding_scopes"]) is not list
            or len(listener["binding_scopes"]) > 3):
        raise ValueError(_INVALID)
    identities = set()
    for process in listener["processes"]:
        if (not _keys(process, ("pid", "started_at"))
                or not _integer(process["pid"], 2147483647, 1)
                or not _integer(process["started_at"])
                or process["started_at"] > value["observed_at"]):
            raise ValueError(_INVALID)
        identity = (process["pid"], process["started_at"])
        if identity in identities:
            raise ValueError(_INVALID)
        identities.add(identity)
    scopes = listener["binding_scopes"]
    if any(not _choice(scope, ("loopback", "non_loopback", "wildcard")) for scope in scopes):
        raise ValueError(_INVALID)
    if len(set(scopes)) != len(scopes):
        raise ValueError(_INVALID)
    if listener["collection_status"] == "observed":
        if listener["attribution"] == "unknown" or not identities:
            raise ValueError(_INVALID)
    elif (identities or scopes or listener["complete"] or listener["attribution"] != "unknown"):
        raise ValueError(_INVALID)

    if (not _integer(credentials["files_checked"], 8)
            or any(v is not None and type(v) is not bool
                   for v in (credentials["owner_only"], credentials["other_readable"]))
            or type(credentials["acl_evaluated"]) is not bool
            or type(credentials["context_matches"]) is not bool
            or (credentials["owner_only"] is True and credentials["other_readable"] is True)):
        raise ValueError(_INVALID)
    if credentials["collection_status"] != "observed" and (
            credentials["files_checked"] != 0 or credentials["owner_only"] is not None
            or credentials["other_readable"] is not None or credentials["acl_evaluated"]
            or credentials["context_matches"]):
        raise ValueError(_INVALID)
    if credentials["files_checked"] == 0 and (
            credentials["owner_only"] is not None or credentials["other_readable"] is not None):
        raise ValueError(_INVALID)

    if (not _choice(command["policy"], ("unknown", "approval_required", "broad_allow", "deny"))
            or not _choice(command["configuration_scope"], ("unknown", "user_known_locations"))
            or type(command["complete"]) is not bool):
        raise ValueError(_INVALID)
    if command["collection_status"] != "observed" and (
            command["policy"] != "unknown" or command["configuration_scope"] != "unknown"
            or command["complete"]):
        raise ValueError(_INVALID)
    return {
        "schema_version": SCHEMA_VERSION, "observed_at": value["observed_at"],
        "listener_binding": {**listener, "processes": [dict(p) for p in listener["processes"]],
                             "binding_scopes": list(scopes)},
        "credential_permissions": dict(credentials), "command_approval": dict(command),
    }


def _result(check_id, code, metadata=None):
    status, points = _RULES[check_id].get(code, ("unknown", None))
    return {"check_id": check_id, "status": status, "code": code,
            "points": points, "metadata": dict(metadata or {})}


def empty_technical_assessment(reason="evidence_missing"):
    """A public unknown result never implies a zero score or attestation."""
    if not _choice(reason, _REASONS):
        reason = "evidence_missing"
    return {
        "status": "NotAssessed", "score": None, "band": None,
        "model_version": MODEL_VERSION, "assessed_at": None,
        "observed_at": None, "expires_at": None,
        "coverage": {"evaluated": 0, "total": 3, "percent": 0},
        "results": [_result(check_id, reason) for check_id in CHECK_IDS],
        "source_assurance": "authenticated_customer_agent_report",
        "review_status": "Automated", "limitations": list(_LIMITATIONS),
    }


def _summarize(results, observed_at, assessed_at, expires_at):
    public = empty_technical_assessment()
    evaluated = sum(result["status"] != "unknown" for result in results)
    points = max((result["points"] for result in results if result["status"] == "fail"), default=None)
    status, band = "NotAssessed", None
    if points is not None:
        status = "FindingsObserved"
        band = "HIGH" if points >= 60 else "MODERATE" if points >= 30 else "LOW"
    elif evaluated == 3:
        status, points, band = "NoFindingsObserved", 0, "NO_FINDINGS"
    elif evaluated:
        status = "Partial"
    public.update(status=status, score=points, band=band, results=results,
                  observed_at=observed_at, assessed_at=assessed_at, expires_at=expires_at,
                  coverage={"evaluated": evaluated, "total": 3, "percent": round(evaluated * 100 / 3)})
    return public


def evaluate_technical_evidence(value, *, received_at: int, now: int | None = None):
    """Evaluate facts only; invalid/unavailable evidence has no current findings."""
    if now is None:
        now = int(time.time())
    if not _integer(received_at) or not _integer(now):
        return empty_technical_assessment("invalid_evidence")
    try:
        evidence = validate_technical_evidence(value)
    except ValueError:
        return empty_technical_assessment("invalid_evidence")
    observed_at = evidence["observed_at"]
    if observed_at > min(received_at, now) + 60 or received_at > now + 60:
        return empty_technical_assessment("future_observation")
    expires_at = min(observed_at, received_at) + TTL_SECONDS
    if now >= expires_at:
        public = empty_technical_assessment("stale")
        public.update(status="Stale", observed_at=observed_at,
                      assessed_at=received_at, expires_at=expires_at)
        return public

    results = []
    for check_id in CHECK_IDS:
        fact = evidence[check_id]
        code = fact["collection_status"]
        metadata = {}
        if code == "observed":
            code = "incomplete"
            if check_id == "listener_binding":
                scopes = fact["binding_scopes"]
                metadata = {"process_count": len(fact["processes"]), "scope_count": len(scopes)}
                if "wildcard" in scopes:
                    code = "wildcard_binding"
                elif "non_loopback" in scopes:
                    code = "non_loopback_binding"
                elif fact["complete"]:
                    code = "loopback_only"
            elif check_id == "credential_permissions":
                metadata = {"files_checked": fact["files_checked"]}
                code = "insufficient_context"
                if fact["context_matches"] and fact["acl_evaluated"] and fact["files_checked"] > 0:
                    if fact["other_readable"] is True:
                        code = "other_readable_credentials"
                    elif fact["owner_only"] is True and fact["other_readable"] is False:
                        code = "owner_only_credentials"
            elif fact["configuration_scope"] == "user_known_locations" and fact["complete"]:
                if fact["policy"] == "broad_allow":
                    code = "broad_command_execution"
                elif fact["policy"] == "approval_required":
                    code = "approval_required"
                elif fact["policy"] == "deny":
                    code = "command_denied"
        results.append(_result(check_id, code, metadata))
    return _summarize(results, observed_at, received_at, expires_at)


def present_technical_assessment(stored: dict | None, *, now: int,
                                 scope_matches=True, snapshot_matches=True, present=True):
    """Sanitize a server record, rederive summaries, and enforce current visibility.

    Never pass an agent's similarly named object here. Organization and snapshot
    identity must be checked by the caller against server-owned membership data.
    Optional evidence_reference IDs and receipt time must come from root SQL
    fields supplied through this trusted stored argument, never agent objects.
    References provide traceability, not attestation or a review upgrade.
    """
    for valid, reason in ((scope_matches, "scope_mismatch"),
                          (snapshot_matches, "snapshot_mismatch"), (present, "not_present")):
        if valid is not True:
            return empty_technical_assessment(reason)
    if stored is None:
        return empty_technical_assessment()
    if type(stored) is not dict or not _integer(now):
        return empty_technical_assessment("invalid_evidence")
    if not _choice(stored.get("model_version"), (MODEL_VERSION,)):
        return empty_technical_assessment("invalid_evidence")
    observed, assessed, expiry = (stored.get(key) for key in ("observed_at", "assessed_at", "expires_at"))
    if observed is None and assessed is None and expiry is None:
        results = stored.get("results")
        if type(results) is list and len(results) == 3:
            reason = results[0].get("code") if type(results[0]) is dict else None
            if _choice(reason, _REASONS) and all(
                    type(result) is dict and _choice(result.get("check_id"), (check_id,))
                    and _choice(result.get("code"), (reason,))
                    for check_id, result in zip(CHECK_IDS, results)):
                return empty_technical_assessment(reason)
        return empty_technical_assessment()
    if not all(_integer(value) for value in (observed, assessed, expiry)):
        return empty_technical_assessment("invalid_evidence")
    if observed > min(assessed, now) + 60 or assessed > now + 60:
        return empty_technical_assessment("future_observation")
    reference = stored.get("evidence_reference")
    if (_keys(reference, ("snapshot_id", "assessment_id", "received_at"))
            and _integer(reference["snapshot_id"], 2**63 - 1, 1)
            and _integer(reference["assessment_id"], 2**63 - 1, 1)
            and _integer(reference["received_at"])):
        reference = dict(reference)
    else:
        reference = None
    expiry = min(expiry, min(observed, assessed) + TTL_SECONDS)
    if now >= expiry:
        public = empty_technical_assessment("stale")
        public.update(status="Stale", observed_at=observed, assessed_at=assessed, expires_at=expiry)
        if reference is not None:
            public["evidence_reference"] = reference
        return public
    raw_results = stored.get("results")
    if type(raw_results) is not list or len(raw_results) != 3:
        return empty_technical_assessment("invalid_evidence")
    results = []
    for check_id, raw in zip(CHECK_IDS, raw_results):
        if type(raw) is not dict or not _choice(raw.get("check_id"), (check_id,)):
            return empty_technical_assessment("invalid_evidence")
        code = raw.get("code")
        if not _choice(code, (*_RULES[check_id], *_UNKNOWN_CODES)):
            return empty_technical_assessment("invalid_evidence")
        metadata = raw.get("metadata")
        if type(metadata) is not dict or any(
                key not in _METADATA[check_id] or not _integer(value, _METADATA[check_id][key])
                for key, value in metadata.items()):
            return empty_technical_assessment("invalid_evidence")
        result = _result(check_id, code, metadata)
        if result["status"] != "unknown":
            if metadata.keys() != _METADATA[check_id].keys():
                return empty_technical_assessment("invalid_evidence")
            if check_id == "listener_binding" and (
                    metadata["process_count"] == 0
                    or (result["status"] == "fail" and metadata["scope_count"] == 0)):
                return empty_technical_assessment("invalid_evidence")
            if check_id == "credential_permissions" and metadata["files_checked"] == 0:
                return empty_technical_assessment("invalid_evidence")
        if (not _choice(raw.get("status"), (result["status"],))
                or type(raw.get("points")) is not type(result["points"])
                or raw.get("points") != result["points"]):
            return empty_technical_assessment("invalid_evidence")
        results.append(result)
    public = _summarize(results, observed, assessed, expiry)
    if reference is not None:
        public["evidence_reference"] = reference
    return public
