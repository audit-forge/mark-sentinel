"""Separate unverified reported heuristics from endpoint assessments.

Agent claims, governance labels, and configured values cannot create an overall
endpoint assessment. Narrow technical findings require an explicit server-owned
record. Keep reported values as secondary context without rewriting history.
"""

NOT_ASSESSED = "NotAssessed"
RISK_BANDS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_UNSET = object()


def project_endpoint_ai_risk(entry: dict, *, technical_assessment=_UNSET,
                             ts_now: int | None = None) -> dict:
    """Return a public, idempotent projection; never mutate the stored row."""
    result = dict(entry)
    result.pop("technical_assessment", None)
    for key in ("risk_score", "risk_band", "risk_dimensions_json", "risk_provenance_json"):
        reported_key = "reported_" + key
        if reported_key not in result:
            result[reported_key] = result.get(key)
        result[key] = None
    result["assessment_status"] = NOT_ASSESSED
    if technical_assessment is not _UNSET:
        import time
        from connectors.endpoint_technical_assessment import present_technical_assessment
        result["technical_assessment"] = present_technical_assessment(
            technical_assessment, now=int(time.time()) if ts_now is None else ts_now)
    return result


def unassessed_risk_counts(total: int) -> dict:
    """Unknown is not zero/LOW and is not a substantiated critical finding."""
    return {**dict.fromkeys(RISK_BANDS, 0), NOT_ASSESSED: total}
