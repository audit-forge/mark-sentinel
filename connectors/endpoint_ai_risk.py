"""Separate unverified reported heuristics from endpoint assessments.

No supported inventory source supplies a substantiated server-owned endpoint
assessment. Agent claims, governance labels, and configured values cannot create
one. Keep reported values as secondary context without rewriting history.
"""

NOT_ASSESSED = "NotAssessed"
RISK_BANDS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def project_endpoint_ai_risk(entry: dict) -> dict:
    """Return a public, idempotent projection; never mutate the stored row."""
    result = dict(entry)
    for key in ("risk_score", "risk_band", "risk_dimensions_json", "risk_provenance_json"):
        reported_key = "reported_" + key
        if reported_key not in result:
            result[reported_key] = result.get(key)
        result[key] = None
    result["assessment_status"] = NOT_ASSESSED
    return result


def unassessed_risk_counts(total: int) -> dict:
    """Unknown is not zero/LOW and is not a substantiated critical finding."""
    return {**dict.fromkeys(RISK_BANDS, 0), NOT_ASSESSED: total}
