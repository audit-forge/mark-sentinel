"""Contract tests for scoped technical facts and the public trust boundary."""

import copy
import json

import pytest

from connectors.endpoint_technical_assessment import (
    CHECK_IDS, MODEL_VERSION, SCHEMA_VERSION, TTL_SECONDS,
    empty_technical_assessment, evaluate_technical_evidence,
    present_technical_assessment, validate_technical_evidence,
)


NOW = 1700000000


def evidence():
    return {
        "schema_version": SCHEMA_VERSION, "observed_at": NOW,
        "listener_binding": {
            "collection_status": "observed", "attribution": "exact_process_current_user",
            "processes": [{"pid": 123, "started_at": NOW - 100}],
            "binding_scopes": ["loopback"], "complete": True,
        },
        "credential_permissions": {
            "collection_status": "observed", "files_checked": 1,
            "owner_only": True, "other_readable": False,
            "acl_evaluated": True, "context_matches": True,
        },
        "command_approval": {
            "collection_status": "observed", "policy": "approval_required",
            "configuration_scope": "user_known_locations", "complete": True,
        },
    }


def unknown(check_id, status="not_observed"):
    if check_id == "listener_binding":
        return {"collection_status": status, "attribution": "unknown", "processes": [],
                "binding_scopes": [], "complete": False}
    if check_id == "credential_permissions":
        return {"collection_status": status, "files_checked": 0, "owner_only": None,
                "other_readable": None, "acl_evaluated": False, "context_matches": False}
    return {"collection_status": status, "policy": "unknown",
            "configuration_scope": "unknown", "complete": False}


def evaluate(value=None, **kwargs):
    return evaluate_technical_evidence(evidence() if value is None else value,
                                       received_at=kwargs.pop("received_at", NOW),
                                       now=kwargs.pop("now", NOW), **kwargs)


def test_exports_and_clean_zero_are_scoped_not_low_risk():
    assert SCHEMA_VERSION == "endpoint_technical_observation_v1"
    assert MODEL_VERSION == "endpoint_technical_findings_v1"
    assert TTL_SECONDS == 900
    assert CHECK_IDS == ("listener_binding", "credential_permissions", "command_approval")
    result = evaluate()
    assert (result["status"], result["score"], result["band"]) == ("NoFindingsObserved", 0, "NO_FINDINGS")
    assert result["coverage"] == {"evaluated": 3, "total": 3, "percent": 100}
    assert result["assessed_at"] == result["observed_at"] == NOW
    assert result["expires_at"] == NOW + 900
    assert all(r["status"] == "pass" for r in result["results"])


@pytest.mark.parametrize("status", ["not_observed", "access_denied", "unsupported",
                                   "invalid_configuration", "collection_failed", "ambiguous_identity"])
def test_collection_errors_are_unknown_not_zero(status):
    value = evidence()
    for check_id in CHECK_IDS:
        value[check_id] = unknown(check_id, status)
    result = evaluate(value)
    assert result["status"] == "NotAssessed"
    assert result["score"] is result["band"] is None
    assert result["coverage"]["evaluated"] == 0
    assert all(r["status"] == "unknown" and r["points"] is None for r in result["results"])


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_one_unknown_means_partial_not_clean_zero(check_id):
    value = evidence()
    value[check_id] = unknown(check_id)
    result = evaluate(value)
    assert result["status"] == "Partial" and result["score"] is None
    assert result["coverage"] == {"evaluated": 2, "total": 3, "percent": 67}


@pytest.mark.parametrize("scopes,points", [(["wildcard"], 40), (["non_loopback"], 30),
                                         (["loopback", "non_loopback", "wildcard"], 40)])
@pytest.mark.parametrize("complete", [True, False])
def test_positive_listener_finding_counts_even_when_incomplete(scopes, points, complete):
    value = evidence()
    value["listener_binding"].update(binding_scopes=scopes, complete=complete)
    value["credential_permissions"] = unknown("credential_permissions")
    value["command_approval"] = unknown("command_approval")
    result = evaluate(value)
    assert (result["status"], result["score"], result["band"]) == ("FindingsObserved", points, "MODERATE")
    assert result["coverage"]["evaluated"] == 1


def test_maximum_not_sum_and_only_supported_facts_determine_points():
    value = evidence()
    value["listener_binding"]["binding_scopes"] = ["wildcard"]
    value["command_approval"]["policy"] = "broad_allow"
    value["credential_permissions"].update(owner_only=False, other_readable=True)
    result = evaluate(value)
    assert result["score"] == 60 and result["band"] == "HIGH"
    assert [r["points"] for r in result["results"]] == [40, 60, 40]
    value["credential_permissions"]["context_matches"] = False
    result = evaluate(value)
    assert result["score"] == 40 and result["band"] == "MODERATE"
    assert result["coverage"]["evaluated"] == 2


@pytest.mark.parametrize("changes", [
    {"context_matches": False}, {"acl_evaluated": False},
    {"files_checked": 0, "owner_only": None, "other_readable": None},
    {"owner_only": False, "other_readable": False},
    {"owner_only": None, "other_readable": None},
])
def test_credential_clean_pass_requires_positive_complete_context(changes):
    value = evidence()
    value["credential_permissions"].update(changes)
    result = evaluate(value)
    assert result["status"] == "Partial" and result["score"] is None
    assert result["results"][1]["status"] == "unknown"


@pytest.mark.parametrize("changes", [{"complete": False}, {"configuration_scope": "unknown"},
                                    {"policy": "unknown"}])
def test_command_requires_known_complete_scope(changes):
    value = evidence()
    value["command_approval"].update({"policy": "broad_allow", **changes})
    result = evaluate(value)
    assert result["status"] == "Partial" and result["score"] is None


def test_incomplete_clean_listener_is_unknown_but_complete_no_bindings_passes():
    value = evidence()
    value["listener_binding"].update(complete=False)
    assert evaluate(value)["status"] == "Partial"
    value["listener_binding"].update(complete=True, binding_scopes=[])
    assert evaluate(value)["status"] == "NoFindingsObserved"


def test_supported_explicit_command_denial_is_a_scoped_pass():
    value = evidence()
    value["command_approval"]["policy"] = "deny"
    result = evaluate(value)
    assert result["status"] == "NoFindingsObserved"
    assert result["results"][2]["code"] == "command_denied"
    value["command_approval"]["complete"] = False
    assert evaluate(value)["status"] == "Partial"


@pytest.mark.parametrize("offset,status", [(0, "NoFindingsObserved"), (899, "NoFindingsObserved"),
                                         (900, "Stale"), (901, "Stale")])
def test_ttl_boundary_and_replay(offset, status):
    value = evidence()
    result = evaluate(value, now=NOW + offset, received_at=NOW + offset)
    assert result["status"] == status
    assert result["expires_at"] == NOW + TTL_SECONDS
    if status == "Stale":
        assert result["score"] is None and result["band"] is None
        assert all(r["status"] == "unknown" for r in result["results"])


@pytest.mark.parametrize("offset,status", [(60, "NoFindingsObserved"), (61, "NotAssessed")])
def test_future_tolerance_and_receipt_cap(offset, status):
    value = evidence()
    value["observed_at"] = NOW + offset
    result = evaluate(value)
    assert result["status"] == status
    if offset == 60:
        assert result["expires_at"] == NOW + TTL_SECONDS
    else:
        assert result["score"] is None and result["coverage"]["evaluated"] == 0


def test_future_receipt_and_invalid_server_times_are_unknown():
    for kwargs in ({"received_at": NOW + 61}, {"received_at": True}, {"now": True},
                   {"now": "1700000000"}, {"received_at": -1}):
        assert evaluate(**kwargs)["score"] is None


@pytest.mark.parametrize("value", [None, [], "raw config", 1, True, {}, {"schema_version": []}])
def test_invalid_roots_have_fixed_error(value):
    with pytest.raises(ValueError, match="^Invalid technical evidence$"):
        validate_technical_evidence(value)
    assert evaluate_technical_evidence(value, received_at=NOW, now=NOW)["score"] is None


@pytest.mark.parametrize("path,bad", [
    (("schema_version",), []), (("schema_version",), "unknown"),
    (("observed_at",), True), (("observed_at",), 1.5), (("observed_at",), -1),
    (("observed_at",), 253402300800),
    (("listener_binding", "collection_status"), []),
    (("listener_binding", "attribution"), "verified"),
    (("listener_binding", "complete"), 1), (("listener_binding", "processes"), ()),
    (("listener_binding", "processes"), [{"pid": True, "started_at": NOW}]),
    (("listener_binding", "processes"), [{"pid": 0, "started_at": NOW}]),
    (("listener_binding", "processes"), [{"pid": 2147483648, "started_at": NOW}]),
    (("listener_binding", "processes"), [{"pid": 1, "started_at": True}]),
    (("listener_binding", "processes"), [{"pid": 1, "started_at": NOW + 1}]),
    (("listener_binding", "processes"), [{"pid": 1, "started_at": NOW, "path": "/secret"}]),
    (("listener_binding", "processes"), []),
    (("listener_binding", "processes"), [{"pid": 1, "started_at": NOW}] * 2),
    (("listener_binding", "processes"), [{"pid": i, "started_at": NOW} for i in range(1, 18)]),
    (("listener_binding", "binding_scopes"), ["loopback"] * 2),
    (("listener_binding", "binding_scopes"), ["wildcard"] * 4),
    (("listener_binding", "binding_scopes"), [[]]),
    (("listener_binding", "binding_scopes"), ["192.168.1.1"]),
    (("credential_permissions", "files_checked"), True),
    (("credential_permissions", "files_checked"), 9),
    (("credential_permissions", "owner_only"), 1),
    (("credential_permissions", "other_readable"), "false"),
    (("credential_permissions", "acl_evaluated"), 1),
    (("credential_permissions", "context_matches"), None),
    (("command_approval", "policy"), {}),
    (("command_approval", "configuration_scope"), []),
    (("command_approval", "complete"), "true"),
])
def test_strict_bounded_fields_reject_untrusted_types(path, bad):
    value = evidence()
    target = value
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = bad
    with pytest.raises(ValueError, match="^Invalid technical evidence$"):
        validate_technical_evidence(value)


@pytest.mark.parametrize("key", ["score", "severity", "assessment", "verified", "path", "ip",
                                 "snippet", "config", "category", "governance_status"])
@pytest.mark.parametrize("location", [None, *CHECK_IDS])
def test_no_extra_keys_anywhere(key, location):
    value = evidence()
    target = value if location is None else value[location]
    target[key] = "private arbitrary text"
    with pytest.raises(ValueError, match="^Invalid technical evidence$"):
        validate_technical_evidence(value)


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_missing_keys_rejected(check_id):
    value = evidence()
    for key in list(value[check_id]):
        bad = copy.deepcopy(value)
        del bad[check_id][key]
        with pytest.raises(ValueError):
            validate_technical_evidence(bad)


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_nonobserved_cannot_carry_observed_facts(check_id):
    value = evidence()
    value[check_id]["collection_status"] = "access_denied"
    with pytest.raises(ValueError):
        validate_technical_evidence(value)
    value[check_id] = unknown(check_id)
    assert validate_technical_evidence(value) == value


def test_contradictory_credentials_rejected_and_maximum_unique_facts_accepted():
    value = evidence()
    value["credential_permissions"]["other_readable"] = True
    with pytest.raises(ValueError):
        validate_technical_evidence(value)
    value = evidence()
    value["listener_binding"]["processes"] = [{"pid": i, "started_at": NOW} for i in range(1, 17)]
    value["listener_binding"]["binding_scopes"] = ["loopback", "wildcard", "non_loopback"]
    value["credential_permissions"]["files_checked"] = 8
    assert validate_technical_evidence(value) == value


def test_fresh_validation_does_not_alias_or_mutate_input():
    value = evidence()
    before = copy.deepcopy(value)
    clean = validate_technical_evidence(value)
    evaluate(value)
    assert value == before
    clean["listener_binding"]["processes"][0]["pid"] = 5
    clean["listener_binding"]["binding_scopes"].append("wildcard")
    clean["credential_permissions"]["files_checked"] = 2
    assert value == before


def test_public_projection_is_fresh_idempotent_and_never_attestation():
    stored = evaluate()
    original = copy.deepcopy(stored)
    public = present_technical_assessment(stored, now=NOW)
    assert public == stored == present_technical_assessment(public, now=NOW)
    assert public["source_assurance"] == "authenticated_customer_agent_report"
    assert public["review_status"] == "Automated"
    assert "not independently verified" in " ".join(public["limitations"])
    public["results"][0]["metadata"]["process_count"] = 0
    public["limitations"].append("tampered")
    assert stored == original


def test_projection_strips_server_secrets_and_ignores_forged_summaries():
    stored = evaluate()
    stored.update(score=100, band="CRITICAL", status="Verified", coverage={"evaluated": 999},
                  source_assurance="device_verified", review_status="Human reviewed",
                  limitations=["private"], path="/secret", token="private", evidence={"secret": True})
    stored["results"][0]["path"] = "/secret"
    public = present_technical_assessment(stored, now=NOW)
    assert public == evaluate()
    assert "private" not in json.dumps(public) and "/secret" not in json.dumps(public)


@pytest.mark.parametrize("field,bad", [("code", "<script>secret</script>"), ("code", []),
                                      ("status", "fail"), ("points", True),
                                      ("metadata", {"path": "/secret"}),
                                      ("metadata", {"process_count": True}),
                                      ("metadata", {"process_count": 17})])
def test_tampered_stored_results_fail_closed(field, bad):
    stored = evaluate()
    stored["results"][0][field] = bad
    public = present_technical_assessment(stored, now=NOW)
    assert public["score"] is None and public["coverage"]["evaluated"] == 0
    assert "secret" not in json.dumps(public)


@pytest.mark.parametrize("kwargs", [{"scope_matches": False}, {"snapshot_matches": False},
                                   {"present": False}, {"scope_matches": 1}])
def test_scope_snapshot_and_absence_invalidate_without_leaking(kwargs):
    stored = evaluate()
    public = present_technical_assessment(stored, now=NOW, **kwargs)
    assert public["status"] == "NotAssessed" and public["score"] is None
    assert public["observed_at"] is None
    assert all(r["status"] == "unknown" for r in public["results"])


def test_projection_enforces_expiry_even_if_stored_expiry_tampered():
    stored = evaluate()
    stored["expires_at"] = NOW + 99999
    public = present_technical_assessment(stored, now=NOW + 900)
    assert public["status"] == "Stale" and public["score"] is None
    assert public["expires_at"] == NOW + 900
    assert public == present_technical_assessment(public, now=NOW + 900)
    stored["expires_at"] = NOW + 100
    assert present_technical_assessment(stored, now=NOW + 100)["status"] == "Stale"


@pytest.mark.parametrize("stored", [None, [], "secret", {}, {"model_version": []}])
def test_missing_malformed_stored_records_are_unknown(stored):
    public = present_technical_assessment(stored, now=NOW)
    assert public["score"] is None and public["status"] == "NotAssessed"


def test_future_invalid_projection_and_unknown_reason_are_sanitized():
    stored = evaluate()
    stored["observed_at"] = NOW + 61
    public = present_technical_assessment(stored, now=NOW)
    assert public["score"] is None and public["coverage"]["evaluated"] == 0
    assert empty_technical_assessment("secret") == empty_technical_assessment()
    assert empty_technical_assessment([]) == empty_technical_assessment()


@pytest.mark.parametrize("reason", ["evidence_missing", "invalid_evidence", "future_observation",
                                   "stale", "scope_mismatch", "snapshot_mismatch", "not_present",
                                   "observation_out_of_order"])
def test_empty_projections_are_idempotent(reason):
    public = empty_technical_assessment(reason)
    assert present_technical_assessment(public, now=NOW) == public


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_every_nonobserved_field_must_be_neutral(check_id):
    neutral = unknown(check_id)
    positive = evidence()[check_id]
    for key in neutral:
        if key == "collection_status" or neutral[key] == positive[key]:
            continue
        value = evidence()
        value[check_id] = {**neutral, key: positive[key]}
        with pytest.raises(ValueError, match="^Invalid technical evidence$"):
            validate_technical_evidence(value)


def test_exact_container_types_and_no_agent_assessment_trust():
    class DictSubclass(dict):
        pass

    class ListSubclass(list):
        pass

    class IntSubclass(int):
        pass

    for bad in (DictSubclass(evidence()), {**evidence(), "observed_at": IntSubclass(NOW)}):
        with pytest.raises(ValueError):
            validate_technical_evidence(bad)
    value = evidence()
    value["listener_binding"]["processes"] = ListSubclass(value["listener_binding"]["processes"])
    with pytest.raises(ValueError):
        validate_technical_evidence(value)
    for key in ("technical_assessment", "risk_score", "risk_band", "risk_dimensions",
                "risk_provenance", "tool_category", "governance_status"):
        value = evidence()
        value[key] = {"score": 99, "verified": True}
        assert evaluate(value)["score"] is None


@pytest.mark.parametrize("index,metadata", [(0, {}), (0, {"process_count": 0, "scope_count": 1}),
                                          (1, {"files_checked": 0})])
def test_projection_requires_bounded_positive_metadata_for_evaluated_results(index, metadata):
    stored = evaluate()
    stored["results"][index]["metadata"] = metadata
    assert present_technical_assessment(stored, now=NOW)["score"] is None


@pytest.mark.parametrize("kind", ["partial", "finding", "unknown"])
def test_other_valid_assessment_projections_are_idempotent(kind):
    value = evidence()
    value["credential_permissions"] = unknown("credential_permissions")
    if kind == "finding":
        value["listener_binding"].update(binding_scopes=["wildcard"], complete=False)
    elif kind == "unknown":
        value["listener_binding"] = unknown("listener_binding")
        value["command_approval"] = unknown("command_approval")
    stored = evaluate(value)
    assert present_technical_assessment(stored, now=NOW) == stored


@pytest.mark.parametrize("scopes", [[], ["loopback"], ["non_loopback"], ["wildcard"]])
@pytest.mark.parametrize("complete", [False, True])
def test_exact_process_owner_preserves_rules_and_unattested_source(scopes, complete):
    value = evidence()
    value["listener_binding"].update(binding_scopes=scopes, complete=complete)
    current_user = evaluate(value)
    value["listener_binding"]["attribution"] = "exact_process_owner"
    assert validate_technical_evidence(value) == value
    owner = evaluate(value)
    assert owner == current_user
    assert present_technical_assessment(owner, now=NOW) == owner
    assert owner["source_assurance"] == "authenticated_customer_agent_report"
    assert owner["review_status"] == "Automated"
    limitations = " ".join(owner["limitations"])
    assert "source is unattested" in limitations
    assert "matched process identity is agent-reported" in limitations
    assert "multiple users" in limitations
    assert owner["limitations"] == empty_technical_assessment()["limitations"]


@pytest.mark.parametrize("status", ["not_observed", "access_denied", "unsupported",
                                   "invalid_configuration", "collection_failed", "ambiguous_identity"])
def test_owner_attribution_cannot_make_nonobserved_listener_eligible(status):
    value = evidence()
    value["listener_binding"] = unknown("listener_binding", status)
    value["listener_binding"]["attribution"] = "exact_process_owner"
    with pytest.raises(ValueError, match="^Invalid technical evidence$"):
        validate_technical_evidence(value)
    assert evaluate(value)["score"] is None


def test_owner_attribution_requires_process_and_does_not_resolve_ambiguous_context():
    value = evidence()
    value["listener_binding"].update(attribution="exact_process_owner", processes=[])
    with pytest.raises(ValueError, match="^Invalid technical evidence$"):
        validate_technical_evidence(value)
    value["listener_binding"]["processes"] = [
        {"pid": 123, "started_at": NOW - 100}, {"pid": 456, "started_at": NOW - 50},
    ]
    for check_id in ("credential_permissions", "command_approval"):
        value[check_id] = unknown(check_id, "ambiguous_identity")
    result = evaluate(value)
    assert result["status"] == "Partial" and result["score"] is None
    assert result["coverage"]["evaluated"] == 1
    assert all(r["status"] == "unknown" for r in result["results"][1:])
    value["listener_binding"]["binding_scopes"] = ["wildcard"]
    result = evaluate(value)
    assert result["score"] == 40 and result["coverage"]["evaluated"] == 1


@pytest.mark.parametrize("field", ["uid", "real_uid", "effective_uid", "saved_uid", "home"])
@pytest.mark.parametrize("location", ["listener", "process", "credentials", "command"])
def test_process_owner_contract_does_not_export_uid_or_home(field, location):
    value = evidence()
    value["listener_binding"]["attribution"] = "exact_process_owner"
    target = {
        "listener": value["listener_binding"],
        "process": value["listener_binding"]["processes"][0],
        "credentials": value["credential_permissions"],
        "command": value["command_approval"],
    }[location]
    target[field] = "/private/home" if field == "home" else 501
    with pytest.raises(ValueError, match="^Invalid technical evidence$"):
        validate_technical_evidence(value)


def test_owner_projection_cannot_upgrade_source_assurance():
    value = evidence()
    value["listener_binding"]["attribution"] = "exact_process_owner"
    stored = evaluate(value)
    stored.update(source_assurance="root_verified", limitations=["device attested"],
                  uid=501, home="/private/home")
    public = present_technical_assessment(stored, now=NOW)
    assert public == evaluate(value)
    assert "source is unattested" in " ".join(public["limitations"])
    assert "root_verified" not in json.dumps(public)
    assert "/private/home" not in json.dumps(public)


def evidence_reference():
    return {"snapshot_id": 17, "assessment_id": 23, "received_at": NOW}


@pytest.mark.parametrize("now", [NOW, NOW + 900])
def test_trusted_reference_survives_fresh_and_stale_reprojection(now):
    stored = evaluate()
    stored["evidence_reference"] = evidence_reference()
    before = copy.deepcopy(stored)
    public = present_technical_assessment(stored, now=now)
    expected = present_technical_assessment(evaluate(), now=now)
    assert public == {**expected, "evidence_reference": evidence_reference()}
    assert present_technical_assessment(public, now=now) == public
    assert public["source_assurance"] == "authenticated_customer_agent_report"
    assert public["review_status"] == "Automated"
    assert "source is unattested" in " ".join(public["limitations"])
    public["evidence_reference"]["snapshot_id"] = 99
    assert stored == before


@pytest.mark.parametrize("reference", [
    {"snapshot_id": 1, "assessment_id": 2**63 - 1, "received_at": 0},
    {"snapshot_id": 2**63 - 1, "assessment_id": 1, "received_at": 253402300799},
])
def test_reference_numeric_boundaries(reference):
    stored = {**evaluate(), "evidence_reference": reference}
    assert present_technical_assessment(stored, now=NOW)["evidence_reference"] == reference


@pytest.mark.parametrize("field", ["snapshot_id", "assessment_id", "received_at"])
@pytest.mark.parametrize("bad", [None, True, False, "17", 1.0, [], {}, -1, 2**63])
def test_invalid_reference_field_is_omitted_without_changing_findings(field, bad):
    value = evidence()
    value["listener_binding"]["binding_scopes"] = ["wildcard"]
    expected = evaluate(value)
    reference = {**evidence_reference(), field: bad}
    public = present_technical_assessment({**expected, "evidence_reference": reference}, now=NOW)
    assert public == expected and public["score"] == 40


@pytest.mark.parametrize("reference", [None, [], "private", {},
    {"snapshot_id": 0, "assessment_id": 1, "received_at": NOW},
    {"snapshot_id": 1, "assessment_id": 0, "received_at": NOW},
    {"snapshot_id": 1, "assessment_id": 1, "received_at": 253402300800},
    {"snapshot_id": 1, "assessment_id": 1},
    {**evidence_reference(), "digest": "private"},
    {**evidence_reference(), "path": "/private/home"},
    {**evidence_reference(), "uid": 501},
])
def test_reference_must_have_exact_known_numeric_fields(reference):
    expected = evaluate()
    public = present_technical_assessment({**expected, "evidence_reference": reference}, now=NOW)
    assert public == expected


@pytest.mark.parametrize("kwargs", [{"scope_matches": False}, {"snapshot_matches": False},
                                   {"present": False}, {"scope_matches": 1}])
@pytest.mark.parametrize("now", [NOW, NOW + 900])
def test_references_do_not_cross_context_guard_failures(kwargs, now):
    stored = {**evaluate(), "evidence_reference": evidence_reference()}
    public = present_technical_assessment(stored, now=now, **kwargs)
    assert "evidence_reference" not in public
    assert public["status"] == "NotAssessed" and public["score"] is None


def test_empty_and_future_invalid_assessments_do_not_carry_references():
    empty = empty_technical_assessment()
    assert "evidence_reference" not in empty
    assert present_technical_assessment({**empty, "evidence_reference": evidence_reference()}, now=NOW) == empty
    stored = {**evaluate(), "observed_at": NOW + 61, "evidence_reference": evidence_reference()}
    assert "evidence_reference" not in present_technical_assessment(stored, now=NOW)


def test_reference_does_not_enter_through_agent_validation_or_nested_claims():
    value = {**evidence(), "evidence_reference": evidence_reference()}
    with pytest.raises(ValueError, match="^Invalid technical evidence$"):
        validate_technical_evidence(value)
    assert "evidence_reference" not in evaluate(value)
    claimed_agent_entry = {"technical_assessment": {**evaluate(), "evidence_reference": evidence_reference()}}
    # Parent server/renderers must pass only their explicit server-owned record.
    assert present_technical_assessment(claimed_agent_entry, now=NOW)["score"] is None
    assert "evidence_reference" not in present_technical_assessment(claimed_agent_entry, now=NOW)
    stored = {**evaluate(), **claimed_agent_entry}
    assert present_technical_assessment(stored, now=NOW) == evaluate()


def test_reference_container_and_integer_subclasses_are_rejected():
    class Reference(dict):
        pass

    class Identifier(int):
        pass

    for reference in (Reference(evidence_reference()),
                      {**evidence_reference(), "snapshot_id": Identifier(17)}):
        assert present_technical_assessment({**evaluate(), "evidence_reference": reference}, now=NOW) == evaluate()


def test_out_of_order_reason_stays_visible_without_a_zero_score():
    stored = empty_technical_assessment("observation_out_of_order")
    stored["reason"] = "observation_out_of_order"
    public = present_technical_assessment(stored, now=NOW)
    assert public["status"] == "NotAssessed"
    assert public["score"] is public["band"] is None
    assert public["coverage"]["evaluated"] == 0
    assert all(result["code"] == "observation_out_of_order"
               and result["status"] == "unknown" and result["points"] is None
               for result in public["results"])
    assert present_technical_assessment(public, now=NOW) == public


@pytest.mark.parametrize("kwargs,code", [({"scope_matches": False}, "scope_mismatch"),
                                      ({"snapshot_matches": False}, "snapshot_mismatch"),
                                      ({"present": False}, "not_present")])
def test_out_of_order_reason_never_bypasses_context_guards(kwargs, code):
    stored = {**empty_technical_assessment("observation_out_of_order"),
              "evidence_reference": evidence_reference()}
    public = present_technical_assessment(stored, now=NOW, **kwargs)
    assert "evidence_reference" not in public
    assert public["score"] is None
    assert all(result["code"] == code for result in public["results"])


@pytest.mark.parametrize("reason", ["observation_out_of_order", "unknown_client_fact_reason"])
@pytest.mark.parametrize("location", [None, *CHECK_IDS])
def test_server_reasons_are_not_accepted_as_agent_fact_fields(reason, location):
    value = evidence()
    target = value if location is None else value[location]
    target["reason"] = reason
    with pytest.raises(ValueError, match="^Invalid technical evidence$"):
        validate_technical_evidence(value)
    result = evaluate(value)
    assert result["score"] is None
    assert all(check["status"] == "unknown" for check in result["results"])


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_server_reason_is_not_an_agent_collection_status(check_id):
    value = evidence()
    value[check_id] = unknown(check_id, "observation_out_of_order")
    with pytest.raises(ValueError, match="^Invalid technical evidence$"):
        validate_technical_evidence(value)


@pytest.mark.parametrize("reason", ["unknown_client_fact_reason", "unknown_device", "not_in_snapshot",
                                   "observation_out_of_order: private/raw/details"])
def test_unbounded_messages_and_unused_aliases_are_not_public_reasons(reason):
    assert empty_technical_assessment(reason) == empty_technical_assessment()
    stored = empty_technical_assessment()
    for result in stored["results"]:
        result["code"] = reason
    public = present_technical_assessment(stored, now=NOW)
    assert public == empty_technical_assessment()
    assert public["score"] is None
