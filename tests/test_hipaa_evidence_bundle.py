"""Tests for output/hipaa_evidence_bundle.py — signed HIPAA evidence artifact."""

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from checks import CheckResult, PASS, WARN, FAIL
from output.hipaa_evidence_bundle import (
    generate_bundle,
    bundle_to_json,
    write_bundle_json,
    render_bundle_pdf,
    write_signed_bundle,
    BUNDLE_SCHEMA_VERSION,
)


def _result(cid, status=PASS, severity="HIGH", category="AI-HIPAA", title=None, frameworks=None):
    return CheckResult(
        check_id=cid, title=title or cid, status=status, severity=severity,
        category=category, details="detail", evidence=["e1"], remediation="rem",
        frameworks=frameworks or {"HIPAA": "45 CFR \u00a7164.314(a)"},
    )


def _sample_results():
    return [
        _result("AI-HIPAA-009", PASS, "CRITICAL"),
        _result("AI-HIPAA-010", PASS, "HIGH"),
        _result("AI-HIPAA-011", WARN, "HIGH"),
        _result("AI-HIPAA-012", FAIL, "CRITICAL"),
        _result("AI-HIPAA-013", PASS, "HIGH"),
        _result("AI-HIPAA-014", PASS, "HIGH"),
        # Security risk analysis section
        _result("AI-DEPLOY-001", PASS, "HIGH", category="AI-DEPLOY"),
        _result("AI-GOV-001", PASS, "HIGH", category="AI-GOV"),
        _result("AI-SUPPLY-001", PASS, "HIGH", category="AI-SUPPLY"),
        # Security rule assessment section
        _result("AI-DEPLOY-003", PASS, "HIGH", category="AI-DEPLOY"),
        _result("AI-RUNTIME-001", PASS, "HIGH", category="AI-RUNTIME"),
        _result("AI-LS-001", PASS, "CRITICAL", category="AI-LS"),
        # ePHI encryption section
        _result("AI-DEPLOY-004", PASS, "HIGH", category="AI-DEPLOY"),
        _result("AI-INP-001", PASS, "HIGH", category="AI-INP"),
        _result("AI-OUT-001", PASS, "HIGH", category="AI-OUT"),
        _result("AI-LS-002", PASS, "CRITICAL", category="AI-LS"),
        # De-identification section (overlap with ephi)
        _result("AI-INP-005", PASS, "HIGH", category="AI-INP"),
        _result("AI-SUPPLY-006", PASS, "HIGH", category="AI-SUPPLY"),
    ]


def _sample_hitrust_map():
    return {
        "_meta": {"framework": "HITRUST CSF v11"},
        "AI-HIPAA-009": ["09.a", "09.c"],
        "AI-HIPAA-010": ["09.a"],
        "AI-HIPAA-011": ["11.a", "11.c"],
        "AI-HIPAA-012": ["11.a", "11.e"],
        "AI-HIPAA-013": ["11.c"],
        "AI-HIPAA-014": ["11.c"],
        "AI-DEPLOY-001": ["01.v", "06.c"],
        "AI-LS-001": ["01.v", "11.a"],
    }


def test_generate_bundle_structure_and_sections():
    bundle = generate_bundle(
        _sample_results(), target="/fake/target", profile_name="HIPAA Test",
        hitrust_controls_map=_sample_hitrust_map(), sign=False,
    )
    assert bundle.schema_version == BUNDLE_SCHEMA_VERSION
    assert bundle.target == "[redacted]"
    assert bundle.profile_name == "HIPAA Draft"
    # All seven required evidence sections present
    for attr in ("security_risk_analysis", "security_rule_assessment",
                 "ephi_encryption", "baa_inventory", "breach_response",
                 "deidentification", "hitrust_crosswalk"):
        assert getattr(bundle, attr), f"{attr} section empty/missing"
    assert bundle.baa_inventory["counts"]["total"] == 2
    assert bundle.breach_response["counts"]["total"] == 4
    assert bundle.breach_response["overall_status"] == "FAIL"
    assert bundle.summary["counts"]["FAIL"] == 1


def test_generate_bundle_signed_has_report_id_and_signature():
    bundle = generate_bundle(
        _sample_results(), target="/fake/target", profile_name="HIPAA Test",
        hitrust_controls_map=_sample_hitrust_map(), sign=True, signing_key=b'K' * 32,
    )
    assert bundle.report_id and len(bundle.report_id) == 32
    assert len(bundle.signature_hex) == 64
    assert bundle.signing_key_fingerprint


def test_bundle_json_is_valid_json_and_roundtrips():
    bundle = generate_bundle(
        _sample_results(), target="/t", profile_name="p",
        hitrust_controls_map=_sample_hitrust_map(), sign=True, signing_key=b'K' * 32,
    )
    s = bundle_to_json(bundle, pretty=True)
    data = json.loads(s)
    assert data["schema_version"] == BUNDLE_SCHEMA_VERSION
    assert data["report_id"] == bundle.report_id
    assert data["signature_hex"] == bundle.signature_hex
    # Compact form
    compact = bundle_to_json(bundle, pretty=False)
    assert "\n" not in compact


def test_write_bundle_json_roundtrips(tmp_path):
    bundle = generate_bundle(_sample_results(), target="/t", profile_name="p",
                             hitrust_controls_map=_sample_hitrust_map(), sign=True, signing_key=b'K' * 32)
    out = tmp_path / "bundle.json"
    write_bundle_json(out, bundle, pretty=True)
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["baa_inventory"]["controls"][0]["check_id"] == "AI-HIPAA-009"


def test_hitrust_crosswalk_coverage_computed():
    bundle = generate_bundle(_sample_results(), target="/t", profile_name="p",
                             hitrust_controls_map=_sample_hitrust_map(), sign=False)
    hx = bundle.hitrust_crosswalk
    assert hx["assessed_checks"] == len(_sample_results())
    # Sample map covers 8 of the 18 sample results
    assert hx["covered_checks"] == 8
    assert "09" in hx["by_domain"]
    assert "11" in hx["by_domain"]
    assert "AI-HIPAA-009" in hx["by_domain"]["09"]


def test_hitrust_crosswalk_reports_uncovered_relevant_checks():
    results = _sample_results() + [_result("AI-HIPAA-020", PASS, "HIGH")]
    bundle = generate_bundle(results, target="/t", profile_name="p",
                             hitrust_controls_map=_sample_hitrust_map(), sign=False)
    hx = bundle.hitrust_crosswalk
    assert "AI-HIPAA-020" in hx["uncovered_relevant_checks"]
    assert hx["covered_checks"] == 8
    assert hx["assessed_checks"] == len(_sample_results()) + 1


def test_render_bundle_pdf_is_unsupported():
    bundle = generate_bundle(_sample_results(), target="/t", profile_name="p",
                             hitrust_controls_map=_sample_hitrust_map(), sign=True, signing_key=b'K' * 32)
    with pytest.raises(NotImplementedError, match="PDF export is unsupported"):
        render_bundle_pdf(bundle)


def test_write_signed_bundle_writes_json(tmp_path):
    json_path = tmp_path / "hipaa_bundle.json"
    bundle = write_signed_bundle(
        json_path, None, _sample_results(),
        target="/t", profile_name="HIPAA PHI Compliance",
        hitrust_controls_map=_sample_hitrust_map(),
        signing_key=b'K' * 32,
    )
    assert json_path.exists()
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["report_id"] == bundle.report_id
    assert data["signature_hex"] == bundle.signature_hex


def test_signed_bundle_pdf_request_has_no_side_effects(tmp_path):
    with pytest.raises(NotImplementedError, match="PDF export is unsupported"):
        write_signed_bundle(tmp_path / 'bundle.json', tmp_path / 'bundle.pdf',
                            _sample_results(), target='/t', signing_key=b'K' * 32)
    assert not list(tmp_path.iterdir())


def test_overall_status_unverified_when_all_scanner_checks_pass():
    results = [_result("AI-HIPAA-009", PASS), _result("AI-HIPAA-010", PASS)]
    bundle = generate_bundle(results, target="/t", profile_name="p",
                             hitrust_controls_map=_sample_hitrust_map(), sign=False)
    assert bundle.summary["overall_status"] == "UNVERIFIED"


def test_overall_status_not_assessed_when_empty():
    bundle = generate_bundle([], target="/t", profile_name="p", sign=False)
    assert bundle.summary["overall_status"] == "NOT_ASSESSED"
    assert bundle.hitrust_crosswalk["coverage_ratio"] == 0.0
