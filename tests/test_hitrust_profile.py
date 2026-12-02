"""Tests for the HITRUST CSF profile and controls cross-walk."""

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

PROFILE_PATH = REPO / "profiles" / "hitrust.json"
CONTROLS_PATH = REPO / "profiles" / "hitrust_controls.json"


def test_hitrust_profile_loads_and_is_valid_json():
    data = json.loads(PROFILE_PATH.read_text(encoding="utf-8"))
    assert data["name"].startswith("HITRUST CSF")
    assert data["framework_emphasis"] == "hitrust"
    assert data["checks"] != "all"
    assert isinstance(data["checks"], list) and data["checks"]


def test_hitrust_profile_includes_all_healthcare_relevant_checks():
    data = json.loads(PROFILE_PATH.read_text(encoding="utf-8"))
    checks = data["checks"]
    for cid in ("AI-HIPAA-009", "AI-HIPAA-010",
                "AI-HIPAA-011", "AI-HIPAA-012",
                "AI-HIPAA-013", "AI-HIPAA-014"):
        assert cid in checks, f"{cid} missing from hitrust profile"
    assert "AI-LS-001" in checks and "AI-LS-009" in checks
    for cid in ("AI-DEID-001", "AI-DEID-002", "AI-HIPAA-RA"):
        assert cid in checks, f"{cid} missing from hitrust profile"
    for cid in ("AI-DEPLOY-001", "AI-GOV-001", "AI-SUPPLY-001", "AI-RUNTIME-001"):
        assert cid in checks


def test_hitrust_controls_loads_and_has_meta():
    data = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
    assert "_meta" in data
    meta = data["_meta"]
    assert meta["framework"].startswith("HITRUST CSF")
    assert meta["mapping_status"] == "unvalidated"
    assert "not normative references" in meta["reference_type"]
    assert "licensed normative crosswalk" in meta["description"]
    assert "domains" not in meta


def test_hitrust_controls_map_every_profiled_check():
    profile = json.loads(PROFILE_PATH.read_text(encoding="utf-8"))
    controls = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
    mapped = {k for k in controls if not k.startswith("_")}
    missing = [cid for cid in profile["checks"] if cid not in mapped]
    assert not missing, f"Profile checks without HITRUST mapping: {missing}"


def test_hitrust_controls_use_only_local_planning_labels():
    controls = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
    for cid, refs in controls.items():
        if cid.startswith("_"):
            continue
        assert isinstance(refs, list) and refs, f"{cid} has no refs"
        for ref in refs:
            assert ref.startswith("Planning: "), f"{cid} must not imply a normative reference"


def test_hitrust_controls_cover_hipaa_breach_and_baa_checks():
    controls = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
    for cid in ("AI-HIPAA-009", "AI-HIPAA-010",
                "AI-HIPAA-011", "AI-HIPAA-012",
                "AI-HIPAA-013", "AI-HIPAA-014"):
        assert cid in controls, f"{cid} missing from HITRUST controls map"
        if cid in ("AI-HIPAA-009", "AI-HIPAA-010"):
            assert all(r.startswith("Planning: ") for r in controls[cid])
        if cid in ("AI-HIPAA-011", "AI-HIPAA-012", "AI-HIPAA-013", "AI-HIPAA-014"):
            assert all(r.startswith("Planning: ") for r in controls[cid])


def test_hitrust_controls_json_keys_subset_of_known_check_ids():
    controls = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
    prefixes = ("AI-DEPLOY-", "AI-INP-", "AI-OUT-", "AI-AGENT-",
                "AI-SUPPLY-", "AI-GOV-", "AI-RUNTIME-", "AI-LS-",
                "AI-HIPAA-", "AI-DEID-")
    for cid in controls:
        if cid.startswith("_"):
            continue
        assert any(cid.startswith(p) for p in prefixes), f"Unexpected check id: {cid}"
