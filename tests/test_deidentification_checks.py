"""Tests for checks/deidentification.py — AI-DEID-001 (Safe Harbor) and AI-DEID-002 (Expert Determination)."""

from connectors.config_connector import ScanContext
from checks.deidentification import (
    check_deid_001, check_deid_002, run_all,
    _scan_for_safe_harbor_identifiers,
)
from checks import PASS, FAIL, WARN, SKIP


def make_ctx(files: dict) -> ScanContext:
    ctx = ScanContext(target_dir="/fake/target")
    ctx.files = files
    ctx.total_files_scanned = len(files)
    return ctx


# --- AI-DEID-001: Safe Harbor ---

def test_deid_001_skip_when_no_files():
    ctx = make_ctx({})
    res = check_deid_001(ctx)
    assert res.status == SKIP
    assert res.check_id == "AI-DEID-001"


def test_deid_001_pass_when_no_identifiers():
    ctx = make_ctx({"README.md": "A plain project description with no PHI identifiers."})
    res = check_deid_001(ctx)
    assert res.status == PASS
    assert "18 identifier" in res.details.lower() or "no safe harbor" in res.details.lower()


def test_deid_001_fail_when_ssn_present():
    ctx = make_ctx({"config/notes.txt": "Patient SSN: 123-45-6789 on file."})
    res = check_deid_001(ctx)
    assert res.status == FAIL
    assert any("SSN" in e or "Social Security" in e for e in res.evidence)
    assert "164.514(b)(2)" in res.frameworks.get("HIPAA", "")


def test_deid_001_fail_when_email_present():
    ctx = make_ctx({"app.py": 'patient_email = "jane.doe@example.com"'})
    res = check_deid_001(ctx)
    assert res.status == FAIL
    assert any("Email" in e for e in res.evidence)


def test_deid_001_fail_when_mrn_present():
    ctx = make_ctx({"data.txt": "Medical Record Number: A-1234567"})
    res = check_deid_001(ctx)
    assert res.status == FAIL
    assert any("medical record" in e.lower() for e in res.evidence)


def test_deid_001_warn_when_identifiers_but_deid_pipeline_configured():
    content = (
        "Patient SSN: 123-45-6789\n"
        "# de-identification pipeline (presidio tag-and-redact) applied at inference\n"
    )
    ctx = make_ctx({"config/app.yaml": content})
    res = check_deid_001(ctx)
    assert res.status == WARN
    assert "de-id" in res.details.lower() or "pipeline" in res.details.lower()


def test_deid_001_detects_multiple_categories():
    content = (
        "Patient name: John Q Smith\n"
        "DOB: 1980-05-12\n"
        "SSN: 123-45-6789\n"
        "Email: patient@example.com\n"
        "IP: 10.0.0.1\n"
    )
    hits = _scan_for_safe_harbor_identifiers(content)
    kinds = {h[0] for h in hits}
    assert "ssn" in kinds
    assert "email" in kinds
    assert "ip" in kinds


# --- AI-DEID-002: Expert Determination ---

def test_deid_002_skip_when_no_files():
    ctx = make_ctx({})
    res = check_deid_002(ctx)
    assert res.status == SKIP
    assert res.check_id == "AI-DEID-002"


def test_deid_002_fail_when_no_artifact_or_signals():
    ctx = make_ctx({"README.md": "A plain project with no special compliance references."})
    res = check_deid_002(ctx)
    assert res.status == FAIL
    assert "164.514(b)(1)" in res.frameworks.get("HIPAA", "")


def test_deid_002_pass_with_artifact_and_signals():
    content = (
        "# Expert Determination\n"
        "A qualified statistician performed the expert determination. "
        "Re-identification risk is very small. This deid_attestation covers the AI pipeline.\n"
    )
    ctx = make_ctx({"compliance/expert_determination_attestation.md": content})
    res = check_deid_002(ctx)
    assert res.status == PASS
    assert any("Artifact" in e for e in res.evidence)


def test_deid_002_warn_with_artifact_but_no_signals():
    ctx = make_ctx({"docs/expert_determination.md": "# A title only, no workflow language."})
    res = check_deid_002(ctx)
    assert res.status == WARN


def test_deid_002_warn_with_signals_but_no_artifact():
    content = (
        "We engaged a qualified statistician for expert determination; "
        "re-identification risk is very small."
    )
    ctx = make_ctx({"notes.md": content})
    res = check_deid_002(ctx)
    assert res.status == WARN


# --- run_all ---

def test_run_all_returns_two_checks():
    ctx = make_ctx({"README.md": "no phi here"})
    results = run_all(ctx)
    assert [r.check_id for r in results] == ["AI-DEID-001", "AI-DEID-002"]
    assert all(r.category == "AI-DEID" for r in results)
