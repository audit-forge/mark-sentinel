"""Tests for checks/hipaa.py (AI-HIPAA-001..008) and checks/hipaa_risk_analysis.py (AI-HIPAA-RA)."""

from connectors.config_connector import ScanContext
from checks.hipaa import (
    check_hipaa_001, check_hipaa_002, check_hipaa_003, check_hipaa_004,
    check_hipaa_005, check_hipaa_006, check_hipaa_007, check_hipaa_008,
    run_all as hipaa_run_all,
)
from checks.hipaa_risk_analysis import run_security_risk_analysis, run_all as ra_run_all
from checks import PASS, FAIL, WARN, SKIP


def make_ctx(files: dict) -> ScanContext:
    ctx = ScanContext(target_dir="/fake/target")
    ctx.files = files
    ctx.total_files_scanned = len(files)
    return ctx


# --- AI-HIPAA-001: Access Control ---

def test_hipaa_001_unknown_when_no_access_controls():
    ctx = make_ctx({"README.md": "A plain project with no auth config."})
    res = check_hipaa_001(ctx)
    assert res.check_id == "AI-HIPAA-001"
    assert res.status == WARN
    assert "164.312(a)(1)" in res.frameworks.get("HIPAA", "")


def test_hipaa_001_unverified_with_all_three_safeguards():
    content = (
        "user_id: required for every AI session\n"
        "break_glass: enabled for emergency access\n"
        "session_timeout: 900  # automatic logoff\n"
    )
    ctx = make_ctx({"config/app.yaml": content})
    res = check_hipaa_001(ctx)
    assert res.status == WARN
    assert "effectiveness not verified" in res.details


def test_hipaa_001_warn_when_partial():
    content = "user_id: required\nsession_timeout: 900\n"
    ctx = make_ctx({"config/app.yaml": content})
    res = check_hipaa_001(ctx)
    assert res.status == WARN
    assert "Candidate references" in res.details


# --- AI-HIPAA-002: Audit Controls ---

def test_hipaa_002_unknown_when_no_audit_logging():
    ctx = make_ctx({"app.py": "print('hello')"})
    res = check_hipaa_002(ctx)
    assert res.status == WARN


def test_hipaa_002_unverified_with_audit_log():
    content = "audit_log:\n  enabled: true\n  ai_access_log: true\n  tamper_evident: true\n"
    ctx = make_ctx({"config/audit.yaml": content})
    res = check_hipaa_002(ctx)
    assert res.status == WARN
    assert res.evidence


# --- AI-HIPAA-003: Integrity Controls ---

def test_hipaa_003_unknown_when_no_integrity():
    ctx = make_ctx({"app.py": "x = 1"})
    res = check_hipaa_003(ctx)
    assert res.status == WARN


def test_hipaa_003_unverified_with_checksum():
    content = "integrity_check: sha256\nhmac: required on all ePHI\n"
    ctx = make_ctx({"config/integ.yaml": content})
    res = check_hipaa_003(ctx)
    assert res.status == WARN
    assert res.evidence


# --- AI-HIPAA-004: Authentication ---

def test_hipaa_004_unknown_when_no_auth():
    ctx = make_ctx({"app.py": "x = 1"})
    res = check_hipaa_004(ctx)
    assert res.status == WARN


def test_hipaa_004_warn_when_auth_but_no_mfa():
    content = "authentication: oauth2\njwt: required\n"
    ctx = make_ctx({"config/auth.yaml": content})
    res = check_hipaa_004(ctx)
    assert res.status == WARN


def test_hipaa_004_unverified_with_mfa():
    content = "authentication: oauth2\nmfa: required for all users\n"
    ctx = make_ctx({"config/auth.yaml": content})
    res = check_hipaa_004(ctx)
    assert res.status == WARN
    assert res.evidence


# --- AI-HIPAA-005: Transmission Security ---

def test_hipaa_005_unknown_when_no_tls():
    ctx = make_ctx({"app.py": "x = 1"})
    res = check_hipaa_005(ctx)
    assert res.status == WARN
    assert "164.312(e)(1)" in res.frameworks.get("HIPAA", "")


def test_hipaa_005_unverified_when_insecure_http_only():
    ctx = make_ctx({"config/app.yaml": "endpoint: http://internal/api\nverify_ssl: False"})
    res = check_hipaa_005(ctx)
    assert res.status == WARN


def test_hipaa_005_unverified_with_tls():
    content = "endpoint: https://api.example.com\nmin_tls_version: 1.2\n"
    ctx = make_ctx({"config/app.yaml": content})
    res = check_hipaa_005(ctx)
    assert res.status == WARN
    assert res.evidence


# --- AI-HIPAA-006: Encryption at Rest ---

def test_hipaa_006_unknown_when_no_encryption():
    ctx = make_ctx({"app.py": "x = 1"})
    res = check_hipaa_006(ctx)
    assert res.status == WARN


def test_hipaa_006_unverified_with_kms():
    content = "encryption_at_rest: enabled\nkms_key_arn: arn:aws:kms:.../phi-key\naes_256: true\n"
    ctx = make_ctx({"config/storage.yaml": content})
    res = check_hipaa_006(ctx)
    assert res.status == WARN
    assert res.evidence


# --- AI-HIPAA-007: Minimum Necessary ---

def test_hipaa_007_warn_when_no_min_necessary():
    ctx = make_ctx({"app.py": "x = 1"})
    res = check_hipaa_007(ctx)
    assert res.status == WARN


def test_hipaa_007_unverified_with_least_privilege():
    content = "minimum_necessary: enforced\nleast_privilege: true\ncolumn_level_security: enabled\n"
    ctx = make_ctx({"config/access.yaml": content})
    res = check_hipaa_007(ctx)
    assert res.status == WARN
    assert res.evidence


# --- AI-HIPAA-008: Accounting of Disclosures ---

def test_hipaa_008_warn_when_no_disclosure_tracking():
    ctx = make_ctx({"app.py": "x = 1"})
    res = check_hipaa_008(ctx)
    assert res.status == WARN


def test_hipaa_008_unverified_with_disclosure_log():
    content = "accounting_of_disclosures: enabled\ndisclosure_log: retained 6 years\n"
    ctx = make_ctx({"config/disclosure.yaml": content})
    res = check_hipaa_008(ctx)
    assert res.status == WARN
    assert res.evidence


# --- run_all ---

def test_hipaa_run_all_returns_ten_checks():
    ctx = make_ctx({"README.md": "no controls here"})
    results = hipaa_run_all(ctx)
    ids = [r.check_id for r in results]
    assert ids == [f"AI-HIPAA-{i:03d}" for i in range(1, 11)]
    assert all(r.category == "AI-HIPAA" for r in results)


# --- AI-HIPAA-RA: Security Risk Analysis ---

def test_ra_warn_when_no_files():
    ctx = make_ctx({})
    res = run_security_risk_analysis(ctx)
    assert res.status == WARN
    assert res.check_id == "AI-HIPAA-RA"


def test_ra_warn_when_no_controls_detected():
    ctx = make_ctx({"README.md": "A plain project with no HIPAA controls."})
    res = run_security_risk_analysis(ctx)
    # No controls detected -> many high/critical residual risks -> WARN
    assert res.status == WARN
    assert "164.308" in res.frameworks.get("HIPAA", "")
    assert any("Risk register" in e for e in res.evidence)


def test_ra_remains_unverified_when_all_keywords_present():
    content = (
        "user_id: required\nbreak_glass: enabled\nsession_timeout: 900\n"
        "audit_log: enabled\nintegrity_check: sha256\nmfa: required\n"
        "https://api.example with tls 1.2\nencryption_at_rest: enabled kms\n"
        "minimum_necessary: enforced\ndisclosure_log: retained\n"
        "A security risk analysis was performed; a risk treatment plan is on file.\n"
    )
    ctx = make_ctx({"config/full.yaml": content})
    res = run_security_risk_analysis(ctx)
    assert res.status == WARN
    assert 'UNVERIFIED' in res.details


def test_ra_does_not_write_evidence_artifact(monkeypatch):
    import os
    from pathlib import Path
    def forbidden(*args, **kwargs):
        raise AssertionError('Ordinary scans must not write artifacts')
    monkeypatch.setattr(Path, 'write_text', forbidden)
    monkeypatch.setattr(Path, 'write_bytes', forbidden)
    monkeypatch.setattr(Path, 'mkdir', forbidden)
    monkeypatch.setattr(os, 'open', forbidden)
    ctx = make_ctx({"README.md": "plain project"})
    result = run_security_risk_analysis(ctx)
    assert result.status == WARN
    assert 'No artifact generated' in result.details


def test_ra_uses_answers_file(tmp_path):
    import json
    answers = {
        "assessor": "Test Assessor",
        "scope": "AI chatbot handling ePHI",
        "answers": {q: "yes" for q in [f"q{i}" for i in range(1, 11)]},
    }
    (tmp_path / "hipaa_risk_answers.json").write_text(json.dumps(answers))
    ctx = ScanContext(target_dir=str(tmp_path))
    ctx.files = {"hipaa_risk_answers.json": json.dumps(answers), "README.md": "x"}
    res = run_security_risk_analysis(ctx)
    assert res.status == WARN
    assert any("Risk register" in e for e in res.evidence)


def test_ra_run_all_returns_one_check():
    ctx = make_ctx({"README.md": "x"})
    results = ra_run_all(ctx)
    assert [r.check_id for r in results] == ["AI-HIPAA-RA"]
