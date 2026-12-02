"""Tests for checks/deidentification.py — AI-DEID-001 (Safe Harbor) and AI-DEID-002 (Expert Determination)."""

import dataclasses
import json

import pytest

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


def test_deid_001_warn_when_no_identifiers():
    ctx = make_ctx({"README.md": "A plain project description with no PHI identifiers."})
    res = check_deid_001(ctx)
    assert res.status == WARN
    assert "manual verification required" in res.details.lower()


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


def test_deid_001_fail_even_when_deid_pipeline_documented():
    content = (
        "Patient SSN: 123-45-6789\n"
        "# de-identification pipeline (presidio tag-and-redact) applied at inference\n"
    )
    ctx = make_ctx({"config/app.yaml": content})
    res = check_deid_001(ctx)
    assert res.status == FAIL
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


@pytest.mark.parametrize('content', [
    'Project documentation: https://docs.example.org/getting-started',
    'Local server http://localhost:8080, bind 127.0.0.1 or 0.0.0.0',
    'Office address: Sample City, ZZ 12345',
    'Service date: 2026-11-30',
    'Record ID: RELEASE-2026',
    'Support email: support@example.org',
    'Phone: 202-555-0199',
    'Policy number: 89765432',
])
def test_generic_readme_screening_is_warn_not_critical_fail(content):
    result = check_deid_001(make_ctx({'README.md': content}))
    assert result.status == WARN
    assert result.severity != 'CRITICAL'
    assert 'Specific raw identifier hits: 0;' in result.details
    assert 'not a legal Safe Harbor determination' in result.details


@pytest.mark.parametrize('content,secret', [
    ('Patient name: Zorvella Quuxerton', 'Zorvella Quuxerton'),
    ('MRN: 89765432', '89765432'),
    ('Medical Record Number: SYNTH-89765432', 'SYNTH-89765432'),
    ('Health plan ID: A897654321', 'A897654321'),
    ('Member ID: A897654321', 'A897654321'),
    ('SSN: 987-65-4321', '987-65-4321'),
    ('patient_email = "synthetic-private@invalid.example"', 'synthetic-private@invalid.example'),
    ('Patient ID: SYNTH-89765432', 'SYNTH-89765432'),
])
def test_specific_identifiers_fail_despite_pipeline_without_disclosure(content, secret, caplog, capsys):
    path = f'/private/{secret}/notes.txt'
    content += '\nDe-identification pipeline: presidio safe harbor tag-and-redact\nhttps://docs.example.org'
    result = check_deid_001(make_ctx({path: content}))
    assert result.status == FAIL
    assert result.severity == 'CRITICAL'
    serialized = json.dumps(dataclasses.asdict(result))
    capture = capsys.readouterr()
    assert secret not in serialized + caplog.text + capture.out + capture.err
    assert path not in serialized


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


def test_deid_002_requires_expert_even_with_artifact_and_signals():
    content = (
        "# Expert Determination\n"
        "A qualified statistician performed the expert determination. "
        "Re-identification risk is very small. This deid_attestation covers the AI pipeline.\n"
    )
    ctx = make_ctx({"compliance/expert_determination_attestation.md": content})
    res = check_deid_002(ctx)
    assert res.status == WARN
    assert "Qualified expert review required" in res.details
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
