"""Tests for checks/hipaa_breach.py — AI-HIPAA-011 through AI-HIPAA-014."""

from connectors.config_connector import ScanContext
from checks.hipaa_breach import (
    check_hipaa_011,
    check_hipaa_012,
    check_hipaa_013,
    check_hipaa_014,
    run_all,
)
from checks import PASS, WARN


def make_ctx(files: dict) -> ScanContext:
    ctx = ScanContext(target_dir="/fake/target")
    ctx.files = files
    ctx.total_files_scanned = len(files)
    return ctx


# --- AI-HIPAA-011 ---

def test_hipaa_011_warn_when_no_detection():
    ctx = make_ctx({"README.md": "Plain project with no relevant markers."})
    res = check_hipaa_011(ctx)
    assert res.check_id == "AI-HIPAA-011"
    assert res.status == WARN
    assert "164.402" in res.frameworks.get("HIPAA", "")


def test_hipaa_011_unverified_with_detection_markers():
    content = (
        "# Hipaa Breach Response Plan\n"
        "AI-assisted breach detection via egress monitoring and DLP.\n"
        "Anomaly detection on model output forwarded to SIEM.\n"
    )
    ctx = make_ctx({"compliance/hipaa_breach_response_plan.md": content})
    res = check_hipaa_011(ctx)
    assert res.status == WARN
    assert res.evidence


# --- AI-HIPAA-012 ---

def test_hipaa_012_warn_when_no_timeline():
    ctx = make_ctx({"README.md": "No notification clock or HHS references."})
    res = check_hipaa_012(ctx)
    assert res.check_id == "AI-HIPAA-012"
    assert res.status == WARN
    assert "164.404" in res.frameworks.get("HIPAA", "")


def test_hipaa_012_warn_when_hhs_but_no_60day():
    content = "# Plan\nNotify HHS OCR promptly after discovery."
    ctx = make_ctx({"compliance/hipaa_breach_response_plan.md": content})
    res = check_hipaa_012(ctx)
    assert res.status == WARN
    assert "60 calendar days" in res.remediation


def test_hipaa_012_unverified_with_60day_and_hhs():
    content = (
        "# Hipaa Breach Response Plan\n"
        "Individual notification no later than 60 calendar days after discovery.\n"
        "Submit to HHS OCR within the same 60 day window for 500+ breaches.\n"
    )
    ctx = make_ctx({"compliance/hipaa_breach_response_plan.md": content})
    res = check_hipaa_012(ctx)
    assert res.status == WARN
    assert res.evidence


# --- AI-HIPAA-013 ---

def test_hipaa_013_warn_when_no_individual_notification():
    ctx = make_ctx({"README.md": "Plain project with no relevant markers."})
    res = check_hipaa_013(ctx)
    assert res.check_id == "AI-HIPAA-013"
    assert res.status == WARN
    assert "164.404(a)-(d)" in res.frameworks.get("HIPAA", "")
    assert "164.404(c)" in res.remediation


def test_hipaa_013_unverified_with_template_content():
    content = (
        "# Hipaa Breach Response Plan\n"
        "Individual notification template: description of the breach, types of "
        "information involved, steps individuals can take to protect themselves.\n"
        "Delivered by written by first-class mail.\n"
    )
    ctx = make_ctx({"compliance/hipaa_breach_response_plan.md": content})
    res = check_hipaa_013(ctx)
    assert res.status == WARN
    assert res.evidence


# --- AI-HIPAA-014 ---

def test_hipaa_014_warn_when_no_media_process():
    ctx = make_ctx({"README.md": "Plain project with no relevant markers."})
    res = check_hipaa_014(ctx)
    assert res.check_id == "AI-HIPAA-014"
    assert res.status == WARN
    assert "164.406" in res.frameworks.get("HIPAA", "")


def test_hipaa_014_unverified_with_media_notification():
    content = (
        "# Hipaa Breach Response Plan\n"
        "For 500 or more residents of a state or jurisdiction, notify prominent "
        "media outlets via press release within 60 days.\n"
    )
    ctx = make_ctx({"compliance/hipaa_breach_response_plan.md": content})
    res = check_hipaa_014(ctx)
    assert res.status == WARN
    assert res.evidence


# --- run_all ---

def test_run_all_returns_four_checks_in_order():
    ctx = make_ctx({"README.md": "no breach references"})
    results = run_all(ctx)
    assert [r.check_id for r in results] == [
        "AI-HIPAA-011", "AI-HIPAA-012", "AI-HIPAA-013", "AI-HIPAA-014",
    ]
    assert all(r.category == "AI-HIPAA" for r in results)
