"""Tests for checks/hipaa.py — AI-HIPAA-009 and AI-HIPAA-010 (BAA tracking)."""

from connectors.config_connector import ScanContext
from checks.hipaa import (
    check_hipaa_009,
    check_hipaa_010,
    run_all,
)
from checks import PASS, WARN


def make_ctx(files: dict) -> ScanContext:
    ctx = ScanContext(target_dir="/fake/target")
    ctx.files = files
    ctx.total_files_scanned = len(files)
    return ctx


# --- AI-HIPAA-009 ---

def test_hipaa_009_warn_when_no_artifacts():
    ctx = make_ctx({"README.md": "A plain project with no BAA references."})
    res = check_hipaa_009(ctx)
    assert res.check_id == "AI-HIPAA-009"
    assert res.status == WARN
    assert "164.314(a)" in res.frameworks.get("HIPAA", "")
    assert "compliance_starter_kit/baa_vendor_inventory.md" in res.remediation


def test_hipaa_009_warn_when_inventory_file_lacks_status_fields():
    # Inventory filename present, but no BAA status markers inside it.
    ctx = make_ctx({
        "compliance/baa_vendor_inventory.md": "# Vendor list\nVendor names only, no status fields yet.",
    })
    res = check_hipaa_009(ctx)
    assert res.status == WARN
    assert "No relevant evidence" in res.details
    assert not res.evidence


def test_hipaa_009_warn_when_status_markers_but_no_inventory_file():
    ctx = make_ctx({
        "notes.md": "We have a BAA status: signed with OpenAI. PHI access: transmits ePHI.",
    })
    res = check_hipaa_009(ctx)
    assert res.status == WARN
    assert "effectiveness not verified" in res.details
    assert res.evidence


def test_hipaa_009_unverified_with_inventory_and_status():
    content = (
        "# BAA Vendor Inventory\n"
        "Business Associate Agreement tracking.\n"
        "BAA status: signed. PHI access type: transmits ePHI.\n"
        "Breach notification timeline: 24 hours from discovery.\n"
    )
    ctx = make_ctx({"compliance/baa_vendor_inventory.md": content})
    res = check_hipaa_009(ctx)
    assert res.status == WARN
    assert res.evidence == ["file_index=1; line=2", "file_index=1; line=3", "file_index=1; line=4"]


# --- AI-HIPAA-010 ---

def test_hipaa_010_warn_when_no_flowdown():
    ctx = make_ctx({"compliance/baa_vendor_inventory.md": "# BAA status: signed. PHI access: transmits ePHI."})
    res = check_hipaa_010(ctx)
    assert res.check_id == "AI-HIPAA-010"
    assert res.status == WARN
    assert "164.314(a)(2)" in res.frameworks.get("HIPAA", "")


def test_hipaa_010_unverified_with_flowdown_language():
    content = (
        "# BAA Vendor Inventory\n"
        "BAA status: signed. Subcontractor flow-down status: confirmed.\n"
        "BAA terms flow to all sub-processors. PHI access: transmits ePHI.\n"
    )
    ctx = make_ctx({"compliance/baa_vendor_inventory.md": content})
    res = check_hipaa_010(ctx)
    assert res.status == WARN
    assert "effectiveness not verified" in res.details


# --- run_all ---

def test_run_all_returns_all_hipaa_checks():
    ctx = make_ctx({"README.md": "no baa references here"})
    results = run_all(ctx)
    assert [r.check_id for r in results] == [
        "AI-HIPAA-001", "AI-HIPAA-002", "AI-HIPAA-003", "AI-HIPAA-004",
        "AI-HIPAA-005", "AI-HIPAA-006", "AI-HIPAA-007", "AI-HIPAA-008",
        "AI-HIPAA-009", "AI-HIPAA-010",
    ]
    assert all(r.category == "AI-HIPAA" for r in results)
