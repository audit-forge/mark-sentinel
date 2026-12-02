"""Minimized draft scanner summaries, not certification or compliance evidence.

Optional HMAC establishes integrity only among holders of the same secret. It
does not provide external verification, auditor approval or control assurance.
"""
import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from checks import CheckResult

BUNDLE_SCHEMA_VERSION = "2.0"

# Arckon check IDs that map to each HIPAA evidence section. Adding a check
# here means its result feeds the corresponding evidence area of the bundle.
_SECURITY_RISK_ANALYSIS_CHECKS = {
    "AI-DEPLOY-001", "AI-DEPLOY-002", "AI-GOV-001", "AI-GOV-003",
    "AI-RUNTIME-002", "AI-SUPPLY-001", "AI-HIPAA-RA",
}
_SECURITY_RULE_CHECKS = {
    "AI-DEPLOY-003", "AI-DEPLOY-004", "AI-DEPLOY-005", "AI-DEPLOY-006",
    "AI-INP-001", "AI-INP-003", "AI-OUT-002", "AI-OUT-005",
    "AI-AGENT-005", "AI-RUNTIME-001", "AI-RUNTIME-004", "AI-RUNTIME-005",
    "AI-LS-001",
}
_EPHI_ENCRYPTION_CHECKS = {
    "AI-DEPLOY-004", "AI-DEPLOY-005", "AI-INP-001", "AI-INP-002",
    "AI-OUT-001", "AI-AGENT-004", "AI-LS-002", "AI-SUPPLY-006",
}
_BAA_INVENTORY_CHECKS = {"AI-HIPAA-009", "AI-HIPAA-010"}
_BREACH_RESPONSE_CHECKS = {
    "AI-HIPAA-011", "AI-HIPAA-012", "AI-HIPAA-013", "AI-HIPAA-014",
    "AI-AGENT-006", "AI-RUNTIME-003",
}
_DEIDENTIFICATION_CHECKS = {
    "AI-OUT-001", "AI-OUT-005", "AI-INP-005", "AI-LS-002", "AI-SUPPLY-006",
    "AI-DEID-001", "AI-DEID-002",
}
# Every check that has a HITRUST cross-walk mapping contributes to coverage.
_HITRUST_RELEVANT_PREFIXES = ("AI-", "AI-HIPAA-", "AI-LS-", "AI-DEID-")


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _result_to_dict(r: CheckResult) -> dict:
    return {
        "check_id": r.check_id,
        "title": "Unverified scanner observation",
        "status": r.status if r.status in {"PASS", "WARN", "FAIL", "SKIP", "N/A"} else "WARN",
        "severity": r.severity if r.severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else "UNKNOWN",
        "verification_status": "UNVERIFIED",
    }


def _status_counts(results: list[CheckResult]) -> dict:
    counts = {"total": len(results), "PASS": 0, "WARN": 0, "FAIL": 0, "SKIP": 0, "N/A": 0}
    for r in results:
        st = (getattr(r, "status", "") or "").upper()
        if st in counts:
            counts[st] += 1
    return counts


def _section(results: list[CheckResult], ids: set[str]) -> dict:
    """Build an evidence section from the checks whose IDs are in `ids`."""
    matching = [r for r in results if r.check_id in ids]
    counts = _status_counts(matching)
    overall = "UNVERIFIED"
    if counts["FAIL"] > 0:
        overall = "FAIL"
    elif counts["WARN"] > 0:
        overall = "WARN"
    elif counts["total"] == 0 or counts["SKIP"] + counts["N/A"] == counts["total"]:
        overall = "NOT_ASSESSED"
    return {
        "overall_status": overall,
        "counts": counts,
        "controls": [_result_to_dict(r) for r in matching],
    }


def _hitrust_coverage(results: list[CheckResult], controls_map: dict | None) -> dict:
    """Summarise HITRUST cross-walk coverage over the assessed checks."""
    controls_map = controls_map or {}
    assessed_ids = {r.check_id for r in results
                    if re.fullmatch(r'AI-(?:[A-Z]+-)?(?:[0-9]{3}|RA)', r.check_id)}
    mapped_ids = {cid for cid in controls_map
                  if not cid.startswith("_") and isinstance(controls_map[cid], list)}
    covered = assessed_ids & mapped_ids
    uncovered = {cid for cid in assessed_ids
                 if any(cid.startswith(p) for p in _HITRUST_RELEVANT_PREFIXES)} - mapped_ids
    by_domain: dict[str, list[str]] = {}
    for cid in covered:
        for ref in controls_map.get(cid, []):
            if not isinstance(ref, str) or not re.fullmatch(r'[0-9]{2}\.[a-z]', ref):
                continue
            domain = str(ref).split(".", 1)[0]
            by_domain.setdefault(domain, []).append(cid)
    # Deduplicate per-domain lists.
    by_domain = {d: sorted(set(ids)) for d, ids in by_domain.items()}
    return {
        "meaning": "Reference mapping only; not HITRUST compliance or certification.",
        "controls_map_entries": len(mapped_ids),
        "assessed_checks": len(assessed_ids),
        "covered_checks": len(covered),
        "uncovered_relevant_checks": sorted(uncovered),
        "coverage_ratio": round(len(covered) / len(assessed_ids), 4) if assessed_ids else 0.0,
        "by_domain": by_domain,
    }


@dataclass
class HipaaEvidenceBundle:
    schema_version: str
    generated_at: str
    target: str
    profile_name: str
    signing_key_fingerprint: str
    summary: dict
    security_risk_analysis: dict = field(default_factory=dict)
    security_rule_assessment: dict = field(default_factory=dict)
    ephi_encryption: dict = field(default_factory=dict)
    baa_inventory: dict = field(default_factory=dict)
    breach_response: dict = field(default_factory=dict)
    deidentification: dict = field(default_factory=dict)
    hitrust_crosswalk: dict = field(default_factory=dict)
    report_id: str = ""
    signature_hex: str = ""
    assessment_status: str = "DRAFT"
    signature_status: str = "UNSIGNED"
    limitations: str = (
        "Unverified scanner summary, not a completed risk analysis or compliance determination. "
        "Self-declared policies and templates do not demonstrate control effectiveness. "
        "HMAC is shared-secret integrity only, not externally verifiable certification."
    )

    def to_dict(self) -> dict:
        return asdict(self)


def generate_bundle(
    results: list[CheckResult],
    target: str,
    profile_name: str = "HIPAA Draft",
    hitrust_controls_map: dict | None = None,
    sign: bool = False,
    signing_key: bytes | None = None,
) -> HipaaEvidenceBundle:
    """Build a minimized draft with a unique identity and no filesystem effects.

    Caller must obtain any signing key from protected configuration. No key is
    loaded from disk, generated, persisted or inherited from shared signing code.
    Raw targets, profile labels and free-text finding content are never exported.
    """
    if sign and (not isinstance(signing_key, bytes) or len(signing_key) < 32):
        raise ValueError('Signing requires an explicit key of at least 32 bytes')
    counts = _status_counts(results)

    bundle = HipaaEvidenceBundle(
        schema_version=BUNDLE_SCHEMA_VERSION,
        generated_at=_now_iso(),
        target="[redacted]",
        profile_name="HIPAA Draft",
        report_id=uuid4().hex,
        signing_key_fingerprint=hashlib.sha256(signing_key).hexdigest()[:16] if sign else "",
        signature_status="HMAC_SHARED_SECRET" if sign else "UNSIGNED",
        summary={
            "overall_status": (
                "FAIL" if counts["FAIL"] else "WARN" if counts["WARN"]
                else "UNVERIFIED" if counts["total"] > counts["SKIP"] + counts["N/A"] else "NOT_ASSESSED"
            ),
            "counts": counts,
        },
        security_risk_analysis=_section(results, _SECURITY_RISK_ANALYSIS_CHECKS),
        security_rule_assessment=_section(results, _SECURITY_RULE_CHECKS),
        ephi_encryption=_section(results, _EPHI_ENCRYPTION_CHECKS),
        baa_inventory=_section(results, _BAA_INVENTORY_CHECKS),
        breach_response=_section(results, _BREACH_RESPONSE_CHECKS),
        deidentification=_section(results, _DEIDENTIFICATION_CHECKS),
        hitrust_crosswalk=_hitrust_coverage(results, hitrust_controls_map),
    )

    if sign:
        payload = json.dumps(bundle.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        bundle.signature_hex = hmac.new(signing_key, payload, hashlib.sha256).hexdigest()

    return bundle


def bundle_to_json(bundle: HipaaEvidenceBundle, pretty: bool = True) -> str:
    if pretty:
        return json.dumps(bundle.to_dict(), indent=2, sort_keys=False)
    return json.dumps(bundle.to_dict(), sort_keys=True, separators=(",", ":"))


def write_bundle_json(path: str | Path, bundle: HipaaEvidenceBundle, pretty: bool = True) -> None:
    _write_exclusive(path, bundle_to_json(bundle, pretty=pretty).encode('utf-8'))


def _write_exclusive(path: str | Path, content: bytes) -> None:
    """Create one private export, refusing symlinks in every path component.

    Directory descriptors prevent parent replacement races. Existing destinations
    are never overwritten, including under concurrent export attempts.
    """
    if '..' in Path(path).parts:
        raise ValueError('Export path must not contain parent traversal')
    destination = Path(os.path.abspath(path))
    directory = os.open(destination.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in destination.parts[1:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(destination.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(directory)


# ---------------------------------------------------------------------------
# PDF rendering (draft summary)
# ---------------------------------------------------------------------------

def _safe_text(s) -> str:
    if s is None:
        return ""
    t = str(s)
    t = t.replace("\u2014", "-").replace("\u2013", "-").replace("\u2019", "'")
    t = t.replace("\u201c", '"').replace("\u201d", '"').replace("\u00a7", "S ")
    try:
        t.encode("latin-1")
        return t
    except UnicodeEncodeError:
        return t.encode("latin-1", errors="replace").decode("latin-1")


def _section_overview_line(section: dict) -> str:
    status = section.get("overall_status", "NOT_ASSESSED")
    c = section.get("counts", {})
    return (f"Status: {status}  |  total={c.get('total', 0)}  "
            f"PASS={c.get('PASS', 0)}  WARN={c.get('WARN', 0)}  "
            f"FAIL={c.get('FAIL', 0)}  SKIP={c.get('SKIP', 0)}")


def render_bundle_pdf(bundle: HipaaEvidenceBundle) -> bytes:
    """Render a draft summary PDF (requires fpdf2)."""
    try:
        from fpdf import FPDF
    except ImportError as e:
        raise RuntimeError(
            "PDF rendering requires fpdf2 (add 'fpdf2' to your environment). "
            "Use bundle_to_json / write_bundle_json for the structured JSON artifact."
        ) from e

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)

    def _header_footer():
        pdf.set_y(-15)
        pdf.set_font("Helvetica", size=8)
        pdf.cell(0, 5,
                 _safe_text("HIPAA Draft Summary | UNVERIFIED | RiskRaven Arckon"),
                 align="L")
        pdf.cell(0, 5, _safe_text(f"Page {pdf.page_no()}"), align="R")

    # Cover page
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, _safe_text("HIPAA Evidence Bundle"), ln=1)
    pdf.set_font("Helvetica", size=10)
    pdf.cell(0, 7, _safe_text("DRAFT / UNVERIFIED - not certification"), ln=1)
    pdf.set_font("Helvetica", size=9)
    pdf.multi_cell(0, 5, _safe_text(bundle.limitations))
    pdf.ln(4)
    meta = [
        ("Schema version", bundle.schema_version),
        ("Generated at", bundle.generated_at),
        ("Target", bundle.target),
        ("Profile", bundle.profile_name),
        ("Report ID", bundle.report_id or "(unsigned)"),
        ("Signature status", bundle.signature_status),
        ("Signature (HMAC-SHA256)", bundle.signature_hex or "(unsigned)"),
        ("Signing key fingerprint", bundle.signing_key_fingerprint or "(unsigned)"),
    ]
    for label, value in meta:
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(60, 6, _safe_text(label + ":"))
        pdf.set_font("Helvetica", size=10)
        pdf.cell(0, 6, _safe_text(str(value)), ln=1)
    pdf.ln(4)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 7, _safe_text("Executive Summary"), ln=1)
    pdf.set_font("Helvetica", size=10)
    s = bundle.summary
    pdf.cell(0, 6, _safe_text(f"Overall status: {s.get('overall_status', 'NOT_ASSESSED')}"), ln=1)
    c = s.get("counts", {})
    pdf.cell(0, 6, _safe_text(
        f"Total checks: {c.get('total', 0)}  PASS={c.get('PASS', 0)}  "
        f"WARN={c.get('WARN', 0)}  FAIL={c.get('FAIL', 0)}  SKIP={c.get('SKIP', 0)}"
    ), ln=1)
    _header_footer()

    # Section pages
    sections = [
        ("1. Risk Analysis Draft Observations", bundle.security_risk_analysis),
        ("2. Security Rule Scanner Observations", bundle.security_rule_assessment),
        ("3. Encryption Scanner Observations", bundle.ephi_encryption),
        ("4. BAA Scanner Observations", bundle.baa_inventory),
        ("5. Breach Response Scanner Observations", bundle.breach_response),
        ("6. De-Identification Scanner Observations", bundle.deidentification),
    ]
    for heading, section in sections:
        pdf.add_page()
        pdf.set_font("Helvetica", "B", 13)
        pdf.cell(0, 8, _safe_text(heading), ln=1)
        pdf.set_font("Helvetica", size=10)
        pdf.cell(0, 6, _safe_text(_section_overview_line(section)), ln=1)
        pdf.ln(2)
        # Table header
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(30, 6, "Check ID", border=1)
        pdf.cell(70, 6, "Title", border=1)
        pdf.cell(20, 6, "Status", border=1)
        pdf.cell(25, 6, "Severity", border=1)
        pdf.cell(0, 6, "Framework refs", border=1, ln=1)
        pdf.set_font("Helvetica", size=9)
        for ctl in section.get("controls", []):
            fws = ", ".join(f"{k}/{v}" for k, v in ctl.get("frameworks", {}).items())
            x = pdf.get_x()
            y = pdf.get_y()
            pdf.cell(30, 6, _safe_text(ctl.get("check_id", "")), border=1)
            title = _safe_text(ctl.get("title", ""))
            pdf.multi_cell(70, 6, title, border=1)
            row_h = pdf.get_y() - y
            pdf.set_xy(x + 100, y)
            pdf.cell(20, row_h, _safe_text(ctl.get("status", "")), border=1)
            pdf.cell(25, row_h, _safe_text(ctl.get("severity", "")), border=1)
            pdf.cell(0, row_h, _safe_text(fws[:80]), border=1, ln=1)
        _header_footer()

    # HITRUST cross-walk page
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 8, _safe_text("7. HITRUST Reference Mapping (not certification)"), ln=1)
    pdf.set_font("Helvetica", size=10)
    hx = bundle.hitrust_crosswalk
    for label in ("controls_map_entries", "assessed_checks", "covered_checks",
                  "coverage_ratio"):
        pdf.cell(0, 6, _safe_text(f"{label}: {hx.get(label)}"), ln=1)
    uncovered = hx.get("uncovered_relevant_checks", [])
    if uncovered:
        pdf.cell(0, 6, _safe_text(
            f"uncovered_relevant_checks ({len(uncovered)}): "
            f"{', '.join(uncovered[:20])}"
        ), ln=1)
    pdf.ln(2)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 7, _safe_text("Coverage by HITRUST CSF domain"), ln=1)
    pdf.set_font("Helvetica", size=9)
    for domain in sorted(hx.get("by_domain", {}).keys()):
        ids = hx["by_domain"][domain]
        pdf.cell(0, 6, _safe_text(f"Domain {domain}: {len(ids)} check(s)"), ln=1)
        pdf.multi_cell(0, 5, _safe_text("  " + ", ".join(ids)), border=0)
    _header_footer()

    out = pdf.output()
    if isinstance(out, str):
        out = out.encode("latin-1")
    return bytes(out)


def write_bundle_pdf(path: str | Path, bundle: HipaaEvidenceBundle) -> None:
    _write_exclusive(path, render_bundle_pdf(bundle))


def write_signed_bundle(
    json_path: str | Path,
    pdf_path: str | Path | None,
    results: list[CheckResult],
    target: str,
    profile_name: str = "HIPAA Draft",
    hitrust_controls_map: dict | None = None,
    signing_key: bytes | None = None,
) -> HipaaEvidenceBundle:
    """Explicit shared-secret export; missing key and writer errors propagate.

    JSON and PDF are individually exclusive, not a multi-file transaction.
    """
    bundle = generate_bundle(
        results, target=target, profile_name=profile_name,
        hitrust_controls_map=hitrust_controls_map, sign=True, signing_key=signing_key,
    )
    write_bundle_json(json_path, bundle, pretty=True)
    if pdf_path:
        write_bundle_pdf(pdf_path, bundle)
    return bundle
