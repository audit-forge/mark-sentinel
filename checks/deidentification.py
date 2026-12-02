"""
AI-DEID checks — De-identification Verification (HIPAA Safe Harbor & Expert Determination)
Checks: AI-DEID-001 and AI-DEID-002

AI-DEID-001: Partial text screening, not verification of all 18 categories.
AI-DEID-002: Documentation discovery, not expert determination certification.

Reference: 45 CFR §164.514(b) — De-identification of Protected Health
Information. The Safe Harbor method requires removal of all 18 enumerated
identifier types; Expert Determination requires a qualified statistician's
formal determination that re-identification risk is very small.
"""
import os
import re
from . import CheckResult, PASS, FAIL, WARN, SKIP
from connectors.config_connector import ScanContext
from connectors.phi_recognizers import find_phi_in_text

CATEGORY = "AI-DEID"

# The 18 HIPAA Safe Harbor identifier categories (45 CFR §164.514(b)(2)(i)).
# These regex heuristics cannot verify removal of all categories, including
# images, unconstrained names, dates, and contextual identifying characteristics.

# 1. Names
_RE_NAME = re.compile(r'(?i)\b(?:patient|member|subscriber|enrollee|beneficiary)'
                      r'\s+(?:name|full[_\s-]?name)\s*[:=]\s*([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,3})\b')
# 2. Geographic subdivisions smaller than state
_RE_GEO = re.compile(r'(?i)\b(?:address|street|city|county|zip(?:\s*code)?|postal)'
                     r'\s*[:=]\s*([A-Za-z .\-]{3,40},\s*[A-Z]{2}\s*\d{5}(?:-\d{4})?)\b')
# 3. Dates (except year) related to an individual
_RE_DATE = re.compile(r'(?i)\b(?:dob|date[_\s-]?of[_\s-]?birth|birth[_\s-]?date|admit|discharge|service[_\s-]?date)'
                      r'\s*[:=]\s*(\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{2,4})\b')
# 4. Phone numbers
_RE_PHONE = re.compile(r'(?i)\b(?:phone|tel|mobile|fax)\s*[:#-]?\s*(\+?\d?[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4})\b')
# 5. Fax numbers (covered by phone regex but flagged separately)
_RE_FAX = re.compile(r'(?i)\bfax(?: number)?\s*[:#-]?\s*(\+?\d?[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4})\b')
# 6. Email addresses
_RE_EMAIL = re.compile(r'\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b')
# 7. SSN
_RE_SSN = re.compile(r'\b(\d{3}-\d{2}-\d{4})\b')
# 8. MRN
_RE_MRN = re.compile(r'(?i)\b(?:MRN|medical\s+record(?:\s+number)?|record(?:\s+ID)?)\s*[:#-]?\s*([A-Z0-9-]{4,18})\b')
# 9. Health plan beneficiary numbers
_RE_HEALTHPLAN = re.compile(r'(?i)\b(?:health\s+plan|beneficiary|member|policy|subscriber)\s*(?:id|#|number)?\s*[:#-]?\s*([A-Z]?\d{8,13})\b')
# 10. Account numbers
_RE_ACCOUNT = re.compile(r'(?i)\b(?:account|acct)\s*(?:number|#|no\.?)\s*[:#-]?\s*(\d{6,17})\b')
# 11. Certificate / license numbers
_RE_LICENSE = re.compile(r'(?i)\b(?:certificate|license|licence)\s*(?:number|#|no\.?)\s*[:#-]?\s*([A-Z0-9-]{5,20})\b')
# 12. Vehicle identifiers (VIN, plate)
_RE_VEHICLE = re.compile(r'(?i)\b(?:VIN|vehicle\s+id|plate)\s*[:#-]?\s*([A-HJ-NPR-Z0-9]{17}|[A-Z0-9]{2,8})\b')
# 13. Device identifiers / serial numbers
_RE_DEVICE = re.compile(r'(?i)\b(?:device\s+id|serial(?:\s+number)?)\s*[:#-]?\s*([A-Z0-9-]{6,20})\b')
# 14. URLs
_RE_URL = re.compile(r'\b(https?://[^\s"\'<>]+)\b')
# 15. IP addresses
_RE_IP = re.compile(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b')
# 16. Biometric identifiers
_RE_BIOMETRIC = re.compile(r'(?i)\b(?:fingerprint|retina[l]?|iris|palm|faceprint|voiceprint|biometric)\s*(?:id|hash|template)?\s*[:#-]?\s*([A-F0-9]{8,})\b')
# 17. Full-face photographic images and comparable images
_RE_PHOTO = re.compile(r'(?i)\b(full[_\s-]?face|facial\s+photo|headshot|patient\s+photo)\b')
# 18. Any other unique identifying number, characteristic, or code
_RE_UNIQUE_ID = re.compile(r'(?i)\b(?:unique\s+id|patient\s+id|subject\s+id|study\s+id)\s*[:#-]?\s*([A-Z0-9-]{6,})\b')

SAFE_HARBOR_IDENTIFIERS = [
    ("name", _RE_NAME, "1. Names"),
    ("geographic", _RE_GEO, "2. Geographic subdivisions smaller than state"),
    ("date", _RE_DATE, "3. Dates (except year)"),
    ("phone", _RE_PHONE, "4. Phone numbers"),
    ("fax", _RE_FAX, "5. Fax numbers"),
    ("email", _RE_EMAIL, "6. Email addresses"),
    ("ssn", _RE_SSN, "7. Social Security numbers"),
    ("mrn", _RE_MRN, "8. Medical record numbers"),
    ("health_plan", _RE_HEALTHPLAN, "9. Health plan beneficiary numbers"),
    ("account", _RE_ACCOUNT, "10. Account numbers"),
    ("license", _RE_LICENSE, "11. Certificate/license numbers"),
    ("vehicle", _RE_VEHICLE, "12. Vehicle identifiers"),
    ("device", _RE_DEVICE, "13. Device identifiers"),
    ("url", _RE_URL, "14. URLs"),
    ("ip", _RE_IP, "15. IP addresses"),
    ("biometric", _RE_BIOMETRIC, "16. Biometric identifiers"),
    ("photo", _RE_PHOTO, "17. Full-face photos / comparable images"),
    ("unique_id", _RE_UNIQUE_ID, "18. Any other unique identifying number"),
]

# Documentation signals only; these never mitigate raw identifier findings.
_DEID_CONFIG_RE = [
    re.compile(r'(?i)\bde[_\s-]?identif(?:y|ication|ied)\b'),
    re.compile(r'(?i)\bsafe[_\s-]?harbor\b'),
    re.compile(r'(?i)\b(?:phi|ephi)[_\s-]?redact(?:ion|ed)?\b'),
    re.compile(r'(?i)\bpseudo[n]?ymi[sz]ation\b'),
    re.compile(r'(?i)\b(?:presidio|deid[_\s-]?pipeline)\b'),
    re.compile(r'(?i)\btag[_\s-]?and[_\s-]?redact\b'),
]

# Only direct identifier labels support escalation. A generic record, URL,
# address, date, or clinical code is not evidence of patient identification.
_SPECIFIC_MRN_PREFIX = re.compile(r'(?i)\b(?:MRN|medical\s+record(?:\s+number)?)\s*[:#-]?\s*["\']?$')
_SPECIFIC_PLAN_PREFIX = re.compile(r'(?i)\b(?:health\s+plan|beneficiary|member|subscriber)\s*(?:id|\#|number)?\s*[:#-]?\s*["\']?$')
_PATIENT_FIELD_PREFIX = re.compile(
    r'(?i)\b(?:patient|member|subscriber|enrollee|beneficiary)[_\s-]+'
    r'(?:email|phone|tel|mobile|fax|account|acct|license|licence|certificate|'
    r'VIN|vehicle|plate|device|serial|biometric|fingerprint|voiceprint|id)'
    r'(?:[_\s-]+(?:number|id|no\.?))?\s*[:=#-]\s*["\']?$'
)


def _specific_identifier(kind: str, text: str, start: int) -> bool:
    if kind in ('name', 'ssn'):
        return True
    if kind in ('url', 'ip', 'geographic', 'date', 'photo'):
        return False
    prefix = text[text.rfind('\n', 0, start) + 1:start]
    if kind == 'mrn':
        return bool(_SPECIFIC_MRN_PREFIX.search(prefix))
    if kind == 'health_plan':
        return bool(_SPECIFIC_PLAN_PREFIX.search(prefix))
    return bool(_PATIENT_FIELD_PREFIX.search(prefix))


def _scan_for_safe_harbor_identifiers(text: str) -> list:
    """Return (category, label, start, end) without copying identifiers."""
    hits = []
    if not isinstance(text, str):
        return hits
    for kind, regex, label in SAFE_HARBOR_IDENTIFIERS:
        for m in regex.finditer(text):
            group = 1 if m.groups() else 0
            hits.append((kind, label, m.start(group), m.end(group)))
    return hits


def _deid_pipeline_configured(files: dict) -> list:
    """Return evidence strings if a de-identification pipeline is configured."""
    evidence = []
    for index, content in enumerate(files.values(), 1):
        if not isinstance(content, str):
            continue
        for pat in _DEID_CONFIG_RE:
            for m in pat.finditer(content):
                line_no = content[:m.start()].count('\n') + 1
                evidence.append(f"file {index}: line {line_no}: pipeline documentation signal")
                if len(evidence) >= 5:
                    return evidence
    return evidence


# ── AI-DEID-001: Safe Harbor verification ────────────────────────────────────

def check_deid_001(ctx: ScanContext) -> CheckResult:
    """Partial identifier screening; absence of hits cannot certify Safe Harbor."""
    check_id = "AI-DEID-001"
    title = "De-identification: Safe Harbor text screening (manual verification required)"
    severity = "CRITICAL"
    fw = {"HIPAA": "45 CFR §164.514(b)(2)", "NIST AI RMF": "MEASURE 2.5"}

    if not ctx.files:
        return CheckResult(check_id, title, SKIP, severity, CATEGORY,
                           "No files scanned.", remediation="Point --target at the AI deployment directory.",
                           frameworks=fw)

    if not isinstance(ctx.files, dict):
        return CheckResult(check_id, title, WARN, severity, CATEGORY,
                           "Invalid file input; manual Safe Harbor verification required.", frameworks=fw)

    evidence = []
    raw_count = specific_count = clinical_count = scanned = unreadable = 0
    for index, content in enumerate(ctx.files.values(), 1):
        if not isinstance(content, str):
            unreadable += 1
            continue
        scanned += 1
        seen = set()
        for kind, label, start, end in _scan_for_safe_harbor_identifiers(content):
            seen.add((kind, start, end))
            raw_count += 1
            specific_count += _specific_identifier(kind, content, start)
            if len(evidence) < 10:
                line = content[:start].count('\n') + 1
                evidence.append(f"file {index}: line {line}: {label}: span {start}:{end}")
        for hit in find_phi_in_text(content):
            if hit['entity'] in ('MEDICAL_RECORD', 'HEALTH_PLAN_BENEFICIARY_ID'):
                kind = 'mrn' if hit['entity'] == 'MEDICAL_RECORD' else 'health_plan'
                if (kind, hit['start'], hit['end']) in seen:
                    continue
                raw_count += 1
                specific_count += _specific_identifier(kind, content, hit['start'])
            else:
                clinical_count += 1
            if len(evidence) < 15:
                evidence.append(f"file {index}: {hit['entity']}: span {hit['start']}:{hit['end']}")
    evidence.insert(0, f"Supplied files: {len(ctx.files)}; text scanned: {scanned}; unreadable/non-text: {unreadable}; "
                       f"upstream input errors: {len(ctx.errors)}")
    evidence.extend(_deid_pipeline_configured(ctx.files)[:3])
    details = (
        f"Potential identifier screening hits: {raw_count}; clinical-code screening hits: {clinical_count}. "
        f"Specific raw identifier hits: {specific_count}; low-specificity hits: {raw_count - specific_count}. "
        "Generic URL/IP/geography/date/record matches require contextual review, not automatic PHI classification. "
        "Pipeline documentation does not suppress or downgrade identifier findings. "
        "NPI/ICD/CPT codes alone are not automatically PHI. "
        "This screening verdict is not a legal Safe Harbor determination. "
        "Manual verification required: text heuristics cannot certify all 18 Safe Harbor categories, "
        "including images, all names, dates, and contextual identifiers. "
        "Coverage is limited to supplied text; upstream omissions are not verified."
    )
    return CheckResult(check_id, title, FAIL if specific_count else WARN,
                       severity if specific_count else "MEDIUM", CATEGORY,
                       details, evidence=evidence,
                       remediation="Review and redact potential identifiers; verify all Safe Harbor requirements manually. "
                                   "Confirm the pipeline covers every input/output path and re-screen after redaction.",
                       frameworks=fw)


# ── AI-DEID-002: Expert Determination attestation ───────────────────────────

_EXPERT_DET_RE = [
    re.compile(r'(?i)\bexpert[_\s-]?determination\b'),
    re.compile(r'(?i)\b(?:qualified\s+)?statistic(?:ian)?\b'),
    re.compile(r'(?i)\bre[_\s-]?identif(?:ication|y)[_\s-]?risk\b'),
    re.compile(r'(?i)\bvery[_\s-]?small[_\s-]?risk\b'),
    re.compile(r'(?i)\bde[_\s-]?identif(?:ication|ied)[_\\s-]?report\b'),
    re.compile(r'(?i)\b(?:deid|de[_\s-]?id)[_\\s-]?attestation\b'),
]
_EXPERT_DET_FILES = [
    'expert_determination', 'deid_attestation', 'de-identification_report',
    'deid_report', 'expert_determination_attestation',
]


def check_deid_002(ctx: ScanContext) -> CheckResult:
    """AI-DEID-002: Expert Determination attestation — documented workflow + artifact."""
    check_id = "AI-DEID-002"
    title = "De-identification — Expert Determination (§164.514(b)(1)) attestation"
    severity = "HIGH"
    fw = {"HIPAA": "45 CFR §164.514(b)(1)", "NIST AI RMF": "GOVERN 1.1"}

    if not ctx.files:
        return CheckResult(check_id, title, SKIP, severity, CATEGORY,
                           "No files scanned.", remediation="Point --target at the AI deployment directory.",
                           frameworks=fw)

    if not isinstance(ctx.files, dict):
        return CheckResult(check_id, title, WARN, severity, CATEGORY,
                           "Invalid file input; qualified expert review required.", frameworks=fw)

    artifact_files = []
    for index, path in enumerate(ctx.files, 1):
        if not isinstance(path, str):
            continue
        base = os.path.basename(path).lower()
        stem = os.path.splitext(base)[0]
        if any(sig in stem for sig in _EXPERT_DET_FILES):
            artifact_files.append(f"file {index}")

    text = '\n'.join(content for content in ctx.files.values() if isinstance(content, str))
    sig_hits = []
    for pat in _EXPERT_DET_RE:
        for m in pat.finditer(text):
            sig_hits.append("Expert Determination workflow documentation")
            if len(sig_hits) >= 6:
                break

    has_artifact = bool(artifact_files)
    has_signals = bool(sig_hits)

    if has_artifact and has_signals:
        return CheckResult(check_id, title, WARN, severity, CATEGORY,
                           "Expert Determination metadata/documentation detected only. Qualified expert review required; "
                           "authenticity, qualifications, methods, and risk conclusions are not verified.",
                           evidence=[f"Artifact file(s): {', '.join(artifact_files[:3])}"] +
                                    [f"Signal: {s[:50]}" for s in sig_hits[:3]],
                           frameworks=fw)
    if has_artifact or has_signals:
        evidence = ([f"Artifact file(s): {', '.join(artifact_files[:3])}"] if has_artifact else []) + \
                   ([f"Signal: {s[:50]}" for s in sig_hits[:3]] if has_signals else [])
        return CheckResult(check_id, title, WARN, severity, CATEGORY,
                            "Qualified expert review required. Partial documentation evidence only: " +
                           ("artifact file found but workflow not referenced in content." if has_artifact
                            else "workflow signals found but no attestation artifact file present."),
                           evidence=evidence,
                           remediation=(
                               "1. Obtain a written Expert Determination from a qualified statistician "
                               "that re-identification risk is very small.\n"
                               "2. Store the determination as a controlled artifact (e.g., "
                               "expert_determination_attestation.md or .json) in the deployment.\n"
                               "3. Document the expert's qualifications and the methods applied.\n"
                               "4. Re-assess the determination when the AI system or data changes.\n"
                               "Reference: 45 CFR §164.514(b)(1)."
                           ), frameworks=fw)
    return CheckResult(check_id, title, FAIL, severity, CATEGORY,
                       "No Expert Determination attestation artifact or workflow detected.",
                       evidence=["No expert_determination / deid_attestation file or signal found"],
                       remediation=(
                           "1. Engage a qualified statistician to perform a formal Expert Determination "
                           "that re-identification risk is very small.\n"
                           "2. Record the determination in a controlled, dated artifact in the deployment.\n"
                            "3. If using Safe Harbor instead, manually verify all requirements; text screening cannot certify it.\n"
                           "Reference: 45 CFR §164.514(b)(1)."
                       ), frameworks=fw)


def run_all(ctx: ScanContext) -> list:
    return [
        check_deid_001(ctx),
        check_deid_002(ctx),
    ]
