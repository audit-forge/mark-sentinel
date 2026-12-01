"""
AI-HIPAA breach-notification checks — HIPAA Breach Notification Rule.
Checks: AI-HIPAA-011 through AI-HIPAA-014.

Aligned to: 45 CFR \u00a7164.400\u2013\u00a7164.414 (Breach Notification Rule),
            45 CFR \u00a7164.402 \u2014 Definition of breach / breach discovery,
            45 CFR \u00a7164.404 \u2014 Notification to individuals (no later than 60 days),
            45 CFR \u00a7164.404(b) \u2014 Content of individual notification,
            45 CFR \u00a7164.406 \u2014 Notification to the media (500+ residents),
            45 CFR \u00a7164.408 \u2014 Notification to the HHS Secretary (OCR),
            HITECH Act \u00a713402.

AI-HIPAA-011: Breach Detection (\u00a7164.402)                   \u2014 config mode
AI-HIPAA-012: Breach Notification Timeline (\u00a7164.404/\u00a7164.408) \u2014 config mode
AI-HIPAA-013: Individual Notification (\u00a7164.404(b))         \u2014 config mode
AI-HIPAA-014: Media Notification (\u00a7164.406)                 \u2014 config mode

These config-mode checks scan the deployment directory for breach-response
artifacts (see compliance_starter_kit/hipaa_breach_response_plan.md) and the
incident-response plan. They WARN when artifacts are missing so that adopting
the starter-kit template moves them to PASS.
"""
import re
from . import CheckResult, PASS, WARN
from connectors.config_connector import ScanContext

CATEGORY = "AI-HIPAA"

_BREACH_PLAN_RE = [
    re.compile(r'(?i)hipaa[_\s-]?breach[_\s-]?(?:response[_\s-]?)?plan'),
    re.compile(r'(?i)breach[_\s-]?response[_\s-]?plan'),
    re.compile(r'(?i)breach[_\s-]?notification[_\s-]?(?:plan|process|policy)'),
]

# Breach-detection capability markers (config + IR plan content).
_BREACH_DETECT_RE = [
    re.compile(r'(?i)breach[_\s-]?detect(?:ion)?'),
    re.compile(r'(?i)(?:ai|model)[_\s-]?assisted[_\s-]?detect'),
    re.compile(r'(?i)anomaly[_\s-]?detect(?:ion)?'),
    re.compile(r'(?i)(?:phi|ephi)[_\s-]?leak(?:age)?[_\s-]?detect'),
    re.compile(r'(?i)egress[_\s-]?monitor(?:ing)?'),
    re.compile(r'(?i)data[_\s-]?loss[_\s-]?prevention|\bDLP\b'),
    re.compile(r'(?i)content[_\s-]?filter'),
    re.compile(r'(?i)security[_\s-]?information[_\s-]?event[_\s-]?management|\bSIEM\b'),
    re.compile(r'(?i)incident[_\s-]?detect'),
]

# 60-day HHS OCR notification clock markers.
_TIMELINE_RE = [
    re.compile(r'(?i)60[_\s-]?(?:day|calendar[_\s-]?day)'),
    re.compile(r'(?i)\b60\s*(?:day|calendar)\b'),
    re.compile(r'(?i)hhs(?:[_\s-]?secretary)?'),
    re.compile(r'(?i)\bOCR\b|office[_\s-]?for[_\s-]?civil[_\s-]?rights'),
    re.compile(r'(?i)notification[_\s-]?clock'),
    re.compile(r'(?i)without[_\s-]?unreasonable[_\s-]?delay'),
]

# Individual-notification content markers (45 CFR \u00a7164.404(b)).
_INDIVIDUAL_RE = [
    re.compile(r'(?i)individual[_\s-]?notif'),
    re.compile(r'(?i)affected[_\s-]?(?:individual|patient|subscriber)'),
    re.compile(r'(?i)(?:notification)[_\s-]?template'),
    re.compile(r'(?i)description[_\s-]?of[_\s-]?(?:the[_\s-]?)?breach'),
    re.compile(r'(?i)types[_\s-]?of[_\s-]?information'),
    re.compile(r'(?i)steps[_\s-]?individuals[_\s-]?can[_\s-]?protect'),
    re.compile(r'(?i)written[_\s-]?by[_\s-]?first[_\s-]?class[_\s-]?mail'),
]

# Media-notification markers (500+ state/jurisdiction residents).
_MEDIA_RE = [
    re.compile(r'(?i)media[_\s-]?notif'),
    re.compile(r'(?i)500[_\s-]?(?:or[_\s-]?more)?[_\s-]?residen'),
    re.compile(r'(?i)prominent[_\s-]?media[_\s-]?outlet'),
    re.compile(r'(?i)state[_\s-]?or[_\s-]?jurisdiction'),
    re.compile(r'(?i)press[_\s-]?release'),
]


def _all_text(ctx: ScanContext) -> str:
    return '\n'.join(ctx.files.values())


def _has_breach_plan_file(ctx: ScanContext) -> list:
    found = []
    for rel_path in ctx.files:
        if any(r.search(rel_path) for r in _BREACH_PLAN_RE):
            found.append(rel_path)
    return found


def check_hipaa_011(ctx: ScanContext) -> CheckResult:
    """AI-HIPAA-011 \u2014 Breach Detection (45 CFR \u00a7164.402)."""
    check_id = "AI-HIPAA-011"
    title = "AI-Assisted Breach Detection Capabilities"
    severity = "HIGH"

    all_text = _all_text(ctx)
    hits = [r.pattern for r in _BREACH_DETECT_RE if r.search(all_text)]
    plan_files = _has_breach_plan_file(ctx)

    fw = {
        "HIPAA": "45 CFR \u00a7164.402",
        "HIPAA Security Rule": "45 CFR \u00a7164.308(a)(1\u20132)",
        "NIST 800-53": "IR-4 / SI-4",
        "NIST AI RMF": "MEASURE 2.9",
    }

    if not hits:
        return CheckResult(
            check_id=check_id, title=title, status=WARN, severity=severity,
            category=CATEGORY,
            details=(
                "No AI-assisted breach detection capability was identified. "
                "45 CFR \u00a7164.402 defines a breach by reference to discovery, and the "
                "Security Rule (\u00a7164.308(a)(1\u20132)) requires a mechanism to detect and "
                "respond to security incidents. For AI systems handling ePHI, detection "
                "should include egress monitoring, DLP/PHI content filters, anomaly "
                "detection on model outputs, and SIEM correlation of prompt/response logs."
            ),
            evidence=["No breach_detection, anomaly_detection, DLP, SIEM, or egress_monitoring markers found"],
            remediation=(
                "1. Implement egress monitoring that flags ePHI leaving approved boundaries.\n"
                "2. Add a content filter / DLP rule that detects PHI patterns in AI responses.\n"
                "3. Enable anomaly detection on AI usage (volume, off-hours, unusual prompts).\n"
                "4. Forward AI interaction logs to your SIEM with correlation rules.\n"
                "5. Document the detection capability in your HIPAA breach response plan."
            ),
            frameworks=fw,
        )

    evidence = [f"Detection markers matched: {', '.join(hits[:4])}"]
    if plan_files:
        evidence.append(f"Breach plan file(s): {', '.join(plan_files[:3])}")
    return CheckResult(
        check_id=check_id, title=title, status=PASS, severity=severity,
        category=CATEGORY,
        details="AI-assisted breach detection capability markers detected.",
        evidence=evidence,
        frameworks=fw,
    )


def check_hipaa_012(ctx: ScanContext) -> CheckResult:
    """AI-HIPAA-012 \u2014 Breach Notification Timeline / 60-day HHS OCR clock (45 CFR \u00a7164.404/\u00a7164.408)."""
    check_id = "AI-HIPAA-012"
    title = "Breach Notification Timeline (60-Day HHS OCR Clock)"
    severity = "CRITICAL"

    all_text = _all_text(ctx)
    timeline_hits = [r.pattern for r in _TIMELINE_RE if r.search(all_text)]
    has_60 = any(re.search(r'(?i)60[_\s-]?(?:day|calendar)', p) or re.search(r'(?i)\b60\s*(?:day|calendar)\b', all_text)
                 for p in timeline_hits) or bool(re.search(r'(?i)60[_\s-]?(?:day|calendar)', all_text))
    has_hhs = bool(re.search(r'(?i)hhs|OCR|office[_\s-]?for[_\s-]?civil[_\s-]?rights', all_text))
    plan_files = _has_breach_plan_file(ctx)

    fw = {
        "HIPAA": "45 CFR \u00a7164.404 / \u00a7164.408",
        "HITECH Act": "\u00a713402",
        "NIST 800-53": "IR-6 / IR-8",
        "NIST AI RMF": "MEASURE 2.9",
    }

    if not has_60 and not has_hhs:
        return CheckResult(
            check_id=check_id, title=title, status=WARN, severity=severity,
            category=CATEGORY,
            details=(
                "No 60-day HHS OCR breach-notification clock process detected. "
                "45 CFR \u00a7164.404(a) requires individual notification without "
                "unreasonable delay and no later than 60 calendar days after discovery "
                "of a breach; \u00a7164.408 requires notification to the HHS Secretary "
                "(OCR) on the same 60-day clock for breaches of 500+ individuals, and "
                "annually for smaller breaches."
            ),
            evidence=["No '60 day', 'HHS', or 'OCR' timeline markers found"],
            remediation=(
                "1. Adopt compliance_starter_kit/hipaa_breach_response_plan.md.\n"
                "2. Define the breach-discovery timestamp as the trigger for the 60-day clock.\n"
                "3. Document the HHS OCR submission process (breaches of 500+ individuals "
                "via the HHS OCR portal within 60 days; smaller breaches annually).\n"
                "4. Maintain an audit log of clock start, individual notice, media notice, "
                "and HHS submission timestamps.\n"
                "5. Re-run this scan to confirm the check moves to PASS."
            ),
            frameworks=fw,
        )

    evidence = []
    if has_60:
        evidence.append("'60 day' / '60 calendar day' timeline marker present")
    if has_hhs:
        evidence.append("'HHS' / 'OCR' notification target present")
    if plan_files:
        evidence.append(f"Breach plan file(s): {', '.join(plan_files[:3])}")

    if not has_60:
        return CheckResult(
            check_id=check_id, title=title, status=WARN, severity=severity,
            category=CATEGORY,
            details=(
                "HHS/OCR notification target was detected, but the explicit 60-day "
                "notification clock required by \u00a7164.404(a) and \u00a7164.408 was not "
                "found in the breach response plan."
            ),
            evidence=evidence,
            remediation=(
                "1. Add an explicit '60 calendar days from discovery' timeline to your "
                "breach response plan.\n"
                "2. Reference 45 CFR \u00a7164.404(a) and \u00a7164.408 in the plan.\n"
                "3. Re-run this scan to confirm the check moves to PASS."
            ),
            frameworks=fw,
        )

    return CheckResult(
        check_id=check_id, title=title, status=PASS, severity=severity,
        category=CATEGORY,
        details=(
            "60-day HHS OCR breach-notification clock process detected in the "
            "breach response plan."
        ),
        evidence=evidence,
        frameworks=fw,
    )


def check_hipaa_013(ctx: ScanContext) -> CheckResult:
    """AI-HIPAA-013 \u2014 Individual Notification content & templates (45 CFR \u00a7164.404(b))."""
    check_id = "AI-HIPAA-013"
    title = "Individual Breach Notification Templates and Process"
    severity = "HIGH"

    all_text = _all_text(ctx)
    hits = [r.pattern for r in _INDIVIDUAL_RE if r.search(all_text)]
    plan_files = _has_breach_plan_file(ctx)

    fw = {
        "HIPAA": "45 CFR \u00a7164.404(b)",
        "HITECH Act": "\u00a713402(e)",
        "NIST 800-53": "IR-6",
        "NIST AI RMF": "MEASURE 2.9",
    }

    if not hits:
        return CheckResult(
            check_id=check_id, title=title, status=WARN, severity=severity,
            category=CATEGORY,
            details=(
                "No individual-notification template or process detected. "
                "45 CFR \u00a7164.404(b) requires that notice to affected individuals be "
                "written in plain language and include: a description of the breach, the "
                "types of information involved, steps individuals can take to protect "
                "themselves, what the organisation is doing in response, and contact "
                "procedures. Notice must be provided by first-class mail (or email if "
                "the individual agreed to electronic notice)."
            ),
            evidence=["No individual_notification, notification_template, or required-content markers found"],
            remediation=(
                "1. Add an individual notification template to hipaa_breach_response_plan.md.\n"
                "2. Include all \u00a7164.404(b) required elements: breach description, data "
                "types, protective steps, organisational response, and contact procedures.\n"
                "3. Specify delivery: first-class mail to the last known address, or email "
                "where the individual agreed to electronic notice.\n"
                "4. For 10+ individuals in a state/jurisdiction, satisfy the substitute-"
                "notice requirement (\u00a7164.404(c)).\n"
                "5. Re-run this scan to confirm the check moves to PASS."
            ),
            frameworks=fw,
        )

    evidence = [f"Individual-notification markers matched: {', '.join(hits[:4])}"]
    if plan_files:
        evidence.append(f"Breach plan file(s): {', '.join(plan_files[:3])}")
    return CheckResult(
        check_id=check_id, title=title, status=PASS, severity=severity,
        category=CATEGORY,
        details=(
            "Individual breach-notification template and \u00a7164.404(b) required-content "
            "markers detected in the breach response plan."
        ),
        evidence=evidence,
        frameworks=fw,
    )


def check_hipaa_014(ctx: ScanContext) -> CheckResult:
    """AI-HIPAA-014 \u2014 Media Notification for 500+ resident breaches (45 CFR \u00a7164.406)."""
    check_id = "AI-HIPAA-014"
    title = "Media Notification Process (500+ Resident Breaches)"
    severity = "HIGH"

    all_text = _all_text(ctx)
    hits = [r.pattern for r in _MEDIA_RE if r.search(all_text)]
    has_500 = bool(re.search(r'(?i)500', all_text))
    plan_files = _has_breach_plan_file(ctx)

    fw = {
        "HIPAA": "45 CFR \u00a7164.406",
        "HITECH Act": "\u00a713402(e)(3)",
        "NIST 800-53": "IR-6",
        "NIST AI RMF": "MEASURE 2.9",
    }

    if not hits:
        return CheckResult(
            check_id=check_id, title=title, status=WARN, severity=severity,
            category=CATEGORY,
            details=(
                "No media-notification process detected. 45 CFR \u00a7164.406 requires that "
                "for a breach affecting more than 500 residents of a state or jurisdiction, "
                "the covered entity notify prominent media outlets serving that state or "
                "jurisdiction without unreasonable delay and no later than 60 calendar days "
                "after discovery of the breach."
            ),
            evidence=["No media_notification, 500+ residents, or prominent-media markers found"],
            remediation=(
                "1. Add a media-notification section to hipaa_breach_response_plan.md.\n"
                "2. Define the 500+-resident threshold per state/jurisdiction.\n"
                "3. Identify prominent media outlets per state/jurisdiction in advance.\n"
                "4. Provide a press-release template that mirrors the \u00a7164.404(b) "
                "individual-notice content.\n"
                "5. Re-run this scan to confirm the check moves to PASS."
            ),
            frameworks=fw,
        )

    evidence = [f"Media-notification markers matched: {', '.join(hits[:3])}"]
    if has_500:
        evidence.append("'500' threshold reference present")
    if plan_files:
        evidence.append(f"Breach plan file(s): {', '.join(plan_files[:3])}")
    return CheckResult(
        check_id=check_id, title=title, status=PASS, severity=severity,
        category=CATEGORY,
        details=(
            "Media-notification process for 500+-resident breaches detected in the "
            "breach response plan (\u00a7164.406)."
        ),
        evidence=evidence,
        frameworks=fw,
    )


def run_all(ctx: ScanContext) -> list:
    return [
        check_hipaa_011(ctx),
        check_hipaa_012(ctx),
        check_hipaa_013(ctx),
        check_hipaa_014(ctx),
    ]
