"""
AI-HIPAA-RA — HIPAA Security Risk Analysis (45 CFR §164.308(a)(1)(ii)(A))

Implements the annual OCR-mandated Security Risk Analysis as a structured,
questionnaire-driven assessment. Produces a risk register (threat ×
vulnerability × likelihood × impact × control gap × treatment) and an
evidence artifact — the first thing an OCR inspector asks for.

The check is NOT a simple PASS/FAIL. It returns a structured report in the
CheckResult details (JSON-serializable) and writes an evidence artifact to
output/artifacts/hipaa_security_risk_analysis.json.

Inputs (all optional):
  - Answers file placed in the target directory as
    `hipaa_risk_answers.json` (or .yaml/.yml). Schema:
      {
        "assessor": "Name / role",
        "assessment_date": "YYYY-MM-DD",
        "scope": "Which AI systems / ePHI flows are in scope",
        "answers": {
          "q1": "yes|no|partial|unknown",
          ...
        }
      }
  - If no answers file is present, the module falls back to control
    evidence detected by scanning the target (config/source/deploy files)
    and marks answers as "detected" / "not_detected" so the assessment is
    still complete and evidence-backed.

The CheckResult status:
  PASS  — assessment is complete and no high/critical residual risks remain
  WARN  — assessment complete but residual high risks remain, or some answers unknown
  FAIL  — assessment could not be completed (no scope / no ePHI handling detected)
"""
import json
import os
import re
from datetime import date
from pathlib import Path
from . import CheckResult, PASS, FAIL, WARN, SKIP
from connectors.config_connector import ScanContext

CATEGORY = "AI-HIPAA-RA"

# Question bank — each question maps to a HIPAA Security Rule safeguard and
# contributes a threat/vulnerability/control-gap row when answered unfavorably.
QUESTION_BANK = [
    {
        "id": "q1",
        "safeguard": "§164.308(a)(1)(ii)(A) Risk Analysis",
        "prompt": "Has a documented risk analysis been performed for all AI systems handling ePHI in the last 12 months?",
        "threat": "Undiscovered ePHI exposure paths in AI pipelines",
        "vulnerability": "No current inventory of AI-ePHI flows",
        "controls": ["AI-HIPAA-001", "AI-HIPAA-002"],
    },
    {
        "id": "q2",
        "safeguard": "§164.312(a)(1) Access Control",
        "prompt": "Does every AI system access ePHI under a unique identified user/service principal with emergency access and automatic logoff?",
        "threat": "Unauthorized ePHI access via shared or compromised AI credentials",
        "vulnerability": "Shared accounts / no auto-logoff on AI surfaces",
        "controls": ["AI-HIPAA-001"],
    },
    {
        "id": "q3",
        "safeguard": "§164.312(b) Audit Controls",
        "prompt": "Are all AI accesses to ePHI recorded in a tamper-evident audit log retained per policy?",
        "threat": "Undetected unauthorized AI access to ePHI",
        "vulnerability": "No audit logging on AI/ePHI access",
        "controls": ["AI-HIPAA-002"],
    },
    {
        "id": "q4",
        "safeguard": "§164.312(c)(1) Integrity Controls",
        "prompt": "Are integrity controls (checksums/HMAC/validation) applied to ePHI before and after AI processing?",
        "threat": "Unauthorized alteration of ePHI by AI pipeline",
        "vulnerability": "No integrity verification on AI I/O",
        "controls": ["AI-HIPAA-003"],
    },
    {
        "id": "q5",
        "safeguard": "§164.312(d) Authentication",
        "prompt": "Is person/entity authentication (with MFA for humans) enforced for all AI access to ePHI?",
        "threat": "Impersonation / credential theft to access ePHI via AI",
        "vulnerability": "Weak or no authentication on AI endpoints",
        "controls": ["AI-HIPAA-004"],
    },
    {
        "id": "q6",
        "safeguard": "§164.312(e)(1) Transmission Security",
        "prompt": "Is ePHI encrypted in transit (TLS 1.2+) to and from all AI systems?",
        "threat": "Interception of ePHI in transit to/from AI",
        "vulnerability": "Plaintext transport for ePHI",
        "controls": ["AI-HIPAA-005"],
    },
    {
        "id": "q7",
        "safeguard": "§164.312(a)(2)(iv) Encryption at Rest",
        "prompt": "Are all ePHI stores used by AI (DB, vector store, cache, object store) encrypted at rest?",
        "threat": "Theft of ePHI from a datastore used by AI",
        "vulnerability": "Unencrypted ePHI datastore",
        "controls": ["AI-HIPAA-006"],
    },
    {
        "id": "q8",
        "safeguard": "§164.502(b) Minimum Necessary",
        "prompt": "Is each AI tool scoped to access only the minimum necessary PHI for its task?",
        "threat": "Over-disclosure of PHI to AI beyond task need",
        "vulnerability": "No field/row-level scoping on AI data access",
        "controls": ["AI-HIPAA-007"],
    },
    {
        "id": "q9",
        "safeguard": "§164.528 Accounting of Disclosures",
        "prompt": "Are AI-assisted disclosures of PHI to third parties tracked in a disclosure log?",
        "threat": "Inability to account for PHI disclosures on patient request",
        "vulnerability": "No disclosure tracking for AI outputs",
        "controls": ["AI-HIPAA-008"],
    },
    {
        "id": "q10",
        "safeguard": "§164.308(a)(1)(ii)(B) Risk Management Plan",
        "prompt": "Is there a documented risk treatment plan with owners and due dates for identified AI/ePHI risks?",
        "threat": "Identified risks remain unmitigated",
        "vulnerability": "No treatment plan / ownership",
        "controls": [],
    },
]

_LIKELIHOOD = {"yes": 1, "partial": 2, "unknown": 3, "no": 4, "not_detected": 4, "detected": 1}
_IMPACT = 4  # ePHI impact is High by default per OCR guidance
_RISK_LEVEL = {1: "Low", 2: "Low", 3: "Moderate", 4: "High", 5: "High", 6: "High",
               8: "Critical", 9: "Critical", 12: "Critical", 16: "Critical"}


def _risk_level(score: int) -> str:
    if score >= 12:
        return "Critical"
    if score >= 8:
        return "High"
    if score >= 5:
        return "Moderate"
    if score >= 2:
        return "Low"
    return "Low"


def _detected_answer(ctx: ScanContext, qid: str) -> str:
    """Fallback: derive an answer from control evidence in scanned files."""
    text = '\n'.join(ctx.files.values())
    patterns = {
        "q1": [r'(?i)\brisk[_\s-]?analy(?:sis|zed)\b', r'(?i)\bsecurity[_\s-]?risk\b', r'(?i)\bhipaa[_\s-]?risk\b'],
        "q2": [r'(?i)\buser[_\s-]?id\b', r'(?i)\bbreak[_\s-]?glass\b', r'(?i)auto[_\s-]?logoff'],
        "q3": [r'(?i)audit[_\s-]?log', r'(?i)\bai[_\s-]?access[_\s-]?log'],
        "q4": [r'(?i)integrity[_\s-]?check', r'(?i)checksum', r'(?i)hmac'],
        "q5": [r'(?i)\bmfa\b', r'(?i)\boauth\b', r'(?i)\bjwt\b'],
        "q6": [r'(?i)\bhttps://', r'(?i)\btls\b'],
        "q7": [r'(?i)encrypt(?:ion)?[_\s-]?at[_\s-]?rest', r'(?i)\bkms\b', r'(?i)\baes'],
        "q8": [r'(?i)minimum[_\s-]?necessary', r'(?i)least[_\s-]?privilege', r'(?i)data[_\s-]?minimi'],
        "q9": [r'(?i)disclosure[_\s-]?log', r'(?i)accounting[_\s-]?of[_\s-]?disclosures'],
        "q10": [r'(?i)\brisk[_\s-]?treatment\b', r'(?i)\btreatment[_\s-]?plan\b', r'(?i)\bremediation[_\s-]?plan\b'],
    }
    pats = patterns.get(qid)
    if not pats:
        return "unknown"
    if any(re.search(p, text) for p in pats):
        return "detected"
    return "not_detected"


def _load_answers(ctx: ScanContext) -> dict:
    """Load hipaa_risk_answers.json|yaml|yml from target dir. Returns {} if absent."""
    root = Path(ctx.target_dir)
    for name in ("hipaa_risk_answers.json", "hipaa_risk_answers.yaml", "hipaa_risk_answers.yml"):
        p = root / name
        if p.is_file():
            try:
                raw = p.read_text(encoding='utf-8')
                if name.endswith(('.yaml', '.yml')):
                    try:
                        import yaml
                        return yaml.safe_load(raw) or {}
                    except ImportError:
                        return {}
                return json.loads(raw)
            except Exception:
                return {}
    return {}


def _write_artifact(artifact: dict, ctx: ScanContext) -> str:
    """Write the evidence artifact to output/artifacts/. Returns the path or ''."""
    try:
        base = Path(__file__).resolve().parent.parent / 'output' / 'artifacts'
        base.mkdir(parents=True, exist_ok=True)
        out = base / 'hipaa_security_risk_analysis.json'
        out.write_text(json.dumps(artifact, indent=2, default=str), encoding='utf-8')
        return str(out)
    except Exception:
        return ""


def run_security_risk_analysis(ctx: ScanContext) -> CheckResult:
    """AI-HIPAA-RA: HIPAA Security Risk Analysis (structured assessment)."""
    check_id = "AI-HIPAA-RA"
    title = "HIPAA Security Risk Analysis (§164.308(a)(1)(ii)(A)) — annual OCR-mandated assessment"
    severity = "HIGH"
    fw = {"HIPAA": "45 CFR §164.308(a)(1)(ii)(A)", "NIST AI RMF": "GOVERN 1.2, MAP 1.5"}

    if not ctx.files:
        return CheckResult(check_id, title, SKIP, severity, CATEGORY,
                           "No files scanned. Risk analysis requires a target directory with AI/ePHI config.",
                           remediation="Point --target at the AI deployment directory.",
                           frameworks=fw)

    answers_doc = _load_answers(ctx)
    answers = answers_doc.get('answers', {}) if isinstance(answers_doc, dict) else {}
    use_fallback = not answers
    scope = answers_doc.get('scope', '') if isinstance(answers_doc, dict) else ''
    assessor = answers_doc.get('assessor', '') if isinstance(answers_doc, dict) else ''
    assessment_date = answers_doc.get('assessment_date', date.today().isoformat()) if isinstance(answers_doc, dict) else date.today().isoformat()

    risk_register = []
    control_gaps = []
    unknown_count = 0
    high_or_critical = 0

    for q in QUESTION_BANK:
        ans = answers.get(q["id"])
        if ans is None and use_fallback:
            ans = _detected_answer(ctx, q["id"])
        if ans is None:
            ans = "unknown"
        ans = str(ans).lower().strip()
        likelihood = _LIKELIHOOD.get(ans, 3)
        score = likelihood * _IMPACT
        level = _risk_level(score)
        if ans == "unknown":
            unknown_count += 1
        if level in ("High", "Critical"):
            high_or_critical += 1
            control_gaps.append({
                "question_id": q["id"],
                "safeguard": q["safeguard"],
                "gap": q["vulnerability"],
                "controls": q["controls"],
                "residual_risk": level,
            })
        risk_register.append({
            "question_id": q["id"],
            "safeguard": q["safeguard"],
            "prompt": q["prompt"],
            "answer": ans,
            "threat": q["threat"],
            "vulnerability": q["vulnerability"],
            "likelihood": {1: "Low", 2: "Low", 3: "Moderate", 4: "High"}.get(likelihood, "Moderate"),
            "impact": "High",
            "risk_score": score,
            "risk_level": level,
            "treatment": _treatment_for(ans, q, level),
        })

    treatment_plan = []
    for gap in control_gaps:
        treatment_plan.append({
            "gap": gap["gap"],
            "safeguard": gap["safeguard"],
            "recommended_treatment": "Implement / verify control and re-test within 90 days",
            "owner": "TBD — assign to Security Officer",
            "due_date": "TBD — within 90 days of assessment",
            "related_checks": gap["controls"],
        })

    artifact = {
        "check_id": check_id,
        "title": title,
        "assessment_date": assessment_date,
        "assessor": assessor or "TBD",
        "scope": scope or "All AI systems handling ePHI in the scanned target (auto-scoped)",
        "methodology": "Questionnaire-driven per OCR/HHS guidance; answers sourced from hipaa_risk_answers.json or auto-detected from target config/source/deploy files.",
        "evidence_source": "hipaa_risk_answers.json" if not use_fallback else "auto-detected from scanned files",
        "risk_register": risk_register,
        "control_gaps": control_gaps,
        "treatment_plan": treatment_plan,
        "summary": {
            "total_findings": len(risk_register),
            "high_or_critical_residual": high_or_critical,
            "unknown_answers": unknown_count,
            "overall_status": "PASS" if high_or_critical == 0 and unknown_count == 0 else
                              ("WARN" if high_or_critical > 0 or unknown_count > 0 else "PASS"),
        },
    }

    artifact_path = _write_artifact(artifact, ctx)
    evidence = [f"Risk register: {len(risk_register)} findings",
                f"High/Critical residual risks: {high_or_critical}",
                f"Unknown answers: {unknown_count}",
                f"Evidence artifact: {artifact_path or 'write failed (see output/artifacts/)'}"]
    evidence.extend([f"{r['question_id']}: {r['risk_level']} ({r['answer']})" for r in risk_register[:6]])

    details = (
        f"HIPAA Security Risk Analysis complete. "
        f"{len(risk_register)} safeguards assessed; {high_or_critical} high/critical residual risks; "
        f"{unknown_count} unknown. Artifact: {artifact_path or 'not written'}."
    )

    if high_or_critical == 0 and unknown_count == 0:
        status = PASS
        details = "Security Risk Analysis complete — no high/critical residual risks. Evidence artifact generated."
    elif high_or_critical == 0 and unknown_count > 0:
        status = WARN
        details = (f"Security Risk Analysis complete but {unknown_count} safeguard(s) are unknown — "
                   "complete the questionnaire to finalize. Evidence artifact generated.")
    else:
        status = WARN
        details = (f"Security Risk Analysis complete — {high_or_critical} high/critical residual risk(s) "
                   f"require a treatment plan with owners and due dates. Evidence artifact generated.")

    remediation = (
        "1. Review the risk register in the evidence artifact (output/artifacts/hipaa_security_risk_analysis.json).\n"
        "2. Assign an owner and due date (<=90 days) to each treatment-plan item.\n"
        "3. Re-run this assessment after treatments are complete; document the re-test.\n"
        "4. Retain the artifact for 6 years per HIPAA record-retention expectations.\n"
        "5. To provide explicit answers, create hipaa_risk_answers.json in the target directory.\n"
        "Reference: 45 CFR §164.308(a)(1)(ii)(A); OCR Audit Protocol K000–K007."
    ) if status != PASS else "Retain the evidence artifact for at least 6 years. Re-assess annually or after significant change."

    return CheckResult(check_id, title, status, severity, CATEGORY,
                       details, evidence=evidence, remediation=remediation, frameworks=fw)


def _treatment_for(ans: str, q: dict, level: str) -> str:
    if ans in ("yes", "detected"):
        return "Maintain control; re-verify at next annual assessment."
    if ans == "partial":
        return f"Remediate gap ({q['vulnerability']}); complete implementation within 90 days."
    if ans == "unknown":
        return "Complete the questionnaire to determine residual risk."
    return f"Implement control per {q['safeguard']}; mitigate {q['vulnerability']} within 90 days."


def run_all(ctx: ScanContext) -> list:
    return [run_security_risk_analysis(ctx)]
