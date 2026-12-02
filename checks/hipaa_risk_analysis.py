"""Draft HIPAA risk questionnaire, not a completed legal risk assessment.

Ordinary scans never write artifacts. Human statements and source keywords do
not verify control effectiveness. Free-text inputs are not returned in findings.
"""
import json
from datetime import date
from pathlib import Path
from . import CheckResult, WARN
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

_LIKELIHOOD = {"yes": 1, "partial": 2, "no": 4}
_IMPACT = 4  # Provisional planning assumption, not a measured impact.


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


def _load_answers(ctx: ScanContext) -> dict:
    """Read inputs without echoing parse errors or input content to findings."""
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


def build_draft_assessment(ctx: ScanContext) -> dict:
    """Return a minimized, unverified questionnaire and draft risk register.

    Input schema: scope/assessor/date strings, all q1..q10 answers with exact
    yes/no/partial/unknown enums, and optional question-keyed evidence strings.
    Unknown fields and malformed values invalidate the questionnaire as a whole.
    Evidence references are self-declared, never independent verification.
    """
    doc = _load_answers(ctx)
    qids = {q['id'] for q in QUESTION_BANK}
    allowed = {'scope', 'assessor', 'assessment_date', 'answers', 'evidence'}
    valid = isinstance(doc, dict) and not (set(doc) - allowed)
    answers = doc.get('answers', {}) if isinstance(doc, dict) else {}
    evidence = doc.get('evidence', {}) if isinstance(doc, dict) else {}
    valid = valid and isinstance(answers, dict) and set(answers) == qids
    valid = valid and all(isinstance(a, str) and a in {'yes', 'no', 'partial', 'unknown'}
                          for a in answers.values())
    valid = valid and isinstance(evidence, dict) and not (set(evidence) - qids)
    valid = valid and all(isinstance(e, str) and 0 < len(e.strip()) <= 2048
                          for e in evidence.values())
    provided = {}
    for key in ('scope', 'assessor', 'assessment_date'):
        value = doc.get(key) if isinstance(doc, dict) else None
        provided[key + '_provided'] = isinstance(value, str) and 0 < len(value.strip()) <= 2048
        if value is not None and not provided[key + '_provided']:
            valid = False
    if provided['assessment_date_provided']:
        try:
            if date.fromisoformat(doc['assessment_date']).isoformat() != doc['assessment_date']:
                valid = False
        except ValueError:
            valid = False
    rows = []
    for q in QUESTION_BANK:
        answer = answers[q['id']] if valid else 'unknown'
        likelihood = _LIKELIHOOD.get(answer)
        rows.append({
            **q, 'question_id': q['id'], 'answer': answer, 'verification_status': 'UNVERIFIED',
            'evidence_provided': bool(valid and q['id'] in evidence),
            'likelihood': likelihood, 'impact': 'High',
            'risk_score': likelihood * _IMPACT if likelihood else None,
            'risk_level': _risk_level(likelihood * _IMPACT) if likelihood else 'Unverified',
            'treatment': _treatment_for(answer, q),
        })
    gaps = [r for r in rows if r['answer'] != 'yes']
    return {
        'check_id': 'AI-HIPAA-RA', 'assessment_status': 'DRAFT',
        'verification_status': 'UNVERIFIED', 'overall_status': WARN,
        'questionnaire_valid': bool(valid), **provided,
        'evidence_complete': bool(valid and set(evidence) == qids),
        'methodology': 'Self-declared answers only; scores are provisional, not verified residual risk.',
        'limitations': 'Not a completed OCR risk analysis or a legal compliance determination.',
        'risk_register': rows, 'control_gaps': gaps,
        'summary': {'overall_status': WARN, 'total_questions': len(rows),
                    'unknown_answers': sum(r['answer'] == 'unknown' for r in rows)},
        'treatment_plan': [{'question_id': r['id'], 'owner': 'TBD', 'due_date': 'TBD',
                            'recommended_treatment': r['treatment']} for r in gaps],
    }


def export_draft_assessment(ctx: ScanContext, destination: str | Path) -> str:
    """Explicit export only. Exclusive private creation; errors propagate."""
    from output.hipaa_evidence_bundle import _write_exclusive
    from uuid import uuid4

    draft = build_draft_assessment(ctx)
    draft['export_id'] = uuid4().hex
    _write_exclusive(destination, json.dumps(draft, indent=2).encode('utf-8'))
    return draft['export_id']


def run_security_risk_analysis(ctx: ScanContext) -> CheckResult:
    """Return a side-effect-free, unverified draft finding, never PASS."""
    check_id = "AI-HIPAA-RA"
    title = "HIPAA Security Risk Analysis Draft (§164.308(a)(1)(ii)(A))"
    severity = "HIGH"
    fw = {"HIPAA": "45 CFR §164.308(a)(1)(ii)(A)", "NIST AI RMF": "GOVERN 1.2, MAP 1.5"}

    draft = build_draft_assessment(ctx)
    return CheckResult(
        check_id, title, WARN, severity, CATEGORY,
        'DRAFT / UNVERIFIED. No completed risk analysis or control effectiveness is established. '
        'No artifact generated; explicit caller export is required.',
        evidence=[f"Risk register: {len(draft['risk_register'])} draft rows",
                  json.dumps(draft, sort_keys=True)],
        remediation='Provide validated answers, explicit scope, assessor, date and supporting evidence; '
                    'obtain qualified human review and assign treatment owners and due dates.',
        frameworks=fw,
    )


def _treatment_for(ans: str, q: dict) -> str:
    if ans == "yes":
        return "Verify self-declared control with supporting evidence and human review."
    if ans == "partial":
        return f"Remediate gap ({q['vulnerability']}); complete implementation within 90 days."
    if ans == "unknown":
        return "Complete the questionnaire to determine residual risk."
    return f"Implement control per {q['safeguard']}; mitigate {q['vulnerability']} within 90 days."


def run_all(ctx: ScanContext) -> list:
    return [run_security_risk_analysis(ctx)]
