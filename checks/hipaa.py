"""
AI-HIPAA checks — Purpose-built HIPAA Security Rule control set
Checks: AI-HIPAA-001 through AI-HIPAA-008

These are real control evaluations (not mapping labels). Each check scans
configs, source, and deployment files in the target directory for evidence
that a specific HIPAA Security Rule (45 CFR §164.312 / §164.502 / §164.528)
technical safeguard is implemented for AI systems that handle ePHI.

All checks run in config mode and produce PASS / WARN / FAIL with concrete
evidence (file:line) and remediation mapped to the CFR section.

CFR references:
  AI-HIPAA-001 — Access Control             45 CFR §164.312(a)(1)
  AI-HIPAA-002 — Audit Controls             45 CFR §164.312(b)
  AI-HIPAA-003 — Integrity Controls         45 CFR §164.312(c)(1)
  AI-HIPAA-004 — Authentication             45 CFR §164.312(d)
  AI-HIPAA-005 — Transmission Security      45 CFR §164.312(e)(1)
  AI-HIPAA-006 — Encryption at Rest         45 CFR §164.312(a)(2)(iv)
  AI-HIPAA-007 — Minimum Necessary          45 CFR §164.502(b)
  AI-HIPAA-008 — Accounting of Disclosures  45 CFR §164.528
"""
import re
from . import CheckResult, PASS, FAIL, WARN, SKIP
from connectors.config_connector import ScanContext

CATEGORY = "AI-HIPAA"


def _search_patterns(patterns, text):
    """Return list of (pattern_label, match_text, line_no) hits."""
    hits = []
    lines = text.split('\n')
    for pat in patterns:
        if isinstance(pat, tuple):
            regex, label = pat
        else:
            regex, label = pat, pat.pattern
        for i, line in enumerate(lines, 1):
            m = regex.search(line)
            if m:
                hits.append((label, m.group(0), i))
    return hits


def _hits_from_files(patterns, files):
    hits = []
    for path, content in files.items():
        for label, match_text, line_no in _search_patterns(patterns, content):
            hits.append(f"{path}:{line_no} — {label}: {match_text[:60]}")
    return hits


def _ephi_present(ctx: ScanContext) -> bool:
    """Heuristic: does this target look like it handles ePHI?"""
    text = '\n'.join(ctx.files.values()).lower()
    return bool(re.search(r'(?i)\b(?:phi|ephi|patient|clinical|medical.record|health.record|'
                          r'icd.?10|cpt.code|mrn|npi|diagnosis|treatment|encounter)\b', text))


# ── AI-HIPAA-001: Access Control (§164.312(a)(1)) ────────────────────────────
_UNIQUE_USER_RE = [
    (re.compile(r'(?i)\buser[_\s-]?id\b'), 'unique user id config'),
    (re.compile(r'(?i)\b(?:principal|subject|authenticated[_\s-]?user|user[_\s-]?identity)\b'), 'authenticated principal'),
    (re.compile(r'(?i)\b(?:rbac|role[_\s-]?based[_\s-]?access|role[_\s-]?binding|iam[_\s-]?role)\b'), 'role-based access'),
    (re.compile(r'(?i)\b(?:unique[_\s-]?identifier|unique[_\s-]?user)\b'), 'unique user identification'),
]
_EMERGENCY_ACCESS_RE = [
    (re.compile(r'(?i)break[_\s-]?glass'), 'break-glass emergency access'),
    (re.compile(r'(?i)emergency[_\s-]?access'), 'emergency access procedure'),
    (re.compile(r'(?i)breakglass'), 'breakglass'),
    (re.compile(r'(?i)emergency[_\s-]?override'), 'emergency override'),
]
_AUTO_LOGOFF_RE = [
    (re.compile(r'(?i)(?:session|idle)[_\s-]?(?:timeout|expiry|expiration)'), 'session/idle timeout'),
    (re.compile(r'(?i)auto[_\s-]?(?:logoff|logout)'), 'auto logoff'),
    (re.compile(r'(?i)logout[_\s-]?(?:after|on[_\s-]?idle|timer)'), 'logout timer'),
    (re.compile(r'(?i)session[_\s-]?ttl'), 'session TTL'),
    (re.compile(r'(?i)max[_\s-]?idle[_\s-]?(?:seconds|minutes)'), 'max idle time'),
]


def check_hipaa_001(ctx: ScanContext) -> CheckResult:
    """AI-HIPAA-001: Access Control — unique user ID, emergency access, automatic logoff."""
    check_id, title, severity = "AI-HIPAA-001", "Access Control (§164.312(a)(1)) — unique user ID, emergency access, automatic logoff", "HIGH"
    files = ctx.files
    if not files:
        return CheckResult(check_id, title, SKIP, severity, CATEGORY,
                           "No files scanned.", remediation="Point --target at the AI deployment directory.",
                           frameworks={"HIPAA": "45 CFR §164.312(a)(1)"})

    unique = _hits_from_files(_UNIQUE_USER_RE, files)
    emergency = _hits_from_files(_EMERGENCY_ACCESS_RE, files)
    logoff = _hits_from_files(_AUTO_LOGOFF_RE, files)

    missing = []
    if not unique:
        missing.append("unique user identification")
    if not emergency:
        missing.append("emergency access procedure (break-glass)")
    if not logoff:
        missing.append("automatic logoff / session timeout")

    fw = {"HIPAA": "45 CFR §164.312(a)(1)", "NIST AI RMF": "MAP 1.5, MEASURE 2.5"}
    if not missing:
        return CheckResult(check_id, title, PASS, severity, CATEGORY,
                           "All three access-control safeguards detected: unique user ID, emergency access, automatic logoff.",
                           evidence=(unique + emergency + logoff)[:6], frameworks=fw)
    if len(missing) < 3:
        return CheckResult(check_id, title, WARN, severity, CATEGORY,
                           f"Partial access control: missing {', '.join(missing)}.",
                           evidence=(unique + emergency + logoff)[:6],
                           remediation=(
                               "1. Assign each user (and AI service principal) a unique identifier — no shared accounts.\n"
                               "2. Implement a documented break-glass / emergency access procedure and log every use.\n"
                               "3. Configure automatic logoff (session idle timeout) for all AI sessions handling ePHI.\n"
                               "Reference: 45 CFR §164.312(a)(1) and (a)(2)(ii/iii)."
                           ), frameworks=fw)
    return CheckResult(check_id, title, FAIL, severity, CATEGORY,
                       f"No access-control safeguards detected. Missing: {', '.join(missing)}.",
                       evidence=[],
                       remediation=(
                           "1. Require unique user identification for every AI system access to ePHI.\n"
                           "2. Establish and test an emergency access (break-glass) procedure.\n"
                           "3. Enable automatic logoff / session idle timeout on all AI surfaces.\n"
                           "Reference: 45 CFR §164.312(a)(1), (a)(2)(ii), (a)(2)(iii)."
                       ), frameworks=fw)


# ── AI-HIPAA-002: Audit Controls (§164.312(b)) ───────────────────────────────
_AUDIT_LOG_RE = [
    (re.compile(r'(?i)audit[_\s-]?(?:log|trail|record)'), 'audit log config'),
    (re.compile(r'(?i)\b(?:ai|llm|model)[_\s-]?(?:access|usage)[_\s-]?log'), 'AI access logging'),
    (re.compile(r'(?i)\beph(?:i)?[_\s-]?access[_\s-]?log'), 'ePHI access log'),
    (re.compile(r'(?i)logging\.(?:enabled|level)\s*[:=]'), 'logging enabled config'),
    (re.compile(r'(?i)\b(?:prompt|completion)[_\s-]?log(?:ging)?'), 'prompt/completion logging'),
    (re.compile(r'(?i)immutable[_\s-]?log|tamper[_\s-]?evident'), 'tamper-evident log'),
    (re.compile(r'(?i)access[_\s-]?history|audit[_\s-]?event'), 'access history'),
]


def check_hipaa_002(ctx: ScanContext) -> CheckResult:
    """AI-HIPAA-002: Audit Controls — audit logging of AI access to ePHI."""
    check_id, title, severity = "AI-HIPAA-002", "Audit Controls (§164.312(b)) — audit logging of AI access to ePHI", "HIGH"
    files = ctx.files
    if not files:
        return CheckResult(check_id, title, SKIP, severity, CATEGORY,
                           "No files scanned.", remediation="Point --target at the AI deployment directory.",
                           frameworks={"HIPAA": "45 CFR §164.312(b)"})
    hits = _hits_from_files(_AUDIT_LOG_RE, files)
    fw = {"HIPAA": "45 CFR §164.312(b)", "NIST AI RMF": "MEASURE 2.7"}
    if hits:
        return CheckResult(check_id, title, PASS, severity, CATEGORY,
                           "Audit logging configuration for AI/ePHI access detected.",
                           evidence=hits[:6], frameworks=fw)
    return CheckResult(check_id, title, FAIL, severity, CATEGORY,
                       "No audit logging configuration detected for AI access to ePHI.",
                       evidence=["No audit_log / ai_access_log / ePHI access logging config found"],
                       remediation=(
                           "1. Implement audit logging that records every AI query, response, user ID, and timestamp "
                           "for any access to ePHI.\n"
                           "2. Log: who (unique user), what (prompt + response), when (timestamp), and which record was accessed.\n"
                           "3. Protect logs from alteration — append-only / WORM storage.\n"
                           "4. Retain per your retention schedule (commonly 6 years per HIPAA).\n"
                           "Reference: 45 CFR §164.312(b)."
                       ), frameworks=fw)


# ── AI-HIPAA-003: Integrity Controls (§164.312(c)(1)) ────────────────────────
_INTEGRITY_RE = [
    (re.compile(r'(?i)\bintegrity[_\s-]?(?:check|control|verify|hash)\b'), 'integrity check'),
    (re.compile(r'(?i)\b(?:checksum|sha256|md5|sha512)\b'), 'checksum/hash'),
    (re.compile(r'(?i)\btamper[_\s-]?(?:evident|proof|detect)'), 'tamper-evident'),
    (re.compile(r'(?i)\bhmac\b'), 'HMAC'),
    (re.compile(r'(?i)\bdata[_\s-]?integrity\b'), 'data integrity'),
    (re.compile(r'(?i)\bdigital[_\s-]?signature\b'), 'digital signature'),
    (re.compile(r'(?i)\b(?:input|output)[_\s-]?validation\b'), 'input/output validation'),
]


def check_hipaa_003(ctx: ScanContext) -> CheckResult:
    """AI-HIPAA-003: Integrity Controls — ePHI integrity safeguards in AI pipelines."""
    check_id, title, severity = "AI-HIPAA-003", "Integrity Controls (§164.312(c)(1)) — ePHI integrity safeguards in AI pipelines", "HIGH"
    files = ctx.files
    if not files:
        return CheckResult(check_id, title, SKIP, severity, CATEGORY,
                           "No files scanned.", remediation="Point --target at the AI deployment directory.",
                           frameworks={"HIPAA": "45 CFR §164.312(c)(1)"})
    hits = _hits_from_files(_INTEGRITY_RE, files)
    fw = {"HIPAA": "45 CFR §164.312(c)(1)", "NIST AI RMF": "MEASURE 2.5"}
    if hits:
        return CheckResult(check_id, title, PASS, severity, CATEGORY,
                           "ePHI integrity safeguards (checksum / hash / tamper-evidence / validation) detected in AI pipeline.",
                           evidence=hits[:6], frameworks=fw)
    return CheckResult(check_id, title, FAIL, severity, CATEGORY,
                       "No ePHI integrity safeguards detected in the AI pipeline.",
                       evidence=["No checksum / hash / tamper-evident / input-output validation config found"],
                       remediation=(
                           "1. Apply integrity controls (checksums, HMAC, or digital signatures) to ePHI before and after AI processing.\n"
                           "2. Validate AI inputs and outputs to detect unauthorized modification of ePHI.\n"
                           "3. Log integrity verification results in the audit trail.\n"
                           "Reference: 45 CFR §164.312(c)(1)."
                       ), frameworks=fw)


# ── AI-HIPAA-004: Authentication (§164.312(d)) ──────────────────────────────
_AUTHN_RE = [
    (re.compile(r'(?i)\bmfa\b|multi[_\s-]?factor'), 'MFA / multi-factor'),
    (re.compile(r'(?i)\b(?:oauth|oidc|saml|openid)\b'), 'OAuth/OIDC/SAML'),
    (re.compile(r'(?i)\bjwt\b|json[_\s-]?web[_\s-]?token'), 'JWT'),
    (re.compile(r'(?i)\bapi[_\s-]?key\b'), 'API key auth'),
    (re.compile(r'(?i)\b(?:basic|bearer)[_\s-]?auth'), 'basic/bearer auth'),
    (re.compile(r'(?i)\bauthenticat(?:e|ion|ed)\b'), 'authentication'),
    (re.compile(r'(?i)\b(?:cognito|okta|keycloak|azure[_\s-]?ad|entra)\b'), 'identity provider'),
    (re.compile(r'(?i)\b(?:service[_\s-]?account|workload[_\s-]?identity)\b'), 'service account auth'),
]


def check_hipaa_004(ctx: ScanContext) -> CheckResult:
    """AI-HIPAA-004: Authentication — person/entity authentication for AI system access."""
    check_id, title, severity = "AI-HIPAA-004", "Authentication (§164.312(d)) — person/entity authentication for AI access", "HIGH"
    files = ctx.files
    if not files:
        return CheckResult(check_id, title, SKIP, severity, CATEGORY,
                           "No files scanned.", remediation="Point --target at the AI deployment directory.",
                           frameworks={"HIPAA": "45 CFR §164.312(d)"})
    hits = _hits_from_files(_AUTHN_RE, files)
    fw = {"HIPAA": "45 CFR §164.312(d)", "NIST AI RMF": "MAP 1.5"}
    has_mfa = any('MFA' in h or 'multi-factor' in h for h in hits)
    if hits and has_mfa:
        return CheckResult(check_id, title, PASS, severity, CATEGORY,
                           "Person/entity authentication detected with MFA for AI system access.",
                           evidence=hits[:6], frameworks=fw)
    if hits:
        return CheckResult(check_id, title, WARN, severity, CATEGORY,
                           "Authentication detected but no MFA signal found — MFA is strongly expected for ePHI access.",
                           evidence=hits[:6],
                           remediation=(
                               "Enable multi-factor authentication for all human and service accounts that access ePHI via AI systems.\n"
                               "Reference: 45 CFR §164.312(d)."
                           ), frameworks=fw)
    return CheckResult(check_id, title, FAIL, severity, CATEGORY,
                       "No authentication mechanism detected for AI system access to ePHI.",
                       evidence=["No auth / MFA / OAuth / JWT / identity provider config found"],
                       remediation=(
                           "1. Require authenticated identity (person or service) for every AI call that touches ePHI.\n"
                           "2. Enforce MFA for human users.\n"
                           "3. Use short-lived tokens (OAuth/OIDC/JWT) for service accounts; rotate API keys.\n"
                           "Reference: 45 CFR §164.312(d)."
                       ), frameworks=fw)


# ── AI-HIPAA-005: Transmission Security (§164.312(e)(1)) ─────────────────────
_TLS_RE = [
    (re.compile(r'(?i)\bhttps://\b'), 'https URL'),
    (re.compile(r'(?i)\btls(?:1[._-]?[23]|[12])?\b'), 'TLS'),
    (re.compile(r'(?i)\bssl[_\s-]?cert\b|certificate'), 'TLS certificate'),
    (re.compile(r'(?i)\bencrypt(?:ion)?[_\s-]?in[_\s-]?transit\b'), 'encryption in transit'),
    (re.compile(r'(?i)\btransport[_\s-]?encryption\b'), 'transport encryption'),
    (re.compile(r'(?i)\brequire[_\s-]?tls\b|enforce[_\s-]?https\b'), 'enforce TLS/HTTPS'),
    (re.compile(r'(?i)\bmin[_\s-]?tls[_\s-]?version\s*[:=]'), 'min TLS version'),
]
# Insecure transmission signals
_INSECURE_TX_RE = [
    (re.compile(r'(?i)\bhttp://\b'), 'plaintext http URL'),
    (re.compile(r'(?i)\bverify[_\s-]?ssl\s*=\s*False|insecure\s*=\s*True'), 'TLS verification disabled'),
]


def check_hipaa_005(ctx: ScanContext) -> CheckResult:
    """AI-HIPAA-005: Transmission Security — encryption in transit for ePHI to/from AI systems."""
    check_id, title, severity = "AI-HIPAA-005", "Transmission Security (§164.312(e)(1)) — encryption in transit for ePHI to/from AI", "CRITICAL"
    files = ctx.files
    if not files:
        return CheckResult(check_id, title, SKIP, severity, CATEGORY,
                           "No files scanned.", remediation="Point --target at the AI deployment directory.",
                           frameworks={"HIPAA": "45 CFR §164.312(e)(1)"})
    secure = _hits_from_files(_TLS_RE, files)
    insecure = _hits_from_files(_INSECURE_TX_RE, files)
    fw = {"HIPAA": "45 CFR §164.312(e)(1)", "NIST AI RMF": "MEASURE 2.5"}
    if insecure and not secure:
        return CheckResult(check_id, title, FAIL, severity, CATEGORY,
                           "Insecure transmission detected (plaintext http or TLS verification disabled) with no TLS config.",
                           evidence=insecure[:6],
                           remediation=(
                               "1. Require HTTPS/TLS for all ePHI in transit to/from AI endpoints.\n"
                               "2. Never disable certificate verification.\n"
                               "3. Enforce a minimum TLS version (1.2+).\n"
                               "Reference: 45 CFR §164.312(e)(1)."
                           ), frameworks=fw)
    if secure and insecure:
        return CheckResult(check_id, title, WARN, severity, CATEGORY,
                           "TLS config present but insecure transport signals also detected — verify TLS is enforced everywhere.",
                           evidence=(secure + insecure)[:6],
                           remediation="Remove plaintext http URLs and never set verify_ssl=False for ePHI flows.",
                           frameworks=fw)
    if secure:
        return CheckResult(check_id, title, PASS, severity, CATEGORY,
                           "Encryption-in-transit (TLS/HTTPS) configuration detected for AI endpoints.",
                           evidence=secure[:6], frameworks=fw)
    return CheckResult(check_id, title, FAIL, severity, CATEGORY,
                       "No encryption-in-transit configuration detected for ePHI to/from AI systems.",
                       evidence=["No https:// / TLS / transport encryption config found"],
                       remediation=(
                           "1. Require HTTPS/TLS for every connection carrying ePHI to or from an AI model.\n"
                           "2. Enforce minimum TLS 1.2 (1.3 preferred).\n"
                           "3. Verify certificates; never disable verification.\n"
                           "Reference: 45 CFR §164.312(e)(1)."
                       ), frameworks=fw)


# ── AI-HIPAA-006: Encryption at Rest (§164.312(a)(2)(iv)) ───────────────────
_AT_REST_RE = [
    (re.compile(r'(?i)\bencrypt(?:ion)?[_\s-]?at[_\s-]?rest\b'), 'encryption at rest'),
    (re.compile(r'(?i)\bkms\b|key[_\s-]?management[_\s-]?service'), 'KMS'),
    (re.compile(r'(?i)\baes[_\s-]?(?:128|256)\b'), 'AES'),
    (re.compile(r'(?i)\bencrypted[_\s-]?(?:volume|disk|storage|ebs|rds|bucket)\b'), 'encrypted storage'),
    (re.compile(r'(?i)\bsse[_\s-]?(?:kms|s3|c)\b'), 'S3 SSE'),
    (re.compile(r'(?i)\bkms[_\s-]?key[_\s-]?arn\b'), 'KMS key ARN'),
    (re.compile(r'(?i)\bfips[_\s-]?(?:140|197)\b'), 'FIPS-validated crypto'),
    (re.compile(r'(?i)\bdata[_\s-]?at[_\s-]?rest[_\s-]?encrypt(?:ed|ion)\b'), 'data at rest encryption'),
]


def check_hipaa_006(ctx: ScanContext) -> CheckResult:
    """AI-HIPAA-006: Encryption at Rest — ePHI stores encrypted when used by AI."""
    check_id, title, severity = "AI-HIPAA-006", "Encryption at Rest (§164.312(a)(2)(iv)) — ePHI stores encrypted when used by AI", "CRITICAL"
    files = ctx.files
    if not files:
        return CheckResult(check_id, title, SKIP, severity, CATEGORY,
                           "No files scanned.", remediation="Point --target at the AI deployment directory.",
                           frameworks={"HIPAA": "45 CFR §164.312(a)(2)(iv)"})
    hits = _hits_from_files(_AT_REST_RE, files)
    fw = {"HIPAA": "45 CFR §164.312(a)(2)(iv)", "NIST AI RMF": "MEASURE 2.5"}
    if hits:
        return CheckResult(check_id, title, PASS, severity, CATEGORY,
                           "Encryption-at-rest configuration detected for ePHI stores used by AI.",
                           evidence=hits[:6], frameworks=fw)
    return CheckResult(check_id, title, FAIL, severity, CATEGORY,
                       "No encryption-at-rest configuration detected for ePHI stores used by AI.",
                       evidence=["No encryption_at_rest / KMS / AES / encrypted storage config found"],
                       remediation=(
                           "1. Encrypt every persistent store (DB, object store, vector DB, cache) that holds ePHI used by AI.\n"
                           "2. Use a managed KMS and document key rotation.\n"
                           "3. Use FIPS 140-validated crypto where available.\n"
                           "Reference: 45 CFR §164.312(a)(2)(iv)."
                       ), frameworks=fw)


# ── AI-HIPAA-007: Minimum Necessary (§164.502(b)) ───────────────────────────
_MIN_NECESSARY_RE = [
    (re.compile(r'(?i)\bminimum[_\s-]?necessary\b'), 'minimum necessary'),
    (re.compile(r'(?i)\bleast[_\s-]?privilege\b'), 'least privilege'),
    (re.compile(r'(?i)\bdata[_\s-]?(?:minimi[sz]ation|minimization)\b'), 'data minimization'),
    (re.compile(r'(?i)\bscope[_\s-]?down\b|field[_\s-]?level[_\s-]?filter'), 'scope/field filtering'),
    (re.compile(r'(?i)\b(?:phi|ephi)[_\s-]?filter(?:ing)?\b'), 'PHI filtering'),
    (re.compile(r'(?i)\b(?:allowlist|denylist|include[_\s-]?fields|exclude[_\s-]?fields)\b'), 'field allow/deny list'),
    (re.compile(r'(?i)\b(?:column[_\s-]?level|row[_\s-]?level)[_\s-]?security\b'), 'column/row level security'),
]


def check_hipaa_007(ctx: ScanContext) -> CheckResult:
    """AI-HIPAA-007: Minimum Necessary — AI tools access only minimum necessary PHI."""
    check_id, title, severity = "AI-HIPAA-007", "Minimum Necessary (§164.502(b)) — AI tools access only minimum necessary PHI", "MEDIUM"
    files = ctx.files
    if not files:
        return CheckResult(check_id, title, SKIP, severity, CATEGORY,
                           "No files scanned.", remediation="Point --target at the AI deployment directory.",
                           frameworks={"HIPAA": "45 CFR §164.502(b)"})
    hits = _hits_from_files(_MIN_NECESSARY_RE, files)
    fw = {"HIPAA": "45 CFR §164.502(b)", "NIST AI RMF": "MAP 1.5"}
    if hits:
        return CheckResult(check_id, title, PASS, severity, CATEGORY,
                           "Minimum-necessary / data-minimization controls detected for AI access to PHI.",
                           evidence=hits[:6], frameworks=fw)
    return CheckResult(check_id, title, WARN, severity, CATEGORY,
                       "No minimum-necessary / data-minimization controls detected — AI may be over-accessing PHI.",
                       evidence=["No minimum_necessary / least_privilege / data_minimization / field allowlist config found"],
                       remediation=(
                           "1. Scope AI tool data access to the minimum PHI fields/records required for the task.\n"
                           "2. Use column/row-level security and field allowlists on ePHI sources feeding AI.\n"
                           "3. Document the minimum-necessary determination per AI use case.\n"
                           "Reference: 45 CFR §164.502(b)."
                       ), frameworks=fw)


# ── AI-HIPAA-008: Accounting of Disclosures (§164.528) ──────────────────────
_DISCLOSURE_RE = [
    (re.compile(r'(?i)\baccounting[_\s-]?of[_\s-]?disclosures?\b'), 'accounting of disclosures'),
    (re.compile(r'(?i)\bdisclosure[_\s-]?(?:log|record|tracking|register)\b'), 'disclosure log'),
    (re.compile(r'(?i)\b(?:phi|ephi)[_\s-]?disclosure\b'), 'PHI disclosure tracking'),
    (re.compile(r'(?i)\b(?:ai|model)[_\s-]?disclosure[_\s-]?log\b'), 'AI disclosure log'),
    (re.compile(r'(?i)\b(?:disclosed|recipient|recipient[_\s-]?of[_\s-]?phi)\b'), 'disclosure recipient'),
    (re.compile(r'(?i)\b(?:sent[_\s-]?to|shared[_\s-]?with|transmitted[_\s-]?to)[_\s-]?(?:external|third[_\s-]?party)\b'), 'external disclosure'),
]


def check_hipaa_008(ctx: ScanContext) -> CheckResult:
    """AI-HIPAA-008: Accounting of Disclosures — AI-assisted PHI disclosures are tracked."""
    check_id, title, severity = "AI-HIPAA-008", "Accounting of Disclosures (§164.528) — AI-assisted PHI disclosures tracked", "MEDIUM"
    files = ctx.files
    if not files:
        return CheckResult(check_id, title, SKIP, severity, CATEGORY,
                           "No files scanned.", remediation="Point --target at the AI deployment directory.",
                           frameworks={"HIPAA": "45 CFR §164.528"})
    hits = _hits_from_files(_DISCLOSURE_RE, files)
    fw = {"HIPAA": "45 CFR §164.528", "NIST AI RMF": "GOVERN 1.1"}
    if hits:
        return CheckResult(check_id, title, PASS, severity, CATEGORY,
                           "Accounting-of-disclosures tracking detected for AI-assisted PHI disclosures.",
                           evidence=hits[:6], frameworks=fw)
    return CheckResult(check_id, title, WARN, severity, CATEGORY,
                       "No accounting-of-disclosures tracking detected for AI-assisted PHI disclosures.",
                       evidence=["No disclosure_log / accounting_of_disclosures / PHI disclosure tracking config found"],
                       remediation=(
                           "1. Log every disclosure of PHI that an AI system makes to a third party: date, recipient, "
                           "what was disclosed, purpose, and the human who authorized it.\n"
                           "2. Retain the disclosure log for at least 6 years.\n"
                           "3. Provide an accounting of disclosures to a patient on request within 60 days.\n"
                           "Reference: 45 CFR §164.528."
                       ), frameworks=fw)


def run_all(ctx: ScanContext) -> list:
    return [
        check_hipaa_001(ctx),
        check_hipaa_002(ctx),
        check_hipaa_003(ctx),
        check_hipaa_004(ctx),
        check_hipaa_005(ctx),
        check_hipaa_006(ctx),
        check_hipaa_007(ctx),
        check_hipaa_008(ctx),
        check_hipaa_009(ctx),
        check_hipaa_010(ctx),
    ]


# ── AI-HIPAA-009: Business Associate Agreement tracking (§164.314(a)) ────────
import os as _os  # noqa: E402

_BAA_INVENTORY_FILENAMES = (
    'baa_vendor_inventory',
    'baa_inventory',
    'business_associate_inventory',
)
_BAA_STATUS_RE = [
    re.compile(r'(?i)\bbaa\s+status\b'),
    re.compile(r'(?i)\bphi\s+access(?:\s+type)?\b'),
    re.compile(r'(?i)\bbreach\s+notification\s+timeline\b'),
]


def _find_baa_inventory_file(files: dict) -> str:
    for path in files:
        base = _os.path.basename(path).lower()
        stem = _os.path.splitext(base)[0]
        if any(sig in stem for sig in _BAA_INVENTORY_FILENAMES):
            return path
    return ""


def check_hipaa_009(ctx: ScanContext) -> CheckResult:
    """AI-HIPAA-009: Business Associate Agreement (BAA) tracking for AI vendors."""
    check_id, title, severity = "AI-HIPAA-009", "Business Associate Agreement Tracking (§164.314(a)) for AI vendors", "HIGH"
    fw = {"HIPAA": "45 CFR §164.314(a)"}
    if not ctx.files:
        return CheckResult(check_id, title, SKIP, severity, CATEGORY,
                           "No files scanned.", remediation="Point --target at the AI deployment directory.",
                           frameworks=fw)

    inv_path = _find_baa_inventory_file(ctx.files)
    status_hits = []
    for path, content in ctx.files.items():
        for pat in _BAA_STATUS_RE:
            if pat.search(content):
                status_hits.append(f"{path}: {pat.pattern}")

    if inv_path and status_hits:
        return CheckResult(check_id, title, PASS, severity, CATEGORY,
                           "BAA vendor inventory file with BAA status fields detected.",
                           evidence=[f"Inventory file: {inv_path}"] + status_hits[:3],
                           frameworks=fw)
    if inv_path and not status_hits:
        return CheckResult(check_id, title, WARN, severity, CATEGORY,
                           "BAA inventory file found but it is incomplete — missing BAA status / PHI access / breach timeline fields.",
                           evidence=[f"Inventory file: {inv_path}"],
                           remediation=(
                               "Complete the BAA vendor inventory with: vendor name, BAA status (signed/pending), "
                               "PHI access type (transmits/maintains/creates ePHI), and breach notification timeline.\n"
                               "Reference: 45 CFR §164.314(a)."
                           ), frameworks=fw)
    if status_hits and not inv_path:
        return CheckResult(check_id, title, WARN, severity, CATEGORY,
                           "BAA status markers found in non-dedicated files — consolidate into a standalone BAA vendor inventory.",
                           evidence=status_hits[:3],
                           remediation=(
                               "Move BAA tracking into a dedicated inventory file (e.g., "
                               "compliance_starter_kit/baa_vendor_inventory.md) with status, PHI access type, and "
                               "breach timeline per vendor.\nReference: 45 CFR §164.314(a)."
                           ), frameworks=fw)
    return CheckResult(check_id, title, WARN, severity, CATEGORY,
                       "No Business Associate Agreement (BAA) tracking artifacts detected for AI vendors.",
                       evidence=["No BAA vendor inventory file or BAA status fields found"],
                       remediation=(
                           "1. Maintain a BAA vendor inventory for every AI vendor that creates, receives, maintains, or transmits ePHI.\n"
                           "2. Record: vendor, BAA status (signed/pending), PHI access type, breach notification timeline.\n"
                           "3. Use the starter template: compliance_starter_kit/baa_vendor_inventory.md.\n"
                           "4. Re-scan to confirm.\nReference: 45 CFR §164.314(a)."
                       ), frameworks=fw)


# ── AI-HIPAA-010: BAA subcontractor flow-down (§164.314(a)(2)) ───────────────
_FLOWDOWN_RE = [
    re.compile(r'(?i)\bsubcontractor\s+flow[_\s-]?down'),
    re.compile(r'(?i)\bflow[_\s-]?down\s+(?:to\s+)?(?:all\s+)?sub[-\s]?processor'),
    re.compile(r'(?i)\bbaa\s+terms\s+flow\b'),
    re.compile(r'(?i)\bsub[-\s]?contractor\s+flow[-\s]?down\s+status\s*:\s*confirmed'),
]


def check_hipaa_010(ctx: ScanContext) -> CheckResult:
    """AI-HIPAA-010: BAA flow-down to subcontractors (§164.314(a)(2))."""
    check_id, title, severity = "AI-HIPAA-010", "BAA Subcontractor Flow-down (§164.314(a)(2)) for AI vendors", "MEDIUM"
    fw = {"HIPAA": "45 CFR §164.314(a)(2)"}
    if not ctx.files:
        return CheckResult(check_id, title, SKIP, severity, CATEGORY,
                           "No files scanned.", remediation="Point --target at the AI deployment directory.",
                           frameworks=fw)
    hits = _hits_from_files(_FLOWDOWN_RE, ctx.files)
    if hits:
        return CheckResult(check_id, title, PASS, severity, CATEGORY,
                           "BAA subcontractor flow-down language detected in vendor inventory.",
                           evidence=hits[:4], frameworks=fw)
    return CheckResult(check_id, title, WARN, severity, CATEGORY,
                       "No BAA subcontractor flow-down language detected — the BAA must flow its obligations to all sub-processors.",
                       evidence=["No flow-down / sub-processor flow language found"],
                       remediation=(
                           "1. Ensure each BAA requires the business associate to flow the same obligations to subcontractors.\n"
                           "2. Record subcontractor flow-down status per vendor in the BAA inventory.\n"
                           "Reference: 45 CFR §164.314(a)(2)."
                       ), frameworks=fw)
