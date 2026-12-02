"""Static HIPAA planning signals, not compliance or effectiveness evaluations.

Only references to scanned content are returned. See the starter kit's
HIPAA_MODULE_LIMITATIONS.md for scope, legal qualifications, and blind spots.
"""
import ast
import io
import re
import tokenize

from . import CheckResult, WARN, SKIP
from connectors.config_connector import ScanContext

CATEGORY = "AI-HIPAA"
_LIMIT = 6
_DISCLAIMER = "configuration/documentation evidence, effectiveness not verified"
_NEGATIVE = re.compile(
    r"\b(?:false|off|disabled|disable|none|null|no|not|never|without|missing|"
    r"unimplemented|pending|unsigned)\b|(?<![\w.])0(?:\.0+)?(?![\w.])", re.I
)
_DEFAULT = re.compile(
    r"\b(?:default|defaults|example|sample|template|placeholder|todo)\b|"
    r"\bdef\s+\w+\s*\(|\b(?:getenv|environ\.get|\w+\.get)\s*\(|\[[A-Z][A-Z _/-]+\]", re.I
)


def _source_lines(path, content):
    """Exclude comments and Python docstrings without returning source content."""
    lines = content.splitlines()
    if path.lower().endswith('.py'):
        try:
            # Mask comments and standalone/multiline strings. Single-line assigned
            # string values remain available for disabled/default classification.
            tokens = list(tokenize.generate_tokens(io.StringIO(content).readline))
            standalone_strings = {
                (node.value.lineno, node.value.col_offset)
                for node in ast.walk(ast.parse(content))
                if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            }
            previous = None
            for token in tokens:
                if token.type == tokenize.COMMENT or (
                    token.type == tokenize.STRING and (
                        token.start[0] != token.end[0]
                        or token.start in standalone_strings
                        or previous not in ('=', ':')
                    )
                ):
                    for row in range(token.start[0], token.end[0] + 1):
                        start = token.start[1] if row == token.start[0] else 0
                        end = token.end[1] if row == token.end[0] else len(lines[row - 1])
                        lines[row - 1] = lines[row - 1][:start] + ' ' * (end - start) + lines[row - 1][end:]
                if token.type not in (tokenize.ENCODING, tokenize.NL, tokenize.COMMENT):
                    previous = token.string
        except (tokenize.TokenError, IndentationError, SyntaxError):
            # Malformed source is not usable evidence.
            return []
    result = []
    in_comment = False
    for number, line in enumerate(lines, 1):
        # Strip inline YAML/shell comments without treating quoted '#' as comments.
        line = re.sub(r'''("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')|\#.*$|(?<!:)//.*$''',
                      lambda m: m.group(1) or '', line)
        if '<!--' in line or '/*' in line:
            in_comment = True
        if in_comment:
            if '-->' in line or '*/' in line:
                in_comment = False
            continue
        if line.lstrip().startswith(('//', ';')):
            continue
        result.append((number, line))
    return result


def _evaluate(ctx, number, title, citation, signals, remediation, severity="HIGH"):
    """Bounded per-control triage shared by technical, BAA and breach checks."""
    check_id = f"AI-HIPAA-{number:03d}"
    frameworks = {"HIPAA": citation}
    if not ctx.files or not any(text.strip() for text in ctx.files.values()):
        return CheckResult(check_id, title, SKIP, severity, CATEGORY,
                           "No usable files scanned; not assessed.", frameworks=frameworks)
    pattern = re.compile(signals, re.I)
    buckets = {"negative": [], "default": [], "candidate": []}
    for index, (path, content) in enumerate(ctx.files.items(), 1):
        source = _source_lines(path, content)
        for position, (line_no, line) in enumerate(source):
            if not pattern.search(line):
                continue
            context = line
            if re.search(r':\s*\{?\s*$', line):
                # Recognize common nested enabled/default flags without assuming
                # that a bare section header describes an enabled safeguard.
                indent = len(line) - len(line.lstrip())
                for _, child in source[position + 1:]:
                    if not child.strip():
                        continue
                    if len(child) - len(child.lstrip()) <= indent:
                        break
                    if re.search(r'\b(?:enabled|disabled|default)\b', child, re.I):
                        context += ' ' + child
            # A default is not an effective setting, even when false. Negation
            # wins over any positive words elsewhere on the same line.
            kind = 'default' if _DEFAULT.search(context) else 'negative' if _NEGATIVE.search(context) else 'candidate'
            if len(buckets[kind]) < _LIMIT:
                buckets[kind].append(f"file_index={index}; line={line_no}")
    evidence = []
    states = []
    for kind, description in (
        ('negative', 'Disabled/negated signals; review applicability and effective configuration'),
        ('default', 'Default/placeholder signals only; not effective configuration'),
        ('candidate', 'Candidate references only; implementation and scope unverified'),
    ):
        if buckets[kind]:
            states.append(description)
            evidence.extend(buckets[kind])
    details = '; '.join(states) if states else 'No relevant evidence identified in scanned content; not proof of absence'
    return CheckResult(check_id, title, WARN, severity, CATEGORY,
                       f"{details}. {_DISCLAIMER}. No compliance determination.",
                       evidence=list(dict.fromkeys(evidence))[:_LIMIT],
                       remediation=remediation, frameworks=frameworks)


def check_hipaa_001(ctx: ScanContext) -> CheckResult:
    return _evaluate(ctx, 1, "Access Control", "45 CFR §164.312(a)(1), (a)(2)(i)-(iii)",
                     r'\b(?:user[_ -]?id|unique[_ -]?user|principal|rbac|emergency[_ -]?access|break[_ -]?glass|(?:session|idle)[_ -]?(?:timeout|expiry|ttl)|auto[_ -]?logoff)\b',
                     "Review unique user identification and emergency access procedures. Automatic logoff is addressable, not optional: assess whether reasonable and appropriate, implement if so, otherwise document why and an equivalent alternative measure if reasonable and appropriate under §164.306(d)(3). Validate effective access restrictions and session behavior.")


def check_hipaa_002(ctx: ScanContext) -> CheckResult:
    return _evaluate(ctx, 2, "Audit Controls", "45 CFR §164.312(b)",
                     r'\b(?:audit[_ -]?(?:log|trail|record|event)|(?:ai|ephi|model)[_ -]?access[_ -]?log|tamper[_ -]?evident|access[_ -]?history)\b',
                     "Verify mechanisms to record and examine activity in systems containing or using ePHI. Test coverage, review and tamper protection. Minimize PHI in logs; do not log raw prompts/responses by default. Set risk-based retention: §164.316(b)(2)(i)'s six-year documentation retention is not a blanket audit-log retention mandate.")


def check_hipaa_003(ctx: ScanContext) -> CheckResult:
    return _evaluate(ctx, 3, "Integrity Controls", "45 CFR §164.312(c)(1)-(2)",
                     r'\b(?:integrity[_ -]?(?:check|control|verify|hash)|checksum|sha256|hmac|digital[_ -]?signature|data[_ -]?integrity|(?:input|output)[_ -]?validation)\b',
                     "Validate protection against improper alteration or destruction of ePHI, including the applicability of addressable electronic authentication mechanisms. A hash or validation keyword alone does not establish integrity protection.")


def check_hipaa_004(ctx: ScanContext) -> CheckResult:
    return _evaluate(ctx, 4, "Person or Entity Authentication", "45 CFR §164.312(d)",
                     r'\b(?:mfa|multi[_ -]?factor|authentication|oauth2?|oidc|saml|jwt|api[_ -]?key|cognito|okta|keycloak|workload[_ -]?identity)\b',
                     "Verify the identity of persons or entities seeking ePHI access. Assess authentication strength and MFA based on risk and applicable requirements; §164.312(d) does not itself prescribe MFA for every account. Test token validation and enforcement, not merely provider presence.")


def check_hipaa_005(ctx: ScanContext) -> CheckResult:
    return _evaluate(ctx, 5, "Transmission Security", "45 CFR §164.312(e)(1), (e)(2)(i)-(ii)",
                     r'https?://|\b(?:tls|require[_ -]?tls|verify[_ -]?ssl|insecure|enforce[_ -]?https|min[_ -]?tls[_ -]?version|encryption[_ -]?in[_ -]?transit|transport[_ -]?encryption)\b',
                     "Review actual ePHI transmission paths, integrity protection and certificate validation. Encryption is addressable, not an optional checkbox: evaluate and document implementation or an equivalent alternative if reasonable and appropriate under §164.306(d)(3). An HTTP URL may be unrelated to ePHI; confirm scope before concluding a deficiency.", "CRITICAL")


def check_hipaa_006(ctx: ScanContext) -> CheckResult:
    return _evaluate(ctx, 6, "Encryption at Rest", "45 CFR §164.312(a)(2)(iv)",
                     r'\b(?:encryption[_ -]?at[_ -]?rest|encrypt[_ -]?at[_ -]?rest|kms(?:[_ -]?key[_ -]?arn)?|aes[_ -]?(?:128|256)|encrypted[_ -]?(?:storage|volume|disk|bucket)|sse[_ -]?(?:kms|s3))\b',
                     "Encryption/decryption is addressable, not optional. Assess whether reasonable and appropriate, implement if so, otherwise document why and implement an equivalent alternative if reasonable and appropriate (§164.306(d)(3)). Verify actual ePHI stores, backups and key access; a KMS reference proves neither encryption nor coverage.", "CRITICAL")


def check_hipaa_007(ctx: ScanContext) -> CheckResult:
    return _evaluate(ctx, 7, "Minimum Necessary", "45 CFR §164.502(b), §164.514(d)",
                     r'\b(?:minimum[_ -]?necessary|least[_ -]?privilege|data[_ -]?minimi[sz]ation|(?:include|exclude)[_ -]?fields|allowlist|(?:column|row)[_ -]?level[_ -]?security)\b',
                     "Review minimum-necessary policies and actual access where applicable. Apply §164.502(b)(2) exceptions, including disclosures to or requests by a health care provider for treatment; do not treat every PHI use or disclosure as subject to this standard.", "MEDIUM")


def check_hipaa_008(ctx: ScanContext) -> CheckResult:
    return _evaluate(ctx, 8, "Accounting of Disclosures", "45 CFR §164.528",
                     r'\b(?:accounting[_ -]?of[_ -]?disclosures?|disclosure[_ -]?(?:log|record|tracking|register)|e?phi[_ -]?disclosure)\b',
                     "Validate accounting for applicable disclosures and the exceptions in §164.528(a), including treatment/payment/operations. The accounting generally covers six years preceding the request, subject to the rule's limits. Respond within 60 days of receipt; one documented extension of up to 30 days is permitted under §164.528(c).", "MEDIUM")


def check_hipaa_009(ctx: ScanContext) -> CheckResult:
    return _evaluate(ctx, 9, "Business Associate Agreement Tracking", "45 CFR §164.314(a), §164.504(e)",
                     r'\b(?:baa[_ -]?status|business[_ -]?associate[_ -]?agreement|phi[_ -]?access(?:[_ -]?type)?|breach[_ -]?notification[_ -]?timeline)\b',
                     "Review compliance_starter_kit/baa_vendor_inventory.md and actual executed agreements, applicability, permitted uses, safeguards and vendor data flows. An inventory filename or 'signed' string does not prove an executed, adequate BAA.")


def check_hipaa_010(ctx: ScanContext) -> CheckResult:
    return _evaluate(ctx, 10, "BAA Subcontractor Flow-down", "45 CFR §164.314(a)(2), §164.504(e)(2)(ii)(D)",
                     r'\b(?:sub[_ -]?contractor[_ -]?flow[_ -]?down|flow[_ -]?down|baa[_ -]?terms[_ -]?flow)\b',
                     "Review actual subcontractor agreements for the applicable restrictions, conditions and safeguards. Confirm which subcontractors create, receive, maintain or transmit PHI on behalf of the business associate; inventory language does not verify contractual flow-down.", "MEDIUM")


def run_all(ctx: ScanContext) -> list:
    return [check_hipaa_001(ctx), check_hipaa_002(ctx), check_hipaa_003(ctx),
            check_hipaa_004(ctx), check_hipaa_005(ctx), check_hipaa_006(ctx),
            check_hipaa_007(ctx), check_hipaa_008(ctx), check_hipaa_009(ctx),
            check_hipaa_010(ctx)]
