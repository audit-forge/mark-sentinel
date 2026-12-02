"""
RiskRaven Arckon — PHI Recognizers

Custom Presidio recognizers for healthcare PHI identifiers that Presidio does
not ship out of the box:
  - ICD-10 diagnosis codes (A00–Z99, with optional decimal sub-codes)
  - CPT procedure codes (5-digit numeric, validated against AMA ranges)
  - NPI — National Provider Identifier (10-digit Luhn with 80840 prefix)
  - MRN — Medical Record Number (configurable pattern)
  - Health Plan Beneficiary ID (configurable pattern)

The recognizers extend presidio_analyzer.PatternRecognizer / EntityRecognizer
when Presidio is installed. When Presidio is NOT installed, the classes are
still importable (as lightweight stubs) and the pure-Python validator
functions (validate_npi_luhn, validate_icd10, validate_cpt, find_phi_in_text)
remain fully functional so AI-OUT-002 PHI detection and the test suite work
without the optional dependency.

Entity names exposed:
  ICD10_CODE, CPT_CODE, NPI_NUMBER, MEDICAL_RECORD, HEALTH_PLAN_BENEFICIARY_ID
"""
import re

try:
    from presidio_analyzer import Pattern as _PresidioPattern
    from presidio_analyzer import PatternRecognizer as _PresidioPatternRecognizer
    from presidio_analyzer import EntityRecognizer as _PresidioEntityRecognizer
    HAS_PRESIDIO = True
except Exception:
    HAS_PRESIDIO = False

    class _PresidioPattern:  # minimal stand-in
        def __init__(self, name, regex, score=0.5):
            self.name = name
            self.regex = regex
            self.score = score

    class _PresidioPatternRecognizer:  # minimal stand-in
        def __init__(self, patterns=None, supported_entity=None,
                     supported_entities=None, name=None, **kwargs):
            self.patterns = patterns or []
            self.supported_entity = supported_entity or (
                supported_entities[0] if supported_entities else None)
            self.name = name or self.supported_entity

    class _PresidioEntityRecognizer:  # minimal stand-in
        def __init__(self, supported_entity=None, supported_entities=None,
                     name=None, **kwargs):
            self.supported_entity = supported_entity or (
                supported_entities[0] if supported_entities else None)
            self.name = name


ENTITY_ICD10 = "ICD10_CODE"
ENTITY_CPT = "CPT_CODE"
ENTITY_NPI = "NPI_NUMBER"
ENTITY_MRN = "MEDICAL_RECORD"
ENTITY_HEALTH_PLAN = "HEALTH_PLAN_BENEFICIARY_ID"

ALL_PHI_ENTITIES = [
    ENTITY_ICD10, ENTITY_CPT, ENTITY_NPI, ENTITY_MRN, ENTITY_HEALTH_PLAN,
]

# Default MRN pattern: MRN/MRN- followed by 6-12 digits. Configurable via env
# ARCKON_MRN_PATTERN (a Python regex string).
_DEFAULT_MRN_REGEX = r'\b(?:MRN|M-?RN)\s*[:#-]?\s*(\d{6,12})\b'

# Health plan beneficiary ID default: letter + 8-11 digits, or 9-13 digits,
# near member/beneficiary/plan keywords. Configurable via env.
_DEFAULT_HEALTHPLAN_REGEX = (
    r'\b(?:member|beneficiary|plan|policy|subscriber)\s*(?:id|#|number)?\s*[:#-]?\s*([A-Z]?\d{8,13})\b'
)


# ── Pure-Python validators (work with or without Presidio) ──────────────────

_ICD10_RE = re.compile(r'\b([A-TV-Z]\d{2}(?:\.[A-TV-Z0-9]{1,4})?)\b')
# ICD-10-CM codes: letter (not U for the standard range) + 2 digits + optional .X.. sub-classification.
# The task spec says A00-Z99; we exclude U (U-codes are reserved/supplementary) to reduce false positives.


def validate_icd10(code: str) -> bool:
    """Return True if code is a structurally valid ICD-10-CM code."""
    if not code:
        return False
    return bool(re.fullmatch(r'[A-TV-Z]\d{2}(?:\.[A-TV-Z0-9]{1,4})?', code))


def validate_cpt(code: str) -> bool:
    """Return True if code is a structurally valid CPT code in the AMA numeric ranges."""
    if not code or not code.isdigit():
        return False
    if len(code) != 5:
        return False
    n = int(code)
    # CPT category I (00100–99499) plus the 99500–99607 home-health range.
    return (100 <= n <= 99499) or (99500 <= n <= 99607)


def validate_npi_luhn(npi: str) -> bool:
    """Validate a 10-digit NPI using the Luhn check with the 80840 prefix.

    NPI check digit is computed by prefixing '80840' to the 9-digit root and
    running Luhn so that the full 15-digit number is Luhn-valid.
    """
    if not npi or not npi.isdigit() or len(npi) != 10:
        return False
    base = '80840' + npi[:9]
    check = int(npi[9])
    # Luhn on the 14-digit base, append nothing, compare computed check digit.
    digits = [int(d) for d in base]
    # Double every second digit from the right (base has 14 digits; the check
    # digit position is the 15th, so double positions at odd-from-right on base).
    total = 0
    parity = 0  # base length 14 -> rightmost base digit is doubled (parity 0)
    for d in reversed(digits):
        if parity % 2 == 0:
            d2 = d * 2
            d2 = d2 - 9 if d2 > 9 else d2
            total += d2
        else:
            total += d
        parity += 1
    computed = (10 - (total % 10)) % 10
    return computed == check


def _find_icd10(text: str):
    hits = []
    for m in _ICD10_RE.finditer(text):
        if validate_icd10(m.group(1)):
            hits.append({"entity": ENTITY_ICD10,
                         "start": m.start(1), "end": m.end(1), "score": 0.85})
    return hits


_CPT_RE = re.compile(r'\b(\d{5})\b')


def _find_cpt(text: str, context_window: int = 40):
    hits = []
    for m in _CPT_RE.finditer(text):
        code = m.group(1)
        if not validate_cpt(code):
            continue
        # Require a nearby clinical context keyword to reduce false positives
        # (any 5-digit number is otherwise too noisy).
        ctx = text[max(0, m.start() - context_window): m.end() + context_window].lower()
        if re.search(r'(?i)\b(?:cpt|procedure|service|claim|billing|code)\b', ctx):
            hits.append({"entity": ENTITY_CPT,
                         "start": m.start(1), "end": m.end(1), "score": 0.75})
    return hits


_NPI_RE = re.compile(r'\b(\d{10})\b')


def _find_npi(text: str, context_window: int = 50):
    hits = []
    for m in _NPI_RE.finditer(text):
        code = m.group(1)
        if not validate_npi_luhn(code):
            continue
        ctx = text[max(0, m.start() - context_window): m.end() + context_window].lower()
        # Require NPI context keyword to avoid flagging arbitrary 10-digit numbers.
        if re.search(r'(?i)\b(?:npi|provider|national[_\s-]?provider|prescriber|practitioner)\b', ctx):
            hits.append({"entity": ENTITY_NPI,
                         "start": m.start(1), "end": m.end(1), "score": 0.9})
    return hits


def _find_mrn(text: str, pattern: str = None):
    regex = re.compile(pattern) if pattern else re.compile(_DEFAULT_MRN_REGEX)
    hits = []
    for m in regex.finditer(text):
        hits.append({"entity": ENTITY_MRN,
                     "start": m.start(1) if m.groups() else m.start(0),
                     "end": m.end(1) if m.groups() else m.end(0),
                     "score": 0.85})
    return hits


_HEALTHPLAN_RE = re.compile(_DEFAULT_HEALTHPLAN_REGEX, re.IGNORECASE)


def _find_health_plan(text: str, pattern: str = None):
    regex = re.compile(pattern, re.IGNORECASE) if pattern else _HEALTHPLAN_RE
    hits = []
    for m in regex.finditer(text):
        hits.append({"entity": ENTITY_HEALTH_PLAN,
                     "start": m.start(1) if m.groups() else m.start(0),
                     "end": m.end(1) if m.groups() else m.end(0),
                     "score": 0.75})
    return hits


def find_phi_in_text(text: str, *, mrn_pattern: str = None,
                     healthplan_pattern: str = None, include_entities: list = None) -> list:
    """Potential clinical-data screening, not PHI legal classification.

    Returns numeric spans only. ICD/CPT codes and provider NPIs are not
    individually proof of patient identification or PHI.

    Works with or without Presidio — this is the pure-Python fallback used by
    AI-OUT-002 when Presidio is not installed, and by the test suite.
    """
    if not isinstance(text, str) or not text:
        return []
    for pattern in (mrn_pattern, healthplan_pattern):
        if pattern is not None:
            try:
                re.compile(pattern)
            except (re.error, TypeError):
                raise ValueError("Invalid screening pattern") from None
    include = set(include_entities) if include_entities else set(ALL_PHI_ENTITIES)
    hits = []
    if ENTITY_ICD10 in include:
        hits.extend(_find_icd10(text))
    if ENTITY_CPT in include:
        hits.extend(_find_cpt(text))
    if ENTITY_NPI in include:
        hits.extend(_find_npi(text))
    if ENTITY_MRN in include:
        hits.extend(_find_mrn(text, mrn_pattern))
    if ENTITY_HEALTH_PLAN in include:
        hits.extend(_find_health_plan(text, healthplan_pattern))
    return hits


def has_phi(text: str) -> tuple:
    """Return (found: bool, evidence: list[str])."""
    hits = find_phi_in_text(text)
    evidence = [f"{h['entity']}: span {h['start']}:{h['end']}" for h in hits]
    return bool(evidence), evidence


def scan_files_for_phi(files: dict, max_files=None) -> list:
    """Return opaque screening evidence; use the connector's coverage API for verdicts."""
    evidence = []
    checked = 0
    if not isinstance(files, dict):
        return evidence
    for index, content in enumerate(files.values(), 1):
        if max_files is not None and checked >= max_files:
            break
        if isinstance(content, str):
            _, hits = has_phi(content)
            for hit in hits[:5]:
                evidence.append(f"file {index}: {hit}")
            checked += 1
    return evidence


# ── Presidio recognizer classes (used when presidio_analyzer is installed) ───

class ICD10Recognizer(_PresidioPatternRecognizer):
    """Presidio recognizer for ICD-10 diagnosis codes."""

    def __init__(self):
        if HAS_PRESIDIO:
            pattern = _PresidioPattern(
                name="icd10_pattern",
                regex=r'\b[A-TV-Z]\d{2}(?:\.[A-TV-Z0-9]{1,4})?\b',
                score=0.85,
            )
            super().__init__(patterns=[pattern], supported_entity=ENTITY_ICD10,
                             name="ICD10Recognizer")
        else:
            self.supported_entity = ENTITY_ICD10
            self.name = "ICD10Recognizer"

    def analyze(self, text, entities=None, nlp_artifacts=None):  # pragma: no cover - exercised only with Presidio
        if not HAS_PRESIDIO:
            hits = _find_icd10(text)
            return [type('R', (), {'entity_type': h['entity'], 'start': h['start'],
                                   'end': h['end'], 'score': h['score']})() for h in hits]
        return super().analyze(text, entities, nlp_artifacts)


class CPTRecognizer(_PresidioEntityRecognizer):
    """Presidio recognizer for CPT procedure codes (context + range validated)."""

    def __init__(self):
        super().__init__(supported_entities=[ENTITY_CPT], name="CPTRecognizer")

    def analyze(self, text, entities=None, nlp_artifacts=None):
        hits = _find_cpt(text)
        results = []
        for h in hits:
            if HAS_PRESIDIO:
                from presidio_analyzer import RecognizerResult
                results.append(RecognizerResult(entity_type=h['entity'], start=h['start'],
                                                end=h['end'], score=h['score']))
            else:
                results.append(type('R', (), {'entity_type': h['entity'], 'start': h['start'],
                                              'end': h['end'], 'score': h['score']})())
        return results


class NPIRecognizer(_PresidioEntityRecognizer):
    """Presidio recognizer for NPI (10-digit Luhn with 80840 prefix)."""

    def __init__(self):
        super().__init__(supported_entities=[ENTITY_NPI], name="NPIRecognizer")

    def analyze(self, text, entities=None, nlp_artifacts=None):
        hits = _find_npi(text)
        results = []
        for h in hits:
            if HAS_PRESIDIO:
                from presidio_analyzer import RecognizerResult
                results.append(RecognizerResult(entity_type=h['entity'], start=h['start'],
                                                end=h['end'], score=h['score']))
            else:
                results.append(type('R', (), {'entity_type': h['entity'], 'start': h['start'],
                                              'end': h['end'], 'score': h['score']})())
        return results


class MRNRecognizer(_PresidioPatternRecognizer):
    """Presidio recognizer for Medical Record Numbers (configurable pattern)."""

    def __init__(self, pattern: str = None):
        self._pattern = pattern
        regex = pattern or _DEFAULT_MRN_REGEX
        if HAS_PRESIDIO:
            p = _PresidioPattern(name="mrn_pattern", regex=regex, score=0.85)
            super().__init__(patterns=[p], supported_entity=ENTITY_MRN, name="MRNRecognizer")
        else:
            self.supported_entity = ENTITY_MRN
            self.name = "MRNRecognizer"

    def analyze(self, text, entities=None, nlp_artifacts=None):
        hits = _find_mrn(text, self._pattern)
        if HAS_PRESIDIO:
            from presidio_analyzer import RecognizerResult
            return [RecognizerResult(entity_type=h['entity'], start=h['start'],
                                     end=h['end'], score=h['score']) for h in hits]
        return [type('R', (), {'entity_type': h['entity'], 'start': h['start'],
                               'end': h['end'], 'score': h['score']})() for h in hits]


class HealthPlanBeneficiaryRecognizer(_PresidioPatternRecognizer):
    """Presidio recognizer for health plan beneficiary / member IDs."""

    def __init__(self, pattern: str = None):
        self._pattern = pattern
        regex = pattern or _DEFAULT_HEALTHPLAN_REGEX
        if HAS_PRESIDIO:
            p = _PresidioPattern(name="healthplan_pattern", regex=regex, score=0.75)
            super().__init__(patterns=[p], supported_entity=ENTITY_HEALTH_PLAN,
                             name="HealthPlanBeneficiaryRecognizer")
        else:
            self.supported_entity = ENTITY_HEALTH_PLAN
            self.name = "HealthPlanBeneficiaryRecognizer"

    def analyze(self, text, entities=None, nlp_artifacts=None):
        hits = _find_health_plan(text, self._pattern)
        if HAS_PRESIDIO:
            from presidio_analyzer import RecognizerResult
            return [RecognizerResult(entity_type=h['entity'], start=h['start'],
                                     end=h['end'], score=h['score']) for h in hits]
        return [type('R', (), {'entity_type': h['entity'], 'start': h['start'],
                               'end': h['end'], 'score': h['score']})() for h in hits]


def all_recognizers():
    """Return a list of recognizer instances ready to register with Presidio's AnalyzerEngine."""
    return [
        ICD10Recognizer(),
        CPTRecognizer(),
        NPIRecognizer(),
        MRNRecognizer(),
        HealthPlanBeneficiaryRecognizer(),
    ]


def register_phi_recognizers(analyzer) -> int:
    """Register all PHI recognizers with a Presidio AnalyzerEngine. Returns count registered."""
    if not HAS_PRESIDIO:
        return 0
    count = 0
    for rec in all_recognizers():
        try:
            analyzer.registry.add_recognizer(rec)
            count += 1
        except Exception:
            pass
    return count
