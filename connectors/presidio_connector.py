"""Local-only, best-effort sensitive-data screening, not a legal classification.

Presidio and its NER model are loaded lazily. Missing local dependencies never
trigger a download and are not equivalent to complete PII detection.
"""
import contextlib
import io
import logging
import re

from connectors.phi_recognizers import (
    ALL_PHI_ENTITIES, find_phi_in_text, register_phi_recognizers,
    validate_npi_luhn as _npi_luhn_valid,
)

_analyzer = None
_initialized = False
_availability = "not_initialized"
HAS_PRESIDIO = False
_HAS_PRESIDIO = False
_ENTITIES = [
    "PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "CREDIT_CARD",
    "IBAN_CODE", "IP_ADDRESS", "LOCATION", "US_PASSPORT", "US_DRIVER_LICENSE",
    "MEDICAL_LICENSE",
] + list(ALL_PHI_ENTITIES)
_MIN_SCORE = 0.7
_ALLOWLIST_PATTERNS = frozenset({
    "localhost", "127.0.0.1", "0.0.0.0", "example.com",
    "your-domain.com", "yourdomain.com", "placeholder",
})
_FALLBACK = {
    "EMAIL_ADDRESS": re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'),
    "US_SSN": re.compile(r'\b\d{3}-\d{2}-\d{4}\b'),
    "PERSON": re.compile(r'(?i)\b(?:patient|member|subscriber)\s+name\s*[:=]\s*([A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+){1,3})'),
}
PRESIDIO_COVERAGE = "Configured English Presidio entities: " + ", ".join(_ENTITIES)
FALLBACK_COVERAGE = (
    "Limited regex coverage: EMAIL_ADDRESS, US_SSN, context-labeled PERSON, "
    "MEDICAL_RECORD, HEALTH_PLAN_BENEFICIARY_ID, ICD10_CODE, CPT_CODE, NPI_NUMBER. "
    "No general name/location NLP, phone, passport, license, credit-card, IBAN, "
    "IP, date, image, or other-identifier verification."
)


@contextlib.contextmanager
def _quiet_detector():
    """Third-party errors/output must not echo the sensitive input."""
    previous = logging.root.manager.disable
    try:
        logging.disable(max(previous, logging.CRITICAL))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            yield
    finally:
        logging.disable(previous)


def _get_analyzer():
    global _analyzer, _initialized, _availability, HAS_PRESIDIO, _HAS_PRESIDIO
    if _initialized:
        return _analyzer
    _initialized = True
    try:
        with _quiet_detector():
            import spacy
            from presidio_analyzer import AnalyzerEngine
            from presidio_analyzer.nlp_engine import SpacyNlpEngine
            from presidio_analyzer.predefined_recognizers import EmailRecognizer
            from tldextract import TLDExtract

            extract_domain = TLDExtract(suffix_list_urls=(), cache_dir=None)

            class LocalEmailRecognizer(EmailRecognizer):
                def validate_result(self, pattern_text):
                    # Presidio's default validator can fetch the suffix list.
                    return extract_domain(pattern_text).fqdn != ""

            class LocalEngine(SpacyNlpEngine):
                def load(self):
                    # Unlike Presidio's default loader, never download a model.
                    self.nlp = {"en": spacy.load("en_core_web_lg")}

            engine = LocalEngine(models=[{"lang_code": "en", "model_name": "en_core_web_lg"}])
            engine.load()
            analyzer = AnalyzerEngine(nlp_engine=engine, supported_languages=["en"])
            analyzer.registry.remove_recognizer("EmailRecognizer")
            analyzer.registry.add_recognizer(LocalEmailRecognizer())
            if register_phi_recognizers(analyzer) != len(ALL_PHI_ENTITIES):
                raise RuntimeError("incomplete recognizer registration")
            _analyzer = analyzer
        _availability = "available"
        HAS_PRESIDIO = _HAS_PRESIDIO = True
    except ImportError:
        _availability = "dependency_unavailable"
    except Exception:
        _availability = "local_model_or_engine_unavailable"
    return _analyzer


def analyze_with_coverage(text: str, language: str = "en") -> dict:
    """Return numeric spans plus explicit detector coverage; never source text."""
    if not isinstance(text, str):
        return {"hits": [], "complete": False, "detector": "none", "availability": "invalid_input"}
    analyzer = _get_analyzer()
    availability = _availability
    if analyzer is not None and language == "en":
        try:
            with _quiet_detector():
                results = list(analyzer.analyze(text=text, entities=_ENTITIES, language=language,
                                                score_threshold=_MIN_SCORE))
            hits = []
            for r in results:
                if (r.entity_type not in _ENTITIES or type(r.start) is not int
                        or type(r.end) is not int or not 0 <= r.start < r.end <= len(text)
                        or type(r.score) not in (int, float) or not 0 <= r.score <= 1):
                    raise ValueError("invalid detector result")
                if r.score < _MIN_SCORE:
                    continue
                value = text[r.start:r.end].strip()
                if value.lower() in _ALLOWLIST_PATTERNS:
                    continue
                if r.entity_type == "NPI_NUMBER" and not _npi_luhn_valid(value):
                    continue
                hits.append({"entity_type": r.entity_type, "start": r.start,
                             "end": r.end, "score": round(r.score, 2)})
            return {"hits": hits, "complete": True, "detector": "presidio", "availability": "available",
                    "coverage": PRESIDIO_COVERAGE}
        except Exception:
            availability = "analysis_error"
    elif language != "en":
        availability = "unsupported_language"
    hits = [{"entity_type": h["entity"], "start": h["start"], "end": h["end"], "score": h["score"]}
            for h in find_phi_in_text(text)]
    for entity, regex in _FALLBACK.items():
        for match in regex.finditer(text):
            group = 1 if match.groups() else 0
            hits.append({"entity_type": entity, "start": match.start(group),
                         "end": match.end(group), "score": 0.7})
    return {"hits": hits, "complete": False, "detector": "limited_regex",
            "availability": availability, "coverage": FALLBACK_COVERAGE}


def analyze(text: str, language: str = "en") -> list:
    return analyze_with_coverage(text, language)["hits"]


def has_pii(text: str, language: str = "en") -> tuple:
    hits = analyze(text, language)
    return bool(hits), [f"{h['entity_type']}: span {h['start']}:{h['end']}" for h in hits]


def scan_files_with_coverage(files: dict, max_files=None) -> dict:
    """Scan every supplied text file by default, including extensionless files.

    Coverage describes supplied content only, not filesystem discovery or bytes
    omitted upstream. Non-text/unreadable entries and explicit limits are counted.
    """
    report = {"evidence": [], "supplied": 0, "scanned": 0, "unreadable": 0,
              "truncated": 0, "hits": 0, "complete": True, "detectors": [], "availability": [], "coverage": []}
    if not isinstance(files, dict):
        report.update(complete=False, unreadable=1)
        return report
    report["supplied"] = len(files)
    for index, content in enumerate(files.values(), 1):
        if max_files is not None and report["scanned"] >= max_files:
            report["truncated"] += 1
            report["complete"] = False
            continue
        if not isinstance(content, str):
            report["unreadable"] += 1
            report["complete"] = False
            continue
        result = analyze_with_coverage(content)
        report["scanned"] += 1
        report["complete"] &= result["complete"]
        for key, value in (("detectors", result["detector"]), ("availability", result["availability"]),
                           ("coverage", result["coverage"])):
            if value not in report[key]:
                report[key].append(value)
        report["hits"] += len(result["hits"])
        for hit in result["hits"]:
            line = content[:hit["start"]].count('\n') + 1
            report["evidence"].append(f"file {index}: line {line}: {hit['entity_type']}: span {hit['start']}:{hit['end']}")
    if not report["scanned"]:
        report["complete"] = False
    return report


def scan_files_for_pii(files: dict, max_files=None) -> list:
    return scan_files_with_coverage(files, max_files)["evidence"]
