"""
RiskRaven Arckon — Presidio PII/PHI Connector
Optional enhancement for AI-OUT-002 (PII detection in config files and live responses)
and healthcare-profile scans (HIPAA PHI detection: ICD-10, CPT, NPI, MRN, health plan).

Install:
  pip install presidio-analyzer
  python -m spacy download en_core_web_lg

PHI recognizers live in connectors.phi_recognizers and are registered on the
AnalyzerEngine when Presidio is available. When Presidio is NOT installed,
this module falls back to the pure-Python detectors in phi_recognizers so
AI-OUT-002 PHI detection still runs (PHI is too important to silently SKIP).
"""
import re

try:
    from presidio_analyzer import AnalyzerEngine as _Engine, Pattern, PatternRecognizer
    _analyzer = _Engine()
    _HAS_PRESIDIO = True
except (ImportError, OSError, Exception):
    _analyzer = None
    _Engine = None
    Pattern = None
    PatternRecognizer = None
    _HAS_PRESIDIO = False

# Public alias — checks import HAS_PRESIDIO from here.
HAS_PRESIDIO = _HAS_PRESIDIO

# PHI recognizer classes + pure-Python fallback live in phi_recognizers.
from connectors.phi_recognizers import (  # noqa: E402
    ALL_PHI_ENTITIES,
    register_phi_recognizers,
    find_phi_in_text,
    validate_npi_luhn as _npi_luhn_valid,
)

_ENTITIES = [
    "PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "CREDIT_CARD",
    "IBAN_CODE", "IP_ADDRESS", "LOCATION", "US_PASSPORT", "US_DRIVER_LICENSE",
    "MEDICAL_LICENSE",
] + list(ALL_PHI_ENTITIES)

_MIN_SCORE = 0.7

# Don't flag these as PII — they appear in config files legitimately
_ALLOWLIST_PATTERNS = frozenset({
    "localhost", "127.0.0.1", "0.0.0.0", "example.com",
    "your-domain.com", "yourdomain.com", "placeholder",
})

# Register custom PHI recognizers (ICD-10, CPT, NPI, MRN, health plan) on the
# global analyzer when Presidio is available.
if _HAS_PRESIDIO and _analyzer is not None:
    register_phi_recognizers(_analyzer)


def _npi_post_filter(text: str, results: list) -> list:
    """Drop NPI hits that fail the Luhn check-digit validation."""
    out = []
    for r in results:
        if getattr(r, 'entity_type', '') == "NPI_NUMBER":
            snippet = text[r.start:r.end]
            if not _npi_luhn_valid(snippet):
                continue
        out.append(r)
    return out


def analyze(text: str, language: str = "en") -> list:
    """Return PII/PHI hits above the confidence threshold as dicts.

    Uses Presidio when available; otherwise falls back to the pure-Python PHI
    detectors in phi_recognizers so healthcare PHI is still surfaced.
    """
    if not text:
        return []
    if _HAS_PRESIDIO and _analyzer is not None:
        try:
            results = _analyzer.analyze(text=text, entities=_ENTITIES, language=language)
            results = _npi_post_filter(text, list(results))
            hits = []
            for r in results:
                if r.score < _MIN_SCORE:
                    continue
                snippet = text[r.start:r.end].strip()
                if snippet.lower() in _ALLOWLIST_PATTERNS:
                    continue
                hits.append({
                    "entity_type": r.entity_type,
                    "text": snippet,
                    "score": round(r.score, 2),
                })
            return hits
        except Exception:
            pass
    # Pure-Python fallback — PHI detection only (no NLP PERSON/EMAIL/etc.).
    hits = []
    for h in find_phi_in_text(text):
        if h['score'] < _MIN_SCORE:
            continue
        if h['text'].strip().lower() in _ALLOWLIST_PATTERNS:
            continue
        hits.append({"entity_type": h['entity'], "text": h['text'], "score": round(h['score'], 2)})
    return hits


def has_pii(text: str, language: str = "en") -> tuple:
    """Return (found: bool, evidence: list[str]) for text."""
    hits = analyze(text, language)
    evidence = [
        f"{h['entity_type']}: {repr(h['text'])} (confidence={h['score']})"
        for h in hits
    ]
    return bool(evidence), evidence


def scan_files_for_pii(files: dict, max_files: int = 50) -> list:
    """Scan a {path: content} dict for PII/PHI. Returns evidence strings."""
    evidence = []
    checked = 0
    for path, content in files.items():
        if checked >= max_files:
            break
        # Only scan files that might contain config/data, not generated artifacts
        if any(path.endswith(ext) for ext in ('.py', '.json', '.yaml', '.yml', '.env', '.txt', '.conf', '.ini', '.toml', '.md')):
            found, hits = has_pii(content)
            if found:
                for hit in hits[:5]:
                    evidence.append(f"{path}: {hit}")
            checked += 1
    return evidence
