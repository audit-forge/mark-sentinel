from typing import List

_SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']


def _count_by_status(results: List) -> dict:
    counts = {'total': len(results), 'pass': 0, 'warn': 0, 'fail': 0, 'skip': 0}
    for r in results:
        st = getattr(r, 'status', '').upper()
        if st == 'PASS':
            counts['pass'] += 1
        elif st == 'WARN':
            counts['warn'] += 1
        elif st == 'FAIL':
            counts['fail'] += 1
        elif st == 'SKIP':
            counts['skip'] += 1
    return counts


def _severity_fail_counts(results: List) -> dict:
    cc = {s: 0 for s in _SEV_ORDER}
    for r in results:
        if getattr(r, 'status', '').upper() == 'FAIL':
            sev = getattr(r, 'severity', '').upper() or 'INFO'
            if sev not in cc:
                cc[sev] = 0
            cc[sev] += 1
    return cc


def _safe_text(s: str) -> str:
    if s is None:
        return ''
    t = str(s)
    t = t.replace('\u2014', '-').replace('\u2013', '-')
    try:
        t.encode('latin-1')
        return t
    except UnicodeEncodeError:
        return t.encode('latin-1', errors='replace').decode('latin-1')


def format_pdf(results: List, profile: dict, target: str, mode: str = 'config', model: str = '') -> bytes:
    raise NotImplementedError("PDF export is unsupported; use JSON")
