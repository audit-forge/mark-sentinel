"""Fleet report helpers and unsupported legacy PDF entry points."""
from datetime import datetime, timezone

_SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
_SEV_COLOR = {
    'CRITICAL': (248, 81,  73),
    'HIGH':     (210, 153,  34),
    'MEDIUM':   (88,  166, 255),
    'LOW':      (63,  185, 80),
    'INFO':     (110, 118, 129),
}
_STATUS_COLOR = {
    'FAIL': (248, 81,  73),
    'WARN': (210, 153,  34),
    'PASS': (63,  185, 80),
    'SKIP': (110, 118, 129),
}


def _safe(s) -> str:
    if s is None:
        return ''
    t = str(s).replace('—', '-').replace('–', '-').replace('’', "'")
    try:
        t.encode('latin-1')
        return t
    except UnicodeEncodeError:
        return t.encode('latin-1', errors='replace').decode('latin-1')


def _ts(epoch) -> str:
    if not epoch:
        return 'never'
    try:
        return datetime.fromtimestamp(int(epoch), tz=timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    except Exception:
        return str(epoch)


def _risk_score(fail, warn, total) -> int:
    if not total:
        return 0
    return max(0, 100 - round((fail * 3 + warn) / max(total, 1) * 100))


def _bar_ascii(score: int, width: int = 20) -> str:
    filled = round(score / 100 * width)
    return '[' + '#' * filled + '-' * (width - filled) + f'] {score}%'


def generate_fleet_pdf(devices: list, tier: str = "ciso", report_id: str = "", demo: bool = False,
                       client_name: str = "", branding: dict | None = None) -> bytes:
    raise NotImplementedError("PDF export is unsupported; use CSV or JSON")


def _collect_all_findings(devices: list) -> list:
    out = []
    for d in devices:
        report = d.get('_report') or {}
        for r in report.get('findings', report.get('results', [])):
            f = dict(r)
            f['hostname'] = d.get('hostname') or d.get('device_id') or '?'
            out.append(f)
    return out


def generate_mcp_pdf(servers: list, tier: str = "ciso", demo: bool = False) -> bytes:
    raise NotImplementedError("PDF export is unsupported; use CSV or JSON")
