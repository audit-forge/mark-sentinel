#!/usr/bin/env python3
import sys
if sys.version_info < (3, 11):
    sys.exit(
        "RiskRaven Arckon requires Python 3.11 or later.\n"
        f"Running: Python {sys.version.split()[0]}\n"
        "Install: https://python.org/downloads/"
    )

import argparse
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB = Path(__file__).parent / 'output' / 'agents.db'
BAR_WIDTH = 8
REPORT_SCOPE_SQL = """r.scope_bound = 1
    AND r.client_org_id IS d.client_org_id
    AND typeof(r.risk_scope_generation) = 'integer'
    AND r.risk_scope_generation = d.risk_scope_generation"""


# Guard columns returned with each scoped report record so callers can verify
# the org/generation context without re-querying the database.
REPORT_SCOPE_META = "d.client_org_id AS device_org_id, r.risk_scope_generation AS report_generation"


def _conn(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f'file:{db_path}?mode=ro', uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _bar(value: int, max_val: int, width: int = BAR_WIDTH) -> str:
    if max_val == 0:
        return '░' * width
    filled = round((value / max_val) * width)
    return '█' * filled + '░' * (width - filled)


def _ts(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime('%Y-%m-%d %H:%M UTC')


def cmd_list_devices(args: argparse.Namespace) -> None:
    db = Path(args.db)
    if not db.exists():
        print(f'Database not found: {db}')
        return
    with _conn(db) as conn:
        rows = conn.execute(f"""
            SELECT
                d.device_id, d.hostname, d.platform, d.last_seen,
                r.fail_count, r.warn_count, r.pass_count,
                {REPORT_SCOPE_META}
            FROM devices d
            LEFT JOIN reports r
                ON r.id = (
                    SELECT id FROM reports WHERE device_id = d.device_id
                    ORDER BY received_at DESC, id DESC LIMIT 1
                )
                AND {REPORT_SCOPE_SQL}
            ORDER BY d.last_seen DESC
        """).fetchall()
    if not rows:
        print('No devices found.')
        return
    print(f'{"DEVICE ID":<36}  {"HOSTNAME":<20}  {"PLATFORM":<12}  {"LAST SEEN":<22}  FAIL  WARN  PASS')
    print('-' * 110)
    for r in rows:
        print(
            f'{r["device_id"]:<36}  {(r["hostname"] or ""):<20}  {(r["platform"] or ""):<12}  '
            f'{_ts(r["last_seen"]):<22}  {str(r["fail_count"]) if r["fail_count"] is not None else "N/A":>4}  '
            f'{str(r["warn_count"]) if r["warn_count"] is not None else "N/A":>4}  '
            f'{str(r["pass_count"]) if r["pass_count"] is not None else "N/A":>4}'
        )


def cmd_device(args: argparse.Namespace) -> None:
    db = Path(args.db)
    if not db.exists():
        print(f'Database not found: {db}')
        return
    with _conn(db) as conn:
        rows = conn.execute(f"""
            SELECT r.received_at, r.scan_date, r.fail_count, r.warn_count, r.pass_count, r.profile,
                   {REPORT_SCOPE_META}
            FROM reports r JOIN devices d ON d.device_id = r.device_id
            WHERE d.device_id = ? AND {REPORT_SCOPE_SQL}
            ORDER BY r.received_at DESC, r.id DESC
            LIMIT ?
        """, (args.device_id, args.limit)).fetchall()
    if not rows:
        print(f'No reports found for device: {args.device_id}')
        return
    print(f'{"DATE":<22}  FAIL  WARN  PASS  PROFILE')
    print('-' * 60)
    for r in rows:
        print(
            f'{_ts(r["received_at"]):<22}  '
            f'{r["fail_count"]:>4}  {r["warn_count"]:>4}  {r["pass_count"]:>4}  '
            f'{r["profile"] or ""}'
        )


def cmd_trends(args: argparse.Namespace) -> None:
    db = Path(args.db)
    if not db.exists():
        print(f'Database not found: {db}')
        return
    with _conn(db) as conn:
        rows = conn.execute(f"""
            SELECT r.received_at, r.fail_count, r.warn_count, r.pass_count,
                   {REPORT_SCOPE_META}
            FROM reports r JOIN devices d ON d.device_id = r.device_id
            WHERE d.device_id = ? AND {REPORT_SCOPE_SQL}
            ORDER BY r.received_at DESC, r.id DESC
            LIMIT 20
        """, (args.device_id,)).fetchall()
    if not rows:
        print(f'No reports found for device: {args.device_id}')
        return
    rows = list(reversed(rows))
    max_fail = max(r['fail_count'] for r in rows) or 1
    max_warn = max(r['warn_count'] for r in rows) or 1
    max_pass = max(r['pass_count'] for r in rows) or 1
    for r in rows:
        date = datetime.fromtimestamp(r['received_at'], tz=timezone.utc).strftime('%Y-%m-%d')
        fb = _bar(r['fail_count'], max_fail)
        wb = _bar(r['warn_count'], max_warn)
        pb = _bar(r['pass_count'], max_pass)
        print(
            f'{date}  FAIL {fb}  {r["fail_count"]:>3}   '
            f'WARN {wb}  {r["warn_count"]:>3}   '
            f'PASS {pb}  {r["pass_count"]:>3}'
        )


def cmd_summary(args: argparse.Namespace) -> None:
    db = Path(args.db)
    if not db.exists():
        print(f'Database not found: {db}')
        return
    with _conn(db) as conn:
        total_devices = conn.execute('SELECT COUNT(*) FROM devices').fetchone()[0]
        total_scans = conn.execute(f'''SELECT COUNT(*) FROM reports r
            JOIN devices d ON d.device_id = r.device_id WHERE {REPORT_SCOPE_SQL}''').fetchone()[0]

        worst = conn.execute(f"""
            SELECT d.hostname, d.device_id, d.client_org_id AS device_org_id,
                   SUM(r.fail_count) AS total_fails
            FROM reports r
            JOIN devices d ON d.device_id = r.device_id
            WHERE {REPORT_SCOPE_SQL}
            GROUP BY r.device_id, d.client_org_id
            ORDER BY total_fails DESC
            LIMIT 1
        """).fetchone()

        avg_row = conn.execute(f"""
            SELECT AVG(CAST(r.pass_count AS REAL) / NULLIF(r.fail_count + r.warn_count + r.pass_count, 0)) AS avg_score
            FROM reports r JOIN devices d ON d.device_id = r.device_id
            WHERE {REPORT_SCOPE_SQL}
        """).fetchone()

    print(f'Total devices:         {total_devices}')
    print(f'Current-scope scans:   {total_scans}')
    if worst:
        print(f'Most failures:         {worst["hostname"]} ({worst["device_id"]}) — {worst["total_fails"]} total fails')
    avg = avg_row['avg_score']
    if avg is not None:
        print(f'Avg compliance score:  {avg * 100:.1f}%')
    else:
        print('Avg compliance score:  N/A')


def main() -> None:
    parser = argparse.ArgumentParser(
        prog='audit_history',
        description='RiskRaven Arckon — query historical scan data',
    )
    parser.add_argument('--db', default=str(DEFAULT_DB), metavar='PATH',
                        help='Path to agents.db (default: output/agents.db)')

    sub = parser.add_subparsers(dest='cmd', required=True)

    sub.add_parser('list-devices', help='List all devices with latest scan summary')

    p_device = sub.add_parser('device', help='Show scan history for a device')
    p_device.add_argument('device_id', metavar='device-id')
    p_device.add_argument('--limit', type=int, default=10, metavar='N',
                          help='Number of reports to show (default: 10)')

    p_trends = sub.add_parser('trends', help='ASCII trend chart for a device')
    p_trends.add_argument('device_id', metavar='device-id')

    sub.add_parser('summary', help='Aggregate stats across all devices')

    args = parser.parse_args()

    dispatch = {
        'list-devices': cmd_list_devices,
        'device': cmd_device,
        'trends': cmd_trends,
        'summary': cmd_summary,
    }
    dispatch[args.cmd](args)


if __name__ == '__main__':
    main()
