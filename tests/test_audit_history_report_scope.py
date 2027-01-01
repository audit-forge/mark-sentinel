"""Scoped-report guards for audit_history.py CLI.

These tests verify that every audit_history command applies the same org +
risk-scope-generation predicate used by AgentStore, so stale reports left
behind after a device moves between client orgs (including ABA moves) are
never exposed.  They exercise the module only through its CLI surface.
"""
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

AUDIT_HISTORY = Path(__file__).parent.parent / 'audit_history.py'


@pytest.fixture
def db(tmp_path):
    path = tmp_path / 'audit.db'
    create_schema(path)
    return path


def create_schema(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE devices (
            device_id    TEXT PRIMARY KEY,
            hostname     TEXT NOT NULL,
            platform     TEXT NOT NULL DEFAULT '',
            agent_version TEXT NOT NULL DEFAULT '',
            ip_address   TEXT NOT NULL DEFAULT '',
            first_seen   INTEGER NOT NULL,
            last_seen    INTEGER NOT NULL,
            client_org_id TEXT DEFAULT NULL,
            agent_credential_generation INTEGER,
            risk_scope_generation INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE reports (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id    TEXT NOT NULL,
            received_at  INTEGER NOT NULL,
            scan_date    TEXT NOT NULL DEFAULT '',
            profile      TEXT NOT NULL DEFAULT '',
            mode         TEXT NOT NULL DEFAULT '',
            target       TEXT NOT NULL DEFAULT '',
            fail_count   INTEGER NOT NULL DEFAULT 0,
            warn_count   INTEGER NOT NULL DEFAULT 0,
            pass_count   INTEGER NOT NULL DEFAULT 0,
            report_json  TEXT NOT NULL,
            client_org_id TEXT DEFAULT NULL,
            scope_bound  INTEGER,
            risk_scope_generation INTEGER
        );
    """)
    conn.close()


def add_device(conn, device_id, client_org_id, generation, last_seen=1000):
    conn.execute(
        """INSERT INTO devices
           (device_id, hostname, platform, first_seen, last_seen,
            client_org_id, risk_scope_generation)
           VALUES (?, ?, 'linux', ?, ?, ?, ?)
           ON CONFLICT(device_id) DO UPDATE SET
               client_org_id=excluded.client_org_id,
               risk_scope_generation=excluded.risk_scope_generation,
               last_seen=excluded.last_seen""",
        (device_id, device_id, last_seen, last_seen,
         client_org_id, generation),
    )


def add_report(conn, device_id, received_at, fail=0, warn=0, pass_=0,
               client_org_id=None, scope_bound=1, generation=0,
               profile='fedramp'):
    conn.execute(
        """INSERT INTO reports
           (device_id, received_at, scan_date, profile, mode, target,
            fail_count, warn_count, pass_count, report_json,
            client_org_id, scope_bound, risk_scope_generation)
           VALUES (?, ?, ?, ?, 'scan', 'host', ?, ?, ?, ?, ?, ?, ?)""",
        (device_id, received_at, f'{received_at}-date', profile,
         fail, warn, pass_, '{}', client_org_id, scope_bound, generation),
    )


def run(db: Path, *args):
    result = subprocess.run(
        [sys.executable, str(AUDIT_HISTORY), '--db', str(db), *args],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


def list_device_line(stdout: str, device_id: str):
    for line in stdout.splitlines():
        if line.startswith(device_id):
            return line
    raise AssertionError(f'device {device_id} not in output:\n{stdout}')


def test_list_devices_and_device_hide_stale_reports_after_move(db):
    conn = sqlite3.connect(db)
    add_device(conn, 'dev', 'a', 0)
    add_report(conn, 'dev', 100, fail=3, warn=1, pass_=6,
               client_org_id='a', generation=0)
    conn.commit()
    conn.close()

    # Initial scoped report is visible.
    out = run(db, 'list-devices')
    assert '3' in list_device_line(out, 'dev')
    out = run(db, 'device', 'dev')
    assert '3' in out and 'fedramp' in out
    out = run(db, 'trends', 'dev')
    assert '3' in out

    conn = sqlite3.connect(db)
    add_device(conn, 'dev', 'b', 1)  # move to org b
    conn.commit()
    conn.close()

    out = run(db, 'list-devices')
    line = list_device_line(out, 'dev')
    assert 'N/A' in line, f'stale report still exposed after move:\n{line}'
    assert '3' not in line, line
    out = run(db, 'device', 'dev')
    assert 'No reports found' in out, out
    out = run(db, 'trends', 'dev')
    assert 'No reports found' in out, out


def test_aba_move_does_not_resurrect_old_reports(db):
    conn = sqlite3.connect(db)
    add_device(conn, 'dev', 'a', 0)
    add_report(conn, 'dev', 100, fail=5, warn=0, pass_=5,
               client_org_id='a', generation=0)
    conn.commit()
    conn.close()

    # A -> B -> A must leave the original a-generation-0 report stale.
    conn = sqlite3.connect(db)
    add_device(conn, 'dev', 'b', 1)
    conn.commit()
    conn.close()
    out = run(db, 'list-devices')
    assert 'N/A' in list_device_line(out, 'dev')

    conn = sqlite3.connect(db)
    add_device(conn, 'dev', 'a', 2)  # move back to a
    conn.commit()
    conn.close()
    out = run(db, 'list-devices')
    line = list_device_line(out, 'dev')
    assert 'N/A' in line, f'ABA move resurrected old report:\n{line}'
    out = run(db, 'device', 'dev')
    assert 'No reports found' in out

    # New report in the current a-generation-2 scope is visible.
    conn = sqlite3.connect(db)
    add_report(conn, 'dev', 200, fail=1, warn=1, pass_=8,
               client_org_id='a', generation=2)
    conn.commit()
    conn.close()
    out = run(db, 'list-devices')
    assert '1' in list_device_line(out, 'dev')
    out = run(db, 'device', 'dev')
    assert '1' in out


def test_summary_uses_only_current_scope_reports(db):
    conn = sqlite3.connect(db)
    add_device(conn, 'd1', 'a', 0, last_seen=2000)
    add_report(conn, 'd1', 100, fail=5, warn=0, pass_=5,
               client_org_id='a', generation=0)
    add_device(conn, 'd2', 'b', 0, last_seen=2000)
    add_report(conn, 'd2', 100, fail=2, warn=1, pass_=7,
               client_org_id='b', generation=0)
    conn.commit()
    conn.close()

    # Move d1 to b; its a-generation-0 report becomes stale.
    conn = sqlite3.connect(db)
    add_device(conn, 'd1', 'b', 1)
    add_report(conn, 'd1', 200, fail=1, warn=0, pass_=9,
               client_org_id='b', generation=1)
    conn.commit()
    conn.close()

    out = run(db, 'summary')
    # Total devices still 2; scans should count only current-scope reports.
    assert 'Total devices:         2' in out, out
    assert 'Current-scope scans:   2' in out, out
    # Worst device by current-scope failures is d2 (2), not stale d1 (5).
    assert 'd2' in out and '2 total fails' in out, out
    # Avg score: (9/(1+0+9) + 7/(2+1+7)) / 2 = (0.9 + 0.7) / 2 = 80.0%
    assert 'Avg compliance score:  80.0%' in out, out


def test_unscoped_report_variants_are_never_exposed(db):
    conn = sqlite3.connect(db)
    add_device(conn, 'dev', 'a', 0)
    add_report(conn, 'dev', 100, fail=1, warn=0, pass_=9,
               client_org_id='a', generation=0)  # valid baseline
    conn.commit()
    conn.close()

    out = run(db, 'list-devices')
    assert '1' in list_device_line(out, 'dev')

    # Each corruption should hide the report independently.
    corruptions = [
        ('scope_bound', 0),
        ('client_org_id', 'b'),
        ('risk_scope_generation', 99),
    ]
    for column, value in corruptions:
        conn = sqlite3.connect(db)
        # Reset, then corrupt the single report.
        conn.execute("UPDATE reports SET scope_bound=1, client_org_id='a', risk_scope_generation=0")
        conn.execute(f"UPDATE reports SET {column}=?", (value,))
        conn.commit()
        conn.close()

        out = run(db, 'list-devices')
        line = list_device_line(out, 'dev')
        assert 'N/A' in line, f'{column}={value} still exposed report:\n{line}'
        out = run(db, 'device', 'dev')
        assert 'No reports found' in out, f'{column}={value} exposed device history'


def test_device_history_sorted_by_received_at_with_scoped_records(db):
    conn = sqlite3.connect(db)
    add_device(conn, 'dev', 'a', 0)
    for i, received_at in enumerate((300, 200, 400), start=1):
        add_report(conn, 'dev', received_at, fail=i, warn=0, pass_=10 - i,
                   client_org_id='a', generation=0)
    conn.commit()
    conn.close()

    out = run(db, 'device', 'dev', '--limit', '2')
    lines = [ln for ln in out.splitlines() if ln.strip() and 'DATE' not in ln and '---' not in ln]
    # Most-recent two should be received_at 400 then 300.
    assert len(lines) == 2, out
    assert '3' in lines[0]
    assert '7' in lines[0]
    assert '1' in lines[1]
    assert '9' in lines[1]
