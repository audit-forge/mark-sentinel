import io
import json
import sqlite3
from contextlib import closing
from types import SimpleNamespace

import pytest

import discovery
import server
from storage import AgentStore


SECRET = 'synthetic-secret-token-987654'


def test_head_schema_migration_failure_rolls_back_and_retry_scrubs(tmp_path):
    path = tmp_path / 'agents.db'
    # The mcp_servers schema from HEAD before the privacy change.
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.executescript("""
            CREATE TABLE mcp_servers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                reporter_device_id TEXT NOT NULL,
                reporter_hostname TEXT NOT NULL DEFAULT '',
                host TEXT NOT NULL,
                port INTEGER NOT NULL DEFAULT 0,
                server_name TEXT NOT NULL DEFAULT '',
                server_version TEXT NOT NULL DEFAULT '',
                tools_json TEXT NOT NULL DEFAULT '[]',
                auth_status TEXT NOT NULL DEFAULT 'unknown',
                source TEXT NOT NULL DEFAULT 'network',
                process_info TEXT NOT NULL DEFAULT '',
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                dismissed INTEGER NOT NULL DEFAULT 0,
                UNIQUE(reporter_device_id, host, port, source)
            );
        """)
        conn.executemany('''INSERT INTO mcp_servers
            (reporter_device_id, host, source, process_info, first_seen, last_seen, dismissed)
            VALUES ('device', ?, ?, ?, 1, 2, ?)''',
            [('one', 'process', SECRET, 0), ('two', 'custom', SECRET, 1)])
        conn.execute('''CREATE TRIGGER fail_mcp_scrub BEFORE UPDATE OF process_info ON mcp_servers
            WHEN OLD.host='two' BEGIN SELECT RAISE(ABORT, 'injected scrub failure'); END''')
    with pytest.raises(sqlite3.IntegrityError, match='injected scrub failure'):
        AgentStore(path)
    with closing(sqlite3.connect(path)) as conn, conn:
        assert conn.execute('SELECT process_info, dismissed FROM mcp_servers ORDER BY id').fetchall() == [
            (SECRET, 0), (SECRET, 1)]
        conn.execute('DROP TRIGGER fail_mcp_scrub')
    for _ in range(2):
        store = AgentStore(path)
        with closing(store._conn()) as conn:
            assert [tuple(row) for row in conn.execute(
                'SELECT host, source, process_info, first_seen, last_seen, dismissed FROM mcp_servers ORDER BY id'
            )] == [('one', 'process', '', 1, 2, 0), ('two', 'custom', '', 1, 2, 1)]


def test_process_scan_never_emits_command_line(monkeypatch):
    monkeypatch.setattr(discovery.subprocess, 'run', lambda *a, **kw: SimpleNamespace(
        stdout=f'user 123 mcp-server --token={SECRET}\n'))
    monkeypatch.setattr(discovery, '_MCP_PROCESS_SIGS', ['mcp-server'])
    findings = discovery._scan_mcp_processes()
    assert findings and findings[0]['process_info'] == ''
    assert SECRET not in json.dumps(findings)


@pytest.mark.parametrize('source', ['process', 'network', 'mcp_process', 'mcp_k8s', 'spoofed'])
def test_direct_and_batch_writes_discard_old_client_data(tmp_path, source):
    store = AgentStore(tmp_path / 'agents.db')
    store.upsert_mcp_server('device', 'reporter', 'direct', 1, '', [], source=source, process_info=SECRET)
    store.upsert_mcp_server('device', 'reporter', 'direct', 1, '', [], source=source, process_info=SECRET)
    store.upsert_mcp_batch('device', 'reporter', [{'host': 'batch', 'source': source, 'process_info': SECRET}])
    with store._conn() as conn:
        assert [row[0] for row in conn.execute('SELECT process_info FROM mcp_servers')] == ['', '']
    assert all(row['process_info'] == '' for row in store.list_mcp_servers())


def test_legacy_rows_suppressed_on_all_surfaces_and_scrubbed(tmp_path, monkeypatch):
    path = tmp_path / 'agents.db'
    store = AgentStore(path)
    for source in ('process', 'network', 'spoofed'):
        store.upsert_mcp_server('device', 'reporter', source, 1, '', [], source=source)
    with store._conn() as conn:
        conn.execute('UPDATE mcp_servers SET process_info=?', (SECRET,))
        conn.execute("UPDATE mcp_servers SET dismissed=1 WHERE source='spoofed'")
    rows = store.list_mcp_servers()
    # Legacy process-discovery rows are suppressed on read; dismissed rows remain hidden.
    assert [row['source'] for row in rows] == ['network']
    assert all(row['process_info'] == '' for row in rows)
    assert SECRET not in server._build_mcp_section(rows, 10)
    assert SECRET not in server._build_mcp_report_html(rows, 'technical')

    monkeypatch.setattr(server, '_has_technical_reports', lambda: True)
    handler = object.__new__(server._Handler)
    handler._session_user = lambda: {'role': 'admin', 'customer_id': 'customer'}
    handler._store = lambda: store
    handler.send_response = lambda status: None
    handler.send_header = lambda key, value: None
    handler.end_headers = lambda: None
    handler._json = lambda data, status=200: handler.wfile.write(json.dumps(data).encode())
    for url, method in [('/api/fleet/mcp', '_api_fleet_mcp'),
                         ('/api/fleet/mcp/report?tier=technical&fmt=html', '_api_fleet_mcp_report'),
                         ('/api/fleet/mcp/report?tier=technical&fmt=csv', '_api_fleet_mcp_report')]:
        handler.path, handler.wfile = url, io.BytesIO()
        getattr(handler, method)()
        assert SECRET.encode() not in handler.wfile.getvalue()
        if 'fmt=csv' in url:
            assert b'process_info' in handler.wfile.getvalue()

    for _ in range(2):
        store = AgentStore(path)
        with store._conn() as conn:
            rows = conn.execute('SELECT source, process_info, dismissed FROM mcp_servers ORDER BY source').fetchall()
            assert [(r['source'], r['process_info'], r['dismissed']) for r in rows] == [
                ('network', '', 0), ('process', '', 0), ('spoofed', '', 1)]
