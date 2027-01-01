import csv
import io
import json
import re
import subprocess
from types import SimpleNamespace

import pytest

import server


@pytest.mark.parametrize('tier', ['executive', 'ciso', 'technical'])
@pytest.mark.parametrize('populated', [False, True])
@pytest.mark.parametrize('fmt', ['html', 'csv'])
def test_reports_explain_cutoff_and_staleness(monkeypatch, tier, populated, fmt):
    records = [{'host': 'host', 'port': 123, 'source': 'network',
                'auth_status': 'none', 'first_seen': 1609459200, 'last_seen': 1609545600}]
    h = object.__new__(server._Handler)
    h.path = f'/api/fleet/mcp/report?tier={tier}&fmt={fmt}'
    h._mcp_scope = lambda: 'org'
    h._mcp_store = lambda _: SimpleNamespace(list_mcp_servers=lambda **kw: records if populated else [])
    h.send_response = lambda status: setattr(h, 'status', status)
    h.send_header = lambda *args: None
    h.end_headers = lambda: None
    h.wfile = io.BytesIO()
    monkeypatch.setattr(server, '_has_technical_reports', lambda: True)
    h._api_fleet_mcp_report()
    assert h.status == 200
    text = h.wfile.getvalue().decode()
    assert 'discovery and report ingestion' in text
    assert 'disabled' in text.lower() and 'may be stale' in text
    if fmt == 'csv':
        rows = list(csv.reader(io.StringIO(text)))
        assert all(len(row) == len(rows[0]) for row in rows)
        assert 'disabled' in rows[0][-1] and 'stale' in rows[0][-1]
        if populated:
            assert 'stale' in rows[1][-1]
        if tier != 'executive' and populated:
            assert rows[1][rows[0].index('last_seen')] == '1609545600'
    elif populated and tier != 'executive':
        assert '2021-01-02 00:00 UTC' in text


@pytest.mark.parametrize('tier', ['ciso', 'technical'])
@pytest.mark.parametrize('fmt', ['html', 'csv'])
def test_missing_observation_time_is_not_invented(monkeypatch, tier, fmt):
    h = object.__new__(server._Handler)
    h.path = f'/api/fleet/mcp/report?tier={tier}&fmt={fmt}'
    h._mcp_scope = lambda: None
    h._mcp_store = lambda _: SimpleNamespace(list_mcp_servers=lambda **kw: [{'host': 'host', 'source': 'network'}])
    h.send_response = lambda _: None
    h.send_header = lambda *args: None
    h.end_headers = lambda: None
    h.wfile = io.BytesIO()
    monkeypatch.setattr(server, '_has_technical_reports', lambda: True)
    h._api_fleet_mcp_report()
    text = h.wfile.getvalue().decode()
    if fmt == 'csv':
        rows = list(csv.reader(io.StringIO(text)))
        assert rows[1][rows[0].index('last_seen')] == ''
    else:
        assert '>Unknown</td>' in text
        assert '>never</td>' not in text


def test_mcp_dismiss_prompts_warn_cutoff_and_cancel_without_request():
    import inspect

    source = inspect.getsource(server)
    functions = ''.join(re.search(r'async function ' + name + r'\(.*?^\}\}', source, re.S | re.M)[0]
                        .replace('{{', '{').replace('}}', '}')
                        for name in ('dismissMcp', 'dismissAllMcp'))
    script = functions + '''
const prompts = []; let requests = 0;
const confirm = text => { prompts.push(text); return false; };
const fetch = async () => { requests++; };
(async () => { await dismissMcp(1); await dismissAllMcp();
  console.log(JSON.stringify({prompts, requests})); })();
'''
    result = subprocess.run(['node', '-e', script], capture_output=True, text=True, check=True)
    output = json.loads(result.stdout)
    assert output['requests'] == 0
    assert len(output['prompts']) == 2
    for prompt in output['prompts']:
        assert 'disabled' in prompt and 'will not reappear' in prompt and 'while the cutoff remains' in prompt
