"""Rendering regressions for stored agent data and scoped report navigation."""

import io
import json
import re
import subprocess
from html.parser import HTMLParser
from unittest.mock import Mock
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

import pytest

import server


class Document(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.tags = []
        self.scripts = []
        self._script_parts = None
        self.feed(source)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        if tag == 'script':
            self._script_parts = []

    def handle_data(self, data):
        if self._script_parts is not None:
            self._script_parts.append(data)

    def handle_endtag(self, tag):
        if tag == 'script' and self._script_parts is not None:
            self.scripts.append(''.join(self._script_parts))
            self._script_parts = None


@pytest.mark.parametrize('opening, closing', [
    ('<script>', '</script>'),
    ('<SCRIPT TYPE="text/javascript">', '</SCRIPT>'),
    ('<ScRiPt\n data-test="x" >', '</sCrIpT \t>'),
])
def test_document_extracts_script_bodies_with_normalized_tags(opening, closing):
    body = '\nconst value = "<div>&amp;&#39;</div>";\n'
    doc = Document('<p>outside</p>' + opening + body + closing + '<p>after</p>')
    assert doc.scripts == [body]
    assert any(tag == 'script' for tag, _ in doc.tags)


def test_document_extracts_multiple_and_empty_scripts_in_order():
    doc = Document('<script src="external.js"></script><p>not script</p>'
                   '<SCRIPT>first();</SCRIPT><script data-x="y">second();</script>')
    assert doc.scripts == ['', 'first();', 'second();']


def run_js(source):
    result = subprocess.run(['node', '-e', source], capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


def js_function(source, name):
    return re.search(r'function ' + re.escape(name) + r'\(.*?^}', source, re.S | re.M)[0]


@pytest.fixture
def dashboard(monkeypatch):
    for name in ('_has_technical_reports', '_has_live_scan', '_has_evidence_package', '_is_demo'):
        monkeypatch.setattr(server, name, lambda: False)
    monkeypatch.setattr(server, '_trusted_proxy_token', lambda: '')
    return lambda devices, **kwargs: server._build_fleet_html(devices, store=Mock(), **kwargs)


PAYLOADS = [
    '\'");globalThis.pwned=1;//',
    '\\</script><img src=x onerror="globalThis.pwned=1">',
    'a&b/#?" onmouseover="globalThis.pwned=1',
    '&#39; &quot; <svg onload=alert(1)>',
]


@pytest.mark.parametrize('payload', PAYLOADS)
def test_initial_and_refreshed_device_rows_keep_data_out_of_code(dashboard, payload):
    device = dict(device_id=payload, hostname=payload, platform=payload, profile=payload,
                  fail_count=1, _report={})
    page = dashboard([device], current_user_email=payload, current_user_impersonated_by=payload)
    doc = Document(page)
    assert not any(tag in ('img', 'svg') for tag, _ in doc.tags)
    rows = [attrs for tag, attrs in doc.tags if attrs.get('class') == 'dev-row']
    assert rows[0]['data-device-id'] == payload
    scripts = '\n'.join(doc.scripts)
    assert payload not in scripts
    refreshed = run_js(
        js_function(scripts, 'esc')
        + js_function(scripts, '_age')
        + js_function(scripts, '_riskCls')
        + js_function(scripts, '_deviceRow')
        + '\nconsole.log(JSON.stringify(_deviceRow(' + json.dumps(device) + ')));'
    )
    for source in (page, refreshed):
        parsed = Document(source)
        assert not any(tag in ('img', 'svg') for tag, _ in parsed.tags)
        actions = [attrs['onclick'] for _, attrs in parsed.tags
                   if 'onclick' in attrs and ('Device(' in attrs['onclick'] or 'openScanModal(' in attrs['onclick'])]
        assert actions
        assert all(payload not in action for action in actions)
        link = next(attrs['href'] for _, attrs in parsed.tags
                    if attrs.get('href', '').startswith('/fleet/device/'))
        assert unquote(urlsplit(link).path) == '/fleet/device/' + payload + '/dashboard'
        assert not urlsplit(link).query and not urlsplit(link).fragment
        # Attribute decoding must not turn a quote in data into executable JS.
        row = next(attrs for _, attrs in parsed.tags if attrs.get('class') == 'dev-row')
        result = run_js('let selected; function selectDevice(id){selected=id;}\n'
                        + 'const row={dataset:{deviceId:' + json.dumps(payload) + '}};\n'
                        + '(new Function(' + json.dumps(row['onclick']) + ')).call(row);\n'
                        + 'console.log(JSON.stringify([selected,!!globalThis.pwned]));')
        assert result == [payload, False]


@pytest.mark.parametrize('devices, expected', [([], (0, 0, 0)), ([{'device_id': 'visible'}], (2, 1, 1))])
def test_aggregate_counts_only_read_authorized_visible_reports(dashboard, devices, expected):
    store = Mock()
    store.get_all_latest_reports.side_effect = AssertionError('unscoped report read')
    store.get_latest_report.return_value = {'findings': [
        {'severity': severity, 'status': status} for severity, status in
        [('CRITICAL', 'FAIL'), ('HIGH', 'WARN'), ('MEDIUM', 'PASS'), ('LOW', 'FAIL'), ('HIGH', 'SKIP')]
    ]}
    page = server._build_fleet_html(devices, store=store)
    assert tuple(int(re.search(r'id="sc-' + name + r'">(\d+)', page)[1])
                 for name in ('fail', 'warn', 'pass')) == expected
    store.get_all_latest_reports.assert_not_called()
    assert store.get_latest_report.call_args_list == ([(("visible",), {})] if devices else [])


def test_aggregate_uses_attached_reports_and_scoped_fallback(dashboard):
    store = Mock()
    devices = [{'device_id': 'one', 'fail_count': 3, 'warn_count': 2, 'pass_count': 1,
                '_report': {'results': [{'severity': 'HIGH', 'status': 'FAIL'}]}}]
    page = server._build_fleet_html(devices, store=store)
    assert 'id="sc-fail">1</div>' in page
    store.get_latest_report.assert_not_called()
    del devices[0]['_report']
    store.get_latest_report.side_effect = RuntimeError('unavailable')
    page = server._build_fleet_html(devices, store=store)
    assert 'id="sc-fail">3</div>' in page
    assert 'id="sc-warn">2</div>' in page
    assert 'id="sc-pass">1</div>' in page


@pytest.mark.parametrize('scope', [None, '', '__unassigned__', 'org-a', 'org &+/#?\'"</script><img src=x>'])
def test_report_profile_tier_pdf_and_clear_links_preserve_scope(scope):
    page = server._build_fleet_report_html([], 'ciso', profiles=['fedramp'],
                                          status_filter='fail', sev_filter='ch', client_org=scope)
    doc = Document(page)
    assert not any(tag == 'img' for tag, _ in doc.tags)
    body = next(attrs for tag, attrs in doc.tags if tag == 'body')
    links = [attrs['href'] for tag, attrs in doc.tags if tag == 'a' and attrs.get('href', '').startswith('/api/fleet/report?')]
    assert len(links) == 2
    script = next(s for s in doc.scripts if 'function reportUrl' in s)
    result = run_js(
        'const location={origin:"https://dashboard.invalid"};\n'
        + 'const document={body:{dataset:{reportUrl:' + json.dumps(body['data-report-url']) + '}},'
        + 'querySelectorAll:()=>[{value:"healthcare"},{value:"atlas"}]};\n'
        + script[script.index('function reportUrl'):]
        + '\napplyProfiles();const applied=location.href;switchTier("technical");'
        + 'const switched=location.href;document.querySelectorAll=()=>[];applyProfiles();'
        + 'console.log(JSON.stringify([applied,switched,location.href]));'
    )
    for url in links + result:
        query = parse_qs(urlsplit(url).query)
        expected_scope = '__unassigned__' if scope == '' else scope
        assert query.get('client_org') == ([expected_scope] if scope is not None else None)
        if 'status' in query:
            assert query['status'] == ['fail']
            assert query['sev'] == ['ch']
    assert parse_qs(urlsplit(result[0]).query)['profile'] == ['healthcare,atlas']
    assert parse_qs(urlsplit(result[1]).query)['tier'] == ['technical']
    assert 'profile' not in parse_qs(urlsplit(result[2]).query)


@pytest.mark.parametrize('scope', ['authorized & org', ''])
def test_report_handler_passes_effective_authorized_scope(monkeypatch, scope):
    handler = server._Handler.__new__(server._Handler)
    handler.path = '/api/fleet/report?' + urlencode({'client_org': 'requested'})
    handler._scoped_client_org = lambda: scope
    store = Mock()
    store.list_devices.return_value = []
    handler._store = lambda: store
    handler.wfile = io.BytesIO()
    handler.send_response = Mock()
    handler.send_header = Mock()
    handler.end_headers = Mock()
    monkeypatch.setattr(server, '_is_demo', lambda: False)
    handler._api_fleet_report()
    store.list_devices.assert_called_once_with(client_org_id=scope)
    body = next(attrs for tag, attrs in Document(handler.wfile.getvalue().decode()).tags if tag == 'body')
    assert parse_qs(urlsplit(body['data-report-url']).query)['client_org'] == [scope or '__unassigned__']


@pytest.mark.parametrize('payload', PAYLOADS)
def test_discovery_cards_escape_all_stored_text(dashboard, payload):
    shadow = [dict(id=1, source=source, host=payload, port=123, service=payload,
                   detail=payload, reporter_hostname=payload, models=[payload])
              for source in ('network', 'saas_ai', 'docker')]
    mcp = [dict(id=1, source=source, host=payload, port=123, server_name=payload,
                process_info=payload, reporter_hostname=payload, tools=[payload])
           for source in ('network', 'process')]
    page = dashboard([], shadow=shadow, mcp=mcp)
    doc = Document(page)
    assert not any(tag in ('img', 'svg') for tag, _ in doc.tags)
    assert all(payload not in attrs.get('onclick', '') for _, attrs in doc.tags)
    assert any(attrs.get('data-service') == payload for _, attrs in doc.tags)


@pytest.mark.parametrize('payload', PAYLOADS)
def test_device_detail_and_alert_feeds_escape_stored_data(dashboard, payload):
    page = dashboard([])
    script = max(Document(page).scripts, key=len)
    # Execute the actual rendered functions with a small DOM/fetch stub.
    source = (
        js_function(script, 'esc')
        + 'async ' + js_function(script, 'selectDevice')
        + 'async ' + js_function(script, 'loadActiveIssues')
        + 'async ' + js_function(script, 'loadAlertEvents')
    )
    result = run_js(
        'let _activeIssuesCache=[], _alertEventsCache=[], _hasRemediationAccess=true;\n'
        + 'const panel={style:{}}; const feed={};\n'
        + 'const document={getElementById:id=>id==="detail-panel"?panel:feed};\n'
        + 'function navTo(){};\n'
        + 'const payload=' + json.dumps(payload) + ';\n'
        + 'let response={}; const fetch=async()=>({ok:true,json:async()=>response});\n'
        + source
        + '\n(async()=>{await selectDevice(payload); const detail=panel.innerHTML;\n'
        + 'response={issues:[{check_id:payload,hostname:payload,title:payload,severity:payload}]};\n'
        + 'await loadActiveIssues(); const active=feed.innerHTML;\n'
        + 'response={events:[{id:1,service:payload,device:payload,host:payload,source:payload,'
        + 'severity:payload,event_type:"new_shadow_ai",channels:payload}]};\n'
        + 'await loadAlertEvents(); console.log(JSON.stringify([detail,active,feed.innerHTML]));})();'
    )
    for fragment in result:
        doc = Document(fragment)
        assert not any(tag in ('img', 'svg') for tag, _ in doc.tags)
        assert all(payload not in attrs.get('onclick', '') for _, attrs in doc.tags)
    detail_doc = Document(result[0])
    assert any(attrs.get('data-device-id') == payload for _, attrs in detail_doc.tags)
    assert any(attrs.get('data-cid') == payload for _, attrs in Document(result[1]).tags)


def test_discovery_urls_only_allow_http_protocols(dashboard):
    script = max(Document(dashboard([])).scripts, key=len)
    function = js_function(script, 'safeHttpUrl')
    result = run_js(function + '\nconsole.log(JSON.stringify('
                    + '["javascript:alert(1)","data:text/html,bad","https://example.test/a?b=1&c=2"]'
                    + '.map(safeHttpUrl)));')
    assert result == ['#', '#', 'https://example.test/a?b=1&c=2']


@pytest.mark.parametrize('payload', PAYLOADS)
def test_risk_register_and_issue_modal_keep_check_ids_out_of_code(dashboard, payload):
    script = max(Document(dashboard([])).scripts, key=len)
    result = run_js(
        'const payload=' + json.dumps(payload) + ';\n'
        + 'let _rrCanTreat=true; let _rrSev="all"; let _rrData=[{check_id:payload,title:payload,severity:"HIGH",'
        + 'affected_devices:[payload],affected_count:1,days_open:1}];\n'
        + 'let _activeIssuesCache=[{check_id:payload,title:payload,hostname:payload,severity:payload}];\n'
        + 'let _hasRemediationAccess=true; const panel={}; let modal;\n'
        + 'const document={getElementById:id=>id==="rr-body"?panel:null,'
        + 'createElement:()=>{const el={style:{},appendChild:child=>{modal=child;}};return el;},'
        + 'body:{appendChild:()=>{}},addEventListener:()=>{}};\n'
        + js_function(script, 'esc')
        + js_function(script, 'renderRiskRegister')
        + js_function(script, 'openActiveIssueDetail')
        + '\nrenderRiskRegister();const register=panel.innerHTML;openActiveIssueDetail(0);'
        + 'console.log(JSON.stringify([register,modal.innerHTML]));'
    )
    for fragment in result:
        doc = Document(fragment)
        assert not any(tag in ('img', 'svg') for tag, _ in doc.tags)
        assert all(payload not in attrs.get('onclick', '') for _, attrs in doc.tags)
        assert any(attrs.get('data-cid') == payload for _, attrs in doc.tags)
