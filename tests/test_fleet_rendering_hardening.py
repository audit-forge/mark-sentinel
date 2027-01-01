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


@pytest.mark.parametrize('auth', ['none', 'required', 'unknown', 'process', 'constructor'])
@pytest.mark.parametrize('tools', [[], None, ['<img src=x onerror=alert(1)>', 'safe', '3', '4', '5', '6', '7']])
def test_mcp_initial_and_refresh_wording_and_escaping(dashboard, auth, tools):
    payload = '<img src=x onerror=alert(1)>'
    record = dict(id=42, host=payload, port=8000, server_name=payload,
                  reporter_hostname=payload, source='network', auth_status=auth,
                  tools=tools, last_seen=1)
    page = dashboard([], mcp=[record])
    assert 'Runtime call visibility is unavailable, not zero' in page
    assert 'HTTP 401 does not confirm MCP' in page
    scripts = '\n'.join(Document(page).scripts)
    auth_map = re.search(r'const _MCP_AUTH = \{.*?\n\};', scripts, re.S)[0]
    refresh = re.search(r'async function refreshMcp\(\) \{.*?^\}', scripts, re.S | re.M)[0]
    refreshed = run_js(js_function(scripts, 'esc') + js_function(scripts, '_age') + auth_map + 'const _rptOrgParam=()=>"";let _mcpRefreshSequence=0;' + refresh +
                       '\nconst elements={"sc-mcp":{},"mcp-cards":{}};'
                       'const document={getElementById:id=>elements[id]};'
                       'const fetch=async()=>({ok:true,json:async()=>({count:1,servers:[' +
                       json.dumps(record) + ']})});'
                       'refreshMcp().then(()=>console.log(JSON.stringify(elements["mcp-cards"].innerHTML)));')
    for html in (server._build_mcp_section([record], 10), refreshed):
        assert not any(tag == 'img' for tag, _ in Document(html).tags)
        assert 'Reported advertised tools:' in html
        assert 'dismissMcp(42)' in html
        assert {'none': 'Probe: no auth', 'required': 'Probe: 401'}.get(auth, 'Auth?') in html
        if tools:
            assert '&lt;img' in html and '+1 more' in html
        else:
            assert 'enumeration empty; this does not establish that none exist' in html
        if auth == 'none':
            assert 'Initialize probe succeeded without authentication; other access may differ' in html
        assert 'any AI agent can connect' not in html


def test_mcp_empty_and_process_rendering():
    assert 'No MCP discovery findings reported yet' in server._build_mcp_section([], 10)
    payload = '<img src=x onerror=alert(1)>' + 'x' * 100
    html = server._build_mcp_section([dict(id=1, source='process', process_info=payload)], 10)
    assert 'Possible MCP Server Process' in html
    assert '&lt;img' in html and 'x' * 81 not in html
    assert not any(tag == 'img' for tag, _ in Document(html).tags)


def test_mcp_initial_refresh_executes_in_rendered_script_order(dashboard):
    script = next(s for s in Document(dashboard([])).scripts if 'async function refreshMcp()' in s)
    harness = r'''
const elements = Object.fromEntries(['sc-mcp','mcp-cards','mcp-count-badge','mcp-risk-badge','mcp-dismiss-all'].map(id => [id, {style:{}, classList:{toggle(){}}}]));
elements['page-agent-registry'] = {dataset:{}};
elements['agent-registry-audit-controls'] = {};
const classList = {toggle(){}, add(){}, remove(){}, contains(){return false;}};
globalThis.window = globalThis;
globalThis.location = {href:'https://dashboard.invalid/', origin:'https://dashboard.invalid', search:'', hash:'', replace(){}};
globalThis.document = {body:{dataset:{},style:{},classList}, documentElement:{classList},
  getElementById:id=>elements[id] || null, querySelector:()=>null, querySelectorAll:()=>[], addEventListener(){}};
globalThis.localStorage = {getItem(){return null;}, setItem(){}};
globalThis.addEventListener = () => {};
globalThis.setInterval = () => 0;
globalThis.setTimeout = () => 0;
globalThis.clearTimeout = () => {};
const calls = [];
globalThis.fetch = async url => {
  calls.push(url);
  return url === '/api/fleet/mcp'
    ? {ok:true, status:200, json:async()=>({servers:[{id:7,source:'network',host:'initial-host',port:123,auth_status:'none',tools:[]}]})}
    : new Promise(() => {});
};
'''
    completed = subprocess.run(['node', '-'], input=harness + '\n' + script + r'''
setImmediate(() => console.log(JSON.stringify({calls, elements})));
''', capture_output=True, text=True, timeout=20)
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    assert result['calls'].count('/api/fleet/mcp') == 1
    assert result['elements']['sc-mcp']['textContent'] == 1
    assert 'initial-host' in result['elements']['mcp-cards']['innerHTML']
    assert result['elements']['mcp-risk-badge']['textContent'] == '⚠ 1 probe: no auth'


def test_mcp_refresh_summary_and_dismiss_transitions(dashboard):
    scripts = '\n'.join(Document(dashboard([])).scripts)
    auth_map = re.search(r'const _MCP_AUTH = \{.*?\n\};', scripts, re.S)[0]
    functions = ''.join(re.search(r'async function ' + name + r'\(.*?^\}', scripts, re.S | re.M)[0]
                        for name in ('refreshMcp', 'dismissMcp', 'dismissAllMcp'))
    result = run_js(js_function(scripts, 'esc') + js_function(scripts, '_age') + auth_map + 'const _rptOrgParam=()=>"";let _mcpRefreshSequence=0;' + functions + r'''
const elements = Object.fromEntries(['sc-mcp','mcp-cards','mcp-count-badge','mcp-risk-badge','mcp-dismiss-all'].map(id => [id, {}]));
const document = {getElementById: id => elements[id]};
const confirm = () => true;
let records = [];
let fail = false;
const fetch = async (url, opts) => {
  if (opts) {
    if (url.endsWith('/all')) records = [];
    else records = records.filter(s => s.id !== 1);
    return {ok: true};
  }
  return {ok: !fail, json: async () => ({count: 999, servers: records})};
};
const snapshot = () => JSON.parse(JSON.stringify(elements));
(async () => {
  await refreshMcp(); const empty = snapshot();
  records = [{id:1,source:'process',auth_status:'process',process_info:'<img src=x>',tools:[]},
             {id:2,source:'network',auth_status:'none',tools:[]}];
  await refreshMcp(); const found = snapshot();
  fail = true; records = []; await refreshMcp(); const failed = snapshot();
  fail = false; records = [{id:1,source:'process',auth_status:'process',tools:[]},
                           {id:2,source:'network',auth_status:'none',tools:[]}];
  await dismissMcp(1); const one = snapshot();
  await dismissAllMcp(); const cleared = snapshot();
  console.log(JSON.stringify({empty,found,failed,one,cleared}));
})();''')
    assert result['empty']['mcp-count-badge']['hidden']
    assert result['empty']['mcp-risk-badge']['hidden']
    assert result['empty']['mcp-dismiss-all']['hidden']
    assert result['found']['sc-mcp']['textContent'] == 2
    assert result['found']['mcp-count-badge']['textContent'] == 2
    assert result['found']['mcp-risk-badge']['textContent'] == '⚠ 1 probe: no auth'
    assert not result['found']['mcp-dismiss-all']['hidden']
    assert 'Auth?' in result['found']['mcp-cards']['innerHTML']
    assert '&lt;img' in result['found']['mcp-cards']['innerHTML']
    assert result['failed']['sc-mcp']['textContent'] == 'Unavailable'
    assert 'MCP inventory unavailable' in result['failed']['mcp-cards']['innerHTML']
    assert result['failed']['mcp-dismiss-all']['hidden']
    assert result['one']['mcp-count-badge']['textContent'] == 1
    assert result['cleared']['mcp-count-badge']['hidden']
    assert result['cleared']['mcp-risk-badge']['hidden']
    assert result['cleared']['mcp-dismiss-all']['hidden']
    initial = server._build_mcp_section([dict(id=1, source='process', auth_status='process')], 10)
    assert 'Auth?' in initial and 'Probe: 401' not in initial


@pytest.mark.parametrize('action', ['refresh', 'dismiss', 'dismiss_all', 'failed_http', 'failed_json', 'failed_payload'])
def test_mcp_refresh_discards_older_response_even_if_latest_fails(dashboard, action):
    scripts = '\n'.join(Document(dashboard([])).scripts)
    auth_map = re.search(r'const _MCP_AUTH = \{.*?\n\};', scripts, re.S)[0]
    funcs = ''.join(re.search(r'async function ' + name + r'\(.*?^\}', scripts, re.S | re.M)[0]
                    for name in ('refreshMcp', 'dismissMcp', 'dismissAllMcp'))
    result = run_js(js_function(scripts, 'esc') + js_function(scripts, '_age') + auth_map +
                    'const _rptOrgParam=()=>"";let _mcpRefreshSequence=0;' + funcs + '\nconst action=' + json.dumps(action) + r''';
const elements = Object.fromEntries(['sc-mcp','mcp-cards','mcp-count-badge','mcp-risk-badge','mcp-dismiss-all'].map(id => [id, {textContent:'initial', innerHTML:'initial'}]));
const document = {getElementById: id => elements[id]};
const confirm = () => true;
const pending = [];
const fetch = (url, opts) => opts ? Promise.resolve({ok:true}) : new Promise(resolve => pending.push(resolve));
const tick = () => new Promise(resolve => setImmediate(resolve));
const snapshot = () => JSON.parse(JSON.stringify(elements));
(async () => {
  const old = refreshMcp();
  let finishOldJson;
  pending[0]({ok:true, json:() => new Promise(resolve => {finishOldJson=resolve;})});
  await tick();
  const latest = action === 'dismiss' ? dismissMcp(1) : action === 'dismiss_all' ? dismissAllMcp() : refreshMcp();
  await tick();
  if (action === 'failed_http') pending[1]({ok:false});
  else if (action === 'failed_json') pending[1]({ok:true, json:async()=>{throw new Error('bad JSON');}});
  else if (action === 'failed_payload') pending[1]({ok:true, json:async()=>({})});
  else pending[1]({ok:true, json:async()=>({servers:[]})});
  await latest;
  const afterLatest = snapshot();
  finishOldJson({servers:[{id:1,host:'stale',source:'network',auth_status:'none',tools:[]}]});
  await old;
  console.log(JSON.stringify({afterLatest,afterOld:snapshot()}));
})();''')
    assert result['afterOld'] == result['afterLatest']
    if action.startswith('failed_'):
        assert result['afterOld']['sc-mcp']['textContent'] == 'Unavailable'
        assert 'MCP inventory unavailable' in result['afterOld']['mcp-cards']['innerHTML']
    else:
        assert result['afterOld']['sc-mcp']['textContent'] == 0
        assert result['afterOld']['mcp-count-badge']['hidden']
        assert result['afterOld']['mcp-risk-badge']['hidden']
        assert result['afterOld']['mcp-dismiss-all']['hidden']
        assert 'No MCP discovery findings' in result['afterOld']['mcp-cards']['innerHTML']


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
