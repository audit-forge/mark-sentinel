"""Exercise the standalone report's HTML parser and JavaScript boundaries."""

import json
import shutil
import subprocess
from html.parser import HTMLParser

import pytest

from output import dashboard


class ParsedHTML(HTMLParser):
    def __init__(self, html):
        super().__init__(convert_charrefs=True)
        self.tags = []
        self.scripts = []
        self.text = []
        self.in_script = False
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        if tag == 'script':
            self.in_script = True
            self.scripts.append('')

    def handle_endtag(self, tag):
        if tag == 'script':
            self.in_script = False

    def handle_data(self, data):
        if self.in_script:
            self.scripts[-1] += data
        else:
            self.text.append(data)


PAYLOAD = '\"\'><img src=x onerror="globalThis.pwned=1">&\u2028\u2029'
BAD_ID = "x');globalThis.pwned=1;//\"' & <img src=x>"


def report_data():
    finding = {
        'check_id': BAD_ID, 'status': 'FAIL', 'severity': PAYLOAD,
        'category': 'AI-GOV', 'title': PAYLOAD, 'details': PAYLOAD,
        'evidence': ["Probe '" + PAYLOAD], 'remediation': PAYLOAD,
        'frameworks': {PAYLOAD: PAYLOAD}, 'emphasis_controls': [PAYLOAD],
    }
    provider = {
        'label': PAYLOAD, 'mode': PAYLOAD,
        'summary': {'fail': 1, 'warn': 1, 'pass': 0, 'skip': 0, 'total_evaluated': 2},
        'findings': [finding, dict(finding, check_id='AI-INP-001', status=PAYLOAD),
                     dict(finding, check_id='warn', status='WARN')],
    }
    return {'meta': {'target': PAYLOAD, 'profile': PAYLOAD, 'scan_date': PAYLOAD},
            'providers': [provider, provider]}


def test_standalone_dashboard_does_not_advertise_pdf_export():
    html = dashboard._build_html(report_data())
    assert 'Export PDF' not in html
    assert 'window.print()' not in html
    assert "openReport('exec')" in html
    assert "openReport('ciso')" in html
    assert "openReport('analyst')" in html


def run_js(data, code):
    node = shutil.which('node')
    if not node:
        pytest.skip('Node.js is required for JavaScript execution tests')
    scripts = ParsedHTML(dashboard._build_html(data)).scripts
    harness = r"""
const elements = {};
const document = {
  getElementById(id) {
    return elements[id] ||= {innerHTML:'', focus(){}, setSelectionRange(){}};
  },
};
const window = {addEventListener(){}};
"""
    result = subprocess.run(
        [node, '-'], input=harness + '\n' + '\n'.join(scripts) + '\n' + code,
        text=True, capture_output=True, timeout=20, check=True,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize('closing', ['</script>', '</SCRIPT>', '</ScRiPt>', '</sCrIpT >'])
def test_script_embedding_cannot_terminate_raw_text(closing):
    data = {'value': closing + PAYLOAD + '<!--<script>"\\',
            'safe': ['normal', 'quotes " and apostrophe \', ampersand &', 0, False, None]}
    parsed = ParsedHTML(dashboard._build_html(data))
    assert len(parsed.scripts) == 2
    assert not any(tag == 'img' for tag, _ in parsed.tags)
    embedded = parsed.scripts[0].removeprefix('const DATA=').removesuffix(';')
    assert '<' not in embedded and '>' not in embedded and '&' not in embedded
    assert '\\u003c' in embedded
    assert '\\u2028' in embedded and '\\u2029' in embedded
    assert json.loads(embedded) == data


def test_embedded_data_roundtrips_in_javascript():
    data = report_data()
    data['meta']['target'] = '</ScRiPt>' + PAYLOAD
    assert run_js(data, 'console.log(JSON.stringify(DATA));') == data


def assert_inert(html):
    parsed = ParsedHTML(html)
    assert not any(tag in {'img', 'script', 'iframe', 'svg'} for tag, _ in parsed.tags)
    for _, attrs in parsed.tags:
        assert 'onerror' not in attrs
        assert 'onmouseover' not in attrs
        for key, value in attrs.items():
            if key.startswith('on'):
                assert 'pwned' not in value
    return parsed


@pytest.mark.parametrize('render', [
    'renderOverview', 'renderFindings', 'renderObservations', 'renderProbes',
    'renderCompare', 'renderRemediation', 'renderSimulator', 'renderCoverage',
    'buildExecReport', 'buildCISOReport', 'buildAnalystReport',
])
def test_untrusted_report_fields_stay_in_their_html_context(render):
    data = report_data()
    data['meta']['coverage'] = {
        'type': 'cmmc', 'expected': [PAYLOAD], 'covered': [PAYLOAD],
        'not_covered': [PAYLOAD], 'labels': {PAYLOAD: PAYLOAD}, 'pct': PAYLOAD,
    }
    # Summary fields are also imported report data, not trusted HTML counts.
    data['providers'][0]['summary'] = dict.fromkeys(
        ['fail', 'warn', 'pass', 'skip', 'total_evaluated'], PAYLOAD)
    if render.startswith('build'):
        code = f'const html={render}(DATA.providers[0]);'
    else:
        view = render.removeprefix('render').lower()
        code = f"{render}();const html=elements['view-{view}'].innerHTML;"
    result = run_js(data, code + 'console.log(JSON.stringify({html,pwned:globalThis.pwned||0}));')
    assert result['pwned'] == 0
    parsed = assert_inert(result['html'])
    if render not in {'renderOverview', 'renderCoverage'}:
        assert PAYLOAD in ''.join(parsed.text)


@pytest.mark.parametrize('check_id', [BAD_ID, 'AI-DEPLOY-001', 'quotes " \' & < >', 'line\nnext'])
def test_simulator_id_is_data_and_toggle_behavior_is_preserved(check_id):
    data = report_data()
    data['providers'][0]['findings'][0]['check_id'] = check_id
    html = run_js(data, "renderSimulator();console.log(JSON.stringify(elements['view-simulator'].innerHTML));")
    parsed = assert_inert(html)
    checkbox = next(attrs for tag, attrs in parsed.tags
                    if tag == 'input' and attrs.get('data-check-id') == check_id)
    assert checkbox['onchange'] == 'toggleSimFix(this.dataset.checkId,this.checked)'
    # Execute the actual parsed event handler with the browser-decoded dataset.
    code = f"""
const checkbox={{dataset:{{checkId:{json.dumps(checkbox['data-check-id'])}}},checked:true}};
const handler=new Function({json.dumps(checkbox['onchange'])});
handler.call(checkbox);
const selected=_simFixed.has(checkbox.dataset.checkId);
const selectedHTML=elements['view-simulator'].innerHTML;
checkbox.checked=false;handler.call(checkbox);
console.log(JSON.stringify({{selected,cleared:!_simFixed.has(checkbox.dataset.checkId),
  html:selectedHTML,pwned:globalThis.pwned||0}}));
"""
    result = run_js(data, code)
    assert result['selected'] and result['cleared']
    assert result['pwned'] == 0
    selected = assert_inert(result['html'])
    assert any('checked' in attrs and attrs.get('data-check-id') == check_id
               for tag, attrs in selected.tags if tag == 'input')


def test_html_escaping_preserves_safe_and_falsy_fields():
    values = ['normal', '"quoted" & \'single\' <text>', 0, False, None]
    html = run_js(report_data(),
                  f'console.log(JSON.stringify({json.dumps(values)}.map(esc)));')
    assert [''.join(ParsedHTML(value).text) for value in html] == [
        'normal', '"quoted" & \'single\' <text>', '0', 'false', '',
    ]


def test_generate_uses_hardened_embedding(tmp_path):
    data = report_data()
    provider = data['providers'][0]
    report = dict(provider, _provider_label='</ScRiPt>' + PAYLOAD)
    path = dashboard.generate([report], tmp_path / 'dashboard.html', meta=data['meta'])
    parsed = ParsedHTML(path.read_text())
    assert len(parsed.scripts) == 2
    assert not any(tag == 'img' for tag, _ in parsed.tags)


@pytest.mark.parametrize('field,value,category,heading', [
    ('severity', 'CRITICAL', 'AI-DEPLOY', 'Critical &amp; High Findings'),
    ('severity', 'HIGH', 'AI-DEPLOY', 'Critical &amp; High Findings'),
    ('status', 'FAIL', 'AI-GOV', 'Governance &amp; Compliance Gaps'),
    ('status', 'WARN', 'AI-GOV', 'Governance &amp; Compliance Gaps'),
])
def test_ciso_filtered_rows_escape_badges_and_render_untrusted_fields(
        field, value, category, heading):
    data = report_data()
    provider = data['providers'][0]
    finding = dict(provider['findings'][0], category=category)
    finding[field] = value
    provider['findings'] = [finding]
    data['providers'] = [provider]
    # The badge values cannot be malicious and pass the filters. Spy on the
    # real esc while rendering real rows to verify both contexts use it.
    result = run_js(data, """
const escaped=[];
const originalEsc=esc;
esc=function(value){escaped.push(value);return originalEsc(value);};
const html=buildCISOReport(DATA.providers[0]);
console.log(JSON.stringify({html,escaped}));
""")
    parsed = assert_inert(result['html'])
    assert f'<h2>{heading}</h2>' in result['html']
    section = result['html'].split(f'<h2>{heading}</h2>', 1)[1].split('</table>', 1)[0]
    assert f'<span class="badge {value.lower()}">{value}</span>' in section
    section_parsed = assert_inert(section)
    assert BAD_ID in ''.join(section_parsed.text)
    assert PAYLOAD in ''.join(section_parsed.text)
    assert value in ''.join(parsed.text)
    assert result['escaped'].count(value.lower()) == 1
    assert result['escaped'].count(value) == 1


@pytest.mark.parametrize('status,severity,category,heading', [
    (PAYLOAD, 'HIGH', 'AI-DEPLOY', 'Critical &amp; High Findings'),
    ('FAIL', PAYLOAD, 'AI-DEPLOY', 'Critical &amp; High Findings'),
    (PAYLOAD, 'HIGH', 'AI-GOV', 'Governance &amp; Compliance Gaps'),
])
def test_ciso_malicious_badge_values_do_not_bypass_row_filters(
        status, severity, category, heading):
    data = report_data()
    provider = data['providers'][0]
    provider['findings'] = [dict(provider['findings'][0], status=status,
                                 severity=severity, category=category)]
    data['providers'] = [provider]
    html = run_js(data, 'console.log(JSON.stringify(buildCISOReport(DATA.providers[0])));')
    assert_inert(html)
    assert f'<h2>{heading}</h2>' not in html
