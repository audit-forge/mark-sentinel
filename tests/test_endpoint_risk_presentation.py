"""Agent-reported heuristics must never become endpoint control attestations."""

import copy
import json
import time

import pytest

import server
import shadow_ai_inventory as inventory
from storage import AgentStore
from .test_server_security_boundaries import dashboard


DIMENSIONS = ('data_sensitivity', 'validation_status', 'regulatory_impact',
              'human_oversight', 'change_control')


def entry():
    return {
        'tool_name': 'Fixture Tool', 'tool_category': 'coding_assistant',
        'governance_status': 'sanctioned', 'running': True,
        'risk_score': 80, 'risk_band': 'CRITICAL',
        'risk_dimensions': dict(zip(DIMENSIONS, (15, 20, 15, 10, 20))),
        'risk_provenance': {
            'model_version': 'category_baseline_v2', 'basis': 'category_heuristic',
            'source': 'category_baseline', 'confidence': 'unverified',
            'configured_dimensions': {},
        },
    }


def test_http_roundtrip_rejection_scope_and_legacy_clear(dashboard, monkeypatch):
    store = dashboard.store
    monkeypatch.setattr(server._Handler, '_store', lambda self: store)
    store.upsert_report('device-a', 'host-a', {}, client_org_id='org-a')
    store.upsert_report('device-b', 'host-b', {}, client_org_id='org-b')
    headers = {'Authorization': 'Bearer ' + dashboard.customer['agent_token']}

    def post(e, device='device-a'):
        return dashboard.request('POST', '/api/agent/ai-inventory', {
            'device_id': device, 'hostname': device, 'entries': [e]}, headers, role=None)

    def get(scope='org-a'):
        response = dashboard.request('GET', '/api/fleet/ai-inventory?client_org=' + scope,
                                     role='customer_admin')
        assert response.status == 200
        return json.loads(response.body)['entries']

    # Use real registry orgs for authenticated scope resolution.
    org_a = dashboard.registry.create_client_org(dashboard.customer['id'], 'A')['id']
    org_b = dashboard.registry.create_client_org(dashboard.customer['id'], 'B')['id']
    store.set_device_client_org('device-a', org_a)
    store.set_device_client_org('device-b', org_b)
    legacy = entry()
    del legacy['risk_provenance']
    assert post(legacy).status == 200
    assert get(org_a)[0]['reported_risk_provenance_json'] is None
    baseline = entry()
    assert post(baseline).status == 200
    assert post(baseline, 'device-b').status == 200
    row, = get(org_a)
    assert row['device_id'] == 'device-a'
    assert json.loads(row['reported_risk_provenance_json']) == baseline['risk_provenance']
    assert get(org_b)[0]['device_id'] == 'device-b'

    fallback = entry()
    fallback['risk_provenance']['source'] = 'invalid_operator_configuration'
    assert post(fallback).status == 200
    assert json.loads(get(org_a)[0]['reported_risk_provenance_json']) == fallback['risk_provenance']
    for changes in ({'configured_dimensions': {'change_control': 20}},
                    {'confidence': 'verified'}, {'error': '<script>private</script>'}):
        bad = copy.deepcopy(fallback)
        bad['risk_provenance'].update(changes)
        assert post(bad).status == 400

    configured = entry()
    configured['risk_dimensions']['validation_status'] = 0
    configured.update(risk_score=60, risk_band='HIGH')
    configured['risk_provenance'].update(
        source='operator_configured', configured_dimensions={'validation_status': 0})
    assert post(configured).status == 200
    row, = get(org_a)
    assert json.loads(row['reported_risk_provenance_json']) == configured['risk_provenance']
    assert row['risk_score'] is None and row['risk_band'] is None
    assert row['reported_risk_score'] == 60 and row['reported_risk_band'] == 'HIGH'

    invalid = [None, [], 'verified', {},
               dict(baseline['risk_provenance'], confidence='verified'),
               dict(baseline['risk_provenance'], model_version='unsupported'),
               dict(baseline['risk_provenance'], basis='endpoint_assessed'),
               dict(baseline['risk_provenance'], evidence='<script>PHI</script>'),
               dict(baseline['risk_provenance'], source=[]),
               dict(baseline['risk_provenance'], source='operator_configured'),
               dict(baseline['risk_provenance'], configured_dimensions={'change_control': 20}),
               dict(configured['risk_provenance'], configured_dimensions={'validation_status': True}),
               dict(configured['risk_provenance'], configured_dimensions={'validation_status': '0'}),
               dict(configured['risk_provenance'], configured_dimensions={'validation_status': 21}),
               dict(configured['risk_provenance'], configured_dimensions={'unknown': 0}),
               dict(configured['risk_provenance'], configured_dimensions={'validation_status': 1})]
    for provenance in invalid:
        bad = copy.deepcopy(configured)
        bad['risk_provenance'] = provenance
        assert post(bad).status == 400
        assert get(org_a) == [row]
    for changes in ({'risk_dimensions': {}}, {'risk_score': 61},
                    {'risk_band': 'LOW'}, {'risk_dimensions': {'data_sensitivity': 15}}):
        assert post(dict(configured, **changes)).status == 400
    missing_score = entry()
    missing_score.update(risk_dimensions=dict.fromkeys(DIMENSIONS, 0), risk_band='LOW')
    del missing_score['risk_score']
    assert post(missing_score).status == 400
    assert post(legacy).status == 200
    updated, = get(org_a)
    assert updated['id'] == row['id']
    assert updated['reported_risk_provenance_json'] is None
    assert updated['risk_score'] is None and updated['reported_risk_score'] == 80
    assert json.loads(get(org_b)[0]['reported_risk_provenance_json']) == baseline['risk_provenance']


def test_http_legacy_requires_explicit_integer_score_and_valid_band(dashboard):
    dashboard.store.upsert_report('legacy', 'legacy', {})
    headers = {'Authorization': 'Bearer ' + dashboard.customer['agent_token']}

    def post(e):
        return dashboard.request('POST', '/api/agent/ai-inventory', {
            'device_id': 'legacy', 'hostname': 'legacy', 'entries': [e]}, headers, role=None)

    base = {'tool_name': 'Legacy Tool', 'risk_band': 'LOW'}
    assert post(base).status == 400
    for value in (None, True, False, '0', 0.0, [], {}, -1, 101):
        assert post(dict(base, risk_score=value)).status == 400
    for band in (None, True, False, 0, [], {}, 'low', 'HIGH'):
        assert post(dict(base, risk_score=0, risk_band=band)).status == 400
    assert post({'tool_name': 'Legacy Tool', 'risk_score': 0}).status == 400
    assert dashboard.store.list_endpoint_ai_inventory() == []
    assert dashboard.store.count_endpoint_ai_inventory() == 0
    assert post(dict(base, risk_score=0)).status == 200
    row, = dashboard.store.list_endpoint_ai_inventory()
    assert row['risk_score'] == 0 and row['risk_band'] == 'LOW'
    assert row['risk_provenance_json'] is None
    rendered = server._build_endpoint_ai_rows([row], int(time.time()))
    assert 'Not checked &middot; 0 of 3 checked' in rendered
    assert 'Historical reported heuristic:' not in rendered
    assert 'LOW' not in rendered and 'provenance unavailable' not in rendered


def test_migration_is_additive_idempotent_and_preserves_every_legacy_field(tmp_path):
    path = tmp_path / 'legacy.db'
    store = AgentStore(path)
    store.upsert_report('device', 'host', {}, client_org_id='org')
    legacy = entry()
    del legacy['risk_provenance']
    store.upsert_endpoint_ai_inventory('device', 'host', [legacy])
    with store._conn() as conn:
        conn.execute('ALTER TABLE endpoint_ai_inventory DROP COLUMN risk_provenance_json')
        before = dict(conn.execute('SELECT * FROM endpoint_ai_inventory').fetchone())
    for _ in range(2):
        store = AgentStore(path)
        with store._conn() as conn:
            after = dict(conn.execute('SELECT * FROM endpoint_ai_inventory').fetchone())
        assert after.pop('risk_provenance_json') is None
        assert after == before
    assert store.list_endpoint_ai_inventory('org')[0]['risk_provenance_json'] is None


@pytest.mark.parametrize('score', [None, '80', True, -1, 101, '<img src=x onerror=alert(1)>'])
def test_invalid_scores_are_unknown_not_zero_or_low(score):
    row = dict(tool_name='<script>tool</script>', risk_score=score, risk_band='LOW')
    before = copy.deepcopy(row)
    rendered = server._build_endpoint_ai_rows([row], 1)
    assert 'Not checked &middot; 0 of 3 checked' in rendered
    assert 'LOW' not in rendered and 'width:0%' not in rendered
    assert '>0</span>' not in rendered
    assert '<script>tool</script>' not in rendered
    assert '&lt;script&gt;tool&lt;/script&gt;' in rendered
    assert 'Endpoint assessment: Not assessed' not in rendered
    assert 'Agent-reported:' not in rendered
    assert row == before


def test_absent_score_is_unknown():
    rendered = server._build_endpoint_ai_rows([{'tool_name': 'Legacy'}], 1)
    assert 'Not checked &middot; 0 of 3 checked' in rendered
    assert '>0</span>' not in rendered and 'LOW' not in rendered


@pytest.mark.parametrize('provenance', [None, '{', '[]',
    json.dumps(dict(entry()['risk_provenance'], confidence='verified')),
    json.dumps(dict(entry()['risk_provenance'], model_version='<script>evil</script>'))])
def test_unavailable_metadata_is_not_assessment_or_raw_json(provenance):
    row = dict(entry(), risk_provenance_json=provenance,
               risk_dimensions_json=json.dumps(entry()['risk_dimensions']))
    before = copy.deepcopy(row)
    rendered = server._build_endpoint_ai_rows([row], 1)
    assert 'Agent-reported:' not in rendered
    assert 'Endpoint assessment: Not assessed' not in rendered
    assert '>80</span>' not in rendered
    assert 'Historical reported heuristic:' not in rendered and 'CRITICAL' not in rendered
    assert '"model_version"' not in rendered and '<script>evil</script>' not in rendered
    assert 'confidence' not in rendered
    assert row == before


def test_agent_model_and_row_labels_match_closed_contract(monkeypatch):
    monkeypatch.setattr(inventory, 'discover_installed_ai_tools', lambda: [{
        'tool_name': 'Fixture Tool', 'tool_category': 'coding_assistant',
        'source': 'cli_tool', 'install_path': '/synthetic'}])
    monkeypatch.setattr(inventory, 'discover_running_ai_processes', lambda: [])
    for config in ({}, {'endpoint_ai_risk_contexts': {
            'Fixture Tool': {'dimension_scores': {'validation_status': 0}}}}):
        e, = inventory.build_inventory_snapshot(config)
        handler = server._Handler.__new__(server._Handler)
        assert handler._validate_ai_inventory_entries([e]) == [e]
        assert e['risk_provenance']['model_version'] == 'category_baseline_v2'
        assert e['risk_provenance']['confidence'] == 'unverified'
        row = dict(e,
            risk_provenance_json=json.dumps(e['risk_provenance']),
            risk_dimensions_json=json.dumps(e['risk_dimensions']))
        before = copy.deepcopy(row)
        rendered = server._build_endpoint_ai_rows([row], 1)
        assert 'Agent-reported:' not in rendered
        assert 'Historical reported heuristic:' not in rendered
        assert 'Endpoint assessment: Not assessed' not in rendered
        assert 'Not checked &middot; 0 of 3 checked' in rendered
        assert row == before


def test_fallback_label_is_unverified_and_not_raw_error_metadata():
    e = entry()
    e['risk_provenance']['source'] = 'invalid_operator_configuration'
    row = dict(e,
        risk_provenance_json=json.dumps(e['risk_provenance']),
        risk_dimensions_json=json.dumps(e['risk_dimensions']))
    before = copy.deepcopy(row)
    rendered = server._build_endpoint_ai_rows([row], 1)
    assert 'invalid score settings' not in rendered and 'category fallback' not in rendered
    assert 'Endpoint assessment: Not assessed' not in rendered
    assert '"source"' not in rendered
    assert row == before


@pytest.mark.parametrize('last_seen, expected', [
    (10000, 'Yes (reported 0s ago)'), (9100, 'Yes (reported 15m ago)'),
    (9099, 'Unknown (stale; last report 15m ago)'),
    (None, 'Unknown (report age unavailable)'), (0, 'Unknown (report age unavailable)'),
    (-1, 'Unknown (report age unavailable)'), (10001, 'Unknown (report age unavailable)'),
    ('10000', 'Unknown (report age unavailable)'), (True, 'Unknown (report age unavailable)'),
    (float('nan'), 'Unknown (report age unavailable)'),
])
@pytest.mark.parametrize('running', [True, False])
def test_last_reported_running_is_freshness_bounded(last_seen, expected, running):
    row = dict(entry(), running=running, last_seen=last_seen)
    before = copy.deepcopy(row)
    rendered = server._build_endpoint_ai_rows([row], 10000)
    if not running:
        expected = expected.replace('Yes (reported', 'No (reported')
    assert expected in rendered
    assert 'color:#16A34A' not in rendered
    assert row == before


def test_lookup_freshness_is_read_only_and_uses_server_wallclock(tmp_path, monkeypatch):
    store = AgentStore(tmp_path / 'freshness.db')
    now = int(time.time())
    for device, scope, age in [('fresh', 'org-a', 30), ('stale', 'org-a', 901),
                                ('outside', 'org-b', 30)]:
        store.upsert_report(device, device, {}, client_org_id=scope)
        store.upsert_endpoint_ai_inventory(device, device, [entry()])
        with store._conn() as conn:
            conn.execute('UPDATE endpoint_ai_inventory SET last_seen=? WHERE device_id=?',
                         (now - age, device))
    before = store.list_endpoint_ai_inventory(limit=None)
    summary = store.list_endpoint_ai_inventory_summary('org-a')
    monkeypatch.setattr(server.time, 'time', lambda: now)
    page = server._build_fleet_html([], ai_inventory=store.list_endpoint_ai_inventory('org-a'),
                                    ai_inventory_summary=summary)
    endpoint = page.split('id="page-endpoint-ai"', 1)[1].split('id="page-etmf"', 1)[0]
    assert 'Yes (reported 30s ago)' in endpoint
    assert 'Unknown (stale; last report 15m ago)' in endpoint
    assert '>outside<' not in endpoint
    assert summary['running'] == 2
    assert store.count_endpoint_ai_inventory('org-a') == 2
    assert len(store.list_endpoint_ai_inventory('org-a', limit=1)) == 1
    assert store.list_endpoint_ai_inventory_summary('org-a') == summary
    assert store.list_endpoint_ai_inventory(limit=None) == before


def test_page_copy_and_csv_hint_preserve_contract():
    page = server._build_fleet_html([])
    endpoint = page.split('id="page-endpoint-ai"', 1)[1].split('id="page-etmf"', 1)[0]
    for text in ('Automated technical checks show observed issues and collection coverage. '
                 'They do not represent an overall security or compliance assessment.',
                 'not distinct endpoints', 'Governance approval does not establish that technical controls are effective.',
                 'Governance policies apply to the exact tool name across this client organization.',
                 'Restricted is a classification, not an execution block.',
                 'Legacy inventory export; technical check results are not included.'):
        assert text in endpoint
    for text in ('Endpoint score', 'Endpoint severity', 'Endpoint assessment: Not assessed',
                 'Historical reported heuristic', 'category-based priors', '>Not Assessed</div>'):
        assert text not in endpoint
    header = endpoint.split('<thead>', 1)[1].split('</thead>', 1)[0]
    assert header == '<tr>' + ''.join(f'<th>{label}</th>' for label in (
        'Tool', 'Category', 'Governance', 'Technical Checks', 'Last reported running',
        'Endpoint', 'Source', 'Last Seen')) + '</tr>'
    assert 'Critical Risk' not in endpoint
    assert 'Currently Running' not in endpoint
    assert 'Entries last reported running' in endpoint
    assert '<th>Last reported running</th>' in endpoint
    assert 'not real-time activity' in endpoint
    assert 'older than 900 seconds' in endpoint
