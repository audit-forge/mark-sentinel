"""Public reads cannot promote stored or agent-claimed heuristics to assessments."""

import copy
import csv
import io
import json
from unittest.mock import Mock

import pytest

import server
from connectors.endpoint_ai_risk import project_endpoint_ai_risk
from .test_endpoint_ai_governance_csv import COLUMNS
from .test_server_security_boundaries import dashboard


RISK_FIELDS = ('risk_score', 'risk_band', 'risk_dimensions_json', 'risk_provenance_json')


@pytest.fixture
def inventory_scope(dashboard):
    org = dashboard.registry.create_client_org(dashboard.customer['id'], 'Visible')['id']
    dashboard.store.upsert_report('visible', 'visible-host', {}, client_org_id=org)
    dashboard.store.upsert_report('hidden', 'hidden-host', {}, client_org_id='outside')
    dashboard.store.upsert_endpoint_ai_inventory('hidden', 'hidden-host', [{
        'tool_name': 'Hidden', 'risk_score': 80, 'risk_band': 'CRITICAL'}])
    return org


@pytest.mark.parametrize('role', ['customer_admin', 'super_admin'])
@pytest.mark.parametrize('kind', ['legacy80', 'configured0', 'claimed_verified'])
def test_http_inventory_contract_never_trusts_reported_risk(dashboard, inventory_scope, role, kind):
    score = 0 if kind == 'configured0' else 80
    provenance = None if kind == 'legacy80' else {
        'model_version': 'category_baseline_v2',
        'source': 'operator_configured', 'basis': 'category_heuristic',
        'confidence': 'verified' if kind == 'claimed_verified' else 'unverified',
        'configured_dimensions': {'validation_status': 0},
    }
    entry = {
        'tool_name': kind, 'risk_score': score,
        'risk_band': 'LOW' if score == 0 else 'CRITICAL',
        'governance_status': 'sanctioned',
        'risk_dimensions': {'validation_status': 0},
    }
    if provenance is not None:
        entry['risk_provenance'] = provenance
    dashboard.store.upsert_endpoint_ai_inventory('visible', 'visible-host', [entry])
    before, = dashboard.store.list_endpoint_ai_inventory(inventory_scope)
    response = dashboard.request(
        'GET', '/api/fleet/ai-inventory?client_org=' + inventory_scope, role=role)
    assert response.status == 200
    payload = json.loads(response.body)
    assert set(payload) == {'entries', 'count', 'total', 'limit', 'offset'}
    assert {k: payload[k] for k in ('count', 'total', 'limit', 'offset')} == {
        'count': 1, 'total': 1, 'limit': 200, 'offset': 0}
    row, = payload['entries']
    assert row['assessment_status'] == 'NotAssessed'
    assert set(row) == set(before) | {'reported_' + key for key in RISK_FIELDS} | {'assessment_status', 'technical_assessment'}
    for key in RISK_FIELDS:
        assert row[key] is None
        assert row['reported_' + key] == before[key]
    assert row['reported_risk_score'] == score
    assert row['governance_status'] == 'sanctioned'
    if provenance:
        assert json.loads(row['reported_risk_provenance_json']) == provenance
    else:
        assert row['reported_risk_provenance_json'] is None
    assert dashboard.store.list_endpoint_ai_inventory(inventory_scope) == [before]


def test_http_summary_counts_unknown_not_safe_or_critical(dashboard, inventory_scope):
    dashboard.store.upsert_endpoint_ai_inventory('visible', 'visible-host', [
        {'tool_name': 'Raw80', 'risk_score': 80, 'risk_band': 'CRITICAL'},
        {'tool_name': 'Configured0', 'risk_score': 0, 'risk_band': 'LOW',
         'governance_status': 'sanctioned'}])
    response = dashboard.request(
        'GET', '/api/fleet/ai-inventory/summary?client_org=' + inventory_scope,
        role='customer_admin')
    assert response.status == 200
    payload = json.loads(response.body)
    assert payload['total'] == 2
    assert payload['by_risk_band'] == {
        'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'NotAssessed': 2}
    assert payload['by_reported_risk_band']['CRITICAL'] == 1
    assert payload['by_reported_risk_band']['LOW'] == 1


def test_http_scoped_csv_full_snapshot_has_fixed_contract(dashboard, inventory_scope):
    dashboard.store.upsert_endpoint_ai_inventory('visible', 'visible-host', [
        {'tool_name': '=formula' if i == 0 else f'Tool {i}',
         'risk_score': 80 if i % 2 else 0,
         'risk_band': 'CRITICAL' if i % 2 else 'LOW'} for i in range(501)])
    response = dashboard.request(
        'GET', '/api/fleet/ai-inventory/csv?client_org=' + inventory_scope, role='viewer')
    assert response.status == 200
    rows = list(csv.reader(io.StringIO(response.body.decode())))
    assert rows[0] == COLUMNS
    assert len(rows) == 502
    assert all(len(row) == 12 and row[3:5] == ['NotAssessed', 'NotAssessed'] for row in rows[1:])
    assert "'=formula" in [row[0] for row in rows[1:]]
    assert b'Hidden' not in response.body


def test_removed_reported_context_is_absent_and_inventory_is_escaped_neutral():
    raw = {'tool_name': '<script>tool</script>', 'risk_score': 80, 'risk_band': 'CRITICAL',
           'risk_provenance_json': json.dumps({'model_version': '<img src=x onerror=alert(1)>',
                                               'confidence': 'verified'}),
           'hostname': '<svg onload=alert(1)>', 'last_seen': 1000}
    before = copy.deepcopy(raw)
    rendered = server._build_endpoint_ai_rows([raw], 1000)
    assert '0 of 3 checks completed' in rendered
    assert '<details class="endpoint-check-results"><summary>See Check Results</summary>' in rendered
    assert '<details class="endpoint-technical-details"><summary>Technical Details</summary>' in rendered
    assert '<details open' not in rendered and ' open>' not in rendered
    assert 'Unverified reported context' not in rendered
    assert 'Historical reported heuristic:' not in rendered
    assert 'Endpoint assessment: Not assessed' not in rendered
    assert 'CRITICAL' not in rendered and '>80<' not in rendered
    assert 'width:80%' not in rendered
    assert 'color:#991B1B' not in rendered and 'color:#DC2626' not in rendered
    assert '<script>' not in rendered and '<svg' not in rendered and '<img' not in rendered
    assert '&lt;script&gt;tool&lt;/script&gt;' in rendered
    assert 'provenance unavailable' not in rendered
    assert raw == before
    assert server._build_endpoint_ai_rows([project_endpoint_ai_risk(raw)], 1000) == rendered


def test_missing_model_does_not_fabricate_evidence_or_zero():
    raw = {'tool_name': 'Legacy'}
    projected = project_endpoint_ai_risk(raw)
    assert projected['assessment_status'] == 'NotAssessed'
    assert all(projected[key] is None and projected['reported_' + key] is None for key in RISK_FIELDS)
    rendered = server._build_endpoint_ai_rows([raw], 1000)
    assert '0 of 3 checks completed' in rendered
    visible = rendered.split('</td>')[3].split('<details', 1)[0]
    assert 'Waiting for a report' in visible
    assert 'No issues detected' not in visible and 'Issues found' not in visible
    assert 'provenance unavailable' not in rendered
    assert 'color:#16A34A' not in rendered and 'color:#238636' not in rendered
    assert 'Historical reported heuristic:' not in rendered
    assert '>0<' not in rendered and 'LOW' not in rendered


@pytest.mark.parametrize('reported', ['=HYPERLINK("https://example.invalid")',
                                      '<script>unverified</script>', {'score': 80}])
def test_hostile_reported_values_cannot_replace_csv_assessments(dashboard, monkeypatch, reported):
    raw = {'tool_name': 'CSV fixture', 'risk_score': reported, 'risk_band': reported,
           'reported_risk_score': reported, 'reported_risk_band': reported,
           'assessment_status': 'Verified'}
    before = copy.deepcopy(raw)
    monkeypatch.setattr(dashboard.store, 'list_endpoint_ai_inventory', lambda **_kwargs: [raw])
    response = dashboard.request('GET', '/api/fleet/ai-inventory/csv', role='viewer')
    assert response.status == 200
    rows = list(csv.reader(io.StringIO(response.body.decode())))
    assert rows[0] == COLUMNS
    assert rows[1][3:5] == ['NotAssessed', 'NotAssessed']
    assert raw == before


def test_page_preserves_full_scope_total_without_overall_assessment_card():
    page = server._build_fleet_html([], ai_inventory_summary={
        'total': 601, 'by_risk_band': {'CRITICAL': 601}})
    endpoint = page.split('id="page-endpoint-ai"', 1)[1].split('id="page-etmf"', 1)[0]
    assert '>601</div>' in endpoint
    assert '>Not Assessed</div>' not in endpoint
    assert '<th>Endpoint score</th>' not in endpoint and '<th>Endpoint severity</th>' not in endpoint
    assert '<th>Technical Checks</th>' in endpoint
    assert 'Sorted by latest reported observation' in endpoint
    for band in ('critical', 'high', 'medium', 'low'):
        assert 'Reported ' + band + ' score band' not in endpoint


@pytest.mark.parametrize('failure', ['list_endpoint_ai_inventory', 'list_endpoint_ai_inventory_summary'])
@pytest.mark.parametrize('role', ['admin', 'viewer', 'client_viewer', 'customer_admin', 'super_admin'])
def test_http_failed_inventory_load_is_unavailable_not_empty(
        dashboard, inventory_scope, monkeypatch, caplog, capsys, failure, role):
    if role == 'client_viewer':
        user = dashboard.registry.create_user(
            dashboard.customer['id'], 'pinned@example.test', 'correct-password',
            role=role, client_org_id=inventory_scope)
        dashboard.cookies[role] = 'sentinel_session=' + dashboard.registry.create_session(
            user['id'], dashboard.customer['id'], user['email'])
    before = dashboard.store.list_endpoint_ai_inventory(limit=None)
    fake_store = Mock(wraps=dashboard.store)
    getattr(fake_store, failure).side_effect = RuntimeError('PRIVATE-score-80-model-secret')
    monkeypatch.setattr(server._Handler, '_store', lambda self: fake_store)
    response = dashboard.request('GET', '/?client_org=' + inventory_scope, role=role)
    assert response.status == 200
    page = response.body.decode()
    endpoint = page.split('id="page-endpoint-ai"', 1)[1].split('id="page-etmf"', 1)[0]
    assert 'Endpoint AI inventory Unavailable' in endpoint
    assert 'Unavailable: endpoint AI observations could not be loaded.' in endpoint
    assert 'No endpoint AI tools discovered yet' not in endpoint
    assert '>0</div>' not in endpoint and '>None<' not in endpoint
    assert '>Not Assessed</div>' not in endpoint and '>Endpoint assessment</div>' not in endpoint
    assert 'Unverified reported values only in collapsed context' not in endpoint
    assert 'colspan="8"' in endpoint and 'colspan="10"' not in endpoint
    assert 'Risk scores remain agent-reported' not in endpoint
    assert 'id="sc-endpoint-ai" style="color:#DC2626">Unavailable</div>' in page
    assert 'Hidden' not in endpoint
    fake_store.list_devices.assert_called_once_with(client_org_id=inventory_scope)
    fake_store.list_endpoint_ai_inventory.assert_called_once_with(client_org_id=inventory_scope)
    if failure == 'list_endpoint_ai_inventory_summary':
        fake_store.list_endpoint_ai_inventory_summary.assert_called_once_with(client_org_id=inventory_scope)
    else:
        fake_store.list_endpoint_ai_inventory_summary.assert_not_called()
    fake_store.list_endpoint_ai_governance_audit.assert_not_called()
    assert all(call[0].startswith(('list_', 'get_', 'count_')) for call in fake_store.method_calls)
    assert dashboard.store.list_endpoint_ai_inventory(limit=None) == before
    assert 'PRIVATE-score-80-model-secret' not in page + caplog.text + capsys.readouterr().out
    records = [record for record in caplog.records if 'inventory data unavailable' in record.message]
    assert len(records) == 1
    assert records[0].exc_info is None and not records[0].args


@pytest.mark.parametrize('summary', [None, {}, {'total': 0, 'running': 0, 'by_governance': {}}])
def test_legitimate_empty_inventory_stays_empty_not_unavailable(summary):
    before = copy.deepcopy(summary)
    page = server._build_fleet_html([], ai_inventory_summary=summary)
    endpoint = page.split('id="page-endpoint-ai"', 1)[1].split('id="page-etmf"', 1)[0]
    assert 'Unavailable' not in endpoint
    assert 'No endpoint AI tools discovered yet' in endpoint
    assert endpoint.count('>0</div>') == 6
    assert '>Not Assessed</div>' not in endpoint
    assert 'colspan="8"' in endpoint and 'colspan="10"' not in endpoint
    assert summary == before


def test_http_store_acquisition_failure_also_renders_unavailable(dashboard, monkeypatch, caplog, capsys):
    get_store = Mock(side_effect=RuntimeError('PRIVATE-store-path'))
    monkeypatch.setattr(server._Handler, '_store', get_store)
    response = dashboard.request('GET', '/', role='viewer')
    assert response.status == 200
    page = response.body.decode()
    endpoint = page.split('id="page-endpoint-ai"', 1)[1].split('id="page-etmf"', 1)[0]
    assert 'Endpoint AI inventory Unavailable' in endpoint
    assert 'No endpoint AI tools discovered yet' not in endpoint
    assert '>0</div>' not in endpoint
    get_store.assert_called_once_with()
    assert 'PRIVATE-store-path' not in page + caplog.text + capsys.readouterr().out


@pytest.mark.parametrize('role', ['customer_admin', 'super_admin', 'viewer'])
def test_http_summary_failed_read_remains_read_only_and_role_gated(
        dashboard, inventory_scope, monkeypatch, caplog, role):
    fake_store = Mock(wraps=dashboard.store)
    fake_store.list_endpoint_ai_inventory_summary.side_effect = RuntimeError('PRIVATE-summary-data')
    monkeypatch.setattr(server._Handler, '_store', lambda self: fake_store)
    response = dashboard.request(
        'GET', '/api/fleet/ai-inventory/summary?client_org=' + inventory_scope, role=role)
    if role == 'viewer':
        assert response.status == 403
        assert json.loads(response.body) == {'error': 'forbidden'}
        assert not fake_store.method_calls
    else:
        assert response.status == 503
        assert json.loads(response.body) == {'error': 'internal server error'}
        fake_store.list_endpoint_ai_inventory_summary.assert_called_once_with(client_org_id=inventory_scope)
        assert len(fake_store.method_calls) == 1
        records = [record for record in caplog.records if 'summary unavailable' in record.message]
        assert len(records) == 1 and records[0].exc_info is None and not records[0].args
    assert 'PRIVATE-summary-data' not in caplog.text + response.body.decode()
