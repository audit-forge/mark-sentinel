"""Real HTTP boundaries for separate, server-owned technical findings."""

import copy
import csv
import io
import json
import time
from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

import server
from connectors.endpoint_ai_risk import project_endpoint_ai_risk
from connectors.endpoint_technical_assessment import evaluate_technical_evidence
from .test_endpoint_technical_storage import entry, database_rows
from .test_endpoint_ai_governance_csv import COLUMNS
from .test_server_security_boundaries import dashboard


@pytest.fixture
def technical_scope(dashboard):
    org = dashboard.registry.create_client_org(dashboard.customer['id'], 'Visible')['id']
    dashboard.store.upsert_report('dev', 'host', {}, client_org_id=org)
    dashboard.store.upsert_report('hidden', 'hidden', {}, client_org_id='outside')
    dashboard.store.upsert_endpoint_ai_inventory('hidden', 'hidden', [
        {'tool_name': 'Secret', 'risk_score': 80, 'risk_band': 'CRITICAL'}])
    return org


def facts(*, adverse=True):
    value = entry(int(time.time()), adverse=adverse)
    value.pop('risk_provenance')
    value['risk_dimensions'] = {}
    return value


def push(dashboard, entries, **extra):
    return dashboard.request('POST', '/api/agent/ai-inventory',
                             {'device_id': 'dev', 'hostname': 'host', 'entries': entries, **extra},
                             {'Authorization': 'Bearer ' + dashboard.customer['agent_token']}, role=None)


def get(dashboard, org, suffix='', role='customer_admin'):
    return dashboard.request('GET', '/api/fleet/ai-inventory' + suffix + '?client_org=' + org,
                             role=role)


def test_http_facts_compute_separate_findings_and_atomic_receipt(dashboard, technical_scope):
    value = facts()
    assert push(dashboard, [value]).status == 200
    assert len(dashboard.store.list_inventory_receipts('dev')) == 1
    before = database_rows(dashboard.store)
    response = get(dashboard, technical_scope)
    assert response.status == 200
    row, = json.loads(response.body)['entries']
    assert row['risk_score'] is None and row['risk_band'] is None
    assert row['assessment_status'] == 'NotAssessed'
    technical = row['technical_assessment']
    assert technical['score'] == 40 and technical['band'] == 'MODERATE'
    assert technical['status'] == 'FindingsObserved'
    assert technical['coverage']['evaluated'] == 3
    assert technical['review_status'] == 'Automated'
    assert technical['source_assurance'] == 'authenticated_customer_agent_report'
    assert 'technical_evidence' not in row
    summary = json.loads(get(dashboard, technical_scope, '/summary').body)
    assert summary['by_risk_band']['NotAssessed'] == 1
    assert summary['technical_assessment']['by_status']['FindingsObserved'] == 1
    page = dashboard.request('GET', '/?client_org=' + technical_scope, role='viewer').body.decode()
    assert 'Issues found &middot; 3 of 3 checked &middot; Moderate severity' in page
    assert '40 points' not in page and '(MODERATE)' not in page
    assert 'Automated &middot; agent-reported, not independently attested' in page
    rows = list(csv.reader(io.StringIO(get(dashboard, technical_scope, '/csv', 'viewer').body.decode())))
    assert rows[0] == COLUMNS and len(rows[1]) == 12
    assert rows[1][3:5] == ['NotAssessed', 'NotAssessed']
    assert 'wildcard_binding' not in str(rows)
    assert database_rows(dashboard.store) == before


@pytest.mark.parametrize('attack', ['entry', 'top', 'score', 'verified', 'raw', 'null'])
def test_invalid_or_reserved_facts_reject_whole_batch_before_writes(dashboard, technical_scope, attack):
    value = facts()
    extra = {}
    forged = {'score': 0, 'status': 'Verified', 'source_assurance': 'attested'}
    if attack == 'entry':
        value['technical_assessment'] = forged
    elif attack == 'top':
        extra['technical_assessment'] = forged
    elif attack == 'null':
        value['technical_evidence'] = None
    else:
        value['technical_evidence'][attack] = '<script>private</script>'
    before = database_rows(dashboard.store)
    assert push(dashboard, [facts(), value], **extra).status == 400
    assert database_rows(dashboard.store) == before


def test_transaction_failure_is_generic_503_without_partial_inventory(dashboard, technical_scope, caplog):
    with dashboard.store._conn() as conn:
        conn.execute("""CREATE TRIGGER fail_receipt BEFORE INSERT ON inventory_receipts
                        BEGIN SELECT RAISE(ABORT, 'PRIVATE transaction failure'); END""")
    before = database_rows(dashboard.store)
    response = push(dashboard, [facts()])
    assert response.status == 503
    assert json.loads(response.body) == {'ok': False, 'error': 'internal server error'}
    assert database_rows(dashboard.store) == before
    records = [record for record in caplog.records if 'inventory ingest unavailable' in record.message]
    assert len(records) == 1
    assert records[0].getMessage() == 'Endpoint AI inventory ingest unavailable (IntegrityError)'
    assert records[0].exc_info is None and records[0].stack_info is None
    assert 'PRIVATE transaction failure' not in caplog.text + response.body.decode()


@pytest.mark.parametrize('existing', [False, True])
@pytest.mark.parametrize('names', [
    ('Ollama', 'Ollama'), ('Ollama', 'Ollama '), (' Ollama', 'Ollama'),
    ('\tOllama\n', ' Ollama\r '),
])
def test_http_duplicate_sanitized_names_rejected_before_any_writes(
        dashboard, technical_scope, monkeypatch, existing, names):
    if existing:
        assert push(dashboard, [facts()]).status == 200
    before = database_rows(dashboard.store)
    upsert = Mock(wraps=dashboard.store.upsert_endpoint_ai_inventory)
    monkeypatch.setattr(dashboard.store, 'upsert_endpoint_ai_inventory', upsert)
    values = [facts(), facts()]
    for value, name in zip(values, names):
        value['tool_name'] = name
    response = push(dashboard, values)
    assert response.status == 400
    assert response.body == b'Invalid entry structure or values'
    upsert.assert_not_called()
    assert database_rows(dashboard.store) == before


def test_http_sanitized_names_preserve_case_sensitive_tool_identity(dashboard, technical_scope):
    values = [facts(), facts()]
    values[0]['tool_name'] = ' Ollama '
    values[1]['tool_name'] = '\tollama\n'
    response = push(dashboard, values)
    assert response.status == 200
    assert json.loads(response.body) == {'ok': True, 'count': 2}
    rows = json.loads(get(dashboard, technical_scope).body)['entries']
    assert {row['tool_name'] for row in rows} == {'Ollama', 'ollama'}
    assert all(row['assessment_status'] == 'NotAssessed' and row['risk_score'] is None for row in rows)
    assert all(row['technical_assessment']['score'] == 40 for row in rows)
    assert len(dashboard.store.list_inventory_receipts('dev')) == 1


@pytest.mark.parametrize('state', ['stale', 'partial', 'legacy', 'clean'])
def test_freshness_and_missing_evidence_reads_never_write(dashboard, technical_scope, state):
    value = facts(adverse=False)
    expected = {'stale': 'Stale', 'partial': 'Partial', 'legacy': 'NotAssessed',
                'clean': 'NoFindingsObserved'}[state]
    if state == 'stale':
        value['technical_evidence']['observed_at'] -= 1000
        value['technical_evidence']['listener_binding']['processes'][0]['started_at'] -= 1000
    if state == 'partial':
        value['technical_evidence']['command_approval'].update(complete=False)
    assert push(dashboard, [value]).status == 200
    if state == 'legacy':
        value.pop('technical_evidence')
        assert push(dashboard, [value]).status == 200
    before = database_rows(dashboard.store)
    row, = json.loads(get(dashboard, technical_scope).body)['entries']
    assert row['technical_assessment']['status'] == expected
    assert row['technical_assessment']['score'] == (0 if state == 'clean' else None)
    assert row['assessment_status'] == 'NotAssessed'
    page = dashboard.request('GET', '/?client_org=' + technical_scope, role='viewer').body.decode()
    label = {'Stale': 'Results expired', 'Partial': 'Incomplete', 'NotAssessed': 'Not checked',
             'NoFindingsObserved': 'No issues found in checked controls'}[expected]
    assert label + ' &middot;' in page
    assert database_rows(dashboard.store) == before


@pytest.mark.parametrize('role', ['admin', 'viewer', 'client_viewer', 'customer_admin', 'super_admin'])
def test_read_roles_and_client_scope_unchanged(dashboard, technical_scope, role):
    assert push(dashboard, [facts()]).status == 200
    if role == 'client_viewer':
        user = dashboard.registry.create_user(dashboard.customer['id'], 'pinned@test.invalid',
                                              'correct-password', role=role, client_org_id=technical_scope)
        dashboard.cookies[role] = 'sentinel_session=' + dashboard.registry.create_session(
            user['id'], dashboard.customer['id'], user['email'])
    for suffix in ('', '/summary'):
        response = get(dashboard, technical_scope, suffix, role)
        assert response.status == (200 if role in ('customer_admin', 'super_admin') else 403)
        assert b'Secret' not in response.body
    page = dashboard.request('GET', '/?client_org=' + technical_scope, role=role)
    endpoint = page.body.split(b'id="page-endpoint-ai"', 1)[1].split(b'id="page-etmf"', 1)[0]
    assert b'Issues found &middot; 3 of 3 checked &middot; Moderate severity' in endpoint
    assert b'40 points' not in endpoint and b'Secret' not in endpoint


def test_org_change_hides_historical_assessment_until_new_snapshot(dashboard, technical_scope):
    assert push(dashboard, [facts()]).status == 200
    other = dashboard.registry.create_client_org(dashboard.customer['id'], 'Moved')['id']
    dashboard.store.upsert_report('dev', 'host', {}, client_org_id=other)
    assert json.loads(get(dashboard, technical_scope).body)['entries'] == []
    row, = json.loads(get(dashboard, other).body)['entries']
    assert row['technical_assessment']['status'] == 'NotAssessed'
    assert row['technical_assessment']['score'] is None
    assert push(dashboard, [facts()]).status == 200
    row, = json.loads(get(dashboard, other).body)['entries']
    assert row['technical_assessment']['score'] == 40


def test_lookup_failure_preserves_inventory_and_has_no_fake_score(dashboard, technical_scope, monkeypatch):
    assert push(dashboard, [facts()]).status == 200
    fake = Mock(wraps=dashboard.store)
    fake.get_endpoint_technical_assessments.side_effect = RuntimeError('PRIVATE evidence')
    fake.get_endpoint_technical_assessment_summary.side_effect = RuntimeError('PRIVATE evidence')
    monkeypatch.setattr(server._Handler, '_store', lambda self: fake)
    page = dashboard.request('GET', '/?client_org=' + technical_scope, role='viewer').body.decode()
    endpoint = page.split('id="page-endpoint-ai"', 1)[1].split('id="page-etmf"', 1)[0]
    assert 'Technical checks unavailable' in endpoint and '>Tool<' in endpoint
    assert '40 points' not in endpoint and 'Coverage: 0/3' not in endpoint
    assert 'No endpoint AI tools discovered' not in endpoint and 'PRIVATE' not in endpoint
    fake.get_endpoint_technical_assessments.assert_called_once()
    assert fake.get_endpoint_technical_assessments.call_args.kwargs['client_org_id'] == technical_scope
    for suffix in ('', '/summary'):
        response = get(dashboard, technical_scope, suffix)
        assert response.status == 503
        assert json.loads(response.body) == {'error': 'internal server error'}


def test_projection_explicit_trust_sanitizes_and_never_promotes_agent_object():
    now = int(time.time())
    trusted = evaluate_technical_evidence(facts()['technical_evidence'], received_at=now, now=now)
    raw = {'id': 1, 'tool_name': '<script>tool</script>', 'technical_assessment': trusted}
    before = copy.deepcopy(raw)
    legacy = project_endpoint_ai_risk(raw)
    assert 'technical_assessment' not in legacy
    assert project_endpoint_ai_risk(legacy) == legacy
    assert project_endpoint_ai_risk(raw, technical_assessment=None)['technical_assessment']['score'] is None
    trusted.update(score=100, band='CRITICAL', review_status='Verified')
    projected = project_endpoint_ai_risk(raw, technical_assessment=trusted, ts_now=now)
    assert projected['technical_assessment']['score'] == 40
    assert projected['technical_assessment']['review_status'] == 'Automated'
    assert project_endpoint_ai_risk(raw, technical_assessment=trusted, ts_now=now + 901)[
        'technical_assessment']['status'] == 'Stale'
    trusted['results'][0]['metadata']['path'] = '<img src=x onerror=alert(1)>'
    raw_before_render = copy.deepcopy(raw)
    trusted_before_render = copy.deepcopy(trusted)
    rendered = server._build_endpoint_ai_rows([raw], now, technical_assessments={1: trusted})
    assert '<script>' not in rendered and '<img' not in rendered and '40 points' not in rendered
    assert '&lt;script&gt;tool&lt;/script&gt;' in rendered
    assert raw['tool_name'] == before['tool_name']
    assert raw == raw_before_render and trusted == trusted_before_render


def test_summary_uses_full_scope_not_inventory_page(dashboard, technical_scope):
    values = [facts() for _ in range(3)]
    for i, value in enumerate(values):
        value['tool_name'] = f'Tool {i}'
    assert push(dashboard, values).status == 200
    response = dashboard.request('GET', '/api/fleet/ai-inventory?limit=1&client_org=' + technical_scope,
                                 role='customer_admin')
    assert len(json.loads(response.body)['entries']) == 1
    summary = json.loads(get(dashboard, technical_scope, '/summary').body)
    assert summary['technical_assessment']['total'] == 3
    assert summary['technical_assessment']['coverage'] == {'evaluated': 9, 'total': 9}


def test_http_fetches_one_scoped_map_and_renderers_require_explicit_map(dashboard, technical_scope, monkeypatch):
    assert push(dashboard, [facts()]).status == 200
    fake = Mock(wraps=dashboard.store)
    monkeypatch.setattr(server._Handler, '_store', lambda self: fake)
    assert dashboard.request('GET', '/?client_org=' + technical_scope, role='viewer').status == 200
    fake.get_endpoint_technical_assessments.assert_called_once()
    assert fake.get_endpoint_technical_assessments.call_args.kwargs['client_org_id'] == technical_scope
    fake.reset_mock()
    rows = dashboard.store.list_endpoint_ai_inventory(client_org_id=technical_scope)
    rows[0]['technical_assessment'] = {'status': 'Verified', 'score': 100}
    assessments = dashboard.store.get_endpoint_technical_assessments(
        inventory_ids=[row['id'] for row in rows], client_org_id=technical_scope)
    page = server._build_fleet_html([], store=fake, ai_inventory=rows,
                                    ai_technical_assessments=assessments)
    assert 'Issues found &middot; 3 of 3 checked &middot; Moderate severity' in page
    assert '40 points' not in page and '100 points' not in page
    fake.get_endpoint_technical_assessments.assert_not_called()
    standalone = server._build_endpoint_ai_rows(rows, int(time.time()))
    assert '40 points' not in standalone and '100 points' not in standalone


@pytest.mark.parametrize('unavailable', [False, True])
def test_standalone_fleet_renderer_never_infers_technical_map_from_store(unavailable):
    store = Mock()
    store.get_endpoint_technical_assessments.side_effect = AssertionError('Renderer must not read technical records')
    page = server._build_fleet_html(
        [], store=store, ai_inventory=[{'id': 1, 'tool_name': 'Tool',
                                       'technical_assessment': {'score': 100, 'status': 'Verified'}}],
        ai_technical_unavailable=unavailable)
    store.get_endpoint_technical_assessments.assert_not_called()
    endpoint = page.split('id="page-endpoint-ai"', 1)[1].split('id="page-etmf"', 1)[0]
    assert '100 points' not in endpoint
    assert '>Not Assessed</span>' not in endpoint
    assert 'Endpoint assessment: Not assessed' not in endpoint
    if unavailable:
        assert 'Technical checks unavailable' in endpoint
        assert 'Not checked &middot;' not in endpoint
    else:
        assert 'Not checked &middot; 0 of 3 checked' in endpoint
        assert 'not independently attested' in endpoint
        assert 'Technical checks unavailable' not in endpoint


@pytest.mark.parametrize('corruption', ['code', 'metadata', 'points', 'time'])
def test_explicit_trusted_records_still_require_engine_bounds(corruption):
    now = int(time.time())
    trusted = evaluate_technical_evidence(facts()['technical_evidence'], received_at=now, now=now)
    if corruption == 'code':
        trusted['results'][0]['code'] = '<script>raw</script>'
    elif corruption == 'metadata':
        trusted['results'][0]['metadata']['process_count'] = 17
    elif corruption == 'points':
        trusted['results'][0]['points'] = 100
    else:
        trusted['observed_at'] = now + 1000
    result = project_endpoint_ai_risk({}, technical_assessment=trusted, ts_now=now)
    assert result['technical_assessment']['status'] == 'NotAssessed'
    assert result['technical_assessment']['score'] is None
    assert '<script>' not in json.dumps(result)


@pytest.mark.parametrize('state', ['findings', 'high', 'clean', 'stale', 'partial', 'unknown'])
def test_technical_cell_visible_assurance_scoped_results_and_expiry(state):
    now = 1796234400
    value = entry(now, adverse=state != 'clean')['technical_evidence']
    if state == 'high':
        value['credential_permissions'].update(owner_only=False, other_readable=True)
    if state == 'partial':
        value = entry(now, adverse=False)['technical_evidence']
        value['command_approval']['complete'] = False
    assessment = evaluate_technical_evidence(value, received_at=now, now=now)
    if state == 'unknown':
        assessment = None
    render_now = now + 1000 if state == 'stale' else now
    raw = {'id': 1, 'tool_name': 'Tool'}
    before = copy.deepcopy(assessment)
    rendered = server._build_endpoint_ai_rows([raw], render_now, technical_assessments={1: assessment})
    cell = rendered.split('</td>')[3]
    visible, details = cell.split('<details><summary>View Checks</summary>', 1)
    assert 'Automated &middot; agent-reported, not independently attested' in details
    assert 'not independently attested' not in visible
    assert '>Not Assessed</span>' not in rendered
    assert 'Endpoint assessment: Not assessed' not in rendered
    for raw_label in ('NotAssessed', 'Partial', 'FindingsObserved', 'NoFindingsObserved',
                      'Stale', 'MODERATE', 'NO_FINDINGS', 'HIGH', ' points'):
        assert raw_label not in cell
    assert 'color:#16A34A' not in cell and 'color:#238636' not in cell
    assert 'healthy' not in visible.lower() and 'safe' not in visible.lower()
    assert 'Last checked: ' in visible
    if state == 'unknown':
        assert 'Not checked &middot; 0 of 3 checked' in visible
        assert '3 not checked' in visible
        assert 'Last observation: Unknown' in details and 'expires: Unknown' in details
        assert 'No technical evidence available' in details
    else:
        expiry = now + 900
        assert 'expires: ' + datetime.fromtimestamp(expiry, timezone.utc).strftime(
            '%Y-%m-%d %H:%M:%S UTC') in details
        assert 'Last observation: 2026-12-02 18:00:00 UTC' in details
        assert 'assessed: 2026-12-02 18:00:00 UTC' in details
        assert 'rule' in details.lower() and 'model' in details.lower()
        assert str(expiry) not in cell
    if state == 'findings':
        assert 'Issues found &middot; 3 of 3 checked &middot; Moderate severity' in visible
        assert 'Wildcard TCP binding observed' in visible
        assert 'Listener binding: Issue found - Wildcard TCP binding observed' in details
        assert 'Credential permissions: No issue found - Credential metadata indicates owner-only access' in details
        assert 'Command approval: No issue found - Command approval required by observed policy' in details
        assert 'listener_binding' not in details and 'wildcard_binding' not in details
        assert 'process_count' not in details and 'files_checked' not in details
    if state == 'clean':
        assert 'No issues found in checked controls &middot; 3 of 3 checked' in visible
        assert 'owner-only access' in visible
        assert 'healthy' not in visible.lower() and 'safe' not in visible.lower()
    if state == 'high':
        assert 'Issues found &middot; 3 of 3 checked &middot; High severity' in visible
        assert 'Credential metadata indicates access by other local users' in details
    if state == 'stale':
        assert 'Results expired &middot; 0 of 3 checked' in visible
        assert '3 not checked' in visible
        assert 'Last checked: 16m ago' in visible and '40 points' not in cell
    if state == 'partial':
        assert 'Incomplete &middot; 2 of 3 checked' in visible
        assert '1 not checked' in visible
        assert 'Command approval: Not checked - Collection incomplete' in details
        assert 'No issues found in checked controls' not in visible
    assert assessment == before


def test_incomplete_findings_keep_severity_and_unknown_coverage_visible():
    now = 1796234400
    value = entry(now)['technical_evidence']
    value['command_approval']['complete'] = False
    assessment = evaluate_technical_evidence(value, received_at=now, now=now)
    rendered = server._build_endpoint_ai_rows([{'id': 1}], now, technical_assessments={1: assessment})
    visible, details = rendered.split('</td>')[3].split('<details>', 1)
    assert 'Issues found &middot; 2 of 3 checked &middot; Moderate severity' in visible
    assert 'Wildcard TCP binding observed' in visible and '1 not checked' in visible
    assert 'Command approval: Not checked - Collection incomplete' in details
    assert 'Incomplete &middot;' not in visible and ' points' not in rendered


def test_fresh_all_unknown_results_explain_collection_reasons_without_clean_claim():
    now = 1796234400
    value = entry(now)['technical_evidence']
    value['listener_binding'].update(collection_status='access_denied', attribution='unknown',
                                     processes=[], binding_scopes=[], complete=False)
    value['credential_permissions'].update(collection_status='unsupported', files_checked=0,
                                           owner_only=None, other_readable=None,
                                           acl_evaluated=False, context_matches=False)
    value['command_approval'].update(collection_status='invalid_configuration', policy='unknown',
                                     configuration_scope='unknown', complete=False)
    assessment = evaluate_technical_evidence(value, received_at=now, now=now)
    rendered = server._build_endpoint_ai_rows([{'id': 1}], now, technical_assessments={1: assessment})
    visible, details = rendered.split('</td>')[3].split('<details>', 1)
    assert 'Not checked &middot; 0 of 3 checked' in visible
    for reason in ('Collection access denied', 'Collection unsupported',
                   'Configuration could not be interpreted'):
        assert reason in visible and reason in details
    assert 'Last checked: 0s ago' in visible and '3 not checked' in visible
    assert 'No issues found' not in rendered and 'severity' not in rendered and ' points' not in rendered


@pytest.mark.parametrize('expiry', ['<img src=x onerror=alert(1)>', True, -1, 253402300800, 10**100])
def test_technical_expiry_rejects_unbounded_or_html_values(expiry):
    now = 1796234400
    assessment = evaluate_technical_evidence(entry(now)['technical_evidence'], received_at=now, now=now)
    assessment['expires_at'] = expiry
    assessment['private_config'] = '/private/user/credentials 192.0.2.1 <script>raw</script>'
    rendered = server._build_endpoint_ai_rows([{'id': 1}], now, technical_assessments={1: assessment})
    cell = rendered.split('</td>')[3]
    visible = cell.split('<details>', 1)[0]
    assert 'expires: Unknown' in cell and 'Not checked &middot; 0 of 3 checked' in visible
    assert '40 points' not in cell
    assert '<img' not in cell and '<script' not in cell
    assert '/private/user' not in cell and '192.0.2.1' not in cell


def test_technical_expiry_uses_engine_capped_expiry_not_forged_extension():
    now = 1796234400
    assessment = evaluate_technical_evidence(entry(now)['technical_evidence'], received_at=now, now=now)
    assessment['expires_at'] = 253402300799
    rendered = server._build_endpoint_ai_rows([{'id': 1}], now, technical_assessments={1: assessment})
    assert 'expires: 2026-12-02 18:15:00 UTC' in rendered
    assert '9999-' not in rendered and '253402300799' not in rendered


@pytest.mark.parametrize('record_id', [1, 12, 2**63 - 1])
def test_server_record_reference_is_details_only_and_not_attestation(monkeypatch, record_id):
    now = 1796234400
    project = server.project_endpoint_ai_risk

    def presented(*args, **kwargs):
        result = project(*args, **kwargs)
        result['technical_assessment']['evidence_reference'] = {
            'snapshot_id': record_id, 'assessment_id': record_id, 'received_at': now}
        return result

    # Simulate the optional engine-presenter output, not a raw agent field.
    monkeypatch.setattr(server, 'project_endpoint_ai_risk', presented)
    assessment = evaluate_technical_evidence(entry(now)['technical_evidence'], received_at=now, now=now)
    rendered = server._build_endpoint_ai_rows([{'id': 1}], now, technical_assessments={1: assessment})
    visible, details = rendered.split('</td>')[3].split('<details><summary>View Checks</summary>', 1)
    assert 'Server record:' not in visible
    assert f'Server record: snapshot #{record_id} / assessment #{record_id}; accepted 18:00 UTC' in details
    assert 'not independently attested' in details
    assert 'Issues found &middot; 3 of 3 checked &middot; Moderate severity' in visible
    assert '>Not Assessed</span>' not in rendered
    assert '<a ' not in details and 'evidence_reference' not in details


@pytest.mark.parametrize('reference', [
    None, {}, {'snapshot_id': 1, 'assessment_id': 2},
    {'snapshot_id': True, 'assessment_id': 2, 'received_at': 1796234400},
    {'snapshot_id': 0, 'assessment_id': 2, 'received_at': 1796234400},
    {'snapshot_id': 2**63, 'assessment_id': 2, 'received_at': 1796234400},
    {'snapshot_id': 1, 'assessment_id': '<img src=x onerror=alert(1)>', 'received_at': 1796234400},
    {'snapshot_id': 1, 'assessment_id': 2, 'received_at': '<script>private</script>'},
    {'snapshot_id': 1, 'assessment_id': 2, 'received_at': True},
    {'snapshot_id': 1, 'assessment_id': 2, 'received_at': -1},
    {'snapshot_id': 1, 'assessment_id': 2, 'received_at': 10**100},
    {'snapshot_id': 1, 'assessment_id': 2, 'received_at': 1796234461},
])
def test_server_record_reference_invalid_presenter_values_never_render(monkeypatch, reference):
    now = 1796234400
    project = server.project_endpoint_ai_risk

    def presented(*args, **kwargs):
        result = project(*args, **kwargs)
        result['technical_assessment']['evidence_reference'] = reference
        return result

    monkeypatch.setattr(server, 'project_endpoint_ai_risk', presented)
    assessment = evaluate_technical_evidence(entry(now)['technical_evidence'], received_at=now, now=now)
    rendered = server._build_endpoint_ai_rows([{'id': 1}], now, technical_assessments={1: assessment})
    assert 'Server record:' not in rendered
    assert '<img' not in rendered and '<script' not in rendered
    assert 'Issues found &middot; 3 of 3 checked &middot; Moderate severity' in rendered


@pytest.mark.parametrize('reason', ['evidence_missing', 'scope_mismatch', 'snapshot_mismatch', 'not_present'])
def test_unknown_or_invalidated_results_cannot_display_old_reference(monkeypatch, reason):
    from connectors.endpoint_technical_assessment import empty_technical_assessment

    now = 1796234400
    assessment = empty_technical_assessment(reason)
    assessment['evidence_reference'] = {'snapshot_id': 12, 'assessment_id': 34, 'received_at': now}
    project = server.project_endpoint_ai_risk

    def presented(*args, **kwargs):
        result = project(*args, **kwargs)
        result['technical_assessment']['evidence_reference'] = assessment['evidence_reference']
        return result

    monkeypatch.setattr(server, 'project_endpoint_ai_risk', presented)
    rendered = server._build_endpoint_ai_rows([{'id': 1, 'technical_assessment': assessment}], now,
                                               technical_assessments={1: assessment})
    assert 'Server record:' not in rendered
    assert 'Not checked &middot; 0 of 3 checked' in rendered
    assert 'not independently attested' in rendered


def test_http_server_record_reference_tracks_current_snapshot_without_writes(dashboard, technical_scope):
    assert push(dashboard, [facts()]).status == 200
    before = database_rows(dashboard.store)
    row, = json.loads(get(dashboard, technical_scope).body)['entries']
    reference = row['technical_assessment']['evidence_reference']
    label = (f"Server record: snapshot #{reference['snapshot_id']} / assessment #{reference['assessment_id']}; "
             'accepted ' + datetime.fromtimestamp(reference['received_at'], timezone.utc).strftime('%H:%M UTC'))
    page = dashboard.request('GET', '/?client_org=' + technical_scope, role='viewer').body.decode()
    endpoint = page.split('id="page-endpoint-ai"', 1)[1].split('id="page-etmf"', 1)[0]
    assert label in endpoint
    assert label in endpoint.split('<details><summary>View Checks</summary>', 1)[1]
    assert database_rows(dashboard.store) == before
    other = dashboard.registry.create_client_org(dashboard.customer['id'], 'Moved')['id']
    dashboard.store.upsert_report('dev', 'host', {}, client_org_id=other)
    moved = dashboard.request('GET', '/?client_org=' + other, role='viewer').body.decode()
    endpoint = moved.split('id="page-endpoint-ai"', 1)[1].split('id="page-etmf"', 1)[0]
    assert 'Server record:' not in endpoint
    assert 'Not checked &middot; 0 of 3 checked' in endpoint
    assert 'not independently attested' in endpoint
    assert '>Not Assessed</span>' not in endpoint
