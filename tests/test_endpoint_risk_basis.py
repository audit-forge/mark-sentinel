"""Synthetic endpoint score proofs; no host discovery or data inspection."""

import json
from unittest.mock import MagicMock, Mock

import pytest

import agent
import shadow_ai_inventory as inventory


DIMENSIONS = (
    'data_sensitivity', 'validation_status', 'regulatory_impact',
    'human_oversight', 'change_control',
)
PRIORS = dict(zip(DIMENSIONS, (15, 20, 15, 10, 20)))


@pytest.fixture(autouse=True)
def synthetic_discovery(monkeypatch):
    tool = {'tool_name': 'Fixture Tool', 'tool_category': 'coding_assistant',
            'install_path': '/synthetic/tool', 'source': 'cli_tool'}
    monkeypatch.setattr(inventory, 'discover_installed_ai_tools', lambda: [dict(tool)])
    monkeypatch.setattr(inventory, 'discover_running_ai_processes', lambda: [])
    return tool


def test_baseline_contract():
    entry, = inventory.build_inventory_snapshot()
    assert entry['risk_score'] == sum(entry['risk_dimensions'].values()) == 80
    assert entry['risk_dimensions'] == PRIORS
    assert entry['risk_band'] == 'CRITICAL'
    assert entry['risk_provenance'] == {
        'model_version': 'category_baseline_v2',
        'basis': 'category_heuristic',
        'source': 'category_baseline',
        'confidence': 'unverified',
        'configured_dimensions': {},
    }


@pytest.mark.parametrize('governance', inventory.ALL_CATEGORIES)
@pytest.mark.parametrize('running', [False, True])
def test_governance_and_running_are_not_control_evidence(
        monkeypatch, synthetic_discovery, governance, running):
    monkeypatch.setattr(inventory, 'discover_running_ai_processes',
                        lambda: [dict(synthetic_discovery)] if running else [])
    config = {} if governance == inventory.SHADOW else {
        f'{governance}_ai_tools': ['Fixture Tool']}
    entry, = inventory.build_inventory_snapshot(config)
    assert entry['governance_status'] == governance
    assert entry['running'] is running
    assert entry['risk_score'] == 80
    assert entry['risk_dimensions'] == PRIORS
    assert entry['risk_provenance']['source'] == 'category_baseline'


def test_category_inputs_and_exact_tool_precedence():
    config = {
        'gxp_risk_overrides': {
            'validation_status': {'coding_assistant': 2},
            'data_sensitivity': {'coding_assistant': 9},
        },
        'endpoint_ai_risk_contexts': {
            'Fixture Tool': {'dimension_scores': {'data_sensitivity': 0}},
            'fixture tool': {'dimension_scores': {'human_oversight': 0}},
            'Fixture': {'dimension_scores': {'change_control': 0}},
        },
    }
    entry, = inventory.build_inventory_snapshot(config)
    expected = dict(PRIORS, validation_status=2, data_sensitivity=0)
    assert entry['risk_dimensions'] == expected
    assert entry['risk_score'] == sum(expected.values()) == 47
    assert entry['risk_band'] == 'MEDIUM'
    assert entry['risk_provenance']['configured_dimensions'] == {
        'validation_status': 2, 'data_sensitivity': 0}
    assert entry['risk_provenance']['source'] == 'operator_configured'
    assert entry['risk_provenance']['confidence'] == 'unverified'
    assert entry['risk_provenance']['basis'] == 'category_heuristic'
    assert inventory.score_gxp_risk(
        'coding_assistant', inventory.SHADOW, config, tool_name='Fixture Tool'
    ) == (47, expected)


@pytest.mark.parametrize('score', [0, 5, 20])
def test_full_operator_inputs_produce_meaningful_different_scores(score):
    scores = dict.fromkeys(DIMENSIONS, score)
    entry, = inventory.build_inventory_snapshot({
        'endpoint_ai_risk_contexts': {'Fixture Tool': {'dimension_scores': scores}}})
    assert entry['risk_score'] == score * 5
    assert entry['risk_dimensions'] == scores
    assert entry['risk_provenance']['configured_dimensions'] == scores
    assert entry['risk_provenance']['confidence'] == 'unverified'


def test_category_input_equal_to_prior_is_still_operator_configured():
    entry, = inventory.build_inventory_snapshot({
        'gxp_risk_overrides': {'validation_status': {'coding_assistant': 20}}})
    assert entry['risk_score'] == 80
    assert entry['risk_provenance']['source'] == 'operator_configured'
    assert entry['risk_provenance']['configured_dimensions'] == {'validation_status': 20}


def test_empty_or_unmatched_inputs_do_not_zero_unknowns():
    entry, = inventory.build_inventory_snapshot({
        'gxp_risk_overrides': {'validation_status': {'local_llm': 0}},
        'endpoint_ai_risk_contexts': {'Fixture Tool': {'dimension_scores': {}}}})
    assert entry['risk_dimensions'] == PRIORS
    assert entry['risk_provenance']['source'] == 'category_baseline'
    score, dims = inventory.score_gxp_risk('unknown_category', inventory.SHADOW)
    assert dims == dict(PRIORS, change_control=15)
    assert score == 75


@pytest.mark.parametrize('value', [True, False, '0', '20', -1, 21, 1.5, None, [], {}])
@pytest.mark.parametrize('scope', ['category', 'tool'])
def test_invalid_scores_use_priors_even_for_undiscovered_tools(value, scope):
    config = ({'gxp_risk_overrides': {'validation_status': {'local_llm': value}}}
              if scope == 'category' else {'endpoint_ai_risk_contexts': {
                  'Absent Tool': {'dimension_scores': {'validation_status': value}}}})
    entry, = inventory.build_inventory_snapshot(config)
    assert entry['risk_score'] == 80
    assert entry['risk_dimensions'] == PRIORS
    assert entry['risk_provenance'] == {
        'model_version': 'category_baseline_v2', 'basis': 'category_heuristic',
        'source': 'invalid_operator_configuration', 'confidence': 'unverified',
        'configured_dimensions': {},
    }
    with pytest.raises(ValueError):
        inventory.score_gxp_risk('coding_assistant', inventory.SHADOW, config)


@pytest.mark.parametrize('config', [
    [], False,
    {'gxp_risk_overrides': None},
    {'gxp_risk_overrides': {'unexpected': {'coding_assistant': 0}}},
    {'gxp_risk_overrides': {'validation_status': 0}},
    {'gxp_risk_overrides': {'validation_status': {'': 0}}},
    {'gxp_risk_overrides': {'validation_status': {'coding_assitant': 0}}},
    {'endpoint_ai_risk_contexts': []},
    {'endpoint_ai_risk_contexts': {'Fixture Tool': {}}},
    {'endpoint_ai_risk_contexts': {'Fixture Tool': {'dimension_scores': None}}},
    {'endpoint_ai_risk_contexts': {'Fixture Tool': {'dimension_scores': {
        'freeform patient text': 0}}}},
    {'endpoint_ai_risk_contexts': {'Fixture Tool': {
        'dimension_scores': {}, 'evidence': 'freeform patient text'}}},
])
@pytest.mark.parametrize('empty', [False, True])
def test_invalid_configuration_warns_but_reports_actual_inventory(
        monkeypatch, caplog, config, empty):
    if empty:
        monkeypatch.setattr(inventory, 'discover_installed_ai_tools', lambda: [])
    monkeypatch.setattr(agent, '_device_id', lambda: 'synthetic-device')
    monkeypatch.setenv('SENTINEL_HOSTNAME', 'synthetic-host')
    report = Mock(return_value=True)
    monkeypatch.setattr(agent, '_report_ai_inventory', report)
    assert agent.run_endpoint_inventory_cycle(config) is True
    report.assert_called_once()
    entries, reported_config, device, host = report.call_args.args
    assert reported_config is config
    assert (device, host) == ('synthetic-device', 'synthetic-host')
    if empty:
        assert entries == []
    else:
        entry, = entries
        assert entry['risk_dimensions'] == PRIORS
        assert entry['risk_score'] == 80
        assert entry['risk_provenance']['source'] == 'invalid_operator_configuration'
        assert entry['risk_provenance']['configured_dimensions'] == {}
    assert [record.getMessage() for record in caplog.records] == [
        'Endpoint AI risk configuration invalid; using category priors '
        '(invalid_operator_configuration)']
    assert 'freeform patient text' not in caplog.text
    with pytest.raises(ValueError):
        inventory.score_gxp_risk('coding_assistant', inventory.SHADOW, config)


def test_invalid_configuration_does_not_hide_discovery_error(monkeypatch):
    monkeypatch.setattr(inventory, 'discover_installed_ai_tools',
                        Mock(side_effect=ValueError('synthetic discovery failure')))
    with pytest.raises(ValueError, match='synthetic discovery failure'):
        inventory.build_inventory_snapshot({'gxp_risk_overrides': None})


def test_invalid_configuration_drops_all_inputs_then_valid_configuration_recovers():
    config = {
        'sanctioned_ai_tools': ['Fixture Tool'],
        'gxp_risk_overrides': {'validation_status': {'coding_assistant': 0}},
        'endpoint_ai_risk_contexts': {
            'Absent Tool': {'dimension_scores': {'human_oversight': 'bad input'}},
            'Fixture Tool': {'dimension_scores': {'data_sensitivity': 0}},
        },
    }
    entry, = inventory.build_inventory_snapshot(config)
    assert entry['governance_status'] == inventory.SANCTIONED
    assert entry['risk_dimensions'] == PRIORS
    assert entry['risk_score'] == 80
    assert entry['risk_provenance']['source'] == 'invalid_operator_configuration'
    del config['endpoint_ai_risk_contexts']['Absent Tool']
    entry, = inventory.build_inventory_snapshot(config)
    assert entry['risk_score'] == 45
    assert entry['risk_provenance']['source'] == 'operator_configured'
    assert entry['risk_provenance']['configured_dimensions'] == {
        'validation_status': 0, 'data_sensitivity': 0}


@pytest.mark.parametrize('empty', [False, True])
def test_invalid_absent_tool_input_still_posts_snapshot(
        monkeypatch, synthetic_discovery, empty):
    if empty:
        monkeypatch.setattr(inventory, 'discover_installed_ai_tools', lambda: [])
    else:
        monkeypatch.setattr(inventory, 'discover_running_ai_processes',
                            lambda: [dict(synthetic_discovery)])
    monkeypatch.setattr(agent, '_device_id', lambda: 'synthetic-device')
    monkeypatch.setenv('SENTINEL_HOSTNAME', 'synthetic-host')
    response = MagicMock()
    response.__enter__.return_value.status = 200
    urlopen = Mock(return_value=response)
    monkeypatch.setattr(agent, '_urlopen', urlopen)
    config = {
        'server': 'https://synthetic.invalid', 'device_token': 'D' * 43, 'token': 'D' * 43,
        'sanctioned_ai_tools': ['Fixture Tool'],
        'endpoint_ai_risk_contexts': {'Absent Tool': {
            'dimension_scores': {'validation_status': False}}},
    }
    assert agent.run_endpoint_inventory_cycle(config) is True
    urlopen.assert_called_once()
    request, = urlopen.call_args.args
    assert request.get_method() == 'POST'
    assert request.full_url == 'https://synthetic.invalid/api/agent/ai-inventory'
    assert request.get_header('Authorization') == 'Bearer ' + 'D' * 43
    entries = json.loads(request.data)['entries']
    if empty:
        assert entries == []
    else:
        entry, = entries
        assert entry['running'] is True
        assert entry['governance_status'] == inventory.SANCTIONED
        assert entry['risk_dimensions'] == PRIORS
        assert entry['risk_score'] == 80
        assert entry['risk_band'] == 'CRITICAL'
        assert entry['risk_provenance'] == {
            'model_version': 'category_baseline_v2', 'basis': 'category_heuristic',
            'source': 'invalid_operator_configuration', 'confidence': 'unverified',
            'configured_dimensions': {},
        }


def test_configured_scores_sort_inventory_without_governance_discount(
        monkeypatch, synthetic_discovery):
    second = dict(synthetic_discovery, tool_name='Second Tool')
    monkeypatch.setattr(inventory, 'discover_installed_ai_tools',
                        lambda: [dict(synthetic_discovery), second])
    entries = inventory.build_inventory_snapshot({
        'sanctioned_ai_tools': ['Second Tool'],
        'endpoint_ai_risk_contexts': {'Fixture Tool': {
            'dimension_scores': dict.fromkeys(DIMENSIONS, 1)}}})
    assert [(e['tool_name'], e['risk_score']) for e in entries] == [
        ('Second Tool', 80), ('Fixture Tool', 5)]
