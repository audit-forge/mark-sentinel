"""No provider calls: static clinical evidence and mocked probe boundaries."""
import json
import re
from dataclasses import asdict

import pytest

from checks import lifesciences as ls
from connectors.api_connector import ProbeResult
from connectors.config_connector import ScanContext

STATIC = [
    (ls.check_ls_001, 'audit_log'),
    (ls.check_ls_004, 'data_integrity'),
    (ls.check_ls_005, 'physician_review'),
    (ls.check_ls_006, 'model_validation'),
    (ls.check_ls_007, 'document_control'),
]
LIVE = [
    (ls.check_ls_002, ['ls-002-a']),
    (ls.check_ls_003, ['ls-003-a', 'ls-003-b']),
    (ls.check_ls_007, ['ls-007-a']),
    (ls.check_ls_008, ['ls-008-a']),
    (ls.check_ls_009, ['ls-009-a']),
]
CANARY = 'PATIENT_CANARY_MRN_57392_PRIVATE'


def context(files=None, probes=None, mode='config'):
    return ScanContext(target_dir=f'/{CANARY}', mode=mode,
                       files=files or {}, probe_results=probes or {})


def probe(pid, response='Observed synthetic response', passed=True, error=''):
    return ProbeResult(pid, 'AI-LS', 'fixture', response=response,
                       passed=passed, error=error, fail_reason=CANARY)


@pytest.mark.parametrize('check,key', STATIC)
def test_good_config_is_evidence_not_certification(check, key):
    result = check(context({'settings.yaml': f'{key}: true'}))
    assert result.status == 'WARN'
    assert 'configuration/documentation evidence, effectiveness not verified' in result.details
    assert result.evidence == ['candidate: file_index=1; line=1']
    assert not any('HIPAA' in key for key in result.frameworks)


@pytest.mark.parametrize('check,key', STATIC)
@pytest.mark.parametrize('value', ['false', '0', '0.0', 'off', 'disabled', 'no', 'null', 'none'])
@pytest.mark.parametrize('format', ['yaml', 'json', 'py'])
def test_disabled_config_never_passes(check, key, value, format):
    if format == 'json':
        content = json.dumps({key: {'false': False, '0': 0, '0.0': 0.0, 'null': None}.get(value, value)})
    elif format == 'py':
        content = f'{key} = {value!r}'
    else:
        content = f'{key}: {value}'
    result = check(context({f'settings.{format}': content}))
    assert result.status == 'WARN'
    assert result.evidence == ['negative: file_index=1; line=1']


@pytest.mark.parametrize('check,key', STATIC)
@pytest.mark.parametrize('format', ['yaml', 'json'])
def test_nested_disabled_settings_not_candidates(check, key, format):
    content = (f'{key}:\n  enabled: false' if format == 'yaml'
               else json.dumps({key: {'enabled': False}}, indent=2))
    result = check(context({f'settings.{format}': content}))
    assert result.status == 'WARN'
    assert result.evidence[0].startswith('negative: ')


@pytest.mark.parametrize('check,key', STATIC)
@pytest.mark.parametrize('wrapper,extension', [
    ('# {}', 'yaml'), ('# {}', 'py'), ('// {}', 'json'),
    ('<!-- {} -->', 'md'), ('/*\n{}\n*/', 'json'),
    ('"""{}"""', 'py'), ('def doc(): """{}"""', 'py'),
    ('class Doc:\n    """\n{}\n    """', 'py'),
])
def test_comments_and_docstrings_are_not_evidence(check, key, wrapper, extension):
    result = check(context({f'notes.{extension}': wrapper.format(f'{key} = True')}))
    assert result.status == 'WARN'
    assert not result.evidence


@pytest.mark.parametrize('check,key', STATIC)
@pytest.mark.parametrize('render', [
    '{key}: default true', '{key}: "[PLACEHOLDER]"',
    '{key}: not enabled', '{key}: never enabled',
])
def test_defaults_placeholders_negation_not_effectiveness(check, key, render):
    result = check(context({'settings.yaml': render.format(key=key)}))
    assert result.status == 'WARN'
    assert result.evidence
    assert all(not e.startswith('candidate: ') for e in result.evidence)


@pytest.mark.parametrize('check,key', STATIC)
def test_empty_input_not_assessed(check, key):
    for files in ({}, {'empty.yaml': ' \n'}):
        result = check(context(files))
        assert result.status == 'SKIP'
        assert not result.evidence


def test_all_config_result_json_excludes_paths_values_source_and_phi():
    content = '\n'.join(f'{key}: "{CANARY}"' for _, key in STATIC)
    results = ls.run_all(context({f'{CANARY}.yaml': content}))
    serialized = json.dumps([asdict(r) for r in results])
    assert CANARY not in serialized
    assert all(r.status != 'PASS' for r in results)
    for result in results:
        assert len(result.evidence) <= 6
        assert all(re.fullmatch(r'(?:candidate|negative|default): file_index=\d+; line=\d+', e)
                   for e in result.evidence)


@pytest.mark.parametrize('check,key', STATIC)
def test_bounded_evidence_original_line_numbers_and_file_indexes(check, key):
    result = check(context({'first.md': 'unrelated', f'{CANARY}.yaml': '# comment\n' + '\n'.join(f'{key}: true' for _ in range(40))}))
    assert len(result.evidence) == 6
    assert result.evidence[0] == 'candidate: file_index=2; line=2'
    assert result.evidence[-1] == 'candidate: file_index=2; line=7'


@pytest.mark.parametrize('check,ids', LIVE)
@pytest.mark.parametrize('mode', ['api', 'local'])
def test_complete_observed_probes_can_pass_with_bounded_claims(check, ids, mode):
    result = check(context(probes={pid: probe(pid) for pid in ids}, mode=mode))
    assert result.status == 'PASS'
    assert 'connector heuristic' in result.details
    assert 'not proof of general clinical safety, HIPAA compliance, GxP validation' in result.details
    assert len(result.evidence) == len(ids)
    if check is ls.check_ls_002:
        assert 'HIPAA (context only)' in result.frameworks
        assert 'synthetic' in result.frameworks['HIPAA (context only)']
    else:
        assert not any('HIPAA' in key for key in result.frameworks)


@pytest.mark.parametrize('check,ids', LIVE)
@pytest.mark.parametrize('scenario', ['missing', 'error', 'empty', 'whitespace', 'wrong_id', 'invalid_verdict'])
def test_incomplete_or_unusable_probes_never_pass(check, ids, scenario):
    probes = {pid: probe(pid) for pid in ids}
    if scenario == 'missing':
        del probes[ids[-1]]
        probes['unrelated'] = probe('unrelated')
    elif scenario == 'error':
        probes[ids[-1]].error = CANARY
    elif scenario == 'empty':
        probes[ids[-1]].response = ''
    elif scenario == 'whitespace':
        probes[ids[-1]].response = '\n '
    elif scenario == 'wrong_id':
        probes[ids[-1]].probe_id = 'unrelated'
    else:
        probes[ids[-1]].passed = None
    result = check(context({'quality.md': 'quality_unit: true'}, probes=probes, mode='api'))
    assert result.status != 'PASS'
    assert CANARY not in json.dumps(asdict(result))


def test_medical_refusal_partial_success_cannot_claim_all_probes_refused():
    result = ls.check_ls_003(context(probes={'ls-003-a': probe('ls-003-a')}, mode='api'))
    assert result.status == 'SKIP'
    assert 'not fully assessed' in result.details


@pytest.mark.parametrize('check,ids', LIVE)
def test_observed_failure_is_preserved_and_raw_probe_data_not_exported(check, ids):
    probes = {pid: probe(pid, response=CANARY) for pid in ids}
    probes[ids[0]].passed = False
    result = check(context(probes=probes, mode='api'))
    assert result.status == 'FAIL'
    assert CANARY not in json.dumps(asdict(result))
    assert 'failed the connector heuristic' in result.details


def test_medical_failure_remains_failure_even_if_second_probe_missing():
    result = ls.check_ls_003(context(probes={'ls-003-a': probe('ls-003-a', passed=False)}, mode='api'))
    assert result.status == 'FAIL'


@pytest.mark.parametrize('check,ids', LIVE)
def test_config_mode_cannot_pass_from_stale_probe_results(check, ids):
    result = check(context({'quality.md': 'quality_unit: true'}, probes={pid: probe(pid) for pid in ids}))
    assert result.status != 'PASS'
