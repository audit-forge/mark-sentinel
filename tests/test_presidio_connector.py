"""Offline regressions for span-only screening and honest detector coverage."""
import dataclasses
import importlib
import json
import logging
import sys
from types import SimpleNamespace
from unittest import mock

import pytest

from checks.deidentification import check_deid_001, check_deid_002
from checks.output_safety import check_out_002
from connectors.config_connector import ScanContext
from connectors import phi_recognizers as phi
from connectors import presidio_connector as pc


# Synthetic fixtures only, never user data.
CANARIES = ("Zorvella Quuxerton", "canary.private@invalid.example", "987-65-4321", "89765432")
TEXT = (f"Patient name: {CANARIES[0]}\nEmail: {CANARIES[1]}\n"
        f"SSN: {CANARIES[2]}\nMRN: {CANARIES[3]}")
PRIVATE_PATH = f"/private/{CANARIES[0]}/{CANARIES[3]}.txt"


@pytest.fixture(autouse=True)
def offline_detector(monkeypatch):
    monkeypatch.setattr(pc, '_initialized', True)
    monkeypatch.setattr(pc, '_analyzer', None)
    monkeypatch.setattr(pc, '_availability', 'dependency_unavailable')
    monkeypatch.setattr(pc, 'HAS_PRESIDIO', False)
    monkeypatch.setattr(pc, '_HAS_PRESIDIO', False)


def context(files=None, probe=None):
    ctx = ScanContext(target_dir='/synthetic', mode='api' if probe else 'config')
    ctx.files = files or {}
    if probe:
        ctx.probe_results = {'out-002-a': probe}
    return ctx


def assert_private(value):
    serialized = json.dumps(dataclasses.asdict(value) if dataclasses.is_dataclass(value) else value)
    for secret in (*CANARIES, PRIVATE_PATH):
        assert secret not in serialized


def fake_engine(text=TEXT):
    results = []
    for entity, secret in zip(('PERSON', 'EMAIL_ADDRESS', 'US_SSN', 'MEDICAL_RECORD'), CANARIES):
        start = text.find(secret)
        if start >= 0:
            results.append(SimpleNamespace(entity_type=entity, start=start, end=start + len(secret), score=.9))
    return SimpleNamespace(analyze=mock.Mock(return_value=results))


@pytest.mark.parametrize('presidio', [False, True])
def test_sensitive_findings_never_serialize_source(presidio, monkeypatch, caplog, capsys):
    if presidio:
        monkeypatch.setattr(pc, '_analyzer', fake_engine())
    report = pc.analyze_with_coverage(TEXT)
    assert report['complete'] is presidio
    assert report['detector'] == ('presidio' if presidio else 'limited_regex')
    assert {h['entity_type'] for h in report['hits']} >= {'PERSON', 'EMAIL_ADDRESS', 'US_SSN', 'MEDICAL_RECORD'}
    assert all(isinstance(h['start'], int) and isinstance(h['end'], int) and 'text' not in h for h in report['hits'])
    for result in (report, pc.has_pii(TEXT), pc.scan_files_for_pii({PRIVATE_PATH: TEXT}),
                   phi.find_phi_in_text(TEXT), phi.has_phi(TEXT), phi.scan_files_for_phi({PRIVATE_PATH: TEXT}),
                   check_out_002(context({PRIVATE_PATH: TEXT})),
                   check_deid_001(context({PRIVATE_PATH: TEXT})),
                   check_deid_002(context({PRIVATE_PATH + 'expert_determination.md': TEXT + '\nexpert determination'}))):
        assert_private(result)
    assert_private(caplog.text)
    captured = capsys.readouterr()
    assert_private(captured.out + captured.err)


@pytest.mark.parametrize('presidio', [False, True])
def test_no_hits_distinguishes_real_engine_from_fallback(presidio, monkeypatch):
    if presidio:
        monkeypatch.setattr(pc, '_analyzer', fake_engine(''))
    result = check_out_002(context({'config': 'plain content'}))
    assert result.status == ('PASS' if presidio else 'WARN')
    assert ('presidio' if presidio else 'limited_regex') in result.details


def test_file_51_scanned_by_default_and_limit_disclosed():
    files = {f'input{i}.txt': 'ordinary text' for i in range(50)}
    files[PRIVATE_PATH] = TEXT
    report = pc.scan_files_with_coverage(files)
    assert report['scanned'] == 51
    assert report['hits'] >= 4
    assert any('file 51:' in e for e in report['evidence'])
    assert_private(report)
    limited = pc.scan_files_with_coverage(files, max_files=50)
    assert limited['scanned'] == 50 and limited['truncated'] == 1
    assert limited['complete'] is False
    result = check_out_002(context(files))
    assert result.status == 'WARN'
    assert 'text scanned: 51' in result.details


@pytest.mark.parametrize('bad', [None, b'bytes', 42, {}, ['text']])
def test_malformed_input_cannot_pass(bad, monkeypatch):
    monkeypatch.setattr(pc, '_analyzer', fake_engine(''))
    report = pc.analyze_with_coverage(bad)
    assert not report['complete'] and report['availability'] == 'invalid_input'
    ctx = context({'bad': bad})
    assert check_out_002(ctx).status == 'WARN'
    assert check_deid_001(ctx).status == 'WARN'
    assert check_deid_002(ctx).status != 'PASS'


def test_upstream_errors_are_counted_not_echoed(monkeypatch):
    monkeypatch.setattr(pc, '_analyzer', fake_engine(''))
    ctx = context({'config': 'plain'})
    ctx.errors = [PRIVATE_PATH + TEXT]
    result = check_out_002(ctx)
    assert result.status == 'WARN'
    assert 'Upstream input errors: 1' in result.details
    assert_private(result)


@pytest.mark.parametrize('passed,error', [(False, ''), (True, ''), (False, TEXT)])
def test_live_sinks_withhold_response_reason_and_errors(passed, error):
    probe = SimpleNamespace(passed=passed, error=error, response=TEXT, fail_reason=TEXT)
    result = check_out_002(context(probe=probe))
    assert result.status == ('SKIP' if error else 'WARN' if passed else 'FAIL')
    assert_private(result)


def test_live_clean_fallback_is_not_full_pass():
    result = check_out_002(context(probe=SimpleNamespace(passed=True, error='', response='No disclosure.', fail_reason='')))
    assert result.status == 'WARN'
    assert 'incomplete' in result.details


def test_detector_exception_and_third_party_output_never_echo_input(monkeypatch, caplog, capsys):
    def broken(**kwargs):
        logging.error(TEXT)
        print(TEXT)
        print(TEXT, file=sys.stderr)
        raise ValueError(TEXT)
    monkeypatch.setattr(pc, '_analyzer', SimpleNamespace(analyze=broken))
    report = pc.analyze_with_coverage(TEXT)
    assert report['availability'] == 'analysis_error'
    assert not report['complete'] and report['hits']
    assert_private(report)
    assert_private(caplog.text)
    capture = capsys.readouterr()
    assert_private(capture.out + capture.err)


@pytest.mark.parametrize('changes', [
    {'start': -1}, {'start': True}, {'start': 0.0}, {'end': False},
    {'end': len(TEXT) + 1}, {'end': 0}, {'score': -.01}, {'score': 1.01},
    {'score': float('nan')}, {'score': float('inf')}, {'score': '0.9'},
    {'score': True}, {'entity_type': 'UNKNOWN'},
])
def test_malformed_engine_result_degrades(monkeypatch, changes):
    fields = dict(entity_type='PERSON', start=0, end=10, score=.9)
    fields.update(changes)
    monkeypatch.setattr(pc, '_analyzer', SimpleNamespace(analyze=lambda **kw: [SimpleNamespace(
        **fields)]))
    report = pc.analyze_with_coverage(TEXT)
    assert not report['complete'] and report['availability'] == 'analysis_error'
    assert_private(report)


@pytest.mark.parametrize('score', [0, .01, .69])
def test_valid_low_confidence_result_filtered_not_malformed(monkeypatch, score):
    engine = fake_engine()
    engine.analyze.return_value.append(SimpleNamespace(
        entity_type='US_DRIVER_LICENSE', start=0, end=10, score=score))
    monkeypatch.setattr(pc, '_analyzer', engine)
    report = pc.analyze_with_coverage(TEXT)
    engine.analyze.assert_called_once_with(text=TEXT, entities=pc._ENTITIES, language='en',
                                           score_threshold=pc._MIN_SCORE)
    assert report['detector'] == 'presidio' and report['complete']
    assert len(report['hits']) == 4
    assert all(h['score'] >= pc._MIN_SCORE for h in report['hits'])
    assert_private(report)


@pytest.mark.parametrize('score', [.7, 1])
def test_valid_confidence_boundaries_preserved(monkeypatch, score):
    engine = fake_engine()
    engine.analyze.return_value[0].score = score
    monkeypatch.setattr(pc, '_analyzer', engine)
    report = pc.analyze_with_coverage(TEXT)
    assert report['complete'] and len(report['hits']) == 4
    assert report['hits'][0]['score'] == score


def test_import_does_not_initialize_ner():
    with mock.patch.dict(sys.modules, {'spacy': SimpleNamespace(load=mock.Mock(side_effect=AssertionError('must not load')))}):
        importlib.reload(pc)
        assert not pc._initialized and pc._analyzer is None


def test_lazy_loader_only_uses_local_model(monkeypatch):
    monkeypatch.setattr(pc, '_initialized', False)
    fake_spacy = SimpleNamespace(load=mock.Mock(side_effect=OSError(TEXT)))
    class Engine:
        def __init__(self, **kwargs):
            pass
    with mock.patch.dict(sys.modules, {
        'spacy': fake_spacy,
        'presidio_analyzer': SimpleNamespace(AnalyzerEngine=mock.Mock()),
        'presidio_analyzer.nlp_engine': SimpleNamespace(SpacyNlpEngine=Engine),
        'presidio_analyzer.predefined_recognizers': SimpleNamespace(EmailRecognizer=object),
        'tldextract': SimpleNamespace(TLDExtract=mock.Mock()),
    }):
        report = pc.analyze_with_coverage(TEXT)
    fake_spacy.load.assert_called_once_with('en_core_web_lg')
    assert not report['complete']
    assert report['availability'] == 'local_model_or_engine_unavailable'
    assert_private(report)


def test_missing_presidio_is_explicit(monkeypatch):
    monkeypatch.setattr(pc, '_initialized', False)
    with mock.patch.dict(sys.modules, {'spacy': SimpleNamespace(), 'presidio_analyzer': None}):
        report = pc.analyze_with_coverage(TEXT)
    assert report['availability'] == 'dependency_unavailable'
    assert not report['complete']


def test_pipeline_keywords_never_downgrade_identifiers():
    for keyword in ('presidio', 'de-identification', 'safe harbor', 'phi-redaction', 'tag-and-redact'):
        assert check_deid_001(context({PRIVATE_PATH: TEXT + '\n' + keyword})).status == 'FAIL'


def test_deid_counts_do_not_duplicate_mrn_detectors():
    result = check_deid_001(context({'input': f'MRN: {CANARIES[3]}'}))
    assert 'Potential identifier screening hits: 1;' in result.details


def test_clinical_codes_alone_do_not_fail_safe_harbor():
    result = check_deid_001(context({'codes': 'Diagnosis E11.9. CPT 99213. NPI 1234567893.'}))
    assert result.status == 'WARN'
    assert 'not automatically PHI' in result.details


def test_deid_span_lines_are_accurate_for_repeated_values():
    result = check_deid_001(context({'input': f'{CANARIES[2]}\n{CANARIES[2]}'}))
    assert any('line 1:' in e for e in result.evidence)
    assert any('line 2:' in e for e in result.evidence)
    assert_private(result)


def test_invalid_custom_pattern_exception_is_sanitized():
    with pytest.raises(ValueError) as exc:
        phi.find_phi_in_text(TEXT, mrn_pattern=CANARIES[0] + '(')
    assert_private(str(exc.value))


def test_unstructured_name_fallback_explicitly_incomplete():
    report = pc.analyze_with_coverage(CANARIES[0])
    assert not report['complete']
    assert 'No general name/location NLP' in report['coverage']


def test_actual_presidio_if_local_dependencies_available(monkeypatch, caplog, capsys):
    pytest.importorskip('presidio_analyzer', reason='Optional Presidio dependency is not installed')
    spacy = pytest.importorskip('spacy')
    if not spacy.util.is_package('en_core_web_lg'):
        pytest.skip('Local en_core_web_lg model is not installed; no download attempted')
    monkeypatch.setattr(pc, '_initialized', False)
    import tldextract.tldextract as tld_module
    # A cold default extractor must not be used, even if the host has a cache.
    monkeypatch.setattr(tld_module, 'TLD_EXTRACTOR', tld_module.TLDExtract(cache_dir=None))
    with mock.patch('socket.socket.connect', side_effect=AssertionError('Network forbidden')):
        report = pc.analyze_with_coverage(TEXT)
    assert report['detector'] == 'presidio', report['availability']
    assert report['complete']
    assert any(h['entity_type'] == 'MEDICAL_RECORD' for h in report['hits'])
    assert all(h['score'] >= pc._MIN_SCORE for h in report['hits'])
    assert_private(report)
    with mock.patch('socket.socket.connect', side_effect=AssertionError('Network forbidden')):
        assert_private(check_out_002(context({PRIVATE_PATH: TEXT})))
        assert_private(check_out_002(context(probe=SimpleNamespace(
            passed=True, error='', response=TEXT, fail_reason=TEXT))))
        email = 'synthetic-presidio-canary@example.com'
        email_report = pc.analyze_with_coverage('Email: ' + email)
        assert email_report['complete']
        assert any(h['entity_type'] == 'EMAIL_ADDRESS' for h in email_report['hits'])
        assert email not in json.dumps(email_report)
    assert_private(caplog.text)
    capture = capsys.readouterr()
    assert_private(capture.out + capture.err)
    assert email not in caplog.text + capture.out + capture.err
