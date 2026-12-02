"""Local-only regression tests for draft assessment and private export boundaries."""
import hashlib
import hmac
import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict

import pytest

from checks import CheckResult, PASS, WARN, SKIP, NA
from checks.hipaa_risk_analysis import (
    QUESTION_BANK, build_draft_assessment, export_draft_assessment,
    run_security_risk_analysis,
)
from connectors.config_connector import ScanContext
from output.hipaa_evidence_bundle import (
    bundle_to_json, generate_bundle, render_bundle_pdf, write_bundle_json,
    write_bundle_pdf, write_signed_bundle,
)

CANARY = 'PATIENT_SECRET_43981'


def context(tmp_path, doc=None):
    ctx = ScanContext(target_dir=str(tmp_path))
    ctx.files = {'config.txt': 'risk_analysis user_id audit_log hmac mfa tls kms '
                 'minimum_necessary disclosure_log treatment_plan ' + CANARY}
    if doc is not None:
        (tmp_path / 'hipaa_risk_answers.json').write_text(json.dumps(doc))
    return ctx


def answers():
    return {
        'scope': CANARY, 'assessor': CANARY, 'assessment_date': '2026-12-01',
        'answers': {q['id']: 'yes' for q in QUESTION_BANK},
        'evidence': {q['id']: CANARY for q in QUESTION_BANK},
    }


def observation():
    return CheckResult('AI-HIPAA-RA', CANARY, PASS, 'HIGH', CANARY, CANARY,
                       evidence=[CANARY], remediation=CANARY, frameworks={CANARY: CANARY})


@pytest.mark.parametrize('value', [None, {}, [], 'yes', 1, True])
def test_malformed_documents_stay_draft(tmp_path, value):
    ctx = context(tmp_path)
    (tmp_path / 'hipaa_risk_answers.json').write_text(json.dumps(value))
    draft = build_draft_assessment(ctx)
    assert not draft['questionnaire_valid']
    assert draft['assessment_status'] == 'DRAFT'
    assert all(r['answer'] == 'unknown' and r['risk_score'] is None
               for r in draft['risk_register'])
    assert run_security_risk_analysis(ctx).status == WARN


@pytest.mark.parametrize('bad', ['detected', 'YES', 'false', '', CANARY, None, True, {}, []])
def test_invalid_answer_invalidates_questionnaire_without_echo(tmp_path, bad):
    doc = answers()
    doc['answers']['q1'] = bad
    ctx = context(tmp_path, doc)
    draft = build_draft_assessment(ctx)
    assert not draft['questionnaire_valid']
    assert all(r['answer'] == 'unknown' for r in draft['risk_register'])
    assert CANARY not in json.dumps(asdict(run_security_risk_analysis(ctx)))


@pytest.mark.parametrize('mutation', ['extra_question', 'missing_question', 'comments',
                                    'bad_scope', 'bad_evidence', 'bad_date'])
def test_schema_rejects_unsupported_input(tmp_path, mutation):
    doc = answers()
    if mutation == 'extra_question':
        doc['answers'][CANARY] = 'yes'
    elif mutation == 'missing_question':
        del doc['answers']['q1']
    elif mutation == 'comments':
        doc['comments'] = CANARY
    elif mutation == 'bad_scope':
        doc['scope'] = {CANARY: True}
    elif mutation == 'bad_evidence':
        doc['evidence'] = [CANARY]
    else:
        doc['assessment_date'] = CANARY
    assert not build_draft_assessment(context(tmp_path, doc))['questionnaire_valid']


@pytest.mark.parametrize('missing', ['scope', 'assessor', 'assessment_date', 'evidence', None])
def test_even_complete_self_attestation_is_unverified(tmp_path, missing, caplog):
    doc = answers()
    if missing:
        del doc[missing]
    ctx = context(tmp_path, doc)
    draft = build_draft_assessment(ctx)
    result = run_security_risk_analysis(ctx)
    assert result.status == WARN
    assert draft['assessment_status'] == 'DRAFT'
    assert draft['verification_status'] == 'UNVERIFIED'
    assert CANARY not in json.dumps(draft)
    assert CANARY not in json.dumps(asdict(result))
    assert CANARY not in caplog.text


def test_keywords_never_auto_scope_or_reduce_risk(tmp_path):
    draft = build_draft_assessment(context(tmp_path))
    assert not draft['scope_provided']
    assert not draft['assessor_provided']
    assert not draft['evidence_complete']
    assert all(r['answer'] == 'unknown' and r['risk_level'] == 'Unverified'
               for r in draft['risk_register'])


@pytest.mark.parametrize('extension', ['json', 'yaml', 'yml'])
def test_unparseable_answers_warn_without_echo(tmp_path, extension, caplog):
    ctx = context(tmp_path)
    (tmp_path / ('hipaa_risk_answers.' + extension)).write_text('{"' + CANARY)
    result = run_security_risk_analysis(ctx)
    assert result.status == WARN
    assert CANARY not in json.dumps(asdict(result))
    assert CANARY not in caplog.text


def test_negative_answers_preserve_draft_risk_and_treatment_register(tmp_path):
    doc = answers()
    doc['answers']['q2'] = 'no'
    doc['answers']['q3'] = 'partial'
    draft = build_draft_assessment(context(tmp_path, doc))
    assert draft['questionnaire_valid']
    assert len(draft['risk_register']) == 10
    assert len(draft['control_gaps']) == len(draft['treatment_plan']) == 2
    assert draft['risk_register'][1]['risk_level'] == 'Critical'
    assert draft['risk_register'][2]['risk_level'] == 'High'
    assert all(row['verification_status'] == 'UNVERIFIED' for row in draft['risk_register'])


def test_draft_exports_have_distinct_identities_and_private_permissions(tmp_path):
    ctx = context(tmp_path, answers())
    first, second = tmp_path / 'first.json', tmp_path / 'second.json'
    ids = [export_draft_assessment(ctx, path) for path in (first, second)]
    assert ids[0] != ids[1]
    for path, identity in zip((first, second), ids):
        assert json.loads(path.read_text())['export_id'] == identity
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert CANARY not in path.read_text()
    before = first.read_bytes()
    with pytest.raises(FileExistsError):
        export_draft_assessment(ctx, first)
    assert first.read_bytes() == before


def test_bundle_minimized_unsigned_and_no_key_io(tmp_path, monkeypatch, caplog):
    def forbidden(*args, **kwargs):
        raise AssertionError('No implicit signing or export IO')
    monkeypatch.setattr(os, 'open', forbidden)
    bundle = generate_bundle([observation()], target=CANARY, profile_name=CANARY,
                             hitrust_controls_map={'AI-HIPAA-RA': [CANARY]})
    data = bundle_to_json(bundle)
    assert CANARY not in data
    assert CANARY not in caplog.text
    assert bundle.signature_status == 'UNSIGNED'
    assert bundle.signature_hex == bundle.signing_key_fingerprint == ''
    assert bundle.assessment_status == 'DRAFT'
    assert bundle.summary['overall_status'] == 'UNVERIFIED'
    assert bundle.security_risk_analysis['overall_status'] == 'UNVERIFIED'
    ctl = bundle.security_risk_analysis['controls'][0]
    assert not {'details', 'evidence', 'frameworks', 'remediation'} & ctl.keys()
    assert 'OCR-Audit-Ready' not in data


@pytest.mark.parametrize('key', [None, b'', b'short', 'K' * 32])
def test_signing_requires_explicit_key_and_never_creates_files(tmp_path, key):
    with pytest.raises(ValueError, match='explicit key'):
        generate_bundle([], target=CANARY, sign=True, signing_key=key)
    with pytest.raises(ValueError, match='explicit key'):
        write_signed_bundle(tmp_path / 'bundle.json', None, [], target=CANARY,
                            signing_key=key)
    assert not list(tmp_path.iterdir())


def test_hmac_is_only_shared_secret_integrity():
    key = b'local-test-only-key-not-persisted!'  # No shared key files or production defaults.
    bundle = generate_bundle([observation()], target=CANARY, sign=True, signing_key=key)
    payload = bundle.to_dict()
    signature = payload['signature_hex']
    payload['signature_hex'] = ''
    expected = hmac.new(key, json.dumps(payload, sort_keys=True, separators=(',', ':')).encode(),
                        hashlib.sha256).hexdigest()
    assert hmac.compare_digest(signature, expected)
    assert bundle.signature_status == 'HMAC_SHARED_SECRET'
    assert 'not externally verifiable certification' in bundle.limitations


def test_concurrent_exports_cannot_overwrite(tmp_path):
    destination = tmp_path / 'race.json'
    bundles = [generate_bundle([observation()], target=CANARY) for _ in range(12)]
    assert len({b.report_id for b in bundles}) == len(bundles)
    def attempt(bundle):
        try:
            write_bundle_json(destination, bundle)
            return bundle.report_id
        except FileExistsError:
            return None
    with ThreadPoolExecutor(max_workers=6) as pool:
        winners = [identity for identity in pool.map(attempt, bundles) if identity]
    assert len(winners) == 1
    assert json.loads(destination.read_text())['report_id'] == winners[0]
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600


def test_separate_bundle_exports_keep_separate_identities(tmp_path):
    bundles = [generate_bundle([observation()], target=CANARY) for _ in range(2)]
    assert bundles[0].report_id != bundles[1].report_id
    for index, bundle in enumerate(bundles):
        path = tmp_path / f'export-{index}.json'
        write_bundle_json(path, bundle)
        assert json.loads(path.read_text())['report_id'] == bundle.report_id


def test_symlink_and_parent_symlink_exports_rejected(tmp_path):
    bundle = generate_bundle([], target=CANARY)
    original = tmp_path / 'original.json'
    original.write_text('unchanged')
    link = tmp_path / 'link.json'
    link.symlink_to(original)
    with pytest.raises(OSError):
        write_bundle_json(link, bundle)
    parent_link = tmp_path / 'linked-directory'
    parent_link.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(OSError):
        write_bundle_json(parent_link / 'new.json', bundle)
    assert original.read_text() == 'unchanged'
    assert not (tmp_path / 'new.json').exists()


def test_export_failures_surface_without_generated_claim(tmp_path, monkeypatch):
    ctx = context(tmp_path)
    def fail(*args, **kwargs):
        raise PermissionError('Export denied')
    monkeypatch.setattr(os, 'open', fail)
    with pytest.raises(PermissionError, match='Export denied'):
        export_draft_assessment(ctx, tmp_path / 'draft.json')
    with pytest.raises(PermissionError, match='Export denied'):
        write_bundle_json(tmp_path / 'bundle.json', generate_bundle([], target=CANARY))
    assert 'No artifact generated' in run_security_risk_analysis(ctx).details


def test_post_open_export_failures_are_not_hidden(tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        raise OSError('Export sync failed')
    monkeypatch.setattr(os, 'fsync', fail)
    with pytest.raises(OSError, match='Export sync failed'):
        write_signed_bundle(tmp_path / 'bundle.json', None, [], target=CANARY,
                            signing_key=b'K' * 32)
    assert stat.S_IMODE((tmp_path / 'bundle.json').stat().st_mode) == 0o600


def test_parent_traversal_and_missing_directories_fail_closed(tmp_path):
    bundle = generate_bundle([], target=CANARY)
    with pytest.raises(ValueError, match='parent traversal'):
        write_bundle_json(tmp_path / 'nested' / '..' / 'bundle.json', bundle)
    with pytest.raises(FileNotFoundError):
        write_bundle_json(tmp_path / 'missing' / 'bundle.json', bundle)
    assert not list(tmp_path.iterdir())


def test_pdf_contains_no_sensitive_inputs_or_assurance_claims(tmp_path, monkeypatch, caplog):
    fpdf = pytest.importorskip('fpdf')
    original = fpdf.FPDF
    def uncompressed_pdf(*args, **kwargs):
        pdf = original(*args, **kwargs)
        pdf.set_compression(False)
        return pdf
    monkeypatch.setattr(fpdf, 'FPDF', uncompressed_pdf)
    bundle = generate_bundle([observation()], target=CANARY, profile_name=CANARY)
    pdf = render_bundle_pdf(bundle)
    assert CANARY.encode() not in pdf
    assert b'OCR-Audit-Ready' not in pdf
    assert b'DRAFT / UNVERIFIED' in pdf
    assert b'UNSIGNED' in pdf
    assert CANARY not in caplog.text
    destination = tmp_path / 'draft.pdf'
    write_bundle_pdf(destination, bundle)
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        write_bundle_pdf(destination, bundle)


@pytest.mark.parametrize('status', [SKIP, NA])
def test_skipped_checks_do_not_establish_pass(status):
    result = observation()
    result.status = status
    bundle = generate_bundle([result], target=CANARY)
    assert bundle.summary['overall_status'] == 'NOT_ASSESSED'
    assert bundle.security_risk_analysis['overall_status'] == 'NOT_ASSESSED'
