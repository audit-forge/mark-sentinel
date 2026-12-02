"""Regression matrix for false PASS and bounded unverified evidence."""
import json
import re
from pathlib import Path

import pytest

from checks import SKIP, WARN
from checks.hipaa import run_all as security_checks
from checks.hipaa_breach import run_all as breach_checks
from connectors.config_connector import ScanContext

ROOT = Path(__file__).resolve().parents[1]
CONTROLS = [
    'user_id', 'audit_log', 'integrity_check', 'mfa', 'require_tls',
    'encryption_at_rest', 'minimum_necessary', 'disclosure_log', 'baa_status',
    'subcontractor_flow_down', 'breach_detection', 'notification_clock',
    'individual_notification', 'media_notification',
]


def scan(files):
    ctx = ScanContext(target_dir='/not-accessed', files=files)
    return security_checks(ctx) + breach_checks(ctx)


@pytest.mark.parametrize('value', ['false', '0', '0.0', 'off', 'disabled', 'no', 'null', 'none'])
@pytest.mark.parametrize('format', ['yaml', 'json', 'py'])
@pytest.mark.parametrize('quoted', [False, True])
def test_disabled_matrix_never_positive_or_pass(value, format, quoted):
    if format == 'json':
        parsed = {'false': False, '0': 0, '0.0': 0.0, 'null': None}.get(value, value)
        content = json.dumps({key: value if quoted else parsed for key in CONTROLS}, indent=2)
    else:
        rendered = repr(value) if quoted else value.title() if format == 'py' and value in ('false', 'none') else value
        separator = ' = ' if format == 'py' else ': '
        content = '\n'.join(key + separator + rendered for key in CONTROLS)
    results = scan({f'config.{format}': content})
    assert len(results) == 14
    for result in results:
        assert result.status == WARN
        assert 'Disabled/negated signals' in result.details
        assert 'Candidate references' not in result.details
        assert 'configuration/documentation evidence, effectiveness not verified' in result.details
        assert result.evidence


def test_original_reproduction():
    results = scan({'settings.yaml': 'user_id: disabled\nemergency_access: false\nsession_timeout: 0\naudit_log: false\nmfa: false\nrequire_tls: false\nencryption_at_rest: false'})
    for index in (0, 1, 3, 4, 5):
        assert results[index].status == WARN
        assert 'Disabled/negated' in results[index].details
        assert 'Candidate references' not in results[index].details


@pytest.mark.parametrize('index,key', list(enumerate(CONTROLS)))
def test_positive_signals_are_control_specific_and_unverified(index, key):
    results = scan({'settings.yaml': f'{key}: true'})
    assert all(result.status == WARN for result in results)
    assert results[index].evidence == ['file_index=1; line=1']
    assert 'Candidate references' in results[index].details
    assert 'effectiveness not verified' in results[index].details
    assert all(not result.evidence for i, result in enumerate(results) if i != index)


@pytest.mark.parametrize('wrapper,extension', [
    ('# {}', 'yaml'), ('# {}', 'py'), ('// {}', 'json'),
    ('<!-- {} -->', 'md'), ('/* {} */', 'json'),
    ('"""{}"""', 'py'), ("'''{}'''", 'py'),
    ('"""\n{}\n"""', 'py'), ('def docs():\n    """{}"""', 'py'),
    ('class Docs: """{}"""', 'py'), ('def docs(): """{}"""', 'py'),
    ('{{"unrelated": true}} // {}', 'json'),
])
def test_comments_and_docstrings_are_not_positive_evidence(wrapper, extension):
    content = wrapper.format(' '.join(CONTROLS) + ' enabled')
    assert all(not r.evidence and r.status == WARN for r in scan({f'notes.{extension}': content}))


@pytest.mark.parametrize('phrase', ['not enabled', 'never enabled', 'disabled', 'no implementation', 'missing'])
def test_negated_documentation_not_positive(phrase):
    results = scan({'policy.md': '\n'.join(f'{key} is {phrase}' for key in CONTROLS)})
    assert all('Disabled/negated' in r.details and 'Candidate references' not in r.details for r in results)


@pytest.mark.parametrize('content', [
    'mfa = os.getenv("MFA", False)',
    'def setup(mfa=False):\n    return mfa',
    'mfa: {default: false}',
    'mfa:\n  default: false',
    'mfa: "[PLACEHOLDER]"',
])
def test_defaults_and_placeholders_are_not_deployed_settings(content):
    extension = 'py' if content.startswith(('mfa =', 'def ')) else 'yaml'
    result = scan({f'settings.{extension}': content})[3]
    assert result.status == WARN
    assert 'Default/placeholder' in result.details
    # A later reference in a function body may remain an unverified candidate.
    assert result.evidence


@pytest.mark.parametrize('key,index', [('mfa', 3), ('audit_log', 1), ('require_tls', 4)])
def test_nested_disabled_flags(key, index):
    for name, content in [('x.yaml', f'{key}:\n  enabled: false'),
                          ('x.json', json.dumps({key: {'enabled': False}}, indent=2))]:
        result = scan({name: content})[index]
        assert 'Disabled/negated' in result.details
        assert 'Candidate references' not in result.details


@pytest.mark.parametrize('files', [{}, {'x.yaml': ''}, {'x.py': ' \n\t'}])
def test_empty_or_unscanned_inputs_skip(files):
    assert all(r.status == SKIP and not r.evidence for r in scan(files))


def test_evidence_is_bounded_and_never_leaks_paths_lines_or_values():
    secret = 'Patient-Jane-Doe-MRN-123456'
    files = {f'{secret}/{i}.yaml': '\n'.join(f'{key}: "{secret}"' for key in CONTROLS) for i in range(30)}
    for result in scan(files):
        assert 1 <= len(result.evidence) <= 6
        assert all(re.fullmatch(r'file_index=\d+; line=\d+', e) for e in result.evidence)
        assert secret not in repr(result)
        assert all('line=0' not in e for e in result.evidence)


def test_original_line_numbers_survive_comment_and_docstring_masking():
    result = scan({'one.py': '# mfa = True\n"""\nmfa = True\n"""\n# comment\nmfa = True # patient secret'})[3]
    assert result.evidence == ['file_index=1; line=6']


def test_quoted_url_and_hash_are_not_mistaken_for_comments():
    results = scan({'config.json': '{"endpoint": "https://example.test/#page"}'})
    assert results[4].status == WARN
    assert results[4].evidence == ['file_index=1; line=1']


def test_malformed_python_is_not_positive_evidence():
    results = scan({'config.py': 'mfa = (True'})
    assert all(r.status == WARN and not r.evidence for r in results)


def test_conflicts_do_not_erase_negative_evidence():
    result = scan({'one.yaml': 'mfa: true\nmfa: false'})[3]
    assert result.status == WARN
    assert 'Disabled/negated' in result.details
    assert result.evidence[0] == 'file_index=1; line=2'


def test_starter_templates_never_pass():
    files = {str(p.relative_to(ROOT)): p.read_text() for p in (ROOT / 'compliance_starter_kit').glob('*') if p.is_file()}
    results = scan(files)
    assert all(r.status == WARN for r in results)
    assert any(r.evidence for r in results)


def test_empty_baa_filename_is_not_agreement_evidence():
    results = scan({'baa_vendor_inventory.md': '', 'other.md': 'unrelated content'})
    assert not results[8].evidence
    assert not results[9].evidence


def test_breach_guidance_keeps_recipient_thresholds_and_citations_distinct():
    results = scan({'unrelated.md': 'unrelated content'})
    timeline, individual, media = results[11:14]
    assert 'not an automatic grace period' in timeline.remediation
    assert '500 or more individuals' in timeline.remediation
    assert '60 days after the end of the calendar year' in timeline.remediation
    assert '§164.410' in timeline.frameworks['HIPAA']
    assert '§164.404(c)' in individual.remediation
    assert 'not residency' in individual.remediation
    assert 'more than 500 residents' in media.remediation
    assert 'Exactly 500' in media.remediation
    assert '§164.406' in media.frameworks['HIPAA']


def test_addressable_does_not_mean_optional_or_unconditional_failure():
    results = scan({'settings.yaml': 'session_timeout: 0\nencryption_at_rest: false\nrequire_tls: false'})
    for index in (0, 4, 5):
        assert results[index].status == WARN
        assert 'addressable' in results[index].remediation
        assert 'reasonable and appropriate' in results[index].remediation


@pytest.mark.parametrize('profile', ['healthcare', 'hitrust'])
def test_ui_profile_descriptions_disclaim_assurance_and_include_breach_checks(profile):
    data = json.loads((ROOT / 'profiles' / f'{profile}.json').read_text())
    assert 'not ' in data['description'].lower()
    assert 'unverified' in data['description'].lower()
    assert all(f'AI-HIPAA-{n:03d}' in data['checks'] for n in range(1, 15))


def test_documented_scope_does_not_overstate_unchanged_modules():
    text = (ROOT / 'compliance_starter_kit' / 'HIPAA_MODULE_LIMITATIONS.md').read_text()
    assert 'not a mandated fixed' in text
    assert 'outside this change' in text
    assert 'not a blanket mandate' in text
    assert 'licensed normative' in text
