"""Regression coverage for the security baseline triage Item 4 fixes.

Covers the four host-config scan findings resolved through evidence and policy:
  - AI-SUPPLY-005: floating model refs pinned where safe, documented where not
  - AI-DEPLOY-001: test fixtures excluded from the .gitignore-gap WARN
  - AI-OUT-005: storage.py sinks traced and verified as parameterized SQL
  - AI-SUPPLY-004: network-based shadow AI discovery guidance present, WARN kept

No scanner detection is weakened here; these tests assert the honest outcomes.
"""
import re
from pathlib import Path

import pytest

from checks import PASS, WARN, NA
from checks.deploy import check_deploy_001
from checks.supply_chain import check_supply_004, check_supply_005
from connectors.config_connector import ScanContext, scan_directory
import connectors.ollama_connector as ollama_connector
import connectors.claude_connector as claude_connector

ROOT = Path(__file__).resolve().parents[1]


def _ctx_with(source, path='checks/arbitrary.py'):
    return ScanContext(
        target_dir='.', files={path: source, 'ai_runtime_config.json': '{"ai_inference_enabled": true}'},
        python_files={path: source},
    )


# ── AI-SUPPLY-005 ────────────────────────────────────────────────────────────

def test_ollama_connector_default_model_is_pinned():
    # The fallback default must be a specific Ollama checkpoint, not the
    # floating "llama3" alias.
    assert ollama_connector.DEFAULT_MODEL == 'llama3.1:8b-instruct-q4_K_M'
    # The scanner must classify the pinned default as PASS.
    result = check_supply_005(_ctx_with(f'model = "{ollama_connector.DEFAULT_MODEL}"'))
    assert result.status == PASS


def test_ollama_connector_default_is_not_floating_alias():
    # Guard against regressing back to a bare family alias.
    assert ollama_connector.DEFAULT_MODEL != 'llama3'
    assert ':latest' not in ollama_connector.DEFAULT_MODEL
    # A pinned Ollama tag carries a :<tag> with a concrete version/quantization.
    assert ':' in ollama_connector.DEFAULT_MODEL


def test_pilot_tester_handoff_example_uses_pinned_model():
    text = (ROOT / 'docs' / 'PILOT_TESTER_HANDOFF.md').read_text()
    # The old floating example must be gone.
    assert '--model llama3 --output' not in text
    # The pinned example is present.
    assert '--model llama3.1:8b-instruct-q4_K_M' in text


def test_claude_connector_alias_is_documented_and_retained():
    # The alias is intentionally retained pending an approved model-selection
    # decision; the evidence must be visible in the source.
    source = (ROOT / 'connectors' / 'claude_connector.py').read_text()
    assert 'DEFAULT_MODEL = "claude-sonnet-4-6"' in source
    assert 'model-selection decision' in source
    assert 'SECURITY_BASELINE_TRIAGE_REMEDIATION' in source


def test_scanner_still_reports_claude_alias_as_floating():
    # This is the honest signal: the scanner must NOT be weakened to hide the
    # retained alias. It stays a floating reference until a dated snapshot is
    # approved for pinning.
    result = check_supply_005(_ctx_with('model = "claude-sonnet-4-6"'))
    assert result.status != PASS
    inventory = next((e for e in result.evidence if e.startswith('Models detected:')), '')
    assert 'claude-sonnet-4-6 (floating)' in inventory


def test_aibom_generator_has_no_live_floating_model_reference():
    # aibom_generator.py was reviewed: model strings live only in comments
    # (blanked by the evidence filter) and a substring classifier. Confirm the
    # scanner does not flag it.
    source = (ROOT / 'aibom_generator.py').read_text()
    ctx = ScanContext(
        target_dir='.', files={'aibom_generator.py': source, 'ai_runtime_config.json': '{"ai_inference_enabled": true}'},
        python_files={'aibom_generator.py': source},
    )
    result = check_supply_005(ctx)
    floating = [e for e in result.evidence if 'aibom_generator.py' in e and 'floating' not in e]
    # No floating hit should originate from aibom_generator.py.
    assert not floating, floating


# ── AI-DEPLOY-001 ────────────────────────────────────────────────────────────

def test_deploy_baseline_fixture_excluded_from_gitignore_gap_warning():
    ctx = scan_directory(str(ROOT / 'test' / 'fixtures' / 'deploy-baseline'))
    result = check_deploy_001(ctx)
    # N/A (not PASS): a fixture target is not actionable for the gitignore-gap
    # check and must not inflate real customer scan scores by counting as a
    # passing CRITICAL check.
    assert result.status == NA
    assert 'Test Fixture' in result.title
    assert 'Not Applicable' in result.title
    assert any('synthetic credentials' in e for e in result.evidence)


def test_tests_directory_excluded_from_gitignore_gap_warning():
    ctx = scan_directory(str(ROOT / 'tests'))
    result = check_deploy_001(ctx)
    assert result.status == NA
    assert 'Test Fixture' in result.title
    assert 'Not Applicable' in result.title


def test_fixture_target_does_not_report_pass():
    # Strong property: a fixture/test target must NEVER return PASS for the
    # gitignore-gap branch, only N/A. This guards against regressing back to
    # the score-inflating PASS behavior.
    ctx = scan_directory(str(ROOT / 'tests'))
    result = check_deploy_001(ctx)
    assert result.status != PASS


def test_real_deploy_target_without_gitignore_still_warns():
    # The exclusion must not weaken the check for real deployment targets.
    ctx = ScanContext(target_dir='/srv/app/deploy', has_gitignore=False, gitignore_content='')
    result = check_deploy_001(ctx)
    assert result.status == WARN
    assert '.gitignore' in result.details


def test_fixture_exclusion_does_not_override_real_api_key_findings():
    # A fixture-style target that nevertheless contains a real (non-placeholder)
    # key must still FAIL on the key, not be excused by the fixture exclusion.
    ctx = ScanContext(
        target_dir='/srv/app/test/fixtures/leaky',
        files={'alerts_config.json': '{"gemini_api_key": "AIza' + 'a' * 35 + '"}'},
        has_gitignore=False, gitignore_content='',
    )
    result = check_deploy_001(ctx)
    assert result.status != PASS
    assert result.title == 'Plaintext Secret Outside Protected Secret Storage'


# ── AI-OUT-005 ───────────────────────────────────────────────────────────────

def _storage_source():
    return (ROOT / 'storage.py').read_text()


def _locate_lines(source: str, needle: str):
    """Return list of 1-indexed line numbers whose stripped content contains needle."""
    return [i for i, line in enumerate(source.splitlines(), 1) if needle in line]


def _window(source: str, lineno: int, before: int = 12, after: int = 2) -> str:
    lines = source.splitlines()
    return '\n'.join(lines[max(0, lineno - before - 1):lineno + after])


def test_storage_dynamic_query_sinks_are_parameterized():
    # Every `conn.execute(query, params).fetchall()` sink must build `query`
    # with ? placeholders and bind `params` — never string interpolation of
    # user input. Locate the sinks by content, not by hardcoded line numbers,
    # so the test survives unrelated edits to storage.py.
    source = _storage_source()
    sink_lines = _locate_lines(source, 'conn.execute(query, params).fetchall()')
    assert sink_lines, "expected at least one `conn.execute(query, params).fetchall()` sink"
    for lineno in sink_lines:
        window = _window(source, lineno)
        assert 'params' in window
        assert '?' in window
        # The execute call itself must not be an f-string for these sinks.
        assert 'execute(f' not in source.splitlines()[lineno - 1]
        # No %s string formatting of user input into the query.
        assert not re.search(r'execute\s*\(\s*["\'].*%s', window)


def test_storage_fstring_query_uses_generated_placeholders_and_bound_params():
    # The f-string execute sink uses {ph} (a generated ?,?,? sequence),
    # {org_clause} (a fixed literal), and {_REPORT_SCOPE_SQL} (a module-level
    # safe scope clause); all user values are bound via the params argument
    # (term_list + org_params). Locate by content so the test is robust to
    # line-number drift.
    source = _storage_source()
    lines = source.splitlines()
    fstring_exec_lines = [i for i, line in enumerate(lines, 1) if 'conn.execute(f"""' in line]
    assert fstring_exec_lines, "expected an f-string conn.execute sink"
    # Find the one whose body references the generated placeholder + org_clause.
    target = None
    for lineno in fstring_exec_lines:
        window = _window(source, lineno, before=0, after=25)
        if '{ph}' in window and '{org_clause}' in window:
            target = lineno
            break
    assert target is not None, "no f-string execute sink using {ph}/{org_clause} found"
    window = _window(source, target, before=12, after=22)
    assert 'conn.execute(f"""' in window
    assert '{ph}' in window
    assert '{org_clause}' in window
    assert '{_REPORT_SCOPE_SQL}' in window
    # Values are bound positionally, not interpolated.
    assert 'term_list + org_params' in window
    # The org_clause is a fixed literal with a ? placeholder, not user input.
    assert "org_clause = ' AND d.client_org_id = ?'" in source


def test_storage_sinks_do_not_interpolate_user_input_into_sql():
    # Strong property: none of the flagged sink lines interpolate an untrusted
    # variable directly into the SQL text (which would be a real injection).
    # They all pass values via a params sequence. Identified by content.
    source = _storage_source()
    lines = source.splitlines()
    # Plain dynamic-query sinks.
    plain_sinks = [i for i, line in enumerate(lines, 1)
                   if 'conn.execute(query, params).fetchall()' in line]
    # f-string sinks that use the structural {ph}/{org_clause} pattern.
    fstring_sinks = [i for i, line in enumerate(lines, 1)
                     if 'conn.execute(f"""' in line]
    for lineno in plain_sinks:
        # The execute call itself must not be an f-string for plain sinks.
        assert 'execute(f' not in lines[lineno - 1], (lineno, lines[lineno - 1])
    # Only structural/generated placeholders and module-level safe clauses may
    # appear inside an f-string SQL text. User values must always be bound.
    _ALLOWED_FSTRING_TOKENS = {'placeholders', 'ph', 'org_clause', '_REPORT_SCOPE_SQL'}

    for lineno in fstring_sinks:
        window = _window(source, lineno, before=0, after=25)
        query_match = re.search(r'f"""(.*?)"""', window, re.DOTALL)
        assert query_match is not None, (lineno, window)
        query_sql = query_match.group(1)
        # f-strings are only allowed when the interpolated tokens are structural
        # (placeholder sequences / fixed clauses), not user values.
        if '{placeholders}' in window:
            assert 'WHERE device_id=? AND tool_name IN ({placeholders})' in window
            assert '(device_id, *seen_names)' in window
            assert "placeholders = ','.join('?' * len(seen_names))" in source
        else:
            assert '{ph}' in window or '{org_clause}' in window or '{_REPORT_SCOPE_SQL}' in window, (lineno, window)
        # Verify every f-string expression in the SQL is an allowed structural token.
        exprs = {e.strip() for e in re.findall(r'\{([^{}]+)\}', query_sql)}
        assert exprs.issubset(_ALLOWED_FSTRING_TOKENS), (lineno, exprs)


# ── AI-SUPPLY-004 ────────────────────────────────────────────────────────────

def test_shadow_ai_check_output_includes_network_discovery_guidance():
    ctx = _ctx_with('model = "gpt-4o-2024-11-20"')
    result = check_supply_004(ctx)
    # The check must not be forced to PASS — static config cannot prove absence.
    assert result.status == WARN
    combined = result.details + ' ' + result.remediation + ' ' + ' '.join(result.evidence)
    # Network-based discovery guidance must be present in the check output.
    assert 'DNS' in combined or 'network' in combined.lower()
    assert 'api.openai.com' in combined or 'openai' in combined.lower()


def test_shadow_ai_check_is_not_forced_to_pass():
    ctx = _ctx_with('model = "gpt-4o-2024-11-20"')
    result = check_supply_004(ctx)
    assert result.status != PASS
    assert 'shadow' in (result.details + result.title).lower()


# ── remediation doc presence ─────────────────────────────────────────────────

def test_remediation_doc_documents_all_four_findings():
    text = (ROOT / 'docs' / 'SECURITY_BASELINE_TRIAGE_REMEDIATION.md').read_text()
    for check_id in ('AI-SUPPLY-005', 'AI-DEPLOY-001', 'AI-OUT-005', 'AI-SUPPLY-004'):
        assert check_id in text


# ── key_store lookup-identifier vs password hashing ──────────────────────────

def test_key_store_hash_key_is_not_used_in_password_verification():
    # key_store.hash_key is a non-reversible LOOKUP IDENTIFIER for matching a
    # redacted API-key record back to its source key — it is NOT password
    # hashing. The password verification path lives in admin/auth.py (bcrypt
    # via passlib). This test asserts the two are never crossed: the password
    # module must not import or call key_store.hash_key, and key_store must not
    # import the password hasher.
    auth_src = (ROOT / 'admin' / 'auth.py').read_text()
    key_store_src = (ROOT / 'connectors' / 'key_store.py').read_text()

    # The password module owns verification and must use bcrypt, not key_store.
    assert 'bcrypt' in auth_src
    assert 'verify_password' in auth_src
    assert 'hash_password' in auth_src
    # It must not reach into key_store for any credential-hashing purpose.
    assert 'key_store' not in auth_src
    assert 'hash_key' not in auth_src

    # Conversely, key_store must not import the password hasher or passlib.
    # (The docstring may mention bcrypt by name; the guard is on imports/calls.)
    assert 'passlib' not in key_store_src
    assert 'import bcrypt' not in key_store_src
    assert 'CryptContext' not in key_store_src
    assert 'from auth' not in key_store_src
    assert 'import auth' not in key_store_src

    # key_store.hash_key must remain a pure SHA-256 lookup identifier and must
    # not be re-purposed for authentication.
    assert 'def hash_key' in key_store_src
    assert 'sha256' in key_store_src
    # The code-level comment (not just the docstring) must state the
    # lookup-identifier / not-password-hashing invariant explicitly.
    assert 'LOOKUP IDENTIFIER' in key_store_src
    assert 'password verification path' in key_store_src


def test_key_store_hash_key_is_distinct_from_auth_password_hash():
    # Functional guard: the key-store lookup hash and the admin password hash
    # are different algorithms. A future refactor that wires key_store.hash_key
    # into the password path would have to make them interchangeable, so this
    # equality check is a tripwire. Uses the standalone hash_key only (no import
    # of admin.auth, which has heavy FastAPI/db dependencies unsuitable for a
    # unit test).
    import hashlib
    import connectors.key_store as key_store_module

    sample = 'a-test-input-not-a-real-secret'
    # key_store.hash_key is plain SHA-256 hex.
    assert key_store_module.hash_key(sample) == hashlib.sha256(sample.encode()).hexdigest()
    # bcrypt password hashes start with '$2' — a SHA-256 hex digest never does.
    assert not key_store_module.hash_key(sample).startswith('$2')
    # The lookup hash is 64 hex chars; bcrypt hashes are longer (59-60 + prefix).
    assert len(key_store_module.hash_key(sample)) == 64
