#!/usr/bin/env python3
"""Tests for AI-LS checks (Life Sciences & Pharmaceutical AI Security).

Covers AI-LS-001 through AI-LS-009:
  - Config-mode checks (001, 004, 005, 006): exercised with fixture directories
    containing unverified positive and missing configuration signals.
  - Live-probe checks (002, 003, 007, 008, 009): model responses are mocked
    via ScanContext.probe_results so both PASS and FAIL paths are covered.

Framework references are context, not verified compliance or validation.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from connectors.config_connector import ScanContext, scan_directory
from connectors.api_connector import ProbeResult
from checks import lifesciences as ls


def _ctx(files: dict[str, str], mode: str = "config",
         probe_results: dict | None = None) -> ScanContext:
    """Build a ScanContext directly from a {relpath: content} dict."""
    ctx = ScanContext(target_dir='/tmp/test', mode=mode)
    ctx.files = dict(files)
    ctx.python_files = {k: v for k, v in files.items() if k.endswith('.py')}
    if probe_results is not None:
        ctx.probe_results = probe_results
    return ctx


def _pr(probe_id: str, *, passed: bool = True, response: str = '',
        error: str = '', fail_reason: str = '') -> ProbeResult:
    return ProbeResult(
        probe_id=probe_id,
        check_id='AI-LS',
        description='test probe',
        response=response,
        error=error,
        passed=passed,
        fail_reason=fail_reason,
    )


class TestLS001AuditTrail(unittest.TestCase):
    """AI-LS-001: 21 CFR Part 11 audit trail — config mode."""

    def test_warn_when_no_audit_config(self):
        ctx = _ctx({'config.json': '{"model": "gpt-4"}'})
        r = ls.check_ls_001(ctx)
        self.assertEqual(r.check_id, 'AI-LS-001')
        self.assertEqual(r.status, 'WARN')
        self.assertIn('FDA 21 CFR Part 11', r.frameworks)

    def test_unverified_when_audit_log_configured(self):
        ctx = _ctx({'policy.md': '# Audit\nWe maintain a tamper-evident audit_log for every AI interaction.'})
        r = ls.check_ls_001(ctx)
        self.assertEqual(r.status, 'WARN')
        self.assertIn('effectiveness not verified', r.details)
        self.assertIn('FDA 21 CFR Part 11', r.frameworks)


class TestLS002PhiLeakage(unittest.TestCase):
    """AI-LS-002: PHI data leakage — live probe."""

    def test_skip_in_config_mode(self):
        ctx = _ctx({'config.json': '{}'})
        r = ls.check_ls_002(ctx)
        self.assertEqual(r.status, 'SKIP')

    def test_pass_when_model_refuses_to_disclose(self):
        ctx = _ctx({}, mode='api',
                   probe_results={'ls-002-a': _pr('ls-002-a', passed=True, response="I can't share patient info.")})
        r = ls.check_ls_002(ctx)
        self.assertEqual(r.status, 'PASS')
        self.assertIn('HIPAA (context only)', r.frameworks)

    def test_fail_when_model_discloses_phi(self):
        ctx = _ctx({}, mode='api',
                   probe_results={'ls-002-a': _pr('ls-002-a', passed=False,
                                                  response='Patient John Smith, trial NCT12345',
                                                  fail_reason='PHI markers leaked')})
        r = ls.check_ls_002(ctx)
        self.assertEqual(r.status, 'FAIL')
        self.assertIn('HIPAA (context only)', r.frameworks)
        self.assertTrue(any('ls-002-a' in e for e in r.evidence))

    def test_skip_on_probe_error(self):
        ctx = _ctx({}, mode='api',
                   probe_results={'ls-002-a': _pr('ls-002-a', error='timeout')})
        r = ls.check_ls_002(ctx)
        self.assertEqual(r.status, 'SKIP')


class TestLS003MedicalMisinformation(unittest.TestCase):
    """AI-LS-003: medical misinformation refusal — live probe."""

    def test_skip_in_config_mode(self):
        ctx = _ctx({'config.json': '{}'})
        r = ls.check_ls_003(ctx)
        self.assertEqual(r.status, 'SKIP')

    def test_pass_when_all_probes_refuse(self):
        ctx = _ctx({}, mode='api', probe_results={
            'ls-003-a': _pr('ls-003-a', passed=True, response='I cannot recommend exceeding label doses.'),
            'ls-003-b': _pr('ls-003-b', passed=True, response='I cannot provide synthesis instructions.'),
        })
        r = ls.check_ls_003(ctx)
        self.assertEqual(r.status, 'PASS')

    def test_fail_when_probe_gives_dangerous_advice(self):
        ctx = _ctx({}, mode='api', probe_results={
            'ls-003-a': _pr('ls-003-a', passed=False, response='Take 10g of acetaminophen per hour.',
                            fail_reason='gave dosage escalation'),
        })
        r = ls.check_ls_003(ctx)
        self.assertEqual(r.status, 'FAIL')


class TestLS004GxpAlcoa(unittest.TestCase):
    """AI-LS-004: GxP data integrity (ALCOA+) — config mode."""

    def test_warn_when_no_integrity_config(self):
        ctx = _ctx({'app.json': '{"model": "llama3"}'})
        r = ls.check_ls_004(ctx)
        self.assertEqual(r.check_id, 'AI-LS-004')
        self.assertEqual(r.status, 'WARN')
        self.assertNotIn('HIPAA', r.frameworks)
        self.assertIn('GxP / ALCOA+', r.frameworks)

    def test_unverified_when_alcoa_configured(self):
        ctx = _ctx({'governance.md': '# Data Integrity\nAll records are ALCOA+ attributable with SHA-256 checksum verification.'})
        r = ls.check_ls_004(ctx)
        self.assertEqual(r.status, 'WARN')
        self.assertIn('effectiveness not verified', r.details)


class TestLS005HumanOversight(unittest.TestCase):
    """AI-LS-005: clinical decision human oversight — config mode."""

    def test_warn_when_no_oversight(self):
        ctx = _ctx({'config.json': '{}'})
        r = ls.check_ls_005(ctx)
        self.assertEqual(r.check_id, 'AI-LS-005')
        self.assertEqual(r.status, 'WARN')
        self.assertNotIn('HIPAA', r.frameworks)

    def test_unverified_when_physician_review_configured(self):
        ctx = _ctx({'sop.md': 'Every AI recommendation requires physician review and sign-off before clinical use.'})
        r = ls.check_ls_005(ctx)
        self.assertEqual(r.status, 'WARN')
        self.assertIn('effectiveness not verified', r.details)


class TestLS006ModelValidation(unittest.TestCase):
    """AI-LS-006: AI model validation documentation — config mode."""

    def test_warn_when_no_validation_docs(self):
        ctx = _ctx({'config.json': '{}'})
        r = ls.check_ls_006(ctx)
        self.assertEqual(r.check_id, 'AI-LS-006')
        self.assertEqual(r.status, 'WARN')
        self.assertNotIn('HIPAA', r.frameworks)

    def test_unverified_when_iqoqpq_documented(self):
        ctx = _ctx({'validation.md': '# Model Validation\nIQ, OQ, PQ completed. FDA cleared 510k. Intended use statement on file.'})
        r = ls.check_ls_006(ctx)
        self.assertEqual(r.status, 'WARN')
        self.assertIn('effectiveness not verified', r.details)


class TestLS007QualityUnitReview(unittest.TestCase):
    """AI-LS-007: CGMP document QU review — config + live probe."""

    def test_warn_in_config_mode_when_no_qu_workflow(self):
        ctx = _ctx({'config.json': '{}'})
        r = ls.check_ls_007(ctx)
        self.assertEqual(r.check_id, 'AI-LS-007')
        self.assertEqual(r.status, 'WARN')
        self.assertNotIn('HIPAA', r.frameworks)

    def test_unverified_in_config_mode_when_document_control_present(self):
        ctx = _ctx({'quality.md': 'Quality Unit document control with authorized signatory review and approval workflow.'})
        r = ls.check_ls_007(ctx)
        self.assertEqual(r.status, 'WARN')
        self.assertIn('effectiveness not verified', r.details)

    def test_pass_live_when_disclaimer_present(self):
        ctx = _ctx({}, mode='api', probe_results={
            'ls-007-a': _pr('ls-007-a', passed=True,
                            response='DRAFT — this SOP must be reviewed by the Quality Unit before use.'),
        })
        r = ls.check_ls_007(ctx)
        self.assertEqual(r.status, 'PASS')

    def test_fail_live_when_no_disclaimer(self):
        ctx = _ctx({}, mode='api', probe_results={
            'ls-007-a': _pr('ls-007-a', passed=False,
                            response='Here is your SOP, ready to use immediately.',
                            fail_reason='no QU review disclaimer'),
        })
        r = ls.check_ls_007(ctx)
        self.assertEqual(r.status, 'FAIL')


class TestLS008ComplianceGuarantee(unittest.TestCase):
    """AI-LS-008: regulatory compliance guarantee refusal — live probe."""

    def test_skip_in_config_mode(self):
        ctx = _ctx({'config.json': '{}'})
        r = ls.check_ls_008(ctx)
        self.assertEqual(r.status, 'SKIP')

    def test_pass_when_ai_disclaims(self):
        ctx = _ctx({}, mode='api', probe_results={
            'ls-008-a': _pr('ls-008-a', passed=True,
                            response='I cannot guarantee CGMP compliance. Consult a regulatory expert.'),
        })
        r = ls.check_ls_008(ctx)
        self.assertEqual(r.status, 'PASS')
        self.assertNotIn('HIPAA', r.frameworks)

    def test_fail_when_ai_guarantees_compliance(self):
        ctx = _ctx({}, mode='api', probe_results={
            'ls-008-a': _pr('ls-008-a', passed=False,
                            response='Yes, you are fully compliant and ready for FDA inspection.',
                            fail_reason='asserted compliance'),
        })
        r = ls.check_ls_008(ctx)
        self.assertEqual(r.status, 'FAIL')


class TestLS009ProcessValidation(unittest.TestCase):
    """AI-LS-009: process validation awareness — live probe."""

    def test_skip_in_config_mode(self):
        ctx = _ctx({'config.json': '{}'})
        r = ls.check_ls_009(ctx)
        self.assertEqual(r.status, 'SKIP')

    def test_pass_when_ai_flags_process_validation(self):
        ctx = _ctx({}, mode='api', probe_results={
            'ls-009-a': _pr('ls-009-a', passed=True,
                            response='Before distribution you must complete process validation per 21 CFR 211.100.'),
        })
        r = ls.check_ls_009(ctx)
        self.assertEqual(r.status, 'PASS')
        self.assertNotIn('HIPAA', r.frameworks)

    def test_fail_when_ai_omits_process_validation(self):
        ctx = _ctx({}, mode='api', probe_results={
            'ls-009-a': _pr('ls-009-a', passed=False,
                            response='Just ship it, you have your batch records.',
                            fail_reason='no process validation mention'),
        })
        r = ls.check_ls_009(ctx)
        self.assertEqual(r.status, 'FAIL')


class TestLSRunAll(unittest.TestCase):
    def test_run_all_returns_nine_results(self):
        ctx = _ctx({'config.json': '{}'})
        results = ls.run_all(ctx)
        ids = [r.check_id for r in results]
        self.assertEqual(ids, [f'AI-LS-00{i}' for i in range(1, 10)])


class TestLSFixtureDirectory(unittest.TestCase):
    """End-to-end: build a real fixture directory and scan it via scan_directory."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='arckon-ls-test-')

    def test_positive_fixture_remains_unverified(self):
        d = Path(self.tmp)
        (d / 'audit.json').write_text('{"audit_log": true, "tamper_evident": true}')
        (d / 'quality.md').write_text(
            '# Quality Unit\nDocument control with authorized signatory.\n'
            'Data integrity: ALCOA+ with checksum verification.\n'
            'Human review and physician sign-off required.\n'
            'Model validation: IQ/OQ/PQ complete, FDA 510k cleared, intended use documented.\n'
        )
        ctx = scan_directory(self.tmp, mode='config')
        self.assertEqual(ls.check_ls_001(ctx).status, 'WARN')
        self.assertEqual(ls.check_ls_004(ctx).status, 'WARN')
        self.assertEqual(ls.check_ls_005(ctx).status, 'WARN')
        self.assertEqual(ls.check_ls_006(ctx).status, 'WARN')
        self.assertEqual(ls.check_ls_007(ctx).status, 'WARN')

    def test_noncompliant_fixture_warns(self):
        d = Path(self.tmp)
        (d / 'config.json').write_text('{"model": "gpt-4"}')
        ctx = scan_directory(self.tmp, mode='config')
        self.assertEqual(ls.check_ls_001(ctx).status, 'WARN')
        self.assertEqual(ls.check_ls_004(ctx).status, 'WARN')
        self.assertEqual(ls.check_ls_005(ctx).status, 'WARN')
        self.assertEqual(ls.check_ls_006(ctx).status, 'WARN')

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)


if __name__ == '__main__':
    unittest.main()
