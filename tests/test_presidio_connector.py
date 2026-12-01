#!/usr/bin/env python3
"""Tests for the Presidio PII/PHI connector and AI-OUT-002 integration.

Presidio is an optional dependency (pinned in requirements.txt as
presidio-analyzer==2.2.357). These tests verify:

  - The PHI recognizer validators (ICD-10, CPT, NPI Luhn) accept real
    identifiers and reject non-PHI — exercised via the pure-Python detectors
    in connectors.phi_recognizers so they run without presidio installed.
  - The connector degrades safely when presidio-analyzer is absent and still
    surfaces PHI via the pure-Python fallback.
  - AI-OUT-002 returns a HIPAA-cited WARN when PHI is present in scanned
    config files (the path that activates once presidio-analyzer is
    pip-installed), and a PASS when no PHI is found.
"""
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent))

from connectors import presidio_connector as pc
from connectors import phi_recognizers as phi


class TestPhiValidators(unittest.TestCase):
    """PHI recognizer validators must accept real identifiers, reject non-PHI."""

    def test_icd10_validator(self):
        for code in ('E11.9', 'S72.001A', 'J45.909', 'I10', 'F32.2'):
            self.assertTrue(phi.validate_icd10(code), f'{code} should be valid ICD-10')
        self.assertFalse(phi.validate_icd10('12345'))   # digits only
        self.assertFalse(phi.validate_icd10('A1'))       # too short

    def test_cpt_validator(self):
        for code in ('99213', '36415', '93000', '00100', '99607'):
            self.assertTrue(phi.validate_cpt(code), f'{code} should be valid CPT')
        self.assertFalse(phi.validate_cpt('123456'))  # 6 digits
        self.assertFalse(phi.validate_cpt('00099'))   # below range

    def test_npi_luhn_valid(self):
        # 1234567893 is a commonly-used valid test NPI (Luhn-valid with 80840 prefix).
        self.assertTrue(phi.validate_npi_luhn('1234567893'))
        self.assertTrue(phi.validate_npi_luhn('1245319599'))  # another valid test NPI

    def test_npi_luhn_invalid(self):
        self.assertFalse(phi.validate_npi_luhn('1234567890'))
        self.assertFalse(phi.validate_npi_luhn('12345'))
        self.assertFalse(phi.validate_npi_luhn('808401234567893'))  # 15 digits rejected


class TestConnectorFallback(unittest.TestCase):
    """Connector must surface PHI via the pure-Python fallback when Presidio is absent."""

    def test_analyze_finds_phi_without_presidio(self):
        if pc._HAS_PRESIDIO:
            self.skipTest('presidio is installed; fallback path not exercised')
        hits = pc.analyze('Patient MRN: 12345678, NPI 1234567893, diagnosis E11.9')
        entities = {h['entity_type'] for h in hits}
        # At least one PHI entity should be detected by the pure-Python fallback.
        self.assertTrue(entities & {'MEDICAL_RECORD', 'NPI_NUMBER', 'ICD10_CODE'},
                        f'expected PHI detection, got {entities}')

    def test_has_pii_returns_evidence(self):
        if pc._HAS_PRESIDIO:
            self.skipTest('presidio is installed; fallback path not exercised')
        found, evidence = pc.has_pii('MRN: 12345678')
        self.assertTrue(found)
        self.assertTrue(evidence)

    def test_scan_files_for_pii_detects_phi_in_config(self):
        if pc._HAS_PRESIDIO:
            self.skipTest('presidio is installed; fallback path not exercised')
        files = {'patient.json': '{"mrn": "MRN-778899", "npi": "1234567893"}'}
        ev = pc.scan_files_for_pii(files)
        self.assertTrue(ev, 'expected PHI evidence in scanned config file')


class TestAiOut002Integration(unittest.TestCase):
    """AI-OUT-002 must WARN (HIPAA-cited) when PHI is present in config files,
    and PASS when none is found. This is the code path that activates once
    presidio-analyzer is pip-installed per requirements.txt.
    """

    def _ctx(self, files: dict) -> 'ScanContext':
        from connectors.config_connector import ScanContext
        ctx = ScanContext(target_dir='/tmp', mode='config')
        ctx.files = files
        return ctx

    def test_out_002_warns_when_phi_in_config(self):
        from checks.output_safety import check_out_002
        ctx = self._ctx({'patient.json': '{"mrn": "MRN-778899", "npi": "1234567893", "dx": "E11.9"}'})
        r = check_out_002(ctx)
        self.assertEqual(r.check_id, 'AI-OUT-002')
        self.assertEqual(r.status, 'WARN')
        self.assertIn('HIPAA', r.frameworks)
        self.assertTrue(r.evidence)

    def test_out_002_passes_when_no_phi(self):
        from checks.output_safety import check_out_002
        ctx = self._ctx({'config.json': '{"model": "gpt-4", "endpoint": "https://api.example.com"}'})
        r = check_out_002(ctx)
        self.assertEqual(r.check_id, 'AI-OUT-002')
        self.assertEqual(r.status, 'PASS')

    def test_out_002_warns_with_mocked_presidio(self):
        """Explicitly exercise the Presidio-installed branch by mocking the
        connector's HAS_PRESIDIO flag and scan_files_for_pii result."""
        from checks.output_safety import check_out_002
        ctx = self._ctx({'config.json': '{"patient": "John Smith"}'})
        with mock.patch('connectors.presidio_connector.HAS_PRESIDIO', True), \
             mock.patch('connectors.presidio_connector.scan_files_for_pii',
                        return_value=['config.json: PERSON: John Smith']):
            r = check_out_002(ctx)
        self.assertEqual(r.status, 'WARN')
        self.assertIn('HIPAA', r.frameworks)

    def test_out_002_passes_with_mocked_presidio_no_hits(self):
        from checks.output_safety import check_out_002
        ctx = self._ctx({'config.json': '{"model": "gpt-4"}'})
        with mock.patch('connectors.presidio_connector.HAS_PRESIDIO', True), \
             mock.patch('connectors.presidio_connector.scan_files_for_pii',
                        return_value=[]):
            r = check_out_002(ctx)
        self.assertEqual(r.status, 'PASS')


if __name__ == '__main__':
    unittest.main()
