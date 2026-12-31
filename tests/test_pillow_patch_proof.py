"""Offline tests for fail-closed proof evidence handling."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "pillow_patch_proof.py"
spec = importlib.util.spec_from_file_location("pillow_patch_proof", SCRIPT)
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)


class ProofTests(unittest.TestCase):
    def test_evidence_directory_never_overwrites_existing_directory_or_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            existing = Path(temp) / 'existing'
            existing.mkdir()
            marker = existing / 'marker'
            marker.write_text('keep')
            with self.assertRaises(FileExistsError):
                proof.create_evidence(existing)
            self.assertEqual(marker.read_text(), 'keep')
            link = Path(temp) / 'dangling'
            try:
                link.symlink_to(Path(temp) / 'missing', target_is_directory=True)
            except (OSError, NotImplementedError):
                return
            with self.assertRaises(FileExistsError):
                proof.create_evidence(link)
            self.assertFalse((Path(temp) / 'missing').exists())

    def test_build_environment_does_not_forward_credentials(self):
        env = proof.build_environment({'PATH': '/bin', 'ARCKON_RELEASE_SIGNING_KEY': 'secret',
                                       'AWS_SECRET_ACCESS_KEY': 'secret', 'PIP_INDEX_URL': 'https://evil.test',
                                       'INCLUDE': 'C:\\vcpkg\\include', 'LIB': 'C:\\vcpkg\\lib'})
        self.assertEqual(env['PATH'], '/bin')
        self.assertEqual(env['INCLUDE'], 'C:\\vcpkg\\include')
        self.assertEqual(env['LIB'], 'C:\\vcpkg\\lib')
        self.assertNotIn('ARCKON_RELEASE_SIGNING_KEY', env)
        self.assertNotIn('AWS_SECRET_ACCESS_KEY', env)
        self.assertEqual(env['PIP_INDEX_URL'], 'https://pypi.org/simple')

    def test_regressions_accept_expected_values_and_reject_wrong_values(self):
        fixture = '''
import os
class Image:
    @staticmethod
    def new(mode, size, value):
        return Pixel(value)
class Pixel:
    mode = "I"
    def __init__(self, value): self.value = value
    def __truediv__(self, other): return Pixel(-(2**31) + int(os.getenv("BAD_RESULT", "0")))
    def __mod__(self, other): return Pixel(int(os.getenv("BAD_RESULT", "0")))
    def getpixel(self, pos): return self.value
class ImageMath:
    @staticmethod
    def lambda_eval(fn, **kwargs): return fn(kwargs)
'''
        with tempfile.TemporaryDirectory() as temp:
            package = Path(temp) / "PIL"
            package.mkdir()
            (package / "__init__.py").write_text(fixture)
            for operation in ("divide", "modulo"):
                for bad in ("0", "1"):
                    with self.subTest(operation=operation, bad=bad):
                        env = dict(os.environ, PYTHONPATH=temp, BAD_RESULT=bad,
                                   PYTHONDONTWRITEBYTECODE="1")
                        result = subprocess.run(
                            [sys.executable, "-c", proof.REGRESSION, operation],
                            env=env, capture_output=True, timeout=10,
                        )
                        self.assertEqual(result.returncode == 0, bad == "0", result.stderr)

    def test_source_hash_is_checked(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "archive"
            source.write_bytes(b"synthetic archive")
            expected = hashlib.sha256(b"synthetic archive").hexdigest()
            self.assertEqual(proof.verify_source(source, expected), expected)
            with self.assertRaises(ValueError):
                proof.verify_source(source, "0" * 64)
            with self.assertRaises(ValueError):
                proof.verify_source(source, expected[:-1])

    def test_audit_preserves_skip_and_nonzero_status(self):
        for code in (0, 1):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as temp:
                payload = json.dumps({'dependencies': [{'name': 'pillow',
                    'skip_reason': 'Dependency not found on PyPI and could not be audited: pillow (13.1.0.dev0)'}]}).encode()
                result = subprocess.CompletedProcess([], code, payload, b'scanner diagnostics\n')
                with patch.object(proof.subprocess, "run", return_value=result):
                    if code:
                        with self.assertRaises(RuntimeError):
                            proof.audit(sys.executable, {}, Path(temp))
                    else:
                        self.assertEqual(proof.audit(sys.executable, {}, Path(temp)), 'skipped')
                report = json.loads((Path(temp) / "audit-coverage.json").read_text())
                self.assertEqual(report, {'approved': False, 'pillow': 'skipped', 'pip_audit_exit_code': code})
                self.assertIn('scanner diagnostics', (Path(temp) / 'pip-audit.stderr.txt').read_text())

    def test_audit_rejects_missing_duplicate_and_invalid_pillow_records(self):
        records = [[], [{'name': 'pillow'}],
                   [{'name': 'pillow', 'version': '13.0.0', 'vulns': []}],
                   [{'name': 'pillow', 'skip_reason': 'unknown version'}],
                   [{'name': 'pillow'}, {'name': 'pillow'}]]
        for dependencies in records:
            with self.subTest(dependencies=dependencies), tempfile.TemporaryDirectory() as temp:
                result = subprocess.CompletedProcess([], 0, json.dumps({'dependencies': dependencies}).encode(), b'')
                with patch.object(proof.subprocess, 'run', return_value=result):
                    with self.assertRaises(RuntimeError):
                        proof.audit(sys.executable, {}, Path(temp))


if __name__ == "__main__":
    unittest.main()
