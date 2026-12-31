"""Offline tests for fail-closed proof evidence handling."""

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import Mock, patch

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
                                       'INCLUDE': 'C:\\vcpkg\\include', 'LIB': 'C:\\vcpkg\\lib',
                                       'LINK': '/Brepro', 'ARCHFLAGS': '-arch arm64',
                                       '_PYTHON_HOST_PLATFORM': 'macosx-15.0-arm64'})
        self.assertEqual(env['PATH'], '/bin')
        self.assertEqual(env['INCLUDE'], 'C:\\vcpkg\\include')
        self.assertEqual(env['LIB'], 'C:\\vcpkg\\lib')
        self.assertEqual(env['LINK'], '/Brepro')
        self.assertEqual(env['ARCHFLAGS'], '-arch arm64')
        self.assertEqual(env['_PYTHON_HOST_PLATFORM'], 'macosx-15.0-arm64')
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

    def test_wheel_comparison_reports_changed_added_and_removed_members(self):
        with tempfile.TemporaryDirectory() as temp:
            first, second = Path(temp) / 'first.whl', Path(temp) / 'second.whl'
            with zipfile.ZipFile(first, 'w') as archive:
                archive.writestr('same', b'same')
                archive.writestr('changed', b'old')
                archive.writestr('removed', b'old')
            with zipfile.ZipFile(second, 'w') as archive:
                archive.writestr('same', b'same')
                archive.writestr('changed', b'new')
                archive.writestr('added', b'new')
            self.assertEqual(proof.compare_wheel_contents(first, second),
                             ['added', 'changed', 'removed'])

    def test_windows_repaired_wheel_flow(self):
        for scenario in ('success', 'invalid_dll_dir', 'missing_repaired_wheel', 'no_native', 'duplicate'):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                evidence = root / 'evidence'
                dll_dir = root / 'dlls'
                dll_dir.mkdir()
                name = 'pillow-test.whl'
                calls = []

                def fake_run(args, env, **kwargs):
                    calls.append(args)
                    if 'wheel' in args and '--wheel-dir' in args:
                        destination = Path(args[args.index('--wheel-dir') + 1]) / name
                        with zipfile.ZipFile(destination, 'w') as archive:
                            archive.writestr('payload', 'raw')
                    elif 'repair' in args:
                        destination = Path(args[args.index('--wheel-dir') + 1]) / name
                        if scenario != 'missing_repaired_wheel' or destination.parent.name == 'repaired':
                            with zipfile.ZipFile(destination, 'w') as archive:
                                archive.writestr('payload', 'repaired')
                                if scenario != 'no_native':
                                    archive.writestr('PIL/_imaging.pyd', 'native')
                                if scenario == 'duplicate':
                                    archive.writestr('payload', 'duplicate')
                    elif 'cyclonedx_py' in args:
                        Path(args[args.index('--output-file') + 1]).write_text('{}')

                windows_os = Mock(wraps=os)
                windows_os.name = 'nt'
                windows_os.environ = dict(os.environ, PILLOW_PROOF_EVIDENCE_DIR=str(evidence),
                                          PILLOW_PROOF_DLL_DIR=str(dll_dir if scenario != 'invalid_dll_dir'
                                                                   else root / 'missing'))
                windows_os.environ.pop('PILLOW_PROOF_ENFORCE_TARGETS', None)
                with patch.object(proof, 'os', windows_os), \
                     patch.object(proof.urllib.request, 'urlopen', return_value=io.BytesIO(b'source')), \
                     patch.object(proof, 'verify_source'), \
                     patch.object(proof, 'run', side_effect=fake_run), \
                     patch.object(proof, 'audit', return_value='audited'):
                    if scenario == 'success':
                        proof.main()
                    else:
                        message = {'invalid_dll_dir': 'PILLOW_PROOF_DLL_DIR',
                                   'missing_repaired_wheel': 'Wheel repair did not produce',
                                   'no_native': 'no native binaries',
                                   'duplicate': 'duplicate member names'}[scenario]
                        with self.assertRaisesRegex(RuntimeError, message):
                            proof.main()

                repairs = [args for args in calls if 'repair' in args]
                self.assertEqual(len(repairs), 0 if scenario == 'invalid_dll_dir' else 2)
                for directory in ('raw-first', 'raw-second'):
                    with zipfile.ZipFile(evidence / directory / name) as archive:
                        self.assertEqual(archive.read('payload'), b'raw')
                if scenario != 'success':
                    self.assertFalse((evidence / 'completion.json').exists())
                    continue
                self.assertEqual([args[args.index('--add-path') + 1] for args in repairs],
                                 [dll_dir, dll_dir])
                self.assertEqual([args[-1].parent.name for args in repairs], ['wheels', 'wheels-rebuild'])
                with zipfile.ZipFile(evidence / name) as archive:
                    self.assertEqual(archive.read('payload'), b'repaired')
                digest = hashlib.sha256((evidence / name).read_bytes()).hexdigest()
                self.assertEqual((evidence / 'wheel-sha256.txt').read_text(), f'{digest}  {name}\n')
                self.assertEqual(json.loads((evidence / 'completion.json').read_text())['wheel_sha256'], digest)
                self.assertEqual(json.loads((evidence / 'native-files.json').read_text()), {
                    'status': 'inventory_only_not_audited',
                    'wheel_sha256': digest,
                    'scope': 'filename-filtered wheel members; excludes static and host dependencies',
                    'files': {'PIL/_imaging.pyd': hashlib.sha256(b'native').hexdigest()},
                })
                self.assertEqual(json.loads((evidence / 'completion.json').read_text())['native_files_sha256'],
                                 hashlib.sha256((evidence / 'native-files.json').read_bytes()).hexdigest())
                self.assertEqual(json.loads((evidence / 'wheel-differences.json').read_text())['changed_members'], [])
                self.assertEqual(json.loads((evidence / 'raw-wheel-differences.json').read_text())['changed_members'], [])
                installs = [args for args in calls if '--no-deps' in args and 'install' in args]
                self.assertEqual(len(installs), 1)
                self.assertEqual(installs[0][-1].parent.name, 'repaired')

    def test_linux_repaired_wheel_flow(self):
        scenarios = ('success', 'missing_patchelf', 'missing_output', 'multiple_outputs',
                     'wrong_output', 'different_names', 'different_contents', 'audit_failure')
        for scenario in scenarios:
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as temp:
                evidence = Path(temp) / 'evidence'
                raw_name = 'pillow-test-linux_x86_64.whl'
                repaired_name = 'pillow-test-manylinux_x86_64.whl'
                calls = []

                def write_wheel(path, payload):
                    with zipfile.ZipFile(path, 'w') as archive:
                        archive.writestr('payload', payload)
                        archive.writestr('PIL/_imaging.so', 'native')

                def fake_run(args, env, **kwargs):
                    calls.append(args)
                    if 'wheel' in args and '--wheel-dir' in args:
                        write_wheel(Path(args[args.index('--wheel-dir') + 1]) / raw_name, 'raw')
                    elif 'auditwheel' in args:
                        destination = Path(args[args.index('-w') + 1])
                        second = destination.name == 'repaired-rebuild'
                        if scenario == 'missing_output' and second:
                            return
                        name = repaired_name
                        if scenario == 'different_names' and second:
                            name = 'pillow-test-other.whl'
                        if scenario == 'wrong_output' and second:
                            name = 'other-test.whl'
                        payload = 'different' if scenario == 'different_contents' and second else 'repaired'
                        write_wheel(destination / name, payload)
                        if scenario == 'multiple_outputs' and second:
                            write_wheel(destination / 'pillow-extra.whl', payload)
                    elif 'cyclonedx_py' in args:
                        Path(args[args.index('--output-file') + 1]).write_text('{}')

                linux_os = Mock(wraps=os)
                linux_os.name = 'posix'
                linux_os.environ = dict(os.environ, PILLOW_PROOF_EVIDENCE_DIR=str(evidence))
                linux_os.environ.pop('PILLOW_PROOF_ENFORCE_TARGETS', None)
                audit_error = RuntimeError('audit failed') if scenario == 'audit_failure' else None
                with patch.object(proof, 'os', linux_os), \
                     patch.object(proof.platform, 'system', return_value='Linux'), \
                     patch.object(proof.shutil, 'which', return_value=None if scenario == 'missing_patchelf'
                                  else '/usr/bin/patchelf'), \
                     patch.object(proof.urllib.request, 'urlopen', return_value=io.BytesIO(b'source')), \
                     patch.object(proof, 'verify_source'), \
                     patch.object(proof, 'run', side_effect=fake_run), \
                     patch.object(proof, 'audit', return_value='audited', side_effect=audit_error) as audit:
                    if scenario == 'success':
                        proof.main()
                    else:
                        messages = {'missing_patchelf': 'patchelf', 'missing_output': 'exactly one',
                                    'multiple_outputs': 'exactly one', 'wrong_output': 'exactly one',
                                    'different_names': 'names differ', 'different_contents': 'rebuild differs',
                                    'audit_failure': 'audit failed'}
                        with self.assertRaisesRegex(RuntimeError, messages[scenario]):
                            proof.main()

                if scenario == 'missing_patchelf':
                    self.assertFalse(calls)
                else:
                    self.assertIn([sys.executable, '-m', 'pip', 'install', 'auditwheel==6.8.2'], calls)
                    repairs = [args for args in calls if 'auditwheel' in args]
                    self.assertEqual(len(repairs), 2)
                    self.assertEqual([args[:4] for args in repairs],
                                     [[sys.executable, '-m', 'auditwheel', 'repair']] * 2)
                    self.assertEqual([args[args.index('-w') + 1].name for args in repairs],
                                     ['repaired', 'repaired-rebuild'])
                    self.assertEqual([args[-1].parent.name for args in repairs], ['wheels', 'wheels-rebuild'])
                if scenario != 'success':
                    self.assertFalse((evidence / 'completion.json').exists())
                    if scenario == 'different_contents':
                        audit.assert_called_once()
                    continue
                installed = [args[-1] for args in calls if 'install' in args and '--no-deps' in args]
                self.assertEqual(len(installed), 1)
                self.assertEqual(installed[0].name, repaired_name)
                self.assertEqual(installed[0].parent.name, 'repaired')
                with zipfile.ZipFile(evidence / repaired_name) as archive:
                    self.assertEqual(archive.read('payload'), b'repaired')
                digest = hashlib.sha256((evidence / repaired_name).read_bytes()).hexdigest()
                self.assertEqual((evidence / 'wheel-sha256.txt').read_text(), f'{digest}  {repaired_name}\n')
                self.assertEqual(json.loads((evidence / 'completion.json').read_text())['wheel_sha256'], digest)
                self.assertIn('MATCH', (evidence / 'reproducibility.txt').read_text())
                self.assertTrue(any(args[1:3] == ['-c', proof.SMOKE] for args in calls))
                self.assertEqual([args[-1] for args in calls if proof.REGRESSION in args], ['divide', 'modulo'])
                audit.assert_called_once()

    def test_macos_repaired_wheel_flow(self):
        scenarios = ('success', 'repair_failure', 'missing_output', 'multiple_outputs',
                     'wrong_output', 'different_names', 'different_contents', 'audit_failure')
        for scenario in scenarios:
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as temp:
                evidence = Path(temp) / 'evidence'
                raw_name = 'pillow-test-macosx_11_0_arm64.whl'
                repaired_name = 'pillow-test-macosx_15_0_arm64.whl'
                calls = []

                def write_wheel(path, payload):
                    with zipfile.ZipFile(path, 'w') as archive:
                        archive.writestr('payload', payload)
                        archive.writestr('PIL/_imaging.so', 'native')

                def fake_run(args, env, **kwargs):
                    calls.append(args)
                    if 'wheel' in args and '--wheel-dir' in args:
                        destination = Path(args[args.index('--wheel-dir') + 1])
                        write_wheel(destination / raw_name, destination.name)
                    elif 'delocate.cmd.delocate_wheel' in args:
                        destination = Path(args[args.index('-w') + 1])
                        second = destination.name == 'repaired-rebuild'
                        if scenario == 'repair_failure' and second:
                            raise subprocess.CalledProcessError(1, args)
                        if scenario == 'missing_output' and second:
                            return
                        name = repaired_name
                        if scenario == 'different_names' and second:
                            name = 'pillow-other.whl'
                        if scenario == 'wrong_output' and second:
                            name = 'other-test.whl'
                        payload = 'different' if scenario == 'different_contents' and second else 'repaired'
                        write_wheel(destination / name, payload)
                        if scenario == 'multiple_outputs' and second:
                            write_wheel(destination / 'pillow-extra.whl', payload)
                    elif 'cyclonedx_py' in args:
                        Path(args[args.index('--output-file') + 1]).write_text('{}')

                mac_os = Mock(wraps=os)
                mac_os.name = 'posix'
                mac_os.environ = dict(os.environ, PILLOW_PROOF_EVIDENCE_DIR=str(evidence))
                mac_os.environ.pop('PILLOW_PROOF_ENFORCE_TARGETS', None)
                audit_error = RuntimeError('audit failed') if scenario == 'audit_failure' else None
                with patch.object(proof, 'os', mac_os), \
                     patch.object(proof.platform, 'system', return_value='Darwin'), \
                     patch.object(proof.urllib.request, 'urlopen', return_value=io.BytesIO(b'source')), \
                     patch.object(proof, 'verify_source'), \
                     patch.object(proof, 'run', side_effect=fake_run), \
                     patch.object(proof, 'audit', return_value='audited', side_effect=audit_error) as audit:
                    if scenario == 'success':
                        proof.main()
                    elif scenario == 'repair_failure':
                        with self.assertRaises(subprocess.CalledProcessError):
                            proof.main()
                    else:
                        messages = {'missing_output': 'exactly one', 'multiple_outputs': 'exactly one',
                                    'wrong_output': 'exactly one', 'different_names': 'names differ',
                                    'different_contents': 'rebuild differs', 'audit_failure': 'audit failed'}
                        with self.assertRaisesRegex(RuntimeError, messages[scenario]):
                            proof.main()

                self.assertIn([sys.executable, '-m', 'pip', 'install', 'delocate==0.13.0'], calls)
                repairs = [args for args in calls if 'delocate.cmd.delocate_wheel' in args]
                self.assertEqual(len(repairs), 2)
                self.assertEqual([args[3:5] for args in repairs], [['--require-archs', 'arm64']] * 2)
                self.assertEqual([args[args.index('-w') + 1].name for args in repairs],
                                 ['repaired', 'repaired-rebuild'])
                self.assertEqual([args[-1].parent.name for args in repairs], ['wheels', 'wheels-rebuild'])
                raw_report = json.loads((evidence / 'raw-wheel-differences.json').read_text())
                self.assertEqual(raw_report['changed_members'], ['payload'])
                if scenario != 'success':
                    self.assertFalse((evidence / 'completion.json').exists())
                    if scenario == 'different_contents':
                        audit.assert_called_once()
                    continue
                installed = [args[-1] for args in calls if 'install' in args and '--no-deps' in args]
                self.assertEqual(len(installed), 1)
                self.assertEqual(installed[0].parent.name, 'repaired')
                self.assertEqual(installed[0].name, repaired_name)
                with zipfile.ZipFile(evidence / repaired_name) as archive:
                    self.assertEqual(archive.read('payload'), b'repaired')
                digest = hashlib.sha256((evidence / repaired_name).read_bytes()).hexdigest()
                self.assertEqual((evidence / 'wheel-sha256.txt').read_text(), f'{digest}  {repaired_name}\n')
                self.assertEqual(json.loads((evidence / 'completion.json').read_text())['wheel_sha256'], digest)
                self.assertIn('MATCH', (evidence / 'reproducibility.txt').read_text())
                self.assertEqual(json.loads((evidence / 'wheel-differences.json').read_text())['changed_members'], [])
                self.assertTrue(any(args[1:3] == ['-c', proof.SMOKE] for args in calls))
                audit.assert_called_once()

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
