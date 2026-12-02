#!/usr/bin/env python3
"""Verify healthcare coverage in the actual extracted, compiled release offline."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile


REQUIRED_IDS = frozenset(
    [f'AI-HIPAA-{number:03d}' for number in range(1, 15)]
    + ['AI-HIPAA-RA', 'AI-DEID-001', 'AI-DEID-002']
)
FIXTURES = {
    'minimal': 'Synthetic healthcare application configuration.\n',
    'templates': (
        '# Synthetic planning template, not operational evidence\n'
        'unique_user_id: TODO\naudit_logging: TODO\nintegrity: TODO\n'
        'authentication: TODO\ntls: TODO\nencryption_at_rest: TODO\n'
        'minimum_necessary: TODO\ndisclosure_log: TODO\n'
        'business_associate_agreement: TODO\nphi_redaction: TODO\n'
        'breach_detection: TODO\nnotification_clock: TODO\n'
        'individual_notification: TODO\nmedia_notification: TODO\n'
        'Safe Harbor and Expert Determination documentation: TODO\n'
    ),
}


def smoke_healthcare(artifact: Path) -> None:
    with tempfile.TemporaryDirectory(prefix='arckon-healthcare-smoke-') as tmpdir:
        root = Path(tmpdir)
        with tarfile.open(artifact, 'r:gz') as archive:
            archive.extractall(root, filter='data')
        packaged = root / 'sentinel'
        audit = packaged / ('audit.exe' if sys.platform == 'win32' else 'audit')
        if not audit.is_file():
            raise RuntimeError(f'packaged audit not found: {audit}')
        profile = json.loads((packaged / 'profiles' / 'healthcare.json').read_text(encoding='utf-8'))
        missing = REQUIRED_IDS - set(profile['checks'])
        if missing:
            raise RuntimeError(f'packaged healthcare profile missing IDs: {sorted(missing)}')
        env = os.environ.copy()
        for name in ('PYTHONPATH', 'PYTHONHOME'):
            env.pop(name, None)
        for name, content in FIXTURES.items():
            target = root / name
            target.mkdir()
            (target / 'healthcare.md').write_text(content, encoding='utf-8')
        before = {}
        for path in root.rglob('*'):
            if path.is_file():
                with path.open('rb') as source:
                    before[path.relative_to(root)] = hashlib.file_digest(source, 'sha256').digest()
        for name in FIXTURES:
            result = subprocess.run(
                [str(audit), '--mode', 'config', '--target', str(root / name),
                 '--profile', 'healthcare', '--output', 'json', '--quiet'],
                cwd=root, env=env, capture_output=True, text=True, timeout=30,
            )
            if result.returncode not in (0, 1):
                raise RuntimeError(f'Healthcare scan failed ({result.returncode}): {result.stderr}')
            report = json.loads(result.stdout)
            if report['profile'] != 'healthcare' or report['mode'] != 'config':
                raise RuntimeError('wrong packaged healthcare scan profile/mode')
            findings = {finding['check_id']: finding for finding in report['findings']}
            missing = REQUIRED_IDS - findings.keys()
            if missing:
                raise RuntimeError(f'Healthcare findings missing IDs: {sorted(missing)}')
            allowed = {'WARN'} if name == 'templates' else {'WARN', 'FAIL'}
            if any(findings[check]['status'] not in allowed for check in REQUIRED_IDS):
                raise RuntimeError('synthetic healthcare evidence must not earn PASS or SKIP')
            detector = findings['AI-OUT-002']
            coverage = detector['details'] + ' '.join(detector['evidence'])
            if detector['status'] != 'WARN' or not all(
                text in coverage for text in ('limited_regex', 'dependency_unavailable', 'Limited regex coverage')
            ):
                raise RuntimeError('compiled detector must disclose limited fallback coverage as WARN')
            expected_status = int(any(f['status'] == 'FAIL' for f in report['findings']))
            if result.returncode != expected_status:
                raise RuntimeError('healthcare scan exit status does not match findings')
            after = {}
            for path in root.rglob('*'):
                if path.is_file():
                    with path.open('rb') as source:
                        after[path.relative_to(root)] = hashlib.file_digest(source, 'sha256').digest()
            if after != before:
                raise RuntimeError('healthcare JSON scan wrote or changed files on disk')


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('artifact', type=Path)
    args = parser.parse_args()
    smoke_healthcare(args.artifact)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
