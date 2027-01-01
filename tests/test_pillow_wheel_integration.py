"""Release dependency and audit gates after removing the custom wheel."""

from pathlib import Path
import json
import os
import re
import subprocess
import sys

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
AUDIT = 'pip-audit -r requirements.txt -r admin/requirements.txt'


def test_audits_are_unmasked():
    for name in ('release.yml', 'deploy.yml', 'security.yml'):
        text = (ROOT / '.github' / 'workflows' / name).read_text()
        workflow = yaml.safe_load(text)
        steps = [step for job in workflow['jobs'].values() for step in job['steps']]
        audits = [step for step in steps if AUDIT in step.get('run', '')]
        assert len(audits) == 1
        assert AUDIT in audits[0]['run'].splitlines()
        assert not audits[0].get('continue-on-error', False)
        assert '--ignore-vuln' not in text
        assert 'PIP_AUDIT_IGNORE_VULNS' not in text.upper()
        assert 'wheelhouse' not in text.lower()
        assert 'continue-on-error' not in text
        assert '|| true' not in text


def test_release_and_deploy_keep_checks_and_python_pin():
    for name, jobs in (('release.yml', ('validate-release', 'release-linux', 'release-macos', 'release-windows')),
                       ('deploy.yml', ('build-and-deploy',))):
        text = (ROOT / '.github' / 'workflows' / name).read_text()
        workflow = yaml.safe_load(text)
        assert 'wheelhouse' not in text.lower()
        assert '--build-context' not in text
        for name in jobs:
            steps = workflow['jobs'][name]['steps']
            assert any(step.get('with', {}).get('python-version') == '3.12' for step in steps)
            assert any('python -m pip check' in step.get('run', '') for step in steps)


def test_builds_do_not_require_custom_wheel():
    for path in ('Dockerfile', 'scripts/Dockerfile.build', 'scripts/build_binaries.sh'):
        text = (ROOT / path).read_text()
        assert 'pillow' not in text.lower()
        assert '--build-context' not in text
        if 'Dockerfile' in path:
            assert 'python -m pip check' in text


def test_docker_builds_keep_root_context_and_gate_permissions():
    release = yaml.safe_load((ROOT / '.github/workflows/release.yml').read_text())
    deploy = yaml.safe_load((ROOT / '.github/workflows/deploy.yml').read_text())
    security = yaml.safe_load((ROOT / '.github/workflows/security.yml').read_text())
    linux = release['jobs']['release-linux']
    build = next(step['run'] for step in linux['steps'] if 'docker buildx build' in step.get('run', ''))
    assert re.search(r'--file\s+scripts/Dockerfile\.build\s+\\\s*\n.*--output[^\n]*\\\s*\n\s*\.', build)
    commands = '\n'.join(step.get('run', '') for step in deploy['jobs']['build-and-deploy']['steps'])
    assert re.search(r'-f Dockerfile -t [^\n]+ \.', commands)
    assert re.search(r'-f admin/Dockerfile -t [^\n]+ \.', commands)
    assert release['permissions']['contents'] == 'write'
    assert release['jobs']['publish-github-release'].get('permissions', release['permissions'])['contents'] == 'write'
    assert deploy['jobs']['build-and-deploy']['permissions']['contents'] == 'read'
    assert security['permissions']['security-events'] == 'write'
    assert security['jobs']['codeql'].get('permissions', security['permissions'])['security-events'] == 'write'


def assert_no_removed_distributions(report):
    names = {re.sub(r'[-_.]+', '-', item['metadata']['name']).lower()
             for item in report['install']}
    assert not names.intersection({'pillow', 'fpdf2'}), names


@pytest.mark.parametrize('name', ['Pillow', 'pIlLoW', 'fpdf2', 'FPDF2'])
def test_resolved_distribution_check_rejects_removed_packages(name):
    with pytest.raises(AssertionError):
        assert_no_removed_distributions({'install': [{'metadata': {'name': name}}]})
    assert_no_removed_distributions({'install': [{'metadata': {'name': 'PyYAML'}}]})


@pytest.mark.skipif(os.environ.get('RUN_DEPENDENCY_RESOLUTION_AUDIT') != '1',
                    reason='fresh dependency resolution requires network access')
@pytest.mark.parametrize('target', ['project', 'requirements'])
def test_fresh_dependency_resolution_excludes_removed_packages(tmp_path, target):
    report = tmp_path / 'report.json'
    args = ['.'] if target == 'project' else ['-r', 'requirements.txt', '-r', 'admin/requirements.txt']
    subprocess.run(
        [sys.executable, '-m', 'pip', 'install', '--dry-run', '--ignore-installed',
         '--report', str(report), *args],
        cwd=ROOT, check=True, timeout=300,
    )
    assert_no_removed_distributions(json.loads(report.read_text()))
