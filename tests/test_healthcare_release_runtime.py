import io
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile

import pytest
import yaml

from scripts import package_release
from scripts import smoke_test_healthcare_runtime as smoke


ROOT = Path(__file__).resolve().parents[1]
EXPECTED_IDS = {f'AI-HIPAA-{n:03d}' for n in range(1, 15)} | {
    'AI-HIPAA-RA', 'AI-DEID-001', 'AI-DEID-002',
}


@pytest.fixture
def staged(tmp_path):
    for directory in ('checks', 'connectors', 'output', 'profiles'):
        shutil.copytree(ROOT / directory, tmp_path / directory,
                        ignore=shutil.ignore_patterns('__pycache__'))
    for name in ('audit.py', 'arckon_version.py', 'outbound_http.py', 'crypto.py'):
        shutil.copy2(ROOT / name, tmp_path / name)
    return tmp_path


@pytest.mark.parametrize('module', ['hipaa', 'hipaa_breach', 'hipaa_risk_analysis', 'deidentification'])
@pytest.mark.parametrize('failure', ['module', 'dependency'])
def test_missing_required_healthcare_import_fails_actual_cli(staged, module, failure):
    # Break a real import, not all check functions or the import machinery.
    source = staged / 'checks' / f'{module}.py'
    if failure == 'module':
        source.unlink()
        missing = f'checks.{module}'
    else:
        missing = 'missing_required_healthcare_dependency'
        source.write_text(f'import {missing}\n' + source.read_text())
    target = staged / 'fixture'
    target.mkdir()
    (target / 'config.txt').write_text('Synthetic healthcare application\n')
    result = subprocess.run(
        [sys.executable, '-I', '-B', '-c',
         'import sys, runpy; sys.path.insert(0, sys.argv.pop(1)); '
         'runpy.run_module("audit", run_name="__main__")', str(staged),
         '--mode', 'config', '--target', str(target), '--profile', 'healthcare',
         '--output', 'json', '--quiet'],
        cwd=target, capture_output=True, text=True, timeout=30,
    )
    assert result.returncode != 0
    assert f"No module named '{missing}'" in result.stderr
    assert not result.stdout.strip()
    assert sorted(p.name for p in target.iterdir()) == ['config.txt']


def test_actual_cli_help_works(staged):
    result = subprocess.run(
        [sys.executable, '-I', '-B', '-c',
         'import sys, runpy; sys.path.insert(0, sys.argv.pop(1)); '
         'runpy.run_module("audit", run_name="__main__")', str(staged), '--help'],
        cwd=staged, capture_output=True, text=True, timeout=30, check=True,
    )
    assert '--profile' in result.stdout


@pytest.mark.skipif(sys.platform == 'win32', reason='source harness uses a POSIX executable launcher')
def test_healthcare_smoke_real_source_runtime_in_extracted_archive(staged, tmp_path):
    # Exercise real checks/JSON/profile lookup through the archive smoke runner.
    # This source harness is not evidence of a locally compiled Nuitka artifact.
    launcher = staged / 'audit'
    launcher.write_text(
        f'#!{sys.executable}\n'
        'import sys, runpy\nfrom pathlib import Path\n'
        'sys.dont_write_bytecode = True\n'
        'sys.path.insert(0, str(Path(__file__).parent))\n'
        'class NoNLP:\n'
        '    def find_spec(self, fullname, *args):\n'
        '        if fullname in ("spacy", "presidio_analyzer"):\n'
        '            raise ModuleNotFoundError(fullname)\n'
        'sys.meta_path.insert(0, NoNLP())\n'
        'runpy.run_module("audit", run_name="__main__")\n'
    )
    launcher.chmod(0o755)
    artifact = tmp_path / 'source-harness.tar.gz'
    with tarfile.open(artifact, 'w:gz') as archive:
        for path in staged.iterdir():
            if path != artifact:
                archive.add(path, arcname=f'sentinel/{path.name}')
    smoke.smoke_healthcare(artifact)


@pytest.mark.parametrize('failure', [None, 'missing', 'pass', 'coverage', 'profile',
                                   'profile_ids', 'write', 'exit'])
def test_smoke_enforces_packaged_findings_and_no_report_writes(tmp_path, monkeypatch, failure):
    artifact = tmp_path / 'release.tar.gz'
    binary = 'audit.exe' if sys.platform == 'win32' else 'audit'
    with tarfile.open(artifact, 'w:gz') as archive:
        for name, content in {
            binary: b'fixture',
            'profiles/healthcare.json': json.dumps({
                'checks': [] if failure == 'profile_ids' else sorted(EXPECTED_IDS),
            }).encode(),
        }.items():
            info = tarfile.TarInfo(f'sentinel/{name}')
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    monkeypatch.setenv('PYTHONPATH', 'mutable-checkout')
    monkeypatch.setenv('PYTHONHOME', 'mutable-python')
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        assert 'PYTHONPATH' not in kwargs['env']
        assert 'PYTHONHOME' not in kwargs['env']
        assert kwargs['timeout'] == 30
        assert '--out-file' not in command
        assert Path(command[0]).is_file()
        assert kwargs['cwd'] != ROOT
        findings = [{'check_id': check, 'status': 'WARN'} for check in sorted(EXPECTED_IDS)]
        detector = {'check_id': 'AI-OUT-002', 'status': 'WARN', 'evidence': [],
                    'details': 'limited_regex dependency_unavailable Limited regex coverage'}
        findings.append(detector)
        if failure == 'missing':
            findings.pop(0)
        if failure == 'pass':
            findings[0]['status'] = 'PASS'
        if failure == 'coverage':
            detector['status'] = 'PASS'
        if failure == 'write':
            (kwargs['cwd'] / 'unwanted-report.json').write_text('{}')
        report = {'profile': 'default' if failure == 'profile' else 'healthcare',
                  'mode': 'config', 'findings': findings}
        return subprocess.CompletedProcess(command, 1 if failure == 'exit' else 0,
                                           json.dumps(report), '')

    monkeypatch.setattr(smoke.subprocess, 'run', run)
    if failure:
        with pytest.raises(RuntimeError):
            smoke.smoke_healthcare(artifact)
    else:
        smoke.smoke_healthcare(artifact)
        assert len(calls) == 2
        assert smoke.REQUIRED_IDS == EXPECTED_IDS


def test_compiler_requirements_exclude_only_optional_presidio_and_fail_closed(tmp_path, monkeypatch):
    dockerfile = (ROOT / 'scripts/Dockerfile.build').read_text()
    line = next(line for line in dockerfile.splitlines() if 'requirements-compiler.txt' in line)
    command = shlex.split(line.strip().removesuffix(' && \\'))
    assert command[:2] == ['python', '-c']
    source = command[2]
    requirements = (ROOT / 'requirements.txt').read_text()
    (tmp_path / 'requirements.txt').write_text(requirements)
    monkeypatch.chdir(tmp_path)
    calls = []

    def run(command, **kwargs):
        calls.append((command, kwargs))
        raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(subprocess, 'run', run)
    with pytest.raises(subprocess.CalledProcessError):
        exec(compile(source, '<compiler-install>', 'exec'), {})
    filtered = (tmp_path / 'requirements-compiler.txt').read_text().splitlines()
    assert filtered == [line for line in requirements.splitlines()
                        if not line.startswith('presidio-analyzer==')]
    assert calls[0][1]['check'] is True
    assert '|| true' not in dockerfile


@pytest.mark.parametrize('platform', ['linux', 'macos', 'windows'])
def test_compiled_fallback_and_signed_healthcare_gate(tmp_path, monkeypatch, platform):
    (tmp_path / 'audit.py').write_text('pass\n')
    monkeypatch.setattr(package_release, '_ensure_nuitka', lambda: None)
    commands = []
    monkeypatch.setattr(package_release.subprocess, 'run', lambda cmd, **kw: commands.append(cmd))
    package_release._build_nuitka_binary(tmp_path, 'audit.py', 'audit', platform)
    flag = '--nofollow-import-to=presidio_analyzer,spacy'
    assert flag in commands[0]
    assert (ROOT / 'scripts/Dockerfile.build').read_text().count(flag) == 2
    workflow = yaml.safe_load((ROOT / '.github/workflows/release.yml').read_text())
    steps = workflow['jobs'][f'release-{platform}']['steps']
    gates = [s for s in steps if 'scripts/smoke_test_healthcare_runtime.py' in s.get('run', '')]
    assert len(gates) == 1
    assert f'releases/{platform}/' in gates[0]['run']
    assert 'steps.package.outputs.artifact' in gates[0]['run']
    assert not gates[0].get('continue-on-error')
    assert any('scripts/smoke_test_agent_session_runtime.py' in s.get('run', '') for s in steps)
