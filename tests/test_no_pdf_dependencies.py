"""Offline checks of the environment gate, not binaries or older releases."""

import importlib.util
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
GUARD = 'python scripts/assert_no_pdf_dependencies.py'
spec = importlib.util.spec_from_file_location(
    'assert_no_pdf_dependencies', ROOT / 'scripts/assert_no_pdf_dependencies.py'
)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


def setup_environment(monkeypatch, names=(), modules=()):
    distributions = [SimpleNamespace(metadata={'Name': name}) for name in names]
    monkeypatch.setattr(guard.importlib.metadata, 'distributions', lambda: distributions)
    monkeypatch.setattr(guard.importlib.util, 'find_spec', lambda name: object() if name in modules else None)


def test_clean_environment(monkeypatch, capsys):
    setup_environment(monkeypatch, ['PyYAML', 'pip-audit'])
    assert guard.main() == 0
    assert 'No forbidden' in capsys.readouterr().out


@pytest.mark.parametrize('name', ['Pillow', 'pILLoW', 'fpdf2', 'FPDF2'])
def test_forbidden_distribution(monkeypatch, capsys, name):
    setup_environment(monkeypatch, [name])
    assert guard.main() == 1
    assert name in capsys.readouterr().err


@pytest.mark.parametrize('module', ['PIL', 'fpdf'])
def test_importable_module_without_distribution(monkeypatch, capsys, module):
    setup_environment(monkeypatch, modules=[module])
    assert guard.main() == 1
    assert f'module {module}' in capsys.readouterr().err


@pytest.mark.parametrize('source', ['metadata', 'spec', 'missing-name'])
def test_inspection_errors_fail_closed(monkeypatch, capsys, source):
    setup_environment(monkeypatch)

    def fail(*args):
        raise RuntimeError('inspection error')

    if source == 'metadata':
        monkeypatch.setattr(guard.importlib.metadata, 'distributions', fail)
    elif source == 'spec':
        monkeypatch.setattr(guard.importlib.util, 'find_spec', fail)
    else:
        monkeypatch.setattr(guard.importlib.metadata, 'distributions', lambda: [SimpleNamespace(metadata={})])
    assert guard.main() == 1
    assert 'inspection failed' in capsys.readouterr().err


@pytest.mark.parametrize('kind', ['clean', 'distribution', 'module'])
def test_guard_in_isolated_interpreter(tmp_path, kind):
    if kind == 'distribution':
        metadata = tmp_path / 'pillow-1.0.dist-info'
        metadata.mkdir()
        (metadata / 'METADATA').write_text('Metadata-Version: 2.1\nName: PiLLoW\nVersion: 1.0\n')
    elif kind == 'module':
        (tmp_path / 'fpdf.py').write_text('')
    result = subprocess.run(
        [sys.executable, '-S', str(ROOT / 'scripts/assert_no_pdf_dependencies.py')],
        cwd=tmp_path, env={key: value for key, value in os.environ.items() if key != 'PYTHONPATH'},
        text=True, capture_output=True, check=False,
    )
    assert result.returncode == (0 if kind == 'clean' else 1)
    if kind != 'clean':
        assert 'Forbidden PDF dependencies' in result.stderr


@pytest.mark.parametrize(('workflow', 'jobs'), [
    ('release.yml', ('validate-release', 'release-linux', 'release-macos', 'release-windows')),
    ('deploy.yml', ('build-and-deploy',)),
])
def test_workflow_gate_after_last_install(workflow, jobs):
    data = yaml.safe_load((ROOT / '.github/workflows' / workflow).read_text())
    for job in jobs:
        steps = data['jobs'][job]['steps']
        commands = [(index, line.strip()) for index, step in enumerate(steps)
                    for line in step.get('run', '').splitlines()]
        installs = [index for index, line in commands if 'pip install' in line]
        gates = [(index, line) for index, line in commands if GUARD in line]
        assert installs and len(gates) == 1
        index, line = gates[0]
        assert line == GUARD
        assert index >= max(installs)
        assert not steps[index].get('continue-on-error', False)
        assert not data['jobs'][job].get('continue-on-error', False)
        assert 'set +e' not in steps[index]['run']
        if job == 'release-windows':
            assert steps[index].get('shell') == 'bash'
        if index == max(installs):
            lines = steps[index]['run'].splitlines()
            assert next(i for i, line in enumerate(lines) if GUARD in line) > max(
                i for i, line in enumerate(lines) if 'pip install' in line
            )


@pytest.mark.parametrize('dockerfile', ['Dockerfile', 'scripts/Dockerfile.build'])
def test_docker_gate_and_context(dockerfile):
    text = (ROOT / dockerfile).read_text()
    copy = 'COPY scripts/assert_no_pdf_dependencies.py ./scripts/assert_no_pdf_dependencies.py'
    assert text.count(copy) == 1
    assert text.index(copy) < text.index(GUARD)
    assert text.count(GUARD) == (2 if dockerfile == 'Dockerfile' else 3)
    assert text.index(GUARD) > text.rindex('pip install')
    assert f'{GUARD} && \\' in text
    ignore = (ROOT / '.dockerignore').read_text().splitlines()
    assert not any(line.strip() in {'scripts', 'scripts/', '*.py', '**/*.py',
                                    'scripts/assert_no_pdf_dependencies.py'} for line in ignore)


def test_docker_post_copy_environment_checks_precede_use():
    tenant = (ROOT / 'Dockerfile').read_text()
    instructions = [line for line in tenant.splitlines() if line.startswith(('COPY ', 'RUN ', 'FROM '))]
    assert instructions[instructions.index('COPY . .') + 1] == f'RUN {GUARD}'

    compiler = (ROOT / 'scripts/Dockerfile.build').read_text()
    instructions = [line for line in compiler.splitlines() if line.startswith(('COPY ', 'RUN ', 'FROM '))]
    compiles = [i for i, line in enumerate(instructions) if line.startswith('RUN python -m nuitka')]
    assert len(compiles) == 2
    assert all(instructions[i - 1] == f'RUN {GUARD}' for i in compiles)
    assert instructions[compiles[0] - 2] == 'COPY connectors/ ./connectors/'
    assert instructions[compiles[1] - 2] == 'COPY monitors/ ./monitors/'
