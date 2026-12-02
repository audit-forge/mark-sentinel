import io
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from scripts import smoke_test_agent_session_runtime as smoke


@pytest.mark.parametrize('platform', ['linux', 'darwin', 'win32'])
@pytest.mark.parametrize('failure', [None, '--verify-endpoint-inventory-runtime',
                                   '--verify-ai-session-runtime',
                                   '--verify-endpoint-technical-runtime'])
def test_extracted_runtime_checks_are_isolated(tmp_path, monkeypatch, platform, failure):
    artifact = tmp_path / 'release.tar.gz'
    binary = 'agent.exe' if platform == 'win32' else 'agent'
    with tarfile.open(artifact, 'w:gz') as archive:
        info = tarfile.TarInfo(f'sentinel/{binary}')
        info.mode = 0o755
        info.size = 7
        archive.addfile(info, io.BytesIO(b'fixture'))
    monkeypatch.setattr(sys, 'argv', ['smoke', str(artifact)])
    monkeypatch.setattr(sys, 'platform', platform)
    monkeypatch.setenv('PYTHONPATH', str(tmp_path / 'mutable-checkout'))
    monkeypatch.setenv('PYTHONHOME', str(tmp_path / 'mutable-python'))
    monkeypatch.setenv('HOME', str(tmp_path / 'developer-home'))
    calls = []

    def run(command, **kwargs):
        calls.append(command[1])
        executable = Path(command[0])
        assert executable.is_file()
        assert executable.name == binary
        assert Path(kwargs['cwd']) == executable.parent.parent
        assert Path(kwargs['cwd']) != Path.cwd()
        assert 'PYTHONPATH' not in kwargs['env']
        assert 'PYTHONHOME' not in kwargs['env']
        assert 'HOME' not in kwargs['env']
        assert kwargs['timeout'] == 30
        return subprocess.CompletedProcess(command, int(command[1] == failure), 'fixture error')

    monkeypatch.setattr(smoke.subprocess, 'run', run)
    if failure:
        with pytest.raises(RuntimeError, match=failure):
            smoke.main()
    else:
        assert smoke.main() == 0
    flags = ['--verify-ai-session-runtime', '--verify-endpoint-inventory-runtime',
             '--verify-endpoint-technical-runtime']
    assert calls == (flags[:flags.index(failure) + 1] if failure else flags)


def test_runtime_smoke_rejects_missing_agent(tmp_path, monkeypatch):
    artifact = tmp_path / 'release.tar.gz'
    with tarfile.open(artifact, 'w:gz'):
        pass
    monkeypatch.setattr(sys, 'argv', ['smoke', str(artifact)])
    with pytest.raises(RuntimeError, match='packaged agent not found'):
        smoke.main()
