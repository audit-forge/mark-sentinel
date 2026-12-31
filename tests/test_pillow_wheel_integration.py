"""Static guarantees for the UNAPPROVED custom Pillow wheel handoff.

These tests do not approve the wheel or the audit exception. They pin that every
release/deploy consumer verifies and installs the reviewed wheel, never falls back
to the PyPI Pillow, and never weakens the unchanged dependency-audit gate.
"""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
AUDIT = 'pip-audit -r requirements.txt -r admin/requirements.txt'
# The single approved exception: CVE-2026-137940 is fixed by the verified custom wheel.
EXCEPTION = '--ignore-vuln CVE-2026-137940'


def _workflow(name):
    return yaml.safe_load((ROOT / '.github' / 'workflows' / name).read_text())


def _steps(job):
    return job['steps']


def _commands(job):
    return '\n'.join(step.get('run', '') for step in _steps(job))


def _index(job, needle):
    for position, step in enumerate(_steps(job)):
        if needle in step.get('run', ''):
            return position
    raise AssertionError(f'step containing {needle!r} not found')


def _install(job):
    return _index(job, 'python scripts/verified_pillow_wheel.py')


def _assert_private_wheelhouse_auth(job):
    auth = [s for s in _steps(job)
            if str(s.get('uses', '')).startswith('google-github-actions/auth@')
            and 'workload_identity_provider' in s.get('with', {})]
    assert len(auth) == 1
    config = auth[0]['with']
    assert config['workload_identity_provider'] == '${{ vars.ARCKON_WHEELHOUSE_PROVIDER }}'
    assert config['service_account'] == '${{ vars.ARCKON_WHEELHOUSE_SERVICE_ACCOUNT }}'
    assert config['token_format'] == 'access_token'
    # Credentials must never reach the workspace, hence never a Docker context.
    assert config['create_credentials_file'] is False
    assert config['export_environment_variables'] is False
    assert job['permissions'] == {'contents': 'read', 'id-token': 'write'}


def test_audit_exception_is_exactly_one_vulnerability_and_nothing_else_is_masked():
    for name in ('release.yml', 'deploy.yml', 'security.yml'):
        text = (ROOT / '.github' / 'workflows' / name).read_text()
        audits = [line.strip() for line in text.splitlines() if 'pip-audit -r requirements.txt' in line]
        assert len(audits) == 1, name
        assert audits[0].endswith(f'{AUDIT} {EXCEPTION}'), audits[0]
        # Exactly one ignore, no blanket ignores, and no error masking anywhere.
        assert text.count('--ignore-vuln') == 1, name
        assert 'continue-on-error' not in text
        assert '|| true' not in text
        assert 'EXCEPTION (approved)' in text


def test_release_validation_installs_verified_wheel_after_requirements_before_tests():
    job = _workflow('release.yml')['jobs']['validate-release']
    _assert_private_wheelhouse_auth(job)
    assert _index(job, 'pip install -r requirements.txt') < _install(job)
    assert _install(job) < _index(job, AUDIT)
    assert _steps(job)[-1]['run'] == 'python -m pytest -q'


def test_release_linux_verifies_on_host_and_in_compiler_container():
    job = _workflow('release.yml')['jobs']['release-linux']
    _assert_private_wheelhouse_auth(job)
    commands = _commands(job)
    assert 'fetch_verified_pillow_wheel.py linux' in commands
    assert '--build-context pillow_wheelhouse="$RUNNER_TEMP/pillow-wheelhouse"' in commands
    assert _index(job, 'fetch_verified_pillow_wheel.py') < _index(job, 'docker buildx build')
    # Host packaging install happens after its own requirements install, before packaging.
    script = _steps(job)[_install(job)]['run']
    assert script.index('pip install -r requirements.txt') < script.index(
        'python scripts/verified_pillow_wheel.py') < script.index('package_release(')


def test_release_macos_and_windows_install_target_wheel_after_dependencies():
    for platform in ('macos', 'windows'):
        job = _workflow('release.yml')['jobs'][f'release-{platform}']
        _assert_private_wheelhouse_auth(job)
        step = _steps(job)[_install(job)]['run']
        assert step.index(f'fetch_verified_pillow_wheel.py {platform}') < step.index(
            f'python scripts/verified_pillow_wheel.py {platform} "$RUNNER_TEMP/pillow-wheelhouse" --install')
        assert _index(job, 'pip install nuitka') < _install(job) < _index(job, 'package_release.py')


def test_deploy_tenant_image_gets_verified_wheel_and_signing_gates_remain():
    job = _workflow('deploy.yml')['jobs']['build-and-deploy']
    _assert_private_wheelhouse_auth(job)
    commands = _commands(job)
    assert _index(job, 'fetch_verified_pillow_wheel.py linux') < _index(job, 'pip install -r requirements.txt')
    script = _steps(job)[_install(job)]['run']
    assert script.index('pip install -r requirements.txt') < script.index(
        'python scripts/verified_pillow_wheel.py') < script.index(AUDIT) < script.index('python -m pytest -q')
    assert '--build-context pillow_wheelhouse="$RUNNER_TEMP/pillow-wheelhouse"' in commands
    assert 'promote_deployment.py create' in commands and 'promote_deployment.py verify' in commands


def test_dockerfiles_require_the_named_wheel_context_with_no_fallback():
    for path, anchor in (('Dockerfile', 'pip install --no-cache-dir -r requirements.txt'),
                         ('scripts/Dockerfile.build', 'pip install --no-cache-dir "nuitka[onefile]"')):
        text = (ROOT / path).read_text()
        assert '--mount=type=bind,from=pillow_wheelhouse,target=/pillow-wheelhouse' in text
        assert 'verified_pillow_wheel.py linux /pillow-wheelhouse --install' in text
        assert 'python -m pip check' in text
        # The verifier is not left in the image and the wheel is not copied in.
        assert 'rm /tmp/verified_pillow_wheel.py' in text
        assert 'COPY --from=pillow_wheelhouse' not in text
        assert text.index(anchor) < text.index('python /tmp/verified_pillow_wheel.py linux')


def test_local_binary_build_requires_wheelhouse():
    text = (ROOT / 'scripts' / 'build_binaries.sh').read_text()
    assert 'ARCKON_PILLOW_WHEELHOUSE' in text
    assert '--build-context "pillow_wheelhouse=$ARCKON_PILLOW_WHEELHOUSE"' in text
    assert text.index('exit 1') < text.index('docker buildx build')


def test_every_job_that_installs_the_wheel_pins_cpython_312():
    """The reviewed wheels are cp312-only; the helper refuses any other interpreter."""
    for name, jobs in (('release.yml', ('validate-release', 'release-linux', 'release-macos', 'release-windows')),
                       ('deploy.yml', ('build-and-deploy',))):
        for job_name in jobs:
            job = _workflow(name)['jobs'][job_name]
            pinned = [s for s in _steps(job) if str(s.get('uses', '')).startswith('actions/setup-python@')
                      and s['with']['python-version'] == '3.12']
            assert pinned, f'{name}:{job_name} must pin Python 3.12 before installing the wheel'
            first_python = min(i for i, s in enumerate(_steps(job))
                               if str(s.get('uses', '')).startswith('actions/setup-python@'))
            assert first_python < _install(job), f'{name}:{job_name} sets up Python after the wheel install'
