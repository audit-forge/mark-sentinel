from pathlib import Path

import pytest
import yaml


def test_deployment_workflow_does_not_enable_debug_output():
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/deploy.yml"
    assert "ARCKON_DEBUG_DEPLOY" not in workflow.read_text(encoding="utf-8")


@pytest.mark.parametrize("filename,job", [
    ("ci.yml", "test"),
    ("release.yml", "validate-release"),
    ("deploy.yml", "build-and-deploy"),
])
def test_upgrade_regressions_have_historical_writers(filename, job):
    root = Path(__file__).resolve().parents[1] / ".github/workflows"
    workflow = yaml.safe_load((root / filename).read_text(encoding="utf-8"))
    checkout = next(step for step in workflow["jobs"][job]["steps"]
                    if step.get("uses", "").startswith("actions/checkout@"))
    assert checkout["with"]["fetch-depth"] == 0


def test_signing_failure_never_prints_sensitive_exception(monkeypatch, capsys, tmp_path):
    from scripts import promote_deployment

    secret = "synthetic-private-input-must-not-appear"

    def fail(_args):
        raise ValueError(secret)

    monkeypatch.setattr(promote_deployment, "create", fail)
    monkeypatch.setenv("ARCKON_DEBUG_DEPLOY", "1")
    assert promote_deployment.main([
        "create", "--directory", str(tmp_path), "--revision", "a" * 40,
        "--version", "1.0.87", "--tenant-image", "sha256:" + "b" * 64,
        "--admin-image", "sha256:" + "c" * 64,
    ]) == 1
    captured = capsys.readouterr()
    assert secret not in captured.out + captured.err
    assert "Traceback" not in captured.out + captured.err
    assert "Deployment promotion failed" in captured.err
