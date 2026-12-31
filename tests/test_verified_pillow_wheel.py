"""Offline tests for the wheel handoff, without installing Pillow."""

import hashlib
from pathlib import Path
import subprocess
from unittest.mock import patch

import pytest

from scripts import verified_pillow_wheel as verifier


@pytest.fixture
def wheelhouse(tmp_path, monkeypatch):
    content = b"offline wheel fixture"
    filename = verifier.WHEELS["linux"][0]
    monkeypatch.setitem(verifier.WHEELS, "linux", (filename, hashlib.sha256(content).hexdigest()))
    (tmp_path / filename).write_bytes(content)
    return tmp_path


def test_reviewed_values():
    assert verifier.WHEELS["linux"] == (
        "pillow-13.1.0.dev0-cp312-cp312-manylinux_2_34_x86_64.whl",
        "97fcbd8ae7c273e165ac8aafe6ef119c64eb9545c3d2116ad001c3a1fce8c5ef",
    )
    assert verifier.WHEELS["macos"][1] == "32df3066b751dcc0b5ba69d1ad387534d72decf915c5933f195406e076321f43"
    assert verifier.WHEELS["windows"][1] == "829ad05b3edd374e8e9cf23c702307b4ebd76530a8648832ddd41fe3cb284690"


def test_verify_only_no_subprocess(wheelhouse, capsys):
    with patch.object(verifier.subprocess, "run", side_effect=AssertionError("unexpected subprocess")):
        assert verifier.main(["linux", str(wheelhouse)]) == 0
    assert "unapproved" in capsys.readouterr().out


def test_missing_and_wrong_hash_fail(wheelhouse, capsys):
    wheel = wheelhouse / verifier.WHEELS["linux"][0]
    wheel.write_bytes(b"wrong")
    assert verifier.main(["linux", str(wheelhouse)]) == 1
    assert "SHA-256 mismatch" in capsys.readouterr().err
    wheel.unlink()
    assert verifier.main(["linux", str(wheelhouse)]) == 1


def test_wrong_filename_rejected(wheelhouse, tmp_path):
    with pytest.raises(ValueError, match="filename"):
        verifier.stage_wheel(wheelhouse / "other.whl", "linux", tmp_path / "out")


def test_symlink_wheel_and_directory_rejected(wheelhouse, tmp_path):
    wheel = wheelhouse / verifier.WHEELS["linux"][0]
    original = wheelhouse / "actual"
    wheel.rename(original)
    wheel.symlink_to(original)
    with pytest.raises(ValueError, match="Symlink"):
        verifier.handoff(wheelhouse, "linux")
    wheel.unlink()
    original.rename(wheel)
    link = tmp_path.parent / (tmp_path.name + "-link")
    link.symlink_to(wheelhouse, target_is_directory=True)
    try:
        with pytest.raises(ValueError, match="Symlink"):
            verifier.handoff(link, "linux")
    finally:
        link.unlink()


@pytest.mark.parametrize("target,system,machine", [
    ("linux", "Linux", "x86_64"), ("macos", "Darwin", "arm64"),
    ("windows", "Windows", "AMD64"),
])
def test_runtime_constraints(monkeypatch, target, system, machine):
    monkeypatch.setattr(verifier.sys, "version_info", (3, 12, 0))
    monkeypatch.setattr(verifier.platform, "python_implementation", lambda: "CPython")
    monkeypatch.setattr(verifier.platform, "system", lambda: system)
    monkeypatch.setattr(verifier.platform, "machine", lambda: machine)
    monkeypatch.setattr(verifier.sys, "maxsize", 2**63 - 1)
    verifier.check_runtime(target)
    for attr, value in [("version_info", (3, 11, 0)), ("maxsize", 2**31 - 1)]:
        with monkeypatch.context() as m:
            m.setattr(verifier.sys, attr, value)
            with pytest.raises(ValueError):
                verifier.check_runtime(target)
    for attr, value in [("system", "Other"), ("machine", "other"), ("python_implementation", "PyPy")]:
        with monkeypatch.context() as m:
            m.setattr(verifier.platform, attr, lambda: value)
            with pytest.raises(ValueError):
                verifier.check_runtime(target)


def test_install_uses_verified_copy_offline_and_checks_import(wheelhouse, monkeypatch):
    monkeypatch.setattr(verifier, "check_runtime", lambda target: None)
    calls = []

    def run(args, check):
        assert check
        calls.append(args)
        if len(calls) == 1:
            staged = Path(args[-1])
            assert staged != wheelhouse / staged.name
            assert staged.read_bytes() == b"offline wheel fixture"
            assert {"--no-index", "--no-deps", "--force-reinstall", "--isolated"} <= set(args)
        else:
            assert "from PIL import Image, _imaging" in args[-2]
            assert "distribution('Pillow')" in args[-2]
            assert "wheel.read(item)" in args[-2]

    monkeypatch.setattr(verifier.subprocess, "run", run)
    verifier.handoff(wheelhouse, "linux", install=True)
    assert len(calls) == 2
    assert not Path(calls[0][-1]).exists()


@pytest.mark.parametrize("failure", [1, 2])
def test_subprocess_failure_is_closed(wheelhouse, monkeypatch, failure):
    monkeypatch.setattr(verifier, "check_runtime", lambda target: None)
    calls = []

    def run(args, check):
        calls.append(args)
        if len(calls) == failure:
            raise subprocess.CalledProcessError(1, args)

    monkeypatch.setattr(verifier.subprocess, "run", run)
    assert verifier.main(["linux", str(wheelhouse), "--install"]) == 1
    assert len(calls) == failure


def test_runtime_failure_prevents_install(wheelhouse, monkeypatch):
    monkeypatch.setattr(verifier, "check_runtime", lambda target: (_ for _ in ()).throw(ValueError("runtime")))
    monkeypatch.setattr(verifier.subprocess, "run", lambda *a, **k: pytest.fail("unexpected subprocess"))
    assert verifier.main(["linux", str(wheelhouse), "--install"]) == 1
