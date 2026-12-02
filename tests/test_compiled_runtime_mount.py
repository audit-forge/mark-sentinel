"""The verified onefile payload needs a narrowly scoped executable tmpfs."""
from pathlib import Path
import shlex

import pytest


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("name", ["provision_customer.sh", "restart_customer.sh"])
def test_onefile_runtime_mount_preserves_general_tmp_hardening(name):
    source = (ROOT / "deploy/gcp" / name).read_text()
    words = shlex.split(source.replace("\\\n", " "), comments=True)
    mounts = [words[index + 1] for index, word in enumerate(words) if word == "--tmpfs"]
    assert "/tmp:rw,noexec,nosuid,nodev" in mounts
    expected = ("/run/arckon-runtime:rw,exec,nosuid,nodev,"
                "mode=0700,uid=999,gid=999,size=512m")
    assert expected in mounts
    assert all(mount == expected or "exec" not in mount.split(":", 1)[1].split(",")
               for mount in mounts)
    assert "TMPDIR=/run/arckon-runtime" in words
    assert "--read-only" in words
