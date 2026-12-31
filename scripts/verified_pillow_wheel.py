"""Offline wheel handoff verification; not a security approval or audit gate."""

import argparse
import hashlib
import os
from pathlib import Path
import platform
import stat
import subprocess
import sys
import tempfile


WHEELS = {
    "linux": (
        "pillow-13.1.0.dev0-cp312-cp312-manylinux_2_34_x86_64.whl",
        "97fcbd8ae7c273e165ac8aafe6ef119c64eb9545c3d2116ad001c3a1fce8c5ef",
    ),
    "macos": (
        "pillow-13.1.0.dev0-cp312-cp312-macosx_15_0_arm64.whl",
        "32df3066b751dcc0b5ba69d1ad387534d72decf915c5933f195406e076321f43",
    ),
    "windows": (
        "pillow-13.1.0.dev0-cp312-cp312-win_amd64.whl",
        "829ad05b3edd374e8e9cf23c702307b4ebd76530a8648832ddd41fe3cb284690",
    ),
}

CHECK_INSTALLED = """
import hashlib
from importlib.metadata import distribution
from pathlib import Path
import sys
import zipfile
import PIL
from PIL import Image, _imaging
dist = distribution('Pillow')
if dist.version != '13.1.0.dev0' or PIL.__version__ != '13.1.0.dev0':
    raise RuntimeError('Installed Pillow version mismatch')
root = Path(dist.locate_file('PIL')).resolve()
if Path(PIL.__file__).resolve().parent != root or Path(_imaging.__file__).resolve().parent != root:
    raise RuntimeError('Imported Pillow does not match installed distribution')
with zipfile.ZipFile(sys.argv[1]) as wheel:
    members = [item for item in wheel.infolist() if item.filename.startswith('PIL/') and not item.is_dir()]
    if not members:
        raise RuntimeError('Verified wheel has no Pillow files')
    for item in members:
        installed = Path(dist.locate_file(item.filename))
        if not installed.is_file() or hashlib.sha256(installed.read_bytes()).digest() != hashlib.sha256(wheel.read(item)).digest():
            raise RuntimeError('Installed Pillow file differs from verified wheel: ' + item.filename)
Image.new('RGB', (1, 1)).load()
"""


def check_runtime(target):
    systems = {"linux": "Linux", "macos": "Darwin", "windows": "Windows"}
    machines = {"linux": {"x86_64", "amd64"}, "macos": {"arm64", "aarch64"},
                "windows": {"amd64", "x86_64"}}
    if (platform.python_implementation() != "CPython" or sys.version_info[:2] != (3, 12)
            or platform.system() != systems[target]
            or platform.machine().lower() not in machines[target]
            or sys.maxsize <= 2**32):
        raise ValueError("Installation requires matching 64-bit CPython 3.12 target platform and architecture")


def stage_wheel(wheel, target, destination):
    filename, expected = WHEELS[target]
    wheel = Path(os.path.abspath(wheel))
    if wheel.name != filename:
        raise ValueError(f"Expected wheel filename: {filename}")
    for component in (wheel, *wheel.parents):
        if component.is_symlink():
            raise ValueError(f"Symlink not allowed: {component}")
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_NONBLOCK", 0))
    fd = os.open(wheel, flags)
    with os.fdopen(fd, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("Wheel must be a regular file")
        digest = hashlib.sha256()
        with destination.open("xb") as output:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
                output.write(chunk)
    if digest.hexdigest() != expected:
        raise ValueError("Wheel SHA-256 mismatch")


def handoff(wheelhouse, target, install=False):
    """Install only in a disposable build environment; failures may leave it changed."""
    if target not in WHEELS:
        raise ValueError(f"Unknown target: {target}")
    if install:
        check_runtime(target)
    filename = WHEELS[target][0]
    with tempfile.TemporaryDirectory(prefix="verified-pillow-") as directory:
        staged = Path(directory) / filename
        stage_wheel(Path(wheelhouse) / filename, target, staged)
        if install:
            subprocess.run([sys.executable, "-I", "-m", "pip", "--isolated", "install",
                            "--no-index", "--no-deps", "--force-reinstall", str(staged)],
                           check=True)
            subprocess.run([sys.executable, "-I", "-c", CHECK_INSTALLED, str(staged)], check=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=WHEELS)
    parser.add_argument("wheelhouse", type=Path)
    parser.add_argument("--install", action="store_true", help="install after verification")
    args = parser.parse_args(argv)
    try:
        handoff(args.wheelhouse, args.target, args.install)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"FAILED (unapproved): {exc}", file=sys.stderr)
        return 1
    print("Verified" + (" and installed" if args.install else "") + "; unapproved, not an audit gate.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
