"""Build and examine one Pillow source revision. Not a release or approval gate."""

import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

COMMIT = "f1d7ae17507a9131ee5f7599dd045a6ef4d40e08"
SOURCE_SHA256 = "df52016021bf423b62e56a09d5feb303d3ff429c320df4b2dbe7dff6bff25e05"
VERSION = "13.1.0.dev0"
SOURCE_URL = f"https://codeload.github.com/python-pillow/Pillow/tar.gz/{COMMIT}"
MAX_SOURCE_BYTES = 64 * 1024 * 1024

REGRESSION = r'''
import sys
from PIL import Image, ImageMath
left = Image.new("I", (1, 1), -(2**31))
right = Image.new("I", (1, 1), -1)
if sys.argv[1] == "divide":
    result = ImageMath.lambda_eval(lambda a: a["x"] / a["y"], x=left, y=right)
    expected = -(2**31)
elif sys.argv[1] == "modulo":
    result = ImageMath.lambda_eval(lambda a: a["x"] % a["y"], x=left, y=right)
    expected = 0
else:
    raise ValueError("unknown operation")
if result.mode != "I" or result.getpixel((0, 0)) != expected:
    raise AssertionError((result.mode, result.getpixel((0, 0)), expected))
'''

SMOKE = r'''
from importlib.metadata import version
from io import BytesIO
from PIL import Image, __version__
from fpdf import FPDF
if __version__ != "13.1.0.dev0" or version("Pillow") != "13.1.0.dev0":
    raise AssertionError((__version__, version("Pillow")))
image = BytesIO()
Image.new("RGB", (2, 2), "red").save(image, format="PNG")
image.seek(0)
jpeg = BytesIO()
Image.new("RGB", (2, 2), "red").save(jpeg, format="JPEG")
jpeg.seek(0)
with Image.open(jpeg) as decoded:
    decoded.load()
    if decoded.size != (2, 2):
        raise AssertionError("invalid JPEG dimensions")
pdf = FPDF()
pdf.add_page()
pdf.set_font("helvetica", size=12)
pdf.cell(text="Pillow proof")
pdf.image(image, x=10, y=20, w=10)
if not bytes(pdf.output()).startswith(b"%PDF-"):
    raise AssertionError("invalid PDF header")
'''


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_source(path, expected=SOURCE_SHA256):
    actual = sha256(path)
    if len(expected) != 64 or actual != expected:
        raise ValueError(f"Source SHA-256 mismatch: expected {expected}, got {actual}")
    return actual


def create_evidence(path):
    path = Path(path).absolute()
    path.mkdir(parents=True, exist_ok=False)
    return path


def compare_wheel_contents(first, second):
    """Identify changed wheel members without treating metadata differences as success."""
    def entries(path):
        with zipfile.ZipFile(path) as archive:
            return {item.filename: (hashlib.sha256(archive.read(item)).hexdigest(),
                                    item.date_time, item.external_attr)
                    for item in archive.infolist()}

    left, right = entries(first), entries(second)
    return sorted(name for name in left.keys() | right.keys() if left.get(name) != right.get(name))


def run(args, env, **kwargs):
    return subprocess.run([str(arg) for arg in args], env=env, check=True, **kwargs)


def build_environment(source):
    """Construct a minimal tool environment without forwarding credentials."""
    allowed = {"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE",
               "TEMP", "TMP", "TMPDIR", "PATHEXT", "COMSPEC", "PROGRAMFILES",
               "PROGRAMFILES(X86)", "PROGRAMDATA", "SDKROOT", "DEVELOPER_DIR",
               "LANG", "LC_ALL", "LD_LIBRARY_PATH", "PROCESSOR_ARCHITECTURE",
               "INCLUDE", "LIB", "LIBPATH", "CL", "LINK", "PILLOW_PROOF_DLL_DIR",
               "ARCHFLAGS", "_PYTHON_HOST_PLATFORM"}
    env = {k: v for k, v in source.items() if k.upper() in allowed}
    env.update(PIP_CONFIG_FILE=os.devnull, PIP_INDEX_URL="https://pypi.org/simple",
               PIP_DISABLE_PIP_VERSION_CHECK="1", PYTHONNOUSERSITE="1", SOURCE_DATE_EPOCH="1795746231")
    if os.name != 'nt':
        temp = tempfile.gettempdir()
        env['CFLAGS'] = (f'-O2 -g0 -ffile-prefix-map={temp}=/tmp '
                         f'-ffile-prefix-map={os.path.realpath(temp)}=/tmp')
    return env


def audit(python, env, evidence):
    # Preserve machine-readable coverage separately from the audit exit status.
    result = subprocess.run(
        [str(python), "-m", "pip_audit", "--format", "json", "--progress-spinner", "off"],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    output = result.stdout.decode("utf-8", errors="replace")
    errors = result.stderr.decode("utf-8", errors="replace")
    (evidence / "pip-audit.json").write_text(output, encoding="utf-8")
    (evidence / "pip-audit.stderr.txt").write_text(errors, encoding="utf-8")
    print(f"pip-audit exit code: {result.returncode}\n{errors}", flush=True)
    try:
        data = json.loads(output)
        matches = [item for item in data['dependencies'] if item.get('name', '').lower() == 'pillow']
        if len(matches) != 1:
            raise ValueError('Pillow audit record missing or duplicated')
        record = matches[0]
        if record.get('skip_reason'):
            if not isinstance(record['skip_reason'], str) or f'pillow ({VERSION})' not in record['skip_reason'].lower():
                raise ValueError('Pillow skip reason does not identify the tested version')
            coverage = 'skipped'
        else:
            if record.get('version') != VERSION or not isinstance(record.get('vulns'), list):
                raise ValueError('Pillow audit record is incomplete or mismatched')
            coverage = 'audited'
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise RuntimeError('pip-audit output is incomplete or invalid') from exc
    (evidence / "audit-coverage.json").write_text(json.dumps({
        'pillow': coverage, 'pip_audit_exit_code': result.returncode, 'approved': False,
    }, sort_keys=True) + '\n', encoding='utf-8')
    if result.returncode:
        raise RuntimeError("pip-audit reported findings or failed; see full output")
    return coverage


def main():
    evidence = create_evidence(os.environ.get("PILLOW_PROOF_EVIDENCE_DIR", "proof-evidence"))
    (evidence / "STATUS.txt").write_text(
        "PROOF ONLY: Pillow is UNAPPROVED, including if pip-audit skips it.\n"
        "Audit success is not a clean bill of health. No deployment is authorized.\n"
        "Python audit and SBOM do not cover bundled native libraries.\n"
        "These artifacts are NOT signed release artifacts.\n"
        "Run only on a disposable runner: build tools execute code and have network access.\n"
        f"Source commit: {COMMIT}\nExpected source SHA-256: {SOURCE_SHA256}\n",
        encoding="utf-8",
    )
    print((evidence / "STATUS.txt").read_text(encoding="utf-8"), flush=True)
    if os.environ.get('PILLOW_PROOF_ENFORCE_TARGETS') == '1':
        system, machine = platform.system(), platform.machine().lower()
        if (sys.version_info[:2] != (3, 12)
                or (system == 'Darwin' and machine not in ('arm64', 'aarch64'))
                or (system in ('Linux', 'Windows') and machine not in ('x86_64', 'amd64'))
                or system not in ('Darwin', 'Linux', 'Windows')):
            raise RuntimeError('Unexpected proof platform or Python version')
    env = build_environment(os.environ)
    (evidence / "platform.txt").write_text(
        f"{platform.platform()}\n{sys.version}\n{platform.machine()}\n", encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="pillow-proof-") as temp:
        root = Path(temp)
        clean_home = root / 'home'
        clean_home.mkdir()
        env['HOME'] = str(clean_home)
        if os.name == 'nt':
            env['USERPROFILE'] = str(clean_home)
            env['APPDATA'] = str(clean_home / 'AppData' / 'Roaming')
            env['LOCALAPPDATA'] = str(clean_home / 'AppData' / 'Local')
        archive = root / "source.tar.gz"
        with urllib.request.urlopen(SOURCE_URL, timeout=120) as response, archive.open("wb") as output:
            total = 0
            while chunk := response.read(1024 * 1024):
                total += len(chunk)
                if total > MAX_SOURCE_BYTES:
                    raise ValueError("Source archive exceeds size limit")
                output.write(chunk)
        verify_source(archive)
        (evidence / 'source-sha256.txt').write_text(f'{SOURCE_SHA256}  source.tar.gz\n', encoding='utf-8')
        print("Source SHA-256 verified before build", flush=True)
        (evidence / 'build-env.txt').write_text(
            f"INCLUDE={env.get('INCLUDE', '<not set>')}\n"
            f"LIB={env.get('LIB', '<not set>')}\n"
            f"LIBPATH={env.get('LIBPATH', '<not set>')}\n"
            f"CL={env.get('CL', '<not set>')}\n", encoding='utf-8')
        wheelhouse = root / "wheels"
        wheelhouse.mkdir()
        wheel_cmd = [sys.executable, "-m", "pip", "wheel", "--no-cache-dir", "--no-deps",
                     "--wheel-dir", wheelhouse]
        if os.name == 'nt':
            run([sys.executable, "-m", "pip", "install", "pybind11", "setuptools>=77",
                 "delvewheel==1.13.4"], env)
            wheel_cmd.append("--no-build-isolation")
        elif platform.system() == 'Linux':
            if not shutil.which('patchelf', path=env.get('PATH', os.defpath)):
                raise RuntimeError('Linux wheel repair requires the native patchelf executable on PATH')
            run([sys.executable, '-m', 'pip', 'install', 'auditwheel==6.8.2'], env)
        elif platform.system() == 'Darwin':
            run([sys.executable, '-m', 'pip', 'install', 'delocate==0.13.0'], env)
        wheel_cmd.append(archive)
        run(wheel_cmd, env)
        wheels = list(wheelhouse.glob("*.whl"))
        if len(wheels) != 1 or not wheels[0].name.lower().startswith("pillow-"):
            raise RuntimeError("Expected exactly one Pillow wheel")
        wheel = wheels[0]
        second_wheelhouse = root / "wheels-rebuild"
        second_wheelhouse.mkdir()
        rebuild_cmd = [sys.executable, "-m", "pip", "wheel", "--no-cache-dir", "--no-deps",
                       "--wheel-dir", second_wheelhouse]
        if os.name == 'nt':
            rebuild_cmd.append("--no-build-isolation")
        rebuild_cmd.append(archive)
        run(rebuild_cmd, env)
        second_wheels = list(second_wheelhouse.glob("*.whl"))
        if len(second_wheels) != 1 or second_wheels[0].name != wheel.name:
            raise RuntimeError("Rebuild did not produce the same wheel name")
        second_wheel = second_wheels[0]
        raw_identical = sha256(wheel) == sha256(second_wheel)
        raw_differences = compare_wheel_contents(wheel, second_wheel)
        (evidence / 'raw-wheel-differences.json').write_text(json.dumps({
            'first_sha256': sha256(wheel), 'second_sha256': sha256(second_wheel),
            'changed_members': raw_differences,
            'other_archive_difference': not raw_identical and not raw_differences,
        }, indent=2) + '\n', encoding='utf-8')
        if os.name == 'nt':
            for raw, name in ((wheel, 'raw-first'), (second_wheel, 'raw-second')):
                destination = evidence / name
                destination.mkdir()
                shutil.copyfile(raw, destination / raw.name)
            dll_dir = Path(env.get('PILLOW_PROOF_DLL_DIR', ''))
            if not dll_dir.is_absolute() or not dll_dir.is_dir():
                raise RuntimeError('PILLOW_PROOF_DLL_DIR must identify the Windows release DLL directory')
            for raw, name in ((wheel, 'repaired'), (second_wheel, 'repaired-rebuild')):
                destination = root / name
                destination.mkdir()
                run([sys.executable, '-m', 'delvewheel', 'repair', '--add-path', dll_dir,
                     '--wheel-dir', destination, raw], env)
            wheel = root / 'repaired' / wheel.name
            second_wheel = root / 'repaired-rebuild' / second_wheel.name
            if not wheel.is_file() or not second_wheel.is_file():
                raise RuntimeError('Wheel repair did not produce the expected wheels')
        elif platform.system() == 'Linux':
            repaired = []
            for raw, name in ((wheel, 'repaired'), (second_wheel, 'repaired-rebuild')):
                destination = root / name
                destination.mkdir()
                run([sys.executable, '-m', 'auditwheel', 'repair', '-w', destination, raw], env)
                outputs = list(destination.glob('*.whl'))
                if len(outputs) != 1 or not outputs[0].name.lower().startswith('pillow-'):
                    raise RuntimeError('Wheel repair must produce exactly one Pillow wheel per output')
                repaired.append(outputs[0])
            if repaired[0].name != repaired[1].name:
                raise RuntimeError('Repaired wheel names differ')
            wheel, second_wheel = repaired
        elif platform.system() == 'Darwin':
            repaired = []
            for raw, name in ((wheel, 'repaired'), (second_wheel, 'repaired-rebuild')):
                destination = root / name
                destination.mkdir()
                run([sys.executable, '-m', 'delocate.cmd.delocate_wheel',
                     '--require-archs', 'arm64', '-w', destination, raw], env)
                outputs = list(destination.glob('*.whl'))
                if len(outputs) != 1 or not outputs[0].name.lower().startswith('pillow-'):
                    raise RuntimeError('Wheel repair must produce exactly one Pillow wheel per output')
                repaired.append(outputs[0])
            if repaired[0].name != repaired[1].name:
                raise RuntimeError('Repaired wheel names differ')
            wheel, second_wheel = repaired
        (evidence / "wheel-sha256.txt").write_text(f"{sha256(wheel)}  {wheel.name}\n", encoding="utf-8")
        shutil.copyfile(wheel, evidence / wheel.name)
        with zipfile.ZipFile(wheel) as archive:
            names = [item.filename for item in archive.infolist()]
            if len(names) != len(set(names)):
                raise RuntimeError('Wheel contains duplicate member names')
            native = {item.filename: hashlib.sha256(archive.read(item)).hexdigest()
                      for item in archive.infolist()
                      if item.filename.lower().endswith(('.so', '.pyd', '.dll', '.dylib'))
                      or '.so.' in item.filename.lower()}
        if not native:
            raise RuntimeError('Repaired Pillow wheel contains no native binaries')
        (evidence / 'native-files.json').write_text(json.dumps({
            'status': 'inventory_only_not_audited', 'wheel_sha256': sha256(wheel),
            'scope': 'filename-filtered wheel members; excludes static and host dependencies',
            'files': native,
        }, indent=2, sort_keys=True) + '\n', encoding='utf-8')
        identical = sha256(wheel) == sha256(second_wheel)
        differences = compare_wheel_contents(wheel, second_wheel)
        (evidence / 'wheel-differences.json').write_text(
            json.dumps({'changed_members': differences,
                        'other_archive_difference': not identical and not differences}, indent=2) + '\n',
            encoding='utf-8')
        (evidence / "reproducibility.txt").write_text(
            f"First: {sha256(wheel)}\nSecond: {sha256(second_wheel)}\n"
            f"Same-host rebuild: {'MATCH' if identical else 'DIFFER'}\n"
            "Build dependencies and system libraries are not fully pinned.\n", encoding="utf-8")
        environment = root / "venv"
        run([sys.executable, '-m', 'venv', environment], env)
        python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        run([python, "-m", "pip", "install", "pip==26.3.1"], env)
        run([python, "-m", "pip", "install", "--no-deps", wheel], env)
        run([python, "-m", "pip", "install", "fpdf2==2.8.8", "pip-audit==2.10.1", "cyclonedx-bom==9.0.2"], env)
        run([python, "-c", SMOKE], env, timeout=60)
        for operation in ("divide", "modulo"):
            run([python, "-c", REGRESSION, operation], env, timeout=60)
        run([python, "-m", "pip", "check"], env)
        sbom = evidence / "proof-environment-sbom.cdx.json"
        run([python, "-m", "cyclonedx_py", "environment", python, "--output-file", sbom], env)
        coverage = audit(python, env, evidence)
        if not identical:
            raise RuntimeError("Same-host wheel rebuild differs; see reproducibility.txt")
        wheel_digest, sbom_digest = sha256(wheel), sha256(sbom)
    (evidence / 'completion.json').write_text(json.dumps({
        'status': 'proof_complete_unapproved', 'approved': False,
        'source_sha256': SOURCE_SHA256, 'wheel_sha256': wheel_digest,
        'native_files_sha256': sha256(evidence / 'native-files.json'),
        'proof_environment_sbom_sha256': sbom_digest, 'pillow_audit': coverage,
    }, sort_keys=True) + '\n', encoding='utf-8')


if __name__ == "__main__":
    main()
