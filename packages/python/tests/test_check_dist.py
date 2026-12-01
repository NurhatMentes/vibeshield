"""The distribution check used by CI must accept a complete wheel/sdist and reject an incomplete one."""

import importlib.util
import io
import sys
import tarfile
import zipfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_dist.py"
spec = importlib.util.spec_from_file_location("vibeshield_check_dist", SCRIPT)
check_dist = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = check_dist
spec.loader.exec_module(check_dist)

WHEEL_FILES = [
    "vibeshield/__init__.py",
    "vibeshield/py.typed",
    "vibeshield/core/network/ip_classifier.py",
    "vibeshield_core-0.1.0.dist-info/METADATA",
    "vibeshield_core-0.1.0.dist-info/licenses/LICENSE",
]
SDIST_FILES = ["LICENSE", "README.md", "pyproject.toml", "src/vibeshield/__init__.py", "src/vibeshield/py.typed"]


def make_wheel(directory: Path, files) -> None:
    with zipfile.ZipFile(directory / "vibeshield_core-0.1.0-py3-none-any.whl", "w") as archive:
        for name in files:
            archive.writestr(name, "x")


def make_sdist(directory: Path, files) -> None:
    with tarfile.open(directory / "vibeshield_core-0.1.0.tar.gz", "w:gz") as archive:
        for name in files:
            data = b"x"
            info = tarfile.TarInfo(f"vibeshield_core-0.1.0/{name}")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))


def test_a_complete_distribution_passes(tmp_path):
    make_wheel(tmp_path, WHEEL_FILES)
    make_sdist(tmp_path, SDIST_FILES)
    assert check_dist.main([str(tmp_path)]) == 0


def test_a_wheel_without_the_license_or_py_typed_fails(tmp_path):
    make_wheel(tmp_path, [name for name in WHEEL_FILES if "LICENSE" not in name and "py.typed" not in name])
    make_sdist(tmp_path, SDIST_FILES)
    problems = check_dist.wheel_problems(next(tmp_path.glob("*.whl")))
    assert any("license" in problem for problem in problems)
    assert any("py.typed" in problem for problem in problems)
    assert check_dist.main([str(tmp_path)]) == 1


def test_an_sdist_without_the_readme_fails(tmp_path):
    make_wheel(tmp_path, WHEEL_FILES)
    make_sdist(tmp_path, [name for name in SDIST_FILES if name != "README.md"])
    assert check_dist.main([str(tmp_path)]) == 1


def test_a_directory_without_archives_fails(tmp_path):
    assert check_dist.main([str(tmp_path)]) == 1
