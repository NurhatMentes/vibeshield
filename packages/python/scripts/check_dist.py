"""
Asserts that the built wheel and sdist contain what a user needs: the license, the README, the typed marker and the
whole package, and nothing that does not belong in a distribution (tests, caches).

    python -m build            # in packages/python
    python scripts/check_dist.py dist

Used by the "package" job of the CI workflow. It only reads archives; it never publishes anything.
"""

import sys
import tarfile
import zipfile
from pathlib import Path
from typing import List


def wheel_problems(path: Path) -> List[str]:
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
    problems: List[str] = []
    for needed in ("vibeshield/__init__.py", "vibeshield/py.typed", "vibeshield/core/network/ip_classifier.py"):
        if needed not in names:
            problems.append(f"{path.name}: missing {needed}")
    if not any(name.endswith("/METADATA") for name in names):
        problems.append(f"{path.name}: no METADATA")
    if not any("/licenses/" in name and name.rsplit("/", 1)[-1].startswith("LICENSE") for name in names):
        problems.append(f"{path.name}: the license file is not in the dist-info")
    problems += [f"{path.name}: unexpected {name}" for name in names if name.startswith(("tests/", "examples/")) or "__pycache__" in name]
    return problems


def sdist_problems(path: Path) -> List[str]:
    with tarfile.open(path) as archive:
        names = [member.name.split("/", 1)[-1] for member in archive.getmembers()]
    problems: List[str] = []
    for needed in ("LICENSE", "README.md", "pyproject.toml", "src/vibeshield/__init__.py", "src/vibeshield/py.typed"):
        if needed not in names:
            problems.append(f"{path.name}: missing {needed}")
    problems += [f"{path.name}: unexpected {name}" for name in names if "__pycache__" in name]
    return problems


def main(argv: List[str]) -> int:
    directory = Path(argv[0] if argv else "dist")
    wheels = sorted(directory.glob("*.whl"))
    sdists = sorted(directory.glob("*.tar.gz"))
    problems: List[str] = []
    if len(wheels) != 1 or len(sdists) != 1:
        problems.append(f"expected one wheel and one sdist in {directory}, found {len(wheels)} and {len(sdists)}")
    for wheel in wheels:
        problems += wheel_problems(wheel)
    for sdist in sdists:
        problems += sdist_problems(sdist)
    for line in problems:
        print(line, file=sys.stderr)
    if not problems:
        print(f"distribution contents ok: {', '.join(path.name for path in wheels + sdists)}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
