"""
Generates every rule file in ai-rules/ from ONE master file (master/rules.md) and the target list
(master/targets.json), so the per-assistant variants cannot drift apart.

    python ai-rules/generate.py           write the files
    python ai-rules/generate.py --check   exit 1 when a generated file is missing, stale or not listed

Standard library only.
"""

import json
import re
import sys
from pathlib import Path
from typing import Dict, List

ROOT = Path(__file__).resolve().parent
MASTER = ROOT / "master" / "rules.md"
TARGETS = ROOT / "master" / "targets.json"

# Which master sections each profile receives. A section without a `profiles` marker goes to every profile.
PROFILE_EXTRA = {"general": set(), "nextjs": {"nextjs"}, "reference": {"reference", "nextjs"}}
HEADER = "<!-- Generated from ai-rules/master/rules.md by ai-rules/generate.py. Do not edit by hand. -->"


def _strip_comment(text: str) -> str:
    return re.sub(r"\A<!--.*?-->\s*", "", text, count=1, flags=re.S)


def parse_master() -> Dict[str, object]:
    """Returns {'intro': str, 'sections': [(heading, profiles-or-None, body)]}."""
    text = _strip_comment(MASTER.read_text(encoding="utf-8"))
    parts = re.split(r"^## ", text, flags=re.M)
    intro = parts[0].strip()
    sections = []
    for part in parts[1:]:
        heading, _, body = part.partition("\n")
        marker = re.match(r"\s*<!-- profiles: ([^>]*?) -->\n", body)
        profiles = None
        if marker:
            profiles = {name.strip() for name in marker.group(1).split(",")}
            body = body[marker.end():]
        sections.append((heading.strip(), profiles, body.strip()))
    return {"intro": intro, "sections": sections}


def render(target: Dict[str, str], parsed: Dict[str, object]) -> str:
    profile = target["profile"]
    allowed = PROFILE_EXTRA[profile]
    lines: List[str] = []
    if target.get("frontMatter"):
        lines += ["---", target["frontMatter"], "---"]
    lines += [f"# {target['title']}", "", HEADER, "", parsed["intro"], ""]
    for heading, profiles, body in parsed["sections"]:
        if profiles is not None and not (profiles & allowed):
            continue
        lines += [f"## {heading}", "", body, ""]
    return "\n".join(lines).rstrip() + "\n"


def expected_files() -> Dict[Path, str]:
    parsed = parse_master()
    config = json.loads(TARGETS.read_text(encoding="utf-8"))
    return {ROOT / target["path"]: render(target, parsed) for target in config["targets"]}


def foreign_names() -> List[str]:
    return json.loads(TARGETS.read_text(encoding="utf-8"))["foreign"]


def problems() -> List[str]:
    found: List[str] = []
    expected = expected_files()
    for path, content in expected.items():
        if not path.exists():
            found.append(f"missing: {path.relative_to(ROOT)}")
        elif path.read_text(encoding="utf-8") != content:
            found.append(f"stale: {path.relative_to(ROOT)}")
    listed = {path.relative_to(ROOT).as_posix() for path in expected}
    for path in ROOT.rglob("*"):
        relative = path.relative_to(ROOT).as_posix()
        if path.is_file() and "__pycache__" not in path.parts and not relative.startswith("master/") and relative not in listed and relative not in ("README.md", "generate.py"):
            found.append(f"not generated from the master file: {relative}")
    return found


def main(argv: List[str]) -> int:
    if "--check" in argv:
        found = problems()
        for line in found:
            print(line, file=sys.stderr)
        return 1 if found else 0
    for path, content in expected_files().items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        print(f"wrote {path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
