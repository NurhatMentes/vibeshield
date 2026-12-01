"""Copies the prompt-shield rule table from the TypeScript source into the Python module.

The table between the ``BEGIN RULE TABLE`` / ``END RULE TABLE`` markers of
``packages/typescript/src/core/ai/prompt-rules.ts`` is written in a syntax that both languages accept
after three mechanical edits (drop ``const``, drop the trailing ``;``, ``//`` -> ``#``). Run this after
editing the TypeScript table, then regenerate the shared vectors
(``npx vite-node scripts/generate-prompt-shield-vectors.ts``) and run both test suites.

    python scripts/sync_prompt_rules.py
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TS_FILE = ROOT / "packages/typescript/src/core/ai/prompt-rules.ts"
PY_FILE = ROOT / "packages/python/src/vibeshield/core/ai/prompt_rules.py"
BEGIN = re.compile(r"^(?://|#) --- BEGIN RULE TABLE.*$", re.MULTILINE)
END = re.compile(r"^(?://|#) --- END RULE TABLE ---$", re.MULTILINE)


def table_of(text: str) -> str:
    begin, end = BEGIN.search(text), END.search(text)
    if not begin or not end:
        raise SystemExit("rule table markers not found")
    return text[begin.end():end.start()]


def to_python(table: str) -> str:
    lines = []
    for line in table.split("\n"):
        stripped = line.lstrip()
        if stripped.startswith("//"):
            line = line[: len(line) - len(stripped)] + "#" + stripped[2:]
        else:
            line = re.sub(r"^const ", "", line)
            line = re.sub(r";$", "", line)
        lines.append(line)
    return "\n".join(lines)


def main() -> None:
    python_source = PY_FILE.read_text(encoding="utf-8")
    begin, end = BEGIN.search(python_source), END.search(python_source)
    if not begin or not end:
        raise SystemExit("rule table markers not found in prompt_rules.py")
    table = to_python(table_of(TS_FILE.read_text(encoding="utf-8")))
    PY_FILE.write_text(python_source[: begin.end()] + table + python_source[end.start():], encoding="utf-8")
    print(f"updated {PY_FILE.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
