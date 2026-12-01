"""
ai-rules/ holds templates for users of the library. They are generated from ONE master file, and every
identifier they name must be a real export of the TypeScript or the Python package.
"""

import importlib.util
import json
import re
import sys
from pathlib import Path

import vibeshield

ROOT = Path(__file__).resolve().parents[3]
GENERATOR = ROOT / "ai-rules" / "generate.py"


def _load():
    spec = importlib.util.spec_from_file_location("vibeshield_ai_rules_generate", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


generate = _load()
SIMPLE_NAME = re.compile(r"^@?([A-Za-z_][\w.]*)(?:\(\))?$")


def test_generated_files_are_up_to_date():
    assert generate.problems() == []


def test_every_identifier_in_the_rules_is_a_real_export_or_declared_foreign():
    typescript_exports = set(json.loads((ROOT / "docs" / "api-descriptions.json").read_text(encoding="utf-8"))["exports"])
    known = typescript_exports | set(vibeshield.__all__) | set(generate.foreign_names())
    unknown = []
    for path in generate.expected_files():
        for token in re.findall(r"`([^`\n]+)`", path.read_text(encoding="utf-8")):
            match = SIMPLE_NAME.match(token)
            if match and match.group(1) not in known:
                unknown.append((path.name, token))
    assert unknown == []


def test_both_languages_are_covered_and_the_key_features_are_mentioned():
    text = (ROOT / "ai-rules" / "CLAUDE.md").read_text(encoding="utf-8")
    for needle in (
        "vibeshield-core", "`vibeshield`", "validationSchema", "vibeFetch", "vibe_fetch", "budget", "requireOwnership",
        "require_ownership", "promptShieldMiddleware", "prompt_shield_middleware", "safeExec", "safe_exec",
        "encryptAES", "resolveCorsHeaders", "validateRequest",
    ):
        assert needle in text, needle


def test_root_contributor_guides_stay_identical():
    # CLAUDE.md (Claude Code) and AGENTS.md (Codex and other agents) are the same contributor guide for this
    # repository; an edit to one must reach the other.
    claude = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
    agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    assert agents == claude, "AGENTS.md differs from CLAUDE.md: copy CLAUDE.md to AGENTS.md"
