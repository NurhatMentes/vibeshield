"""
Builds ``docs/api-python.md`` from the real export surface of ``vibeshield.__all__``.

Names, kinds and signatures come from the live objects (``inspect``); the one-line English descriptions come
from ``docs/api-descriptions.json``, shared with the TypeScript generator. ``tests/test_api_docs.py`` fails
when the file is stale or an export has no description, so the reference cannot drift from the code.

Regenerate with: python scripts/generate_api_docs.py
"""

import inspect
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
DESCRIPTIONS_PATH = PACKAGE_ROOT.parents[1] / "docs" / "api-descriptions.json"
DOC_PATH = PACKAGE_ROOT.parents[1] / "docs" / "api-python.md"


def load_descriptions() -> Dict[str, Any]:
    return json.loads(DESCRIPTIONS_PATH.read_text(encoding="utf-8"))


def snake_case(name: str) -> str:
    """TypeScript export name to the Python spelling (`checkPermission` -> `check_permission`)."""
    if name.isupper() or name[:1].isupper():
        return name
    spaced = re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", name)
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", spaced)
    return spaced.lower()


def python_names(descriptions: Dict[str, Any]) -> Dict[str, str]:
    """Python export name -> description, from the shared file (counterparts of TS names plus Python-only names)."""
    result: Dict[str, str] = {}
    for ts_name, entry in descriptions["exports"].items():
        target = entry.get("python", snake_case(ts_name))
        if target is None:
            continue
        for name in [target] if isinstance(target, str) else target:
            result[name] = entry["description"]
    for name, entry in descriptions["pythonOnly"].items():
        result[name] = entry["description"]
    return result


def _group(obj: Any) -> str:
    module = getattr(obj, "__module__", "") or ""
    parts = module.split(".")
    if len(parts) > 2 and parts[1] == "core":
        return f"core/{parts[2]}"
    if len(parts) > 1 and parts[1] == "adapters":
        return "adapters"
    return "other"


def _tidy(text: str) -> str:
    """Drops module prefixes and `NoneType` noise from printed annotations."""
    text = re.sub(r"\b(?:[a-z_]+\.)+([A-Z]\w*)", r"\1", text)
    return text.replace("NoneType", "None")


def _format_signature(signature: inspect.Signature) -> str:
    """One parameter per line when the signature is long; very long defaults are shortened."""
    parts: List[str] = []
    seen_keyword_only = False
    for parameter in signature.parameters.values():
        text = parameter.name
        if parameter.kind is inspect.Parameter.VAR_POSITIONAL:
            text = "*" + text
            seen_keyword_only = True
        elif parameter.kind is inspect.Parameter.VAR_KEYWORD:
            text = "**" + text
        elif parameter.kind is inspect.Parameter.KEYWORD_ONLY and not seen_keyword_only:
            parts.append("*")
            seen_keyword_only = True
        if parameter.annotation is not inspect.Parameter.empty:
            annotation = parameter.annotation if isinstance(parameter.annotation, str) else inspect.formatannotation(parameter.annotation)
            text += f": {_tidy(annotation)}"
        if parameter.default is not inspect.Parameter.empty:
            default = repr(parameter.default)
            text += f" = {default if len(default) <= 40 else '...'}"
        parts.append(text)
    result = f"({', '.join(parts)})"
    if signature.return_annotation is not inspect.Signature.empty:
        annotation = signature.return_annotation if isinstance(signature.return_annotation, str) else inspect.formatannotation(signature.return_annotation)
        result_tail = f" -> {_tidy(annotation)}"
    else:
        result_tail = ""
    if len(result) + len(result_tail) > 100:
        result = "(\n" + "".join(f"    {part},\n" for part in parts) + ")"
    return result + result_tail


def _kind_and_signature(name: str, obj: Any) -> Tuple[str, str]:
    if inspect.isclass(obj):
        try:
            return "class", f"class {name}{_format_signature(inspect.signature(obj))}"
        except (TypeError, ValueError):
            return "class", f"class {name}"
    if callable(obj) and (inspect.isfunction(obj) or inspect.ismethod(obj)):
        prefix = "async def" if inspect.iscoroutinefunction(obj) else "def"
        return "function", f"{prefix} {name}{_format_signature(inspect.signature(obj))}"
    text = type(obj).__name__
    return "constant", f"{name}: {text}"


def collect_exports() -> List[Dict[str, str]]:
    import vibeshield

    descriptions = python_names(load_descriptions())
    entries: List[Dict[str, str]] = []
    for name in vibeshield.__all__:
        obj = getattr(vibeshield, name)
        kind, signature = _kind_and_signature(name, obj)
        entries.append(
            {
                "name": name,
                "kind": kind,
                "group": _group(obj) if kind != "constant" else _constant_group(name, obj),
                "signature": signature,
                "description": descriptions.get(name, ""),
            }
        )
    return sorted(entries, key=lambda e: (e["group"], e["name"].lower()))


def _constant_group(name: str, obj: Any) -> str:
    """Constants carry no `__module__`: find the module that defines the name, core modules first."""
    import sys

    candidates = sorted(
        (module_name
         for module_name, module in list(sys.modules.items())
         if module_name.startswith(("vibeshield.core.", "vibeshield.adapters.")) and vars(module).get(name, None) is obj),
        key=lambda module_name: (not module_name.startswith("vibeshield.core."), module_name),
    )
    for module_name in candidates:
        parts = module_name.split(".")
        return f"core/{parts[2]}" if parts[1] == "core" else "adapters"
    return "other"


def render(entries: Optional[List[Dict[str, str]]] = None) -> str:
    entries = collect_exports() if entries is None else entries
    lines = [
        "# Python API reference (`vibeshield-core`)",
        "",
        "<!-- Generated by packages/python/scripts/generate_api_docs.py from vibeshield.__all__. Do not edit by hand. -->",
        "",
        "Every name below is exported from the package root: `from vibeshield import name`.",
        "Signatures are printed by `inspect`; descriptions are shared with the TypeScript reference.",
        "TypeScript counterparts have the same names in camelCase: see [api-typescript.md](api-typescript.md).",
        "",
    ]
    groups: List[str] = []
    for entry in entries:
        if entry["group"] not in groups:
            groups.append(entry["group"])
    for group in groups:
        lines += [f"## {group}", ""]
        for entry in (e for e in entries if e["group"] == group):
            description = entry["description"] or "_No description._"
            lines += [f"### `{entry['name']}`", "", "```python", entry["signature"], "```", "", f"{description} ({entry['kind']})", ""]
    return "\n".join(lines).rstrip() + "\n"
