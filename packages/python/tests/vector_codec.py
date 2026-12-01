"""
JSON encoding for values that JSON cannot carry, used by `test-vectors/cors.json`:

    {"$regex": "^https://a\\.example$", "flags": "i"}   a regular expression
    {"$special": "NaN" | "Infinity" | "function"}        a non-JSON value

The TypeScript suite has the same decoder (`scripts/vector-codec.ts`).
"""

import re
from typing import Any

_FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}


def decode_vector_value(value: Any) -> Any:
    if isinstance(value, list):
        return [decode_vector_value(entry) for entry in value]
    if not isinstance(value, dict):
        return value
    if isinstance(value.get("$regex"), str):
        flags = 0
        for letter in value.get("flags", ""):
            flags |= _FLAGS.get(letter, 0)  # `g`, `y`, `u` have no Python counterpart
        return re.compile(value["$regex"], flags)
    special = value.get("$special")
    if special == "NaN":
        return float("nan")
    if special == "Infinity":
        return float("inf")
    if special == "function":
        return lambda *args: True
    return {key: decode_vector_value(entry) for key, entry in value.items()}
