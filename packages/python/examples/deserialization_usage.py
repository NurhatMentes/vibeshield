"""
VibeShield Deserialization Protection — Usage Example

Demonstrates how to safely parse JSON payloads, enforce depth checks,
sanitize dangerous keys, and statically analyze code for unsafe deserialization.

Run with: python examples/deserialization_usage.py
"""

import os
import sys

# Allow importing from vibeshield/
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from vibeshield import (
    safe_json_parse,
    detect_unsafe_deserialization,
    enforce_safe_json,
    VibeShieldDeserializationError
)

print("=============================================================")
print("[SECURE] VIBESHIELD DESERIALIZATION PROTECTION DEMO")
print("=============================================================\n")

# 1. Safe JSON parsing with depth validation and sanitisation
print("--- 1. Using safe_json_parse() ---")
payloads = [
    ('{"a": 1, "b": 2}', 5),
    ('{"a": {"b": {"c": {"d": 4}}}}', 3), # Exceeds depth 3
    ('{"__proto__": {"polluted": true}, "safe_key": "hello"}', 5), # Prototype pollution
    ('{"nested": {"constructor": "Acme Ltd", "prototype": "v2"}}', 5), # Ordinary data keys are kept
    (b'{"a": {"b": {"c": {"d": 4}}}}', 3), # bytes bodies get the same depth check
    ('{"n": NaN}', 5), # NaN / Infinity are not JSON
    ('{"malformed":', 5) # Malformed JSON
]

for payload, depth in payloads:
    print(f"Parsing: {payload} (Max Depth: {depth})")
    try:
        parsed = safe_json_parse(payload, max_depth=depth)
        print(f"  [SUCCESS] Result: {parsed}")
    except VibeShieldDeserializationError as e:
        print(f"  [BLOCKED] Error: {e}")
print()

# 2. Middleware safe parser
print("--- 2. Using enforce_safe_json() Middleware ---")
body_texts = [
    "",
    "   ",
    '{"username": "vibe_user"}',
    '[1, 2, 3]',  # a request body must be a JSON object
    '{"nested": {"nested": {"nested": 1}}}'
]

for body in body_texts:
    print(f"Enforcing safe body: {repr(body)}")
    try:
        parsed = enforce_safe_json(body, max_depth=2)
        print(f"  [SUCCESS] Result: {parsed}")
    except VibeShieldDeserializationError as e:
        print(f"  [BLOCKED] Error: {e}")
print()

# 3. Static Analysis Detector (experimental heuristic, not a SAST tool)
print("--- 3. Using detect_unsafe_deserialization() Detector (heuristic) ---")
# (source, lines expected to be reported)
sample_codes = [
    # Safe code
    ("""
import json
import yaml

def parse(data):
    obj = json.loads(data)
    cfg = yaml.safe_load(data)
    return obj, cfg
""", []),
    # Unsafe code: one finding per call, none for the comments above them
    ("""
import pickle
import yaml
import marshal
import shelve
import dill
import jsonpickle
from pickle import loads as unpickle

def do_unsafe(data):
    # Unsafe pickle.loads
    p = pickle.loads(data)
    # Unsafe yaml.load
    y = yaml.load(data)
    # Unsafe marshal
    m = marshal.loads(data)
    # Unsafe shelve
    s = shelve.open("db.db")
    # Unsafe dill
    d = dill.loads(data)
    # Unsafe jsonpickle
    jp = jsonpickle.decode(data)
    # Unsafe pickle through an import alias
    return unpickle(data)
""", [11, 13, 15, 17, 19, 21, 23]),
    # Safe YAML Loader usage
    ("""
import yaml
def load_yaml(data):
    return yaml.load(data, Loader=yaml.SafeLoader)
""", []),
]

for i, (code, expected_lines) in enumerate(sample_codes, 1):
    print(f"Analyzing Code Block {i} (expected findings on lines: {expected_lines or 'none'}):")
    res = detect_unsafe_deserialization(code.strip())
    if res["safe"]:
        print("  No unsafe deserialization patterns reported.")
    else:
        print(f"  Reported {len(res['findings'])} findings:")
        for finding in res["findings"]:
            print(f"    - Line {finding['line']}: {finding['rule']} ({finding['severity']}): {finding['pattern']}")
            print(f"      Excerpt: {finding['excerpt']}")
            print(f"      Suggestion: {finding['suggestion']}")
    actual_lines = [finding["line"] for finding in res["findings"]]
    if actual_lines != expected_lines:
        raise SystemExit(f"code block {i}: expected lines {expected_lines} but got {actual_lines}")
print()
