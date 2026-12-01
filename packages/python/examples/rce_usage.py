"""
VibeShield RCE Pattern Detector — Usage Example

``detect_rce_patterns`` is an experimental heuristic over source text. It points at places worth a
look; it is not a replacement for a SAST tool or code review, and "no findings" does not mean the
code is safe.

Every scenario below states the rule ids it expects. The script exits with an error when the
detector reports something else, so the labels cannot drift from what really happens.

Run with: python examples/rce_usage.py
"""

import os
import sys

# Allow importing from vibeshield/
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from vibeshield import STATIC_DETECTOR_RULES, detect_rce_patterns

print("=============================================================")
print("[SECURE] VIBESHIELD RCE PATTERN DETECTOR DEMO (heuristic)")
print("=============================================================\n")

# (title, source, expected rule ids, language)
scenarios = [
    ("Ordinary code, no findings", """
def get_user_profile(user_id):
    pattern = re.compile(r"\\d+")
    model.eval()
    return db.query("SELECT * FROM profiles WHERE id = ?", user_id)
""", [], "python"),
    ("eval() of assembled text (critical)", """
def run_calculator(expr):
    return eval("2 + " + expr)
""", ["py-eval"], "python"),
    ("eval() of a constant is still reported, as high instead of critical", """
def test_static():
    return eval("1 + 1")
""", ["py-code-literal"], "python"),
    ("subprocess with shell=True and assembled text (critical)", """
def ping_host(host):
    subprocess.run("ping -c 1 " + host, shell=True)
""", ["py-subprocess-shell"], "python"),
    ("subprocess with shell=True and a constant command (high)", """
def list_files():
    subprocess.run("ls -la", shell=True)
""", ["py-subprocess-shell-literal"], "python"),
    ("subprocess with a constant argument list is not reported", """
def status():
    subprocess.run(["git", "status"], check=True)
""", [], "python"),
    ("A string that is never closed: the result says it is incomplete", '''
doc = """this docstring never ends
os.system(command)
''', ["scan-incomplete", "py-shell-command"], "python"),
    ("subprocess with a non-literal argument list (warning)", """
def run_command(arg):
    subprocess.run(["ls", arg])
""", ["py-process-dynamic-command"], "python"),
    ("Import aliases are followed", """
from os import system as sh
import subprocess as sp

sh("tar xf " + archive)
sp.getoutput(command)
""", ["py-shell-command", "py-shell-command"], "python"),
    ("Comments and strings are ignored", '''
# eval(user_input)
HELP = "never call os.system(cmd) with user input"
doc = """
exec(code)
"""
''', [], "python"),
    ("JavaScript source", """
const { exec } = require('child_process');
exec('convert ' + upload + ' out.png');
""", ["js-child-process-exec"], "javascript"),
    ("Known blind spot: data flow is not followed (reported as clean although it is not)", """
runner = get_runner()      # returns os.system
runner(user_input)
""", [], "python"),
    ("Constants assigned once in the same scope are followed", """
import os
import subprocess

options = {"shell": True}
subprocess.run(command, **options)    # like shell=True written in the call
name = "system"
getattr(os, name)(command)            # like os.system(command); py-dynamic-attribute stays
""", ["py-subprocess-shell", "py-dynamic-attribute", "py-shell-command"], "python"),
]

for title, code, expected, language in scenarios:
    print(f"--- Scenario: {title} ---")
    result = detect_rce_patterns(code.strip(), language=language)
    print(f"Findings: {len(result['findings'])} (expected: {', '.join(expected) if expected else 'none'})")
    if not result["complete"]:
        print("  complete: False (part of the source could not be classified)")
    for finding in result["findings"]:
        print(f"  Line {finding['line']}: [{finding['severity'].upper()}] {finding['rule']}: {finding['pattern']}")
        print(f"    Excerpt: {finding['excerpt']}")
        print(f"    Suggestion: {finding['suggestion']}")
    actual = [finding["rule"] for finding in result["findings"]]
    if actual != expected:
        raise SystemExit(f"{title}: expected {expected} but the detector reported {actual}")
    print()

rce_rules = [rule for rule in STATIC_DETECTOR_RULES if "rce" in rule["detectors"]]
print(f"The detector knows {len(rce_rules)} RCE rules; see STATIC_DETECTOR_RULES.")
print("Use the findings as review hints. Do not use 'no findings' as a gate.")
