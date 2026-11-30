"""
VibeShield Command Injection Protection — Usage Example

1. validate_safe_command(): an allow-list of programs, each with its own argument policy.
2. A custom policy map for a program that is not on the default list.
3. sanitize_shell_input(): character check for one positional token.
4. safe_exec(): run an allow-listed program without a shell, with a timeout and an output cap.

safe_exec is not a replacement for eval()/exec(): it starts an external program that has a policy,
with arguments the policy allows. It never evaluates code.

Run with: python examples/command_usage.py
"""

import json
import os
import sys

# Allow importing from src/vibeshield
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from vibeshield import (
    sanitize_shell_input,
    validate_safe_command,
    safe_exec,
    VibeShieldCommandInjectionError,
    VibeShieldCommandPolicyError,
    VibeShieldExecLimitError,
    VibeShieldExecStartError,
)


def report(label, run):
    try:
        print(f"[ALLOWED]  {label} -> argv {json.dumps(run())}")
    except (VibeShieldCommandInjectionError, VibeShieldCommandPolicyError) as e:
        print(f"[REJECTED] {label} -> {e}")


def label_of(command, args):
    return " ".join([command] + [json.dumps(arg) for arg in args])


print("=============================================================")
print("[SECURE] VIBESHIELD COMMAND INJECTION PROTECTION DEMO")
print("=============================================================\n")

# 1. Default allow-list: ping, nslookup, dig, host, whois — each with a built-in policy
print("--- 1. validate_safe_command() with the built-in policies ---")
scenarios = [
    ("ping", ["8.8.8.8"]),  # a bounded count is added automatically
    ("ping", ["-c", "2", "example.com"]),
    ("dig", ["+short", "example.com"]),
    ("host", ["-t", "MX", "example.com"]),
    ("host", ["example.com", "attacker-ns.example"]),  # a second positional would choose the resolver
    ("dig", ["example.com", "any"]),  # bare type keyword instead of the allow-listed -t
    ("ping", ["-f", "8.8.8.8"]),  # option that is not in ping's policy
    ("ping", ["--help"]),
    ("dig", ["-f", ".env"]),  # would read a local file
    ("ping", ["8.8.8.8; rm -rf /"]),
    ("ping", ["../etc/passwd"]),
    ("ping", ["example.com\n"]),
    ("../ping", ["127.0.0.1"]),
    ("bash", ["-c", "ls"]),
    ("curl", ["-o", "index.js", "example.com"]),  # curl, wget and git are not on the default list
    ("git", ["config", "core.fsmonitor", "touch"]),
]
for cmd, args in scenarios:
    report(label_of(cmd, args), lambda: validate_safe_command(cmd, args))
print()

# 2. A program outside the default list needs an explicit policy
print("--- 2. Custom policy map ---")
policies = {
    "curl": {
        "allowed_flags": ["--silent", "--fail", {"flag": "--max-time", "value": {"pattern": "[0-9]{1,2}"}}],
        "default_flags": [{"flag": "--max-time", "value": "5"}],
        "argument": "url",
        "min_positionals": 1,
        "max_args": 5,
    }
}
for args in (
    ["https://example.com/status"],
    ["--silent", "https://example.com/"],
    ["-o", "index.js", "https://example.com/"],
    ["file:///etc/passwd"],
    ["-Kcfg"],
):
    report(label_of("curl", args), lambda: validate_safe_command("curl", args, policies))
report('old form: allowed_commands = ["curl"]', lambda: validate_safe_command("curl", [], ["curl"]))
print()

# 3. One token, character check only
print("--- 3. sanitize_shell_input() for a single positional token ---")
for inp in ["safe-arg123", "user@domain.com", "--help", "-v", "malicious_arg; rm -rf /", "another_arg|ls", "some_arg\x00_inject"]:
    try:
        print(f"[ACCEPTED] {json.dumps(inp)} -> {json.dumps(sanitize_shell_input(inp))}")
    except VibeShieldCommandInjectionError as e:
        print(f"[REJECTED] {json.dumps(inp)} -> {e}")
print()

# 4. Executing commands safely
print("--- 4. safe_exec(): no shell, timeout, output cap ---")
count_flag = "-n" if sys.platform == "win32" else "-c"
print(f"Running: ping {count_flag} 1 127.0.0.1")
try:
    result = safe_exec("ping", [count_flag, "1", "127.0.0.1"], {"timeout_ms": 5000})
    print(f"[DONE] exit code: {result['code']}")
    for line in result["stdout"].splitlines()[:3]:
        print(f"  {line}")
except VibeShieldExecStartError as e:
    if e.code == "not-found":
        print("[INFO] ping is not installed on this machine; nothing was run.")
    else:
        print(f"[ERROR] {e}")
except VibeShieldExecLimitError as e:
    print(f"[KILLED] {e}")

print("\nTrying a command that has no policy: rm -rf tmp")
try:
    safe_exec("rm", ["-rf", "tmp"])
    print("[ERROR] executed (should not happen)")
except VibeShieldCommandInjectionError as e:
    print(f"[BLOCKED] {e}")

# Limits, shown with this Python interpreter registered by absolute path (fixed demo scripts only).
python = {sys.executable: {"allowed_flags": [{"flag": "-c", "value": {"pattern": ".+"}}], "max_args": 2}}

print("\nA program that never exits, with timeout_ms: 500")
try:
    safe_exec(sys.executable, ["-c", "import time;time.sleep(60)"], {"timeout_ms": 500}, python)
    print("[ERROR] finished (should not happen)")
except VibeShieldExecLimitError as e:
    print(f"[KILLED] ({e.limit}) {e}")

print("\nA program that prints without end (default cap: 1 MiB)")
try:
    safe_exec(sys.executable, ["-c", 'import sys;exec("while True: sys.stdout.write(chr(121)*65536)")'], None, python)
    print("[ERROR] finished (should not happen)")
except VibeShieldExecLimitError as e:
    print(f"[KILLED] ({e.limit}) {e}")

print("\n=============================================================")
print("safe_exec() runs an allow-listed program with validated arguments.")
print("It is not a way to evaluate code; never build a policy for a shell or an interpreter")
print("that receives user input.")
print("=============================================================")
