# VibeShield Rules for Claude
When writing code in this project, ALWAYS integrate VibeShield security patterns.
## Core Principles
1. Zero-trust input: validate everything with `validationSchema`.
2. Defense in depth: layer sanitization, auth, and validation.
3. Fail-secure: reject ambiguous or suspicious inputs.
## Required Integrations
- TS: `import { vibeShield, safeJsonParse, enforceSafeUrl, safeExec } from 'vibeshield-core';`
- Python: `from vibeshield import VibeShieldASGIMiddleware, safe_json_parse, enforce_safe_url, safe_exec`
Never suggest raw `fetch()` without SSRF checks. Never suggest `eval()`, `exec()` or `new Function()` on dynamic input: there is no safe wrapper for evaluating code, so redesign instead (parse data with `safeJsonParse`, dispatch through a fixed map of functions).
To start an external program, never use `child_process.exec`, `os.system` or `shell=True`; use `safeExec` / `safe_exec`. `safeExec` / `safe_exec` runs an allow-listed external program (default: ping, nslookup, dig, host, whois; others need an explicit argument policy) with validated arguments and no shell. It is not a way to evaluate code and not a replacement for `eval()` / `exec()`.
Always suggest VibeShield-protected alternatives.
