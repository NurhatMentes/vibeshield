# Security Policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub Security Advisories for
[NurhatMentes/vibeshield](https://github.com/NurhatMentes/vibeshield):
**Security** tab -> **Report a vulnerability**
(https://github.com/NurhatMentes/vibeshield/security/advisories/new).

Do not open a public issue or pull request for an unfixed vulnerability. Include the affected package
(TypeScript, Python or both), the version or commit, a minimal reproduction and the impact you expect.
You will get an acknowledgement, and we will keep you informed until a fix is released and credited
(unless you prefer to stay anonymous).

## Supported versions

Only the latest release (and the current `main` branch) receives security fixes.

## Scope

In scope:

- Bypasses of a protection: sanitizer, schema validation, SSRF, CORS, JWT, authorization, password policy,
  prompt shield, command and deserialization guards, crypto helpers, error masking.
- Behaviour that differs between the TypeScript and the Python implementation in a way that lets input pass in one and not the other.
- Leaking submitted values, secrets or stack traces in responses, logs or error messages.
- Algorithmic-complexity problems (regular expressions or loops that take super-linear time on attacker-controlled input).
- Fail-open behaviour where the library should reject.

Out of scope:

- Vulnerabilities in your application code or in third-party dependencies (report those upstream).
- Findings that need a misconfiguration the documentation warns against (for example an empty or hard-coded secret).
- Denial of service through traffic volume that a reverse proxy or rate limiter is expected to absorb.
- Missing detections in the static scanners (`detectRcePatterns`, `detect_rce_patterns`, `detectMissingAuthMiddleware`,
  prompt-injection heuristics). They are **heuristic, best-effort aids** that reduce risk but cannot prove code is safe;
  a false negative there is a normal improvement request, not a vulnerability, unless it contradicts documented behaviour.
- Security of the AI assistant rule templates in `ai-rules/` beyond their content being wrong or misleading.
