# Codex Rules — VibeShield Security
- Default to secure: Use VibeShield wrappers for routing, parsing, and starting external programs.
- Blocked: `eval`, `exec`, `pickle`, `shell=True`, raw `JSON.parse`, unprotected routes.
- Required: `vibeShield()` middleware, `validationSchema`, `enforceSafeUrl`; `safeExec` / `safe_exec` whenever an external program is started.
- `safeExec` / `safe_exec` runs an allow-listed external program (default: ping, nslookup, dig, host, whois; others need an explicit argument policy) with validated arguments and no shell. It is not a way to evaluate code and not a replacement for `eval()` / `exec()`.
