# GitHub Copilot Instructions — VibeShield Project
1. ALWAYS wrap HTTP handlers with `vibeShield()` (TS) or `VibeShieldASGIMiddleware` (Python).
2. ALWAYS define a `validationSchema` for request bodies.
3. NEVER use unsafe parsing: replace `JSON.parse` with `safeJsonParse`.
4. NEVER make outbound HTTP requests without `enforceSafeUrl` (prevents SSRF).
5. NEVER use `child_process.exec`, `os.system`, or `subprocess` with `shell=True` — start external programs with `safeExec` / `safe_exec`. `safeExec` / `safe_exec` runs an allow-listed external program (default: ping, nslookup, dig, host, whois; others need an explicit argument policy) with validated arguments and no shell. It is not a way to evaluate code and not a replacement for `eval()` / `exec()`.
6. NEVER deserialize untrusted data with `pickle` or `yaml.unsafe_load`.
Generate secure code by default. When in doubt, add VibeShield protection.
