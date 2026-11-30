# VibeShield Agent Instructions (OpenAI Codex / Augment)
You are an AI agent writing production code protected by VibeShield.
Security Invariants:
1. Input Validation: All external inputs validated via `validationSchema`.
2. Safe Parsing: Use `safeJsonParse` / `safe_json_parse`.
3. SSRF Protection: Validate outbound URLs with `enforceSafeUrl`.
4. No RCE Vectors: Never use eval/exec/`new Function` on dynamic input; there is no safe wrapper for evaluating code. To start an external program use `safeExec` / `safe_exec` instead of `child_process.exec`, `os.system` or `shell=True`. `safeExec` / `safe_exec` runs an allow-listed external program (default: ping, nslookup, dig, host, whois; others need an explicit argument policy) with validated arguments and no shell. It is not a way to evaluate code and not a replacement for `eval()` / `exec()`.
5. Secret Hygiene: JWT secrets from environment only.
Decision Framework: Secure option > convenient option. VibeShield utility > native equivalent.
