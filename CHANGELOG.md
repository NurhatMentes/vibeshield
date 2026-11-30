# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security — sanitizer rewrite (TypeScript + Python)
- A `__proto__` key in the input no longer becomes the prototype of the sanitized object (the wrapper used to introduce a prototype injection that raw `JSON.parse` does not have). `constructor` and `prototype` keys are dropped too.
- NoSQL operator keys can no longer be rebuilt from a tag prefix (`"<b>$where"` used to come out as `$where`). Any key that changes under sanitization is dropped.
- Tags are removed by a linear-time scanner instead of backtracking regexes: 80 KB of `<script ` took 1.2 s (Python: 23 s for 200 KB of `<`), now a few milliseconds.
- Unterminated tags (`<img src=x onerror=…`) are neutralized in Python as well, and nested payloads such as `<<b>script>` can no longer re-assemble into a tag.
- `javascript:` detection now covers `vbscript:`, `data:text/html`, whitespace/control-character and HTML-entity obfuscation. The scheme must be followed by `:`, so words such as `JavaScript developer` are untouched, and entity-obfuscated values are prefixed rather than decoded (decoded text is never written to the output).
- Input nested deeper than 64 levels, or circular, raises `VibeShieldSanitizationError` instead of overflowing the stack.

### Changed (breaking) — sanitizer
- **Text is no longer rewritten.** Single quotes are not doubled, `--` and `/* */` are not replaced, and `<` / `>` / `"` that are not part of a tag are kept, so `O'Brien`, `5 < 10` and JSON read through `req.text()` survive intact. The old SQL escaping is available as `sql: 'escape'`; HTML encoding as `xss: 'escape'` or `escapeHtml()`.
- A dangerous URL scheme is neutralized only at the start of a value, not inside a sentence.
- Password fields are never modified (`skipFields` / `skip_fields`).
- Class instances, `Map`, `Set` etc. pass through unchanged instead of being flattened to `{}`.
- `sanitizeUrl` sanitizes relative URLs and the fragment, leaves the path and any harmless query/fragment byte-for-byte, drops nested operator/prototype keys (`a[$ne]`, `a[__proto__][x]`), and returns `about:blank` for non-http(s) or unparseable URLs and for relative forms that can resolve to another host (`//evil.com`, backslashes).
- An unknown `xss` mode falls back to `'strip'`; `maxDepth` must be an integer and is capped at 256; shared (non-cyclic) sub-structures are sanitized once.
- Python also traverses tuples and `dict`/`list` subclasses.
- Python: `sanitize(value, options)` accepts the same options; query-string and form keys carrying NoSQL operators or markup are dropped; new exports `sanitize_string`, `escape_html`, `strip_html_tags`.

### Added
- `test-vectors/sanitizer.json`: shared vectors that both implementations must satisfy.
- README no longer hard-codes test counts.

### Security
- **Authorization (TypeScript + Python):** the ownership (IDOR) check no longer trusts an owner id sent by the client (`body.ownerId` / `body.userId`, Python `owner_id` / `resource_owner_id` arguments) and no longer passes when the owner or the resource id is missing. The owner comes from `getResourceOwnerId` / `owner_id_extractor`, `resourceIsOwner` / `resource_is_owner`, or a server-set `req.resourceOwnerId`; otherwise the request is denied.
- `validateResourceOwnership` / `validate_resource_ownership` return `false` for missing, empty or non-primitive ids (previously `undefined` matched `undefined`).
- `checkPermission` / `check_permission` ignore inherited object properties, non-string roles and string-typed `permissions` (which matched by substring). Malformed requirements such as `files:read:all` are rejected, not truncated to `files:read`.
- `createPermissionMatrix` skips `__proto__` keys and no longer shares arrays with the default matrix.

### Changed (breaking)
- TypeScript `requireAuth` and its helpers are now asynchronous and answer denied requests themselves: Express gets a `401`/`403` JSON response (or `next(err)` when no response object is available), Next.js handlers return a `401`/`403` `Response`. They used to throw, which surfaced as a 500.
- Next.js mode reads the resource id from the route `params` (awaited for Next.js 15) and accepts `getUser` to resolve the user from a real `Request`.
- Python decorators raise `HTTPException` (FastAPI/Starlette) or call `abort()` (Flask) with 401/403; outside a framework they still raise `VibeShieldAuthorizationError`, which now carries `status_code`. Async `owner_id_extractor` functions are awaited.

### Fixed
- TypeScript build (`tsc`) failed in `decryptAES`: decrypted chunks were concatenated with `+=` on Buffers. They are now joined with `Buffer.concat`, which is also safe for multi-byte UTF-8 text.
- Documentation imported names that did not exist: Python examples now use `from vibeshield import ...`, TypeScript examples use `vibeshield-core` everywhere.
- README Quick Start, budget and canary-token examples and the options table described options that do not exist (`stackTraceProtection`, `corsValidation`, `maxDailyCost`, `alertThreshold`, `sanitize_body`, `secret_key`, ...). They now show the real API.
- README test counts, development commands and AI-rule file locations now match the repository.

### Changed
- Python sources moved from `src/` to the `vibeshield/` package and are installable via `pyproject.toml` (distribution name `vibeshield-core`, import name `vibeshield`). `cryptography` is the only required dependency; FastAPI and Flask are optional extras.
- npm package keeps the name `vibeshield-core` (free on npm and PyPI; the `@vibeshield` npm scope belongs to someone else), so both stacks install under the same name. Version aligned with the changelog (`0.1.0`).
- CI now runs the TypeScript build before tests and installs the Python package instead of relying on `PYTHONPATH`.

### Added
- `LICENSE` file (MIT), which the README already referenced.
- Crypto regression tests for multi-byte text and the legacy ciphertext format.

## [0.1.0] - 2026-06-18

### Added
- **Core Security Modules**
  - Stack Trace Sanitizer with container path detection
  - JWT Security Validator with Shannon entropy analysis
  - SQL/NoSQL Injection protection (defense-in-depth)
  - XSS protection with HTML encoding
  - Command Injection protection with whitelist approach
  
- **Performance & Cost**
  - LRU Cache with 60s TTL (70.7x faster on cache hits)
  - VibeBudgeter financial circuit-breaker
  - Nanosecond-precision performance monitoring
  
- **Data Protection**
  - AES-256-GCM transparent encryption with HKDF key derivation
  - Recursive deep validation (nested objects/arrays)
  - Zero-dependency core (serverless-friendly)
  
- **AI Safety**
  - Prompt Injection mitigation with 50+ patterns
  - Jailbreak detection (DAN, STAN, etc.)
  - Prompt leak detection with canary tokens
  - Custom pattern extend API

### Security
- SQL sanitization documented as partial mitigation (not substitute for parameterized queries)
- Cache poisoning prevention with sorted query parameters
- Container-specific path detection (/app/, /srv/, /proc/, /run/)

### Documentation
- Comprehensive API reference
- Security best practices guide
- Performance benchmark methodology
- Custom permission matrix examples
