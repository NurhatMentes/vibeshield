# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
