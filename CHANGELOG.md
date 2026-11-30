# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
