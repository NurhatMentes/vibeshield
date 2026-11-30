# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed — repository layout
- The repository is now a monorepo: `vibeshield-ts/` moved to `packages/typescript/` and `vibeshield-python/` to `packages/python/` (history preserved with `git mv`). The package-root public API of both packages is unchanged; deep import paths changed (neither package was published yet).
- Both implementations share one domain tree: `core/{sanitization,validation,auth,network,crypto,ai,exec,errors,cache,scanners}` for pure logic and `adapters/` for framework-facing code. `core` never imports `adapters`; the rule is enforced by `dependency-cruiser` (TypeScript, `npm run lint:arch`) and `import-linter` (Python, `lint-imports`) and guarded by an architecture test in each suite.
- TypeScript: `middleware/ssrf-security`, `safe-exec` and `safe-parser` moved into `core/network` and `core/exec`; `core/security/crypto` became `core/crypto/crypto`; the depth constants moved to `core/sanitization/limits.ts` to remove an import cycle. `package.json` gained an `exports` map, `engines` (Node >= 20), `repository`/`bugs` metadata and a `typecheck` script that also type-checks tests, examples and scripts.
- Python: src layout (`packages/python/src/vibeshield`), `requires-python >= 3.10`, trove classifiers, `py.typed`, SPDX license. `vibeshield.core` (ASGI/WSGI middleware) is now `vibeshield.adapters.middleware`, `vibeshield.logging` is `vibeshield.core.errors.audit_log`, `vibeshield.security` is `vibeshield.core.crypto`, and `vibeshield.middleware.*` split into `vibeshield.adapters.*` (decorators) and `vibeshield.core.{network,exec}` (pure helpers).
- AI assistant rule templates moved from the repository root to `ai-rules/` (see `ai-rules/README.md` for where to copy each file). The repository root `CLAUDE.md` / `AGENTS.md` now describe how to contribute.
- Added `CONTRIBUTING.md`, `SECURITY.md`, `docs/architecture.md`, issue and pull request templates, `.editorconfig`; the CI workflow is now `ci.yml` (Node 20/22, Python 3.10-3.13).

### Security — request validation and wrapper (TypeScript + Python)
- **One validation engine.** `validationSchema` (`vibeShield`) and `validation_schema` (Python middlewares) used a second, weaker validator that ignored `format` (except `email`), `pattern`, `enum`, `allowNull` and `trim`, accepted unknown fields, `NaN` and null array elements. They now run the strict schema validator; `validatePayload` / `validate_payload` remain only as a thin wrapper over it.
- **Fail closed.** With a schema configured, a body that is malformed JSON, not a JSON object, sent with a non-JSON content type, missing on `POST`/`PUT`/`PATCH` or already consumed is answered with `400`; the handler no longer runs unvalidated. `validateRequest` / `@validate_request` used to validate `{}` in these cases.
- Validation covers every method that carries a body (not only `POST`/`PUT`/`PATCH`); `Content-Type` is matched case-insensitively and `application/*+json` counts as JSON.
- Body, query and route params are no longer merged into one object in `validateRequest` / `@validate_request`: a body field could shadow a route param or satisfy a rule meant for the query string.
- Validation errors no longer contain the submitted value (passwords and tokens were echoed in the 400 response), nor the pattern source.
- A schema with an unknown `type`, `format` or rule name, or a rule on the wrong type (`min` on an object), now throws `VibeShieldSchemaError` at setup instead of silently checking nothing.
- Only an object's own fields are considered: `constructor`, `toString` etc. no longer satisfy `required` or slip past the unknown-field whitelist (TypeScript). `enum` is strict in Python (`True` no longer matches `1`).
- Format checks are linear-time and no longer accept a trailing newline in Python. The quadratic e-mail regex on the middleware path (9 s for 80 KB in TypeScript, 12 s for 40 KB in Python) is gone. Python `pattern` rules treat `$` as end of input.
- A `/g` or `/y` RegExp in `pattern` no longer makes results alternate between valid and invalid.
- Python middlewares: an aborted upload no longer spins the event loop forever (`http.disconnect` was ignored); chunked WSGI bodies are processed; a body that fails sanitization, validation or encryption is never forwarded; multipart and binary bodies are passed through byte-for-byte instead of being decoded and rewritten; path parameters and Flask `view_args` (via `protect_flask_app`) are sanitized; `NaN` / `Infinity` / overflowing numbers and duplicate keys can no longer produce a body that differs between parsers.
- Python middlewares never emit a second `http.response.start` / call `start_response` twice without `exc_info`; undecodable query strings and a non-numeric `Content-Length` are a `400`, not an unmasked crash.
- TypeScript wrapper: `req.clone()` returns an equally protected request; `req.formData()` filters field names like JSON keys and sanitizes file names; `nextUrl.searchParams` is sanitized through every accessor (`entries`, `forEach`, `keys`, `values`, `toString`, `size`, `has`) together with `nextUrl.search` and `href`.

### Security — second review round (TypeScript + Python)
- Validation errors are capped: at most 100 per source, then one `Too many validation errors` entry, and validation stops walking the input. A 1 MB array of wrong-typed items used to produce a 41 MB (TypeScript) / 92 MB (Python) 400 response.
- The 400 response no longer repeats the submitted key in the message (`Unknown field is not allowed`) and every reported `field` path is cut to 100 characters plus `…`; a 1 MB key used to come back twice.
- `url` and `email` reject lone surrogates, zero-width and bidirectional control characters, the soft hyphen and fullwidth forms (`http://a／b.com`, `http://exa\u200bmple.com`).
- Non-finite numbers are rejected everywhere, including inside free-form `object` / `array` values (`{"m":{"x":1e999}}`); Python rejects integers outside the IEEE-754 double range like TypeScript does.
- String `pattern`s are compiled with ASCII character classes in Python, as in JavaScript (`^\d{4}$` accepted `１２３４` only in Python); `^[]$]+$` is anchored correctly.
- A body schema with a `required` field rejects a bodiless request on every method except `GET` / `HEAD` / `OPTIONS` (a bodiless `DELETE` used to skip the schema).
- Express-mode `validateRequest` requires a JSON `Content-Type` for an already parsed `req.body` (a form-encoded or `text/plain` body used to pass the JSON schema).
- Query validation runs before the cache lookup: with a custom key generator an invalid query could be answered from the cache.
- `encryptFields` / `crypto_fields` without a usable secret now fail at setup instead of silently leaving the fields in plaintext. Field encryption skips `__proto__` / `constructor` / `prototype` keys (with `sanitizeBody: false` a `__proto__` key became the prototype of the object returned by `req.json()`) and bounds its recursion depth.
- TypeScript wrapper: `req.nextUrl.clone()` returns an equally protected URL (it exposed the raw, un-whitelisted query); every `req.json()` call returns its own deep copy; errors with digest `DYNAMIC_SERVER_USAGE` / `BAILOUT_TO_CLIENT_SIDE_RENDERING` are rethrown like `NEXT_*`.
- Python middlewares:
  - A request with both `Content-Length` and `Transfer-Encoding: chunked` is rejected (`400`). WSGI trusted `Content-Length: 0` while werkzeug handed Flask the unsanitized chunked body.
  - JSON detection follows the frameworks: every `application/…+json` subtype counts as JSON, and a body of any other non-multipart, non-form type that starts with `{` or `[` is buffered and sanitized (it used to bypass sanitization for `await request.json()` / `get_json(force=True)`).
  - WSGI responses are streamed instead of joined (SSE was delivered as one block and an endless generator never answered). ASGI responses with field encryption are released when the final body message arrives, not when the application returns; only JSON responses are buffered.
  - Data written through the WSGI `write()` callable and unknown ASGI message types (`http.response.pathsend`) are no longer dropped while buffering; no response is fabricated for an application that sends nothing.
  - A response is cached only when it was produced completely (a client disconnect used to cache the partial body), `text/event-stream` is never cached, and cached headers are converted to the protocol's type.
  - A raw non-ASCII WSGI `QUERY_STRING` is no longer double-encoded (`é` → `Ã©`); an undecodable one is a `400`.

### Changed (breaking) — second review round
- Unknown-field message is `Unknown field is not allowed` (it used to contain the key); at most 100 errors are reported.
- `Number must be finite` for non-finite numbers inside free-form values; huge integers are `Infinity` for the `number` type in Python.
- Python string patterns are ASCII-only for `\d`, `\w`, `\s`, `\b`; pass a compiled pattern to keep Unicode classes.
- A `DELETE` (or any method but `GET` / `HEAD` / `OPTIONS`) without a body is `400` when the body schema has a required field.
- Express `validateRequest` answers `400` for a parsed body without a JSON content type.
- `vibeShield()` / the Python middlewares throw at setup for `encryptFields` / `crypto_fields` without a non-empty string secret.
- `VibeShieldWSGIMiddleware` returns a generator instead of a one-item list; an error after the first body bytes can no longer be turned into a 500.
- Python: `application/…+json` subtypes and `{` / `[`-prefixed bodies of other content types are now sanitized (and limited by `max_body_bytes`); `text/plain` bodies that do not start with `{` or `[` are streamed without a size limit.

### Changed (breaking) — validation and wrapper
- `validationSchema` / `validation_schema` reject unknown fields and non-JSON bodies with `400`, and the handler receives the validated, whitelisted data. `validationSchema` validates the body only; use the new `querySchema` / `query_schema` for query parameters.
- The 400 response is `{ status, error, message, errors: [{ source, field, message }] }` everywhere (`vibeShield`, the Python middlewares, `validateRequest`). `ValidationError.value` is gone.
- Format rules were tightened or corrected: `uuid` accepts any version (nil, v7); `ipv6` accepts compressed forms; `ipv4` rejects leading zeros; `date` must exist in the calendar and may omit seconds; `url` is http/https only without whitespace, control characters, quotes or credentials and accepts single-label hosts; `phone` needs 7–15 digits; `email` has one documented rule. Results are identical in both languages.
- A `required` string must be non-empty (after `trim`); `Infinity` is not a number; `undefined` array elements are rejected; class instances are not accepted as `object`; string length is counted in Unicode code points; error messages are the same in both languages (Python used to say `got bool`, `must be a dictionary`).
- `validateRequest(schema)` validates the body only and no longer looks at the query string or route params; pass `{ body, query, params }` (Python: `body=`, `query=`, `params=`) to validate them, each against its own schema. Results are exposed separately on `ctx.validated` / `req.validated` (Python: `request.state.validated`, Flask `request.validated`). Query parameters and route params that are not in their schema are dropped instead of causing a 400.
- `@validate_request` raises when it cannot find the request object instead of running the endpoint unvalidated.
- `req.text()` returns the raw request body, never a sanitized copy, so webhook signatures verify. Sanitization applies to `req.json()` and `req.formData()`.
- Framework control-flow errors (a string `digest` starting with `NEXT_`, e.g. `redirect()` / `notFound()`) are rethrown instead of becoming a masked 500. Input that cannot be sanitized (too deep, circular) is a `400`, not a `500`.
- Python middlewares process bodies for every method, reject malformed JSON with `400` when the content type says JSON, forward a JSON body byte-for-byte when sanitization changed nothing, write non-ASCII text unescaped when they do rewrite it, and fix `content-length` after a rewrite. `logging` must be a dict (checked at construction).

### Added
- `querySchema` (TypeScript) / `query_schema` (Python): validates query parameters for every method, converting string values to the schema's `number` / `boolean` types first.
- `max_body_bytes` for the Python middlewares (default 10 MiB) → `413` for larger JSON / form / text bodies.
- The raw request body for signature verification in Python: `scope["vibeshield.raw_body"]` (ASGI) / `environ["vibeshield.raw_body"]` (WSGI).
- `protect_flask_app(app, **options)`; exports `assertValidSchema` / `assert_valid_schema`, `VibeShieldSchemaError`, `validateQueryPairs` / `validate_query_pairs`, `isJsonContentType` / `is_json_content_type` and the format checkers (`isEmail`, `isUrl`, … / `vibeshield.formats`); `validateSchema(data, schema, { unknownFields: 'strip' })`; `pattern` may be a source string.
- `test-vectors/schema-validator.json`: shared schema and query-validation vectors asserted by both test suites (regenerate with `npx vite-node scripts/generate-schema-vectors.ts`).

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
