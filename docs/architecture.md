# Architecture

VibeShield is one library implemented twice: TypeScript (`packages/typescript`) and Python
(`packages/python`). Both follow the same layering and the same domain folders, so a
protection has the same name and the same place in each language.

## Layers

```
        +--------------------------------------------------+
        |  adapters/   framework-facing code               |
        |  Next.js wrapper, Express/Next middlewares,      |
        |  ASGI/WSGI middleware, Flask/FastAPI decorators  |
        +------------------------+-------------------------+
                                 | may import
                                 v
        +--------------------------------------------------+
        |  core/<domain>/   pure, framework-independent    |
        |  logic: no HTTP framework, no node_modules       |
        |  package (TypeScript), no web framework (Python) |
        +--------------------------------------------------+
                  ^
                  | (TypeScript only) shared option/result types
              types/
```

The rule is one-directional: **adapters import core, core never imports adapters.** In addition:

- TypeScript: nothing under `src/core` or `src/adapters` imports a `node_modules` package (Node built-ins are fine),
  and `src` has no circular imports. Checked by `dependency-cruiser` (`.dependency-cruiser.cjs`).
- Python: `vibeshield.core` does not import `fastapi`, `starlette`, `flask` or `werkzeug`, not even lazily
  inside a function. Checked by `import-linter` (`[tool.importlinter]` in `pyproject.toml`).

Both checks run in CI and as part of the unit suites (`tests/architecture.test.ts`, `tests/test_architecture.py`).

## Domain folders

| Folder | Responsibility |
|--------|----------------|
| `core/sanitization` | Deep sanitizing of strings, objects and URLs (XSS, injection operators, prototype-pollution keys). |
| `core/validation` | The one schema validator, format checks, per-source request validation. |
| `core/auth` | Authorization checks and permission matrices, JWT secret validation and enforcement, password policy. |
| `core/network` | SSRF protection and `enforceSafeUrl`, CORS validation, enforcement and per-request header resolution, budget-guarded `vibeFetch`. `ip-classifier` is the one place that parses IP literals and decides which range an address belongs to (SSRF, CORS origins, stack sanitizer). |
| `core/crypto` | HMAC helpers, password hashing, AES-256-GCM value and field encryption (ciphertext format `vs2:`, pinned by `test-vectors/crypto.json`). |
| `core/ai` | Prompt-injection shield and canary tokens, daily request/cost budget tracker. |
| `core/exec` | Command allow-list with per-command argument policies, `safeExec` (bounded execution of an allow-listed program), safe JSON/deserialization helpers. |
| `core/errors` | Error masking, stack-trace sanitizing, audit and performance logging, tracking IDs, production/development detection. |
| `core/cache` | In-memory response cache with TTL (`cache`), and its framework-independent decisions: key, credential rule, `Vary`, what may be stored (`cache-policy` / `cache_policy`). |
| `core/scanners` | Heuristic static code scanners (RCE patterns). They are best-effort, not proofs. |
| `adapters/next` (TS) | `vibeShield()` wrapper for Next.js App Router handlers. |
| `adapters/http` (TS) | Dual-mode Express/Next middlewares: authorization, request validator, password validator, prompt shield. |
| `adapters` (Python) | ASGI/WSGI middleware (`middleware.py`), the framework-independent request pipeline (`request_pipeline.py`), and the FastAPI/Flask decorators. |

TypeScript keeps one file per module with kebab-case names; Python uses the same names in snake_case
(`audit_log.py` is the Python counterpart of `logging.ts`; it is not called `logging.py` because that shadows the standard library).

## Request flow

### TypeScript: `vibeShield(handler, options)`

1. Start the audit timer when `logging` is configured.
2. Validate the query string against `querySchema` (fail closed: `400`).
3. For `GET` with `cache.enabled`, build the cache key (none for requests with a credential header unless `varyByCredentials`, and none for conditional, `Range` or body-carrying requests) and return a cached response if present. The cache belongs to this `vibeShield()` call.
4. Sanitize route params (`context.params`).
5. Wrap the request in a sanitizing proxy: `url`/`nextUrl`, `json()`, `text()`, `formData()` and `clone()` all return sanitized data.
6. Read and validate the body against `validationSchema`; encrypt configured fields (`crypto.encryptFields`).
7. Call the handler.
8. Decrypt configured fields in a JSON response; hand a cacheable `200` `GET` response to the cache, which copies the body while the client reads it and stores it once it was read completely.
9. Any thrown error goes through `handleError`: logged server-side as one sanitized line (stack trace and `cause` chain), returned to the client as `{ error, message, trackingId }` with a `VS-XXXXXXXX` tracking ID.
10. Log the audit line / performance warning.

### Python: ASGI/WSGI middleware

`VibeShieldASGIMiddleware` and `VibeShieldWSGIMiddleware` only know their protocol (reading the body, writing the response).
Every decision lives in `adapters/request_pipeline.py`, written once for both:

1. Reject ambiguous framing and oversized bodies; decide per content type whether to buffer (JSON, form) or pass through (multipart, binary).
2. `process_query` sanitizes and validates the query string; path parameters are sanitized.
3. `process_body` parses, sanitizes, validates and encrypts the body; a body that cannot be processed is never forwarded.
4. For cacheable `GET` requests the middleware instance's cache is consulted first (same key and credential rule as TypeScript).
5. The application runs; JSON responses are decrypted when needed, complete cacheable responses are stored (`CacheCapture`).
6. Exceptions are masked through `core/errors` (same `{ error, message, trackingId }` body as TypeScript); the audit log records method, path, status and duration.

## Adding a new protection

1. **Core module in both languages.** Create it in the matching `core/<domain>/` folder of `packages/typescript/src` and
   `packages/python/src/vibeshield`, with the same name, options and decisions. Keep it free of framework imports.
   Export the public names from `src/index.ts` and `vibeshield/__init__.py`, and add a one-line description of each to
   `docs/api-descriptions.json` (then `make docs` regenerates `docs/api-typescript.md` and `docs/api-python.md`).
2. **Shared vectors.** If the behaviour must match across languages, add cases to a file in `test-vectors/`
   (regenerate with `packages/typescript/scripts/generate-schema-vectors.ts` where a generator exists) and load it from both suites.
3. **Adapter wiring.** If the protection needs a framework hook, add it in `adapters/` (`adapters/http` or `adapters/next`
   in TypeScript, `adapters/` in Python) and call the core function from there.
4. **Tests.** Write the failing test first in both languages: normal cases, evasion attempts, fail-closed behaviour and
   "no submitted value in the error". `npm run lint:arch` and `lint-imports` must stay green.
5. **Docs and changelog.** Document the option in the README (its code samples are compiled or run by the test suites),
   add an example under `examples/` (every example runs in CI and must exit 0), mention the feature in
   `ai-rules/master/rules.md` when assistants should use it, and add an entry under `[Unreleased]` in `CHANGELOG.md`.
