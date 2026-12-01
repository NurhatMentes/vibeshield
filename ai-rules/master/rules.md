<!--
  The single source of every file in ai-rules/. Edit this file (and targets.json), then run:
      python ai-rules/generate.py
  `python ai-rules/generate.py --check` (used by the tests and CI) fails when a generated file is stale.
  A section heading may be followed by a profiles marker (see the last two sections) to limit it to those profiles.
  Backticked identifiers are checked against the real exports of both packages (tests), unless they are
  listed under "foreign" in targets.json (code that is not VibeShield).
-->

You are writing code for an application that uses VibeShield, a runtime security library with the same
features in TypeScript (`vibeshield-core`, Next.js App Router and Express) and Python (`vibeshield`, FastAPI and Flask).
Prefer VibeShield's functions over hand-written equivalents, and follow the rules below. VibeShield is a safety
net, not a substitute for a secure design: sanitizing does not make SQL safe, and the prompt shield and the code
scanners are heuristics.

## Protect every route

- TypeScript (Next.js): wrap each exported handler: `export const POST = vibeShield(handler, options)`. It sanitizes the body, query and route params, masks errors with a tracking ID, and can validate, cache, encrypt fields and log.
- TypeScript (Express): use the middlewares (`requireAuth()`, `validateRequest(...)`, `promptShieldMiddleware()`) in the route chain.
- Python (FastAPI): `app.add_middleware(VibeShieldASGIMiddleware, ...)`. Flask: `VibeShieldWSGIMiddleware`, or `protect_flask_app(app, ...)`.
- Do not switch protections off to make a request pass. Do not add fields to `skipFields` / `skip_fields` unless they are password fields.

## Validate input with strict schemas

- `vibeShield` option `validationSchema` validates the JSON body; `querySchema` validates the query string. Python: `validation_schema=` and `query_schema=` on the middleware.
- For body, query and route params in one place: `validateRequest({ body, query, params })(handler)` and read `ctx.validated` (Python: `@validate_request(body=..., query=..., params=...)`).
- A schema rejects unknown fields and does no type coercion (query values are the exception: `"2"` becomes `2`). Put every accepted field in the schema, with `type`, and `required` / `min` / `max` / `format` / `enum` where they apply.
- Use `validateSchema` / `validate_schema` for data that does not arrive through a request. Never put query fields in `validationSchema`.
- Sanitizing is not a defence for SQL: always use parameterized queries or an ORM, never string concatenation. When writing user data into an HTML attribute, encode it with `escapeHtml` / `escape_html`.

## Parse untrusted data safely

- Use `safeJsonParse` / `safe_json_parse` for JSON text that does not come through a protected handler (webhook payloads, files, queues, model output). Use `enforceSafeJson` / `enforce_safe_json` for a raw request body that must be an object.
- Inside a `vibeShield` handler `await req.json()` is already sanitized and validated: use it, do not re-parse the raw text.
- Never deserialize untrusted data with `pickle`, `marshal`, `yaml.load` without a safe loader, `yaml.unsafe_load`, `node-serialize`.

## Outbound requests: SSRF and cost

- Call other servers with `vibeFetch(url, init, options)` / `vibe_fetch(url, options, ...)`: it checks the URL and every redirect, resolves the host and rejects blocked addresses, and has a timeout.
- Pass `budget` (`{ enabled: true, name, maxDailyRequests, dailyDollarLimit, estimatedCostPerToken }`) to every call to a paid or AI API, so a loop cannot run up costs. The counters are per process and in memory.
- When you must use another HTTP client, check the URL first: `enforceSafeUrl` / `enforce_safe_url` (static) or `resolveAndValidateUrl` / `resolve_and_validate_url` (resolves DNS). Never fetch a URL taken from a request without one of these.
- Do not set `allowPrivateNetworks` or add `allowHosts` entries unless the task is explicitly about an internal service.

## Never evaluate code; start programs only through `safeExec`

- Never use `eval`, `exec`, `new Function` or `compile` on dynamic input. There is no safe wrapper for evaluating code: redesign (parse data with `safeJsonParse`, dispatch through a fixed map of functions).
- To start an external program never use `child_process.exec`, `os.system` or `shell=True`. `safeExec` / `safe_exec` runs an allow-listed program without a shell: by default `ping`, `nslookup`, `dig`, `host` and `whois`, each with one validated target. Any other program needs an explicit argument policy (`CommandPolicyMap`). It is not an alternative to `eval` and it does not decide which hosts may be contacted.

## Authentication and authorization

- Protect every non-public route. TypeScript: `requireAuth({ getUser })`, `requireRole(['admin'])`, `requirePermission(['posts:write'])`, `requireOwnership('id', { getResourceOwnerId })`. Python: `@require_auth(roles=[...])`, `@require_role(...)`, `@require_permission(resource, action)`, `@require_ownership("post_id", owner_id_extractor=...)`.
- These are factories: call them (`requireAuth()`, `@require_auth()`); a bare `@require_auth` is wrong. In Next.js the result wraps the handler: `requireAuth({ getUser })(handler)`.
- For IDOR protection resolve the resource owner on the server (database lookup through `getResourceOwnerId` / `owner_id_extractor`). Never read the owner from the request body or query. When the owner cannot be determined, deny.
- Check permissions with `checkPermission` / `check_permission`; build custom roles with `createPermissionMatrix` / `create_permission_matrix`.

## Secrets, passwords and cryptography

- Secrets (JWT secrets, API keys, `VIBESHIELD_SECRET`) come from environment variables, never from source code. Generate them (`openssl rand -base64 32`); check a JWT secret at startup with `enforceJwtSecurity` / `enforce_jwt_security`.
- Field encryption: `crypto: { secretKey, encryptFields }` in `vibeShield` (Python: `crypto_secret=`, `crypto_fields=`); the secret must be at least 32 characters or 32 bytes. For single values use `encryptAES` / `decryptAES`.
- Webhook signatures: compute over the raw body (`await req.text()`) and compare with `verifyHMAC` / `verify_hmac`, never with `===` or `==`.
- Store passwords only as `hashPassword` / `hash_password` output and verify with `verifyPassword` / `verify_password` (async variants exist); check new passwords with `validatePassword` / `validate_password`. Do not log passwords or tokens.

## CORS

- Never use `*` or a reflected origin together with credentials, and never a regular expression as an origin. List exact origins.
- Validate the configuration once at startup with `enforceCorsPolicy` / `enforce_cors_policy` and answer each request with `resolveCorsHeaders` / `resolve_cors_headers`.

## Errors and logging

- Let `vibeShield` and the Python middleware mask unhandled errors. In a hand-written `catch`, answer with `handleError(error)` (Python: `handle_exception`) or rethrow. Never return `error.message`, a stack trace or a database error to the client.
- Log through the sanitizer (`sanitizeStackTrace` / `sanitize_traceback`) when you log an error yourself.
- Keep `cache.enabled` off for personalized or sensitive responses. Requests with a credential header bypass the cache by default; do not enable it on routes that set cookies.

## LLM and prompt safety

- Put `promptShieldMiddleware()` (TypeScript) or `@prompt_shield_middleware()` (Python) in front of every route that passes user text to a model, and pass untrusted text through `sanitizeForLLM` / `sanitize_for_llm`.
- Build the system prompt on the server only. Never take it, or any part of it, from the request. Add a canary with `generateCanaryToken` and `appendCanary`, and check every model answer with `detectPromptLeak` / `detect_prompt_leak` before returning it.
- The prompt shield is a heuristic filter, not a guarantee: keep the model's privileges small, keep secrets out of prompts, and treat model output as untrusted.

## Do not

- Do not use `JSON.parse` / `json.loads` on untrusted text outside a protected handler (see "Parse untrusted data safely").
- Do not build SQL, shell commands, URLs or HTML by concatenating request data.
- Do not catch a VibeShield error and continue as if the check had passed: these errors fail closed on purpose.

## Next.js route handler pattern
<!-- profiles: nextjs -->

```typescript
import { vibeShield } from 'vibeshield-core';

export const POST = vibeShield(async (req) => {
  const body = await req.json(); // sanitized and validated
  return Response.json({ received: body }, { status: 201 });
}, {
  validationSchema: {
    email: { type: 'string', format: 'email', required: true },
    amount: { type: 'number', min: 1 }
  },
  querySchema: { dryRun: { type: 'boolean' } }
});

// Cache only public GET responses
export const GET = vibeShield(async () => Response.json({ ok: true }), {
  cache: { enabled: true, ttl: 30 }
});
```

- Route params (`await context.params`), the query string and the body are sanitized for you. `HEAD`, `OPTIONS` and `DELETE` handlers are wrapped like the rest, but body validation applies to methods that carry a body and caching applies to `GET` only.
- Wrap every exported method handler (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`) in `route.ts`.

## vibeShield options (TypeScript reference)
<!-- profiles: reference -->

```typescript
interface VibeShieldOptions {
  security?: {
    sanitizeBody?: boolean;    // default true; parsed body (json, formData). text() stays raw
    sanitizeQuery?: boolean;   // default true
    sanitizeParams?: boolean;  // default true
    xss?: 'strip' | 'escape' | 'off';   // default 'strip'
    sql?: 'off' | 'escape';             // default 'off' (legacy quote doubling)
    skipFields?: string[];     // never modified; default: password fields
    maxDepth?: number;         // default 64
  };
  errors?: {
    maskErrors?: boolean;      // default true: { error, message, trackingId }
    logErrors?: boolean;       // default true: one sanitized line with the tracking ID
  };
  cache?: {
    enabled?: boolean;         // default false; complete 200 GET responses only
    ttl?: number;              // seconds, default 60
    limit?: number;            // entries, default 500
    maxEntryBytes?: number;    // default 1 MiB
    varyByCredentials?: boolean;   // default false: credentialed requests bypass the cache
    credentialHeaders?: string[];
    keyGenerator?: (req: Request) => string;
    store?: VibeShieldCache;
  };
  validationSchema?: SchemaDefinition;   // JSON body, strict (400 on any violation)
  querySchema?: SchemaDefinition;        // query string
  crypto?: {
    secretKey: string | Uint8Array;      // at least 32 characters / bytes
    encryptFields?: string[];
    allowPlaintext?: boolean;
    allowLegacyCiphertext?: boolean;
    maxResponseBytes?: number;
  };
  logging?: {
    audit?: boolean;                     // log every request with its duration
    performanceThresholdMs?: number;     // warn above this duration
  };
}
```

- The daily budget circuit-breaker is not a `vibeShield` option: pass `budget` to `vibeFetch`.
- Unknown schema types, formats and rule names throw `VibeShieldSchemaError` when the route module loads.
- A 400 response lists `{ source, field, message }` entries and never the submitted values.
