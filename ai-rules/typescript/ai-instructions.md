# VibeShield: AI Integration & Instruction Sheet

This document serves as a contextual guide for LLMs and AI coding assistants (like Cursor, Copilot, ChatGPT, Claude) working on this codebase.

## What is VibeShield?

VibeShield is an Aspect-Oriented Programming (AOP) styled middleware interceptor layer for Next.js App Router API Routes (`route.ts`). It automatically performs:
1. **Input Sanitization**: Cleanses request body, request query, and dynamic route parameters of HTML tags (XSS), SQLi strings, and NoSQL operator scripts (e.g., MongoDB `$gt`).
2. **GET Response Caching**: Optional in-memory LRU cache, one per `vibeShield()` call. Only complete, fresh `200` responses without `Set-Cookie` / `Cache-Control: no-store | private | no-cache` are stored; requests with a credential header (`Authorization`, `Cookie`, `X-Api-Key`, ... see `cache.credentialHeaders`) bypass it unless `cache.varyByCredentials` is set. Do not enable it on routes that set cookies.
3. **Global Exception Masking**: Intercepts unhandled errors, logs the sanitized stack trace to the console, and returns a safe `VS-XXXXXXXX` tracking code to the user.

---

## Usage Syntax

When generating endpoints, export route handlers by passing them directly into `vibeShield()`:

```typescript
import { vibeShield } from 'vibeshield-core';
import { NextResponse } from 'next/server';

export const POST = vibeShield(async (req, context) => {
  // Safe to read: XSS & injection patterns are pre-sanitized in req.json()
  const payload = await req.json();
  
  return NextResponse.json({ success: true, payload });
}, {
  security: {
    sanitizeBody: true,
    sanitizeQuery: true
  }
});
```

---

## Configuration API Options

The second parameter of `vibeShield(handler, options)` accepts:

```typescript
export interface VibeShieldOptions {
  security?: {
    sanitizeBody?: boolean;   // Sanitize parsed body (json, formData). text() is always the raw body. Defaults to true.
    sanitizeQuery?: boolean;  // Sanitize query params in URL. Defaults to true.
    sanitizeParams?: boolean; // Sanitize Next.js dynamic params. Defaults to true.
  };
  cache?: {
    enabled?: boolean;        // Enable LRU cache. Defaults to false.
    ttl?: number;             // TTL in seconds (positive, at most one year). Defaults to 60.
    limit?: number;           // Max entries (positive integer). Defaults to 500.
    maxEntryBytes?: number;   // Largest cached body. Defaults to 1 MiB.
    varyByCredentials?: boolean; // Cache requests with a credential header per credential instead of bypassing. Defaults to false.
    credentialHeaders?: string[]; // Headers that identify the caller. Defaults to authorization, cookie, proxy-authorization, x-api-key, x-auth-token, x-csrf-token.
    keyGenerator?: (req: Request) => string; // Optional custom key builder (default: method + host + path + sorted query).
    store?: VibeShieldCache;  // Share one cache between handlers (default: one cache per vibeShield() call).
  };
  errors?: {
    maskErrors?: boolean;     // Mask error output with standard JSON. Defaults to true.
    logErrors?: boolean;      // Log the sanitized error stack (secrets, paths, IPs redacted) to the server console. Defaults to true.
  };
  validationSchema?: SchemaDefinition; // Strict schema for the JSON body. Invalid, malformed or non-JSON bodies get 400.
  querySchema?: SchemaDefinition;      // Schema for the query string (every method). "2" -> 2, "true" -> true before checking.
}
```

## Validation Rules

- Use `validationSchema` for request bodies and `querySchema` for query parameters. They are separate; never put query fields in `validationSchema`.
- A field rule is `{ type, required?, min?, max?, format?, pattern?, enum?, trim?, allowNull?, schema?, elementSchema? }` with `type` one of `string | number | boolean | object | array` and `format` one of `email | uuid | url | ipv4 | ipv6 | date | phone`. An unknown `type`, `format` or rule name throws `VibeShieldSchemaError` when the route module loads.
- Unknown body fields are rejected. `req.json()` returns the sanitized, validated data; `req.text()` returns the raw body (use it for webhook signatures).
- 400 responses contain `{ source, field, message }` entries and never the submitted values.
- For body + query + route params in one place use `validateRequest({ body, query, params })(handler)` and read `ctx.validated`.

---

## Sanitizer Internals

AIs should be aware of the following sanitization rules:
- **XSS**: HTML tags are removed (`<script>`/`<style>` with their content). A value that starts with `javascript:`, `vbscript:` or `data:text/html` is rewritten to `unsafe-protocol:`. Ordinary text (`5 < 10`, quotes) is not changed; use `escapeHtml()` when writing into HTML attributes.
- **SQLi**: Not rewritten by default — always use parameterized queries. `security.sql: 'escape'` enables legacy quote doubling.
- **NoSQL / prototype pollution**: Keys that begin with `$`, and `__proto__` / `constructor` / `prototype`, are removed. Password fields are never modified.

## Exception Handling Internals

- Returns status `500`.
- Format:
  ```json
  {
    "error": "Internal Server Error",
    "message": "An unexpected error occurred. Reference: VS-XXXXXXXX",
    "trackingId": "VS-XXXXXXXX"
  }
  ```
- Dev debug tracking: Search server logs for the matching `VS-XXXXXXXX` code to see the sanitized stack trace.
