# 🛡️ VibeShield

**Runtime security engine for AI-generated applications**

> 🚀 **Lightweight, enterprise-grade protection layer for Next.js (TypeScript) and Python (FastAPI/Flask)**
>
> Harden AI-generated code before those mistakes reach production.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.0+-blue.svg)](https://www.typescriptlang.org/)
[![Python](https://img.shields.io/badge/Python-3.10+-green.svg)](https://www.python.org/)
[![CI](https://github.com/NurhatMentes/vibeshield/actions/workflows/ci.yml/badge.svg)](https://github.com/NurhatMentes/vibeshield/actions)
[![Dual Stack](https://img.shields.io/badge/Stack-TS%20%2B%20Python-purple.svg)]()

---

## The Hidden Cost of Vibe Coding

Modern AI coding assistants (Cursor, Claude, GitHub Copilot, Windsurf) can generate working applications in minutes.

**They can also silently ship:**

| Category | Hidden Dangers |
|----------|----------------|
| 🔓 **Injection Attacks** | SQL/NoSQL injection, XSS, Command Injection, RCE |
| 🌐 **Network Attacks** | SSRF to AWS metadata, IP bypass attacks, IDN homographs |
| 🔑 **Auth Failures** | Weak JWT secrets, missing RBAC, IDOR vulnerabilities |
| 📦 **Data Leaks** | Exposed stack traces, insecure deserialization (pickle), prototype pollution |
| 💸 **Cost Explosions** | Recursive API loops, runaway AI calls, unbounded queries |
| ⚙️ **Misconfigs** | Wildcard CORS, shell=True execution, permissive schemas |

**VibeShield** is a lightweight runtime protection layer (zero runtime dependencies in TypeScript, only `cryptography` in Python) that detects and blocks all of these — while also multiplying your performance and keeping costs under control.

---

## 🎯 Hidden Gems — Features You Won't Find Elsewhere

VibeShield includes advanced security features rarely found in competing libraries:

### 🔐 HKDF Key Derivation
Unlike libraries that use direct SHA-256 hashing, VibeShield uses **HKDF (HMAC-based Key Derivation Function)** with random salt for encryption keys. This prevents brute-force attacks and ensures each encryption uses a unique key.

### 🕵️ Canary Token Prompt Leak Detection
Detect when AI models leak system prompts by injecting **canary tokens** into prompts. If the canary appears in the response, you know the prompt was leaked.

```typescript
import { generateCanaryToken, detectPromptLeak } from 'vibeshield-core';

const canary = generateCanaryToken();          // embed this in your system prompt
const result = detectPromptLeak(llmResponse, [canary]);
if (result.leaked) {
  console.error('⚠️ Prompt leak detected!');
}
```

### ⏱️ Timing-Safe HMAC Comparison
Prevent timing attacks with constant-time HMAC comparison. Unlike `===` comparison, this prevents attackers from guessing tokens based on response time differences.

### 📊 Nanosecond Performance Monitoring
Track endpoint performance with nanosecond precision using `process.hrtime.bigint()`. Identify slow endpoints before they impact users.

### 💸 Financial Circuit-Breaker
Automatically stop runaway AI costs with VibeBudgeter. Set a daily request or dollar limit; once it is reached, `vibeFetch` blocks further outbound calls until the next UTC day.

```typescript
import { vibeFetch } from 'vibeshield-core';

await vibeFetch('https://api.example.com/v1/chat', init, {
  budget: {
    enabled: true,
    maxDailyRequests: 1000,
    dailyDollarLimit: 10.00,        // USD per UTC day
    estimatedCostPerToken: 0.00001  // read from the response's usage.total_tokens
  }
});
```

These features are typically found only in enterprise security platforms, now available in a lightweight, open-source package.

---

## ✨ Why VibeShield?

- 🛡️ **15 Security Modules** — Comprehensive protection across all attack vectors
- 🧪 **Tested on both stacks** — Every module has a TypeScript and a Python suite, and shared test vectors prove both produce identical results
- 🎯 **Zero Dependencies** — The TypeScript core has no runtime dependencies; the Python core needs only `cryptography`. Minimal supply-chain risk, serverless-friendly cold starts
- 💸 **VibeBudgeter** — Financial circuit-breaker for AI/API costs
- 🤖 **AI Assistant Native** — Ships with rules files for Cursor, Claude, Copilot, Windsurf & more

---

## 📦 Installation

> ⚠️ **Note:** VibeShield is currently in pre-release. npm/PyPI packages coming soon!
> For now, install directly from GitHub or use local development setup.

### TypeScript / Next.js

```bash
npm install vibeshield-core
# or
pnpm add vibeshield-core
# or
yarn add vibeshield-core
```

### Python / FastAPI-Flask

```bash
pip install vibeshield-core
# or
poetry add vibeshield-core

# Framework extras (optional)
pip install "vibeshield-core[fastapi]"   # or [flask]
```

> The Python package is imported as `vibeshield` (`from vibeshield import ...`). Its only required runtime dependency is `cryptography` (AES-256-GCM); FastAPI and Flask are optional extras.

### Python Development Setup

Since the package is not yet published to PyPI, clone the repository and install dependencies:

```bash
git clone https://github.com/NurhatMentes/vibeshield.git
cd vibeshield/packages/python

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate

# Editable install with dev dependencies (pytest, FastAPI, Flask, httpx...)
pip install -e ".[dev]"
```

Dependencies are declared once in `pyproject.toml`; `requirements-dev.txt` simply points to the `dev` extra.

---

## 🚀 Quick Start (60 seconds)

### TypeScript — Next.js App Router

```typescript
import { vibeShield } from 'vibeshield-core';

export const POST = vibeShield(async (req) => {
  const data = await req.json();
  await db.payment.create({ data });
  return Response.json({ status: 'success', data });
}, {
  security: { sanitizeBody: true, sanitizeQuery: true, sanitizeParams: true },
  errors: { maskErrors: true, logErrors: true },
  cache: { enabled: true, ttl: 60 },
  validationSchema: {
    email: { type: 'string', format: 'email', required: true },
    amount: { type: 'number', min: 1 }
  },
  crypto: {
    secretKey: process.env.VIBESHIELD_SECRET!,
    encryptFields: ['creditCard', 'ssn']
  },
  logging: { audit: true, performanceThresholdMs: 200 }
});
```

> JWT secret validation, CORS validation, RCE detection, SSRF, command, authorization, password and prompt protections are separate functions/middlewares (see **Security Modules** below) — they are not switched on through `vibeShield` options. The budget circuit-breaker is applied through `vibeFetch`.

### Python — FastAPI

```python
from fastapi import FastAPI
from vibeshield import VibeShieldASGIMiddleware

app = FastAPI()

app.add_middleware(
    VibeShieldASGIMiddleware,
    cache_enabled=True,
    cache_ttl=60,
    validation_schema={
        "email": {"type": "string", "format": "email", "required": True},
        "amount": {"type": "number", "min": 1}
    },
    crypto_secret="your-32-byte-secret-key",
    crypto_fields=["credit_card", "ssn"],
    logging={"audit": True, "performance_threshold_ms": 200}
)
```

Body and query sanitization and error masking are always on in the Python middleware. Flask apps use `VibeShieldWSGIMiddleware` with the same arguments, or `protect_flask_app(app, ...)`, which also sanitizes route parameters (`view_args`).

What the Python middleware does with a request body:

| Body | Handling |
|------|----------|
| `application/json` and any `application/…+json` subtype (any letter case; deliberately as loose as the frameworks: `application/a+b+json`, `application/*+json`), any method | Parsed strictly (`NaN`, `Infinity`, overflowing numbers and malformed JSON → `400`), sanitized, validated, encrypted. Forwarded byte-for-byte when nothing changed. |
| `application/x-www-form-urlencoded` | Keys and values sanitized. |
| `multipart/*` | Streamed through untouched, never buffered. |
| Any other type, or none | The first meaningful byte decides. A body that starts with `{` or `[` is buffered and, if it parses as JSON, sanitized (frameworks parse JSON regardless of the content type: `await request.json()`, `get_json(force=True)`); if it does not parse it is forwarded byte-for-byte. Everything else keeps streaming untouched. |

- A body that cannot be sanitized or validated is **never forwarded**: the client gets `400`.
- Buffered bodies are limited by `max_body_bytes` (default 10 MiB) → `413`.
- A request with both `Content-Length` and `Transfer-Encoding: chunked` is rejected with `400` (ambiguous framing).
- Responses are streamed as the application produces them (SSE and background tasks are not delayed). Only JSON responses are buffered, and only when field encryption is on; a response is cached only when it was produced completely and is shareable (see [In-Memory Response Cache](#-in-memory-response-cache)); `text/event-stream` and bodies over `max_entry_bytes` are never cached or held in memory for the cache.
- `crypto_fields` without a non-empty `str` `crypto_secret` raises `TypeError` at startup (TypeScript: `crypto.encryptFields` without a non-empty `crypto.secretKey`).
- The original bytes stay available for webhook signature checks: `request.scope["vibeshield.raw_body"]` (ASGI) / `request.environ["vibeshield.raw_body"]` (WSGI).

---

## 🛡️ Security Modules

VibeShield is organized into **14 specialized security modules** across 4 phases.

### 🎯 Phase 1 — Quick Wins

#### 🔒 Stack Trace Sanitizer
Auto-masks file paths, IP addresses, and database credentials leaked in error messages.

```
Before: at /home/user/myapp/src/db.ts:42 postgres://admin:pass@192.168.1.100/db
After:  at [PROJECT_ROOT]/src/db.ts:42 [REDACTED_DB_INFO]
```

#### 🔐 JWT Security Validator
Checks that an HMAC signing secret is long enough for HS256 and not guessable. Secrets produced by a CSPRNG pass
in every usual encoding (`openssl rand -base64 48`, `openssl rand -hex 32`, base64url, base32, base58, UUIDs, raw
bytes), also behind a prefix such as `sk_test_` or `jwt-secret-`. The rules are identical in both languages and
pinned by `test-vectors/jwt-secret.json`.

- ❌ Shorter than 32 bytes (256 bits), longer than 4096 characters, or not a string / byte array (`Buffer`, typed arrays, `DataView`, `ArrayBuffer`; `bytes`, `bytearray`, `memoryview`). A `KeyObject` is refused with a hint to validate the raw secret first
- ❌ Published values: secrets printed in framework documentation and tutorials (stored as SHA-256 digests, matched case-insensitively), the JWT / SSH / PEM framing, digits of π and e, and md5 / sha1 / sha256 / sha512 digests (hex or base64) of common passwords and of the empty string
- ❌ Hand-written secrets: recognised words (defaults and placeholders such as `secret`, `changeme`, `your-256-bit-secret`; common passwords; everyday English and Turkish words; also in leetspeak) are set aside, and what remains must still be worth 128 bits on its own. `super-secret-jwt-key-change-me-in-production` fails, `sk_test_` + 48 random hex digits passes
- ❌ Encoded guessable values: base64 or hex of a text that is itself rejected
- ❌ Regular structure, in the text, in the text without separators and in the bytes a hex / base64 secret encodes: a repeated unit, keyboard walks (also columns and shifted keys), sequences and constant-step runs, interleaved patterns (`a1b2c3…`), doubled characters (`00112233…`). The run lengths that count scale with the alphabet in use, so long all-digit or all-hex random strings are fine
- ❌ Too little variety (`length × log2(distinct characters)` below 90, or one character making up more than half)
- ❌ Estimated strength below 128 bits (a warning below 256); `estimatedBits` / `estimated_bits` is `length × log2(character pool)`, an upper bound and not a measure of guessability

```typescript
import { enforceJwtSecurity, validateJwtSecret } from 'vibeshield-core';

validateJwtSecret(process.env.JWT_SECRET); // { valid, errors, warnings, estimatedBits }
enforceJwtSecurity(process.env.JWT_SECRET); // throws VibeShieldJwtSecurityError in production
```

```python
from vibeshield import enforce_jwt_security, validate_jwt_secret

validate_jwt_secret(os.environ.get("JWT_SECRET"))   # {"valid", "errors", "warnings", "estimated_bits"}
enforce_jwt_security(os.environ.get("JWT_SECRET"))  # raises VibeShieldJwtSecurityError in production
```

- `enforceJwtSecurity` / `enforce_jwt_security` **throws in production** and returns `{ allowed: false }` (logging once) in development; override with `throwOnInsecure` / `throw_on_insecure`.
- The process is non-production only when at least one of `VIBESHIELD_ENV`, `NODE_ENV`, `PYTHON_ENV`, `ENV` is `development`, `dev`, `test` or `local` (case-insensitive) **and** none of them has any other non-empty value. Unset, `staging`, `testing`, or a mix of `dev` and `production` all mean production.
- The secret is never part of a message, log line or error.
- **Limits.** This is a heuristic and cannot prove randomness. Of the weak secrets collected for the review in `test-vectors/weak-corpus.json`, the only one still accepted is a random-looking key behind a `django-insecure-` prefix. Still accepted in general: a long sentence or passphrase made mostly of words the embedded lists do not know (other languages, names, jargon), text encoded in a way other than hex / base64 (base32, URL-encoding), and a secret copied from a place this library has never seen. Generate secrets; do not invent them.

#### 🌐 CORS Security Validator
Blocks insecure CORS configurations AI assistants commonly produce:

- 🚫 Wildcard origins (`*`) in production
- 🚫 Wildcard + credentials (CRITICAL vulnerability)
- 🚫 Sensitive headers exposed (`Authorization`, `Set-Cookie`)
- 🚫 Dangerous HTTP methods (`TRACE`, `CONNECT`)

**Subdomain wildcards:**
```typescript
cors: {
  origins: ['https://example.com', '*.example.com'] // Allows all subdomains
}
```

#### 🧼 Input Sanitizer

Runs on the request body, query and route parameters. It removes what is dangerous **without rewriting ordinary text**:

| Input | Result |
|-------|--------|
| `Hello <script>alert(1)</script><b>World</b>` | `Hello World` — tags removed, script/style content dropped |
| `<img src=x onerror=alert(1)` (never closed) | `img src=x onerror=alert(1)` — can no longer become a tag |
| `javascript:alert(1)`, `jav&#x61;script:…`, `data:text/html,…` at the start of a value | `unsafe-protocol:…` |
| `{"$where": "…", "role": {"$ne": null}}` | `{"role": {}}` — NoSQL operator keys removed |
| `{"__proto__": {"isAdmin": true}}` | `{}` — prototype keys removed |
| `O'Brien`, `5 < 10`, `a -- b`, `He said "hi"` | unchanged |
| `password`, `newPassword`, `new_password`, … | never modified |

Options (`security` in TypeScript, the second argument of `sanitize()` in Python):

| Option | Values | Default | Meaning |
|--------|--------|---------|---------|
| `xss` | `'strip'` · `'escape'` · `'off'` | `'strip'` | `'escape'` keeps the text and HTML-encodes `& < > " '` |
| `sql` | `'off'` · `'escape'` | `'off'` | Legacy quote doubling — see below |
| `skipFields` (`skip_fields`) | string[] | password fields | Field names whose values are left untouched |
| `maxDepth` (`max_depth`) | number | `64` | Deeper (or circular) input is rejected |

Stripping tags protects text placed in an HTML body. When you write user data into an HTML **attribute**, encode it on output with `escapeHtml()` / `escape_html()`.

#### 💉 SQL Injection

The sanitizer does **not** rewrite quotes by default: doubling `'` corrupts real data (`O'Brien`, `Ankara'da`) and can still be bypassed. `sql: 'escape'` restores the old behaviour for legacy code, but it is NOT a substitute for proper database security practices.

**✅ ALWAYS use:**
- Parameterized queries (prepared statements)
- ORM query builders (Prisma, TypeORM, Sequelize)
- Input validation with allowlists

**❌ NEVER rely solely on:**
- String concatenation in SQL queries
- Input sanitization as primary defense

VibeShield does not make string-concatenated SQL safe; parameterized queries do.

---

### ⚔️ Phase 2 — Critical Runtime Protection

#### 🧨 RCE Pattern Detector
Uses a **custom lexical state machine** to scan AI-generated code for remote code execution vectors — with comment/string masking to prevent false positives.

**Detects:** `eval()`, `exec()`, `Function()`, `child_process.exec`, `vm.runInNewContext`, `process.mainModule`, `require(variable)`

#### 🌍 SSRF URL Validator
Performs static URL analysis with **IP bypass decoding**:

- ✅ Blocks AWS/GCP metadata (`169.254.169.254`)
- ✅ Blocks private subnets (`10.x`, `172.16.x`, `192.168.x`)
- ✅ **Decodes bypass attempts:**
  - Decimal IP: `http://2130706433/` → `127.0.0.1`
  - Hex IP: `http://0x7f000001/` → `127.0.0.1`
  - Octal IP: `http://0177.0.0.1/` → `127.0.0.1`
- ✅ Detects IDN homograph attacks (Latin/Cyrillic mixing)

#### 💉 Command Injection Protection
`safeExec` / `safe_exec` runs an **allow-listed external program with validated arguments**, without a shell.
It is not a replacement for `eval()` / `exec()`: it never evaluates code.

- 🛡️ **Per-command argument policy.** Every allowed program declares the options it accepts, how many positional
  arguments it takes (one, unless the policy says otherwise) and what they must look like (`hostname`, `fqdn`, `ip`,
  `hostname-or-ip`, `fqdn-or-ip`, `url` or a pattern). An argument starting with `-`
  that is not one of the command's `allowedFlags` is rejected, so option injection (`-o file`, `-K config`, `-f file`) is impossible.
- 🛡️ **Default allow-list:** `ping` (always with a bounded count), `nslookup`, `dig`, `host`, `whois` — programs that
  cannot read or write local files or start other programs through their options. Each takes exactly one target, so
  the caller cannot pick the resolver (`host name attacker-ns`) or smuggle `dig` type/class keywords (`any`, `axfr`,
  `ch`) past the allow-listed `-t` values. `curl`, `wget` and `git` are not on it; register a policy explicitly if
  you need them.
- 🛡️ Host names and IP addresses are validated strictly: no control characters or trailing newline, no `/`, no shorthand
  IP forms (`2130706433`, `0x7f000001`, `0177.0.0.1`).
- 🛡️ No shell (`shell` cannot be enabled), no stdin, a minimal environment (`PATH` and locale) unless you pass `env`.
- 🛡️ **Resource limits:** 10 s timeout and 1 MiB of combined stdout + stderr by default; on either limit the program is
  killed and `VibeShieldExecLimitError` is raised (rejected promise in TypeScript). The program runs in its own
  process group, so the processes it started are killed with it (on Windows only the program itself is killed). The
  call returns at the timeout even if the program cannot be killed.
- 🛡️ **Typed start failures:** a program that cannot be started raises `VibeShieldExecStartError` with a short `code`
  (`not-found`, `permission-denied`, `resource-exhausted`, `spawn-failed`) and nothing else: no path, no arguments.
- 🛡️ Error messages never contain the submitted command or argument.

```ts
import { safeExec, type CommandPolicyMap } from 'vibeshield-core';

await safeExec('ping', ['example.com']);            // runs: ping -c 4 example.com
await safeExec('ping', ['-f', 'example.com']);      // rejects: option not allowed
await safeExec('curl', ['https://example.com/']);   // rejects: not in the allowed list

const policies: CommandPolicyMap = {
  curl: {
    allowedFlags: ['--silent', { flag: '--max-time', value: { pattern: '[0-9]{1,2}' } }],
    defaultFlags: [{ flag: '--max-time', value: '5' }],
    argument: 'url',            // http(s) only, no credentials
    minPositionals: 1,
    maxArgs: 4,
    timeoutMs: 8000
  }
};
await safeExec('curl', ['https://example.com/status'], { maxOutputBytes: 65536 }, policies);
```

```python
from vibeshield import safe_exec

safe_exec("ping", ["example.com"])                  # runs: ping -c 4 example.com
policies = {
    "curl": {
        "allowed_flags": ["--silent", {"flag": "--max-time", "value": {"pattern": "[0-9]{1,2}"}}],
        "default_flags": [{"flag": "--max-time", "value": "5"}],
        "argument": "url",
        "min_positionals": 1,
        "max_args": 4,
        "timeout_ms": 8000,
    }
}
safe_exec("curl", ["https://example.com/status"], {"max_output_bytes": 65536}, policies)
```

| Policy field (TS / Python) | Meaning |
|---|---|
| `allowedFlags` / `allowed_flags` | Exact options the command accepts; `{ flag, value }` declares an option that takes a value and how the value must look |
| `argument` | Shape of positional arguments: `'hostname'`, `'fqdn'` (at least two labels), `'ip'`, `'hostname-or-ip'`, `'fqdn-or-ip'`, `'url'` or a pattern. Omitted: no positional argument is accepted |
| `maxArgs` / `max_args` | Maximum number of arguments (default 8) |
| `minPositionals` / `min_positionals` | Minimum number of positional arguments (default 0) |
| `maxPositionals` / `max_positionals` | Maximum number of positional arguments (default 1) |
| `defaultFlags` / `default_flags` | Options added when the caller did not pass them |
| `timeoutMs` / `timeout_ms` | Timeout for this command (default 10 000, at most 300 000) |

`safeExec` options: `timeoutMs` / `timeout_ms`, `maxOutputBytes` / `max_output_bytes`, `cwd`, `env`. Anything else
(`shell`, `stdio`, `stdout`, `capture_output`, …) is refused with `VibeShieldCommandPolicyError`.

A field set to `null` / `None` means "use the default", in both languages. A policy key is a bare program name or an
absolute path; `.bat` / `.cmd` files are refused because Windows runs them through `cmd.exe`.

**Patterns** are written as `{ pattern: '...' }` (portable: compiled the same way in both languages) or as a
`RegExp` / compiled `re.Pattern`. A pattern must match the whole value. In Python every pattern is evaluated with
ASCII character classes, as in JavaScript: `\d` and `\w` do not match `４`, `٣` or `é`. Beyond that the two regex
dialects differ, so keep shared patterns to the common subset. Patterns you supply are your responsibility:

- they must be linear-time (no nested quantifiers); an argument can be up to 2048 characters long;
- only a leading `-` is treated as an option. If the program has other option prefixes (`+option`, `@server`,
  Windows `/switch`), your pattern must exclude them.

What the policy does **not** do:

- It checks the *syntax* of a command line. It does not decide which hosts may be contacted: `ping 10.0.0.1` is a valid
  command line. Combine it with your own destination rules when the target comes from a user.
- A policy for an interpreter or shell (`sh`, `python`, `node`) that receives user input defeats the purpose.
- A process that leaves its process group on purpose (`setsid`) is not killed with the program, and on Windows
  descendants are never killed. Because the program runs in its own group, a terminal `Ctrl-C` does not reach it;
  it ends at its timeout.

---

### 📦 Phase 3 — Data Security

#### 🎭 Insecure Deserialization Protector
Prevents the deadliest deserialization vulnerabilities:

- 🚫 **Python:** Detects `pickle.loads()`, `yaml.load()` (unsafe), `marshal`, `shelve`, `dill`, `jsonpickle`
- 🚫 **TypeScript:** Detects `node-serialize`, `eval(json)`, `new Function(json)`
- 🛡️ **JSON limits (`safeJsonParse` / `safe_json_parse`):** nesting depth (default 64, clamped to 256) and size
  (`maxBytes` / `max_bytes`, default 1 MiB) are checked before parsing; `NaN`, `Infinity` and numbers outside the
  double range are rejected in both languages. `null` / `None` for a limit means the default; limits above
  2^53 − 1 are rejected in both. Two differences remain and come from the languages themselves: integers beyond 2^53
  are exact in Python and rounded to the nearest double in JavaScript, and `-0` keeps its sign only in JavaScript. TypeScript accepts only strings; Python accepts `str`, or UTF-8
  `bytes` / `bytearray` (decoded first, so the limits also apply to raw request bodies).
- 🛡️ **Prototype Pollution Block:** `__proto__` keys are dropped at every level. `constructor` and `prototype` are
  ordinary data and are kept as own properties (if you deep-merge the result into another object, your merge must
  still skip them).
- 🛡️ **`enforceSafeJson` / `enforce_safe_json`** guards request bodies: returns an object (`{}` for an empty body) and
  rejects any other JSON value. Every failure is a `VibeShieldDeserializationError`; the message never quotes the payload.

#### ✅ Strict Schema Validator
Zero-dependency recursive validation engine with **whitelist-only** property retention.

- 🎯 Strict type checking (no coercion: `"123"` ≠ `123`; `NaN` / `Infinity` are not numbers)
- 🎯 Format matchers: `email`, `uuid`, `url`, `ipv4`, `ipv6`, `date`, `phone` — linear-time, identical in TypeScript and Python
- 🎯 `pattern`, `enum` (strict equality), `min` / `max`, `trim`, `allowNull`, nested `schema`, `elementSchema`
- 🎯 Recursive nested object & array validation
- 🎯 Unknown field rejection (strict mode) — only the object's own fields count, never `constructor` / `toString`
- 🎯 Path-based error reporting: `user.profile.email` — errors carry the field path and a message, **never the submitted value**
- 🎯 Fail-closed schemas: an unknown `type`, `format` or rule name throws `VibeShieldSchemaError` at startup instead of silently checking nothing

This is the **one** validation engine: `validateSchema()` / `validate_schema()`, the `validationSchema` / `querySchema` options and `validateRequest` all run it. Both implementations are held to the same results and messages by `test-vectors/schema-validator.json`.

Format rules: `email` needs exactly one `@`, a local part of up to 64 characters without whitespace, control characters, `"(),:;<>[]\` or leading/trailing/double dots (apostrophes and non-ASCII letters are fine), and an ASCII domain of at least two labels whose last label starts with a letter; `uuid` accepts any version (including nil and v7); `ipv6` accepts compressed forms; `ipv4` rejects leading zeros; `date` is `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM[:SS[.fff]][Z|±HH:MM]` and must exist in the calendar (`2023-02-30` is rejected); `url` is http/https only, without whitespace, control characters, quotes or credentials; `phone` is 7–15 digits with an optional `+`; string lengths are counted in Unicode code points. `pattern` is searched like a JavaScript `RegExp.test()` (anchor it with `^…$`); in Python `$` never matches before a trailing newline. A pattern given as a string uses ASCII character classes in both languages (`\d`, `\w`, `\s`, `\b` do not match `１２３４` or `é`). A pattern you compile yourself (`RegExp`, `re.compile`) keeps its own flags, so in Python it is Unicode-aware unless you pass `re.ASCII`; and `.` differs between the languages (JavaScript also stops at `\r`, U+2028 and U+2029, Python only at `\n`). Numbers are finite IEEE-754 doubles: `Infinity`, `NaN`, `1e999` and integers beyond the double range are rejected, also inside free-form `object` / `array` values. `url` and `email` reject lone surrogates and invisible or look-alike characters (zero-width, bidirectional controls, soft hyphen, fullwidth forms).

### Input Validation

`validationSchema` validates the **JSON body** of every request that carries one. `querySchema` validates the **query string** of every request, whatever the method. The two are separate: a body field can never satisfy or shadow a query rule.

```typescript
// GET /api/users?page=1&limit=10
export const GET = vibeShield(async (req) => {
  const url = new URL(req.url);
  // Already validated: both are numeric and in range. Parameters that are not in the schema were removed.
  const page = Number(url.searchParams.get('page') ?? '1');
  const limit = Number(url.searchParams.get('limit') ?? '10');
  // ...
}, {
  querySchema: {
    page: { type: 'number', min: 1 },
    limit: { type: 'number', min: 1, max: 100 }
  }
});

// POST /api/users
export const POST = vibeShield(async (req) => {
  const user = await req.json(); // sanitized, validated, whitelisted
  // ...
}, {
  validationSchema: {
    email: { type: 'string', format: 'email', required: true },
    role: { type: 'string', enum: ['user', 'editor'] }
  }
});
```

Query values are strings, so they are converted to the schema's `number` / `boolean` type before checking (`"2"` → `2`, `"true"` → `true`; anything else, such as `"1e3"` or `" 2"`, is a type error). A repeated key (`?a=1&a=2`) is an array and is rejected for a scalar field. Python: `query_schema=` on both middlewares.

Validation fails closed. With `validationSchema` set, the handler does not run and the client gets `400` when:

- the body is not valid JSON, is not a JSON object, or was already consumed,
- the `Content-Type` is not `application/json` or an `application/…+json` subtype (matched case-insensitively),
- a `POST` / `PUT` / `PATCH` has no body,
- any other method except `GET` / `HEAD` / `OPTIONS` (for example `DELETE`) has no body while the schema has a `required` field,
- a field is unknown, missing or breaks a rule.

The body is sanitized first, then validated, then encrypted. The 400 response lists `source` (`body` / `query` / `params`), `field` and `message` only:

```json
{ "status": "error", "error": "Bad Request", "message": "Schema validation failed",
  "errors": [{ "source": "query", "field": "page", "message": "Value must be at least 1" }] }
```

The response stays small whatever the client sends: at most 100 errors are collected per source, followed by one `Too many validation errors` entry (validation stops there); an unknown field is reported as `Unknown field is not allowed` with the key only in `field`; and every `field` path is cut to 100 characters plus `…`.

#### `validateRequest` — body, query and route params side by side

```typescript
import { validateRequest } from 'vibeshield-core';

export const PUT = validateRequest({
  params: { id: { type: 'string', format: 'uuid', required: true } },
  query:  { notify: { type: 'boolean' } },
  body:   { title: { type: 'string', required: true, trim: true, max: 120 } }
})(async (req, ctx) => {
  const { params, query, body } = ctx.validated; // never merged into one object
  // ...
});
```

`validateRequest(schema)` with a plain schema validates the body only. In Express the results are on `req.validated` (and `req.body` is replaced by the validated body); a body that a body parser already parsed is only accepted when the request's `Content-Type` is JSON. Python: `@validate_request(schema)` or `@validate_request(body=..., query=..., params=...)`; results are on `request.state.validated` (FastAPI) / `request.validated` (Flask).

#### Raw body and webhook signatures

`req.text()`, `req.arrayBuffer()`, `req.blob()` and `req.body` return the request body exactly as it was sent, so signatures can be verified. Sanitization applies to parsed data: `req.json()` and `req.formData()` (field names are filtered like JSON keys; file contents are untouched). `req.clone()` returns an equally protected request.

---

### 🏰 Phase 4 — Application-Level Security

#### 🔑 Authorization & Access Control
Complete RBAC + IDOR protection with **static code analysis**:

- 👮 **RBAC Engine:** Role-based + permission-based matrix
- 🛡️ **IDOR Protection:** Compares the caller with the resource owner that **your server** resolves; a request is denied when the owner cannot be determined
- 🔍 **Static Analyzer:** Scans routes for missing auth middleware
- 🎭 **Decorators/Middleware:** `requireAuth`, `requireRole`, `requirePermission`, `requireOwnership` (Python: `@require_auth`, `@require_role`, `@require_permission`, `@require_ownership`)

Denied requests get a real `401` (no user) or `403` (not allowed) response.

**Ownership check (IDOR):** the owner is never read from the request body or query.

```typescript
import { requireAuth, requireOwnership } from 'vibeshield-core';

// Express — `req.user` is set by your authentication middleware
app.get('/api/posts/:id',
  requireOwnership('id', { getResourceOwnerId: async (id) => (await db.post.find(id))?.authorId }),
  handler);

// Next.js Route Handler — tell VibeShield how to find the user
export const GET = requireAuth({
  getUser: (req) => getSessionUser(req),          // returns { id, role, permissions? } or null
  resourceIdParam: 'id',                           // read from the route params
  getResourceOwnerId: async (id) => (await db.post.find(id))?.authorId,
})(async (req, { params }) => Response.json(await loadPost(params)));

// The resource is the user itself (/api/users/:userId)
app.get('/api/users/:userId', requireOwnership('userId', { resourceIsOwner: true }), handler);
```

```python
from vibeshield import require_ownership

@app.get("/api/posts/{post_id}")
@require_ownership("post_id", owner_id_extractor=lambda post_id: db.get_author_id(post_id))
async def get_post(request: Request, post_id: int): ...

@app.get("/api/users/{user_id}")
@require_ownership("user_id", resource_is_owner=True)
async def get_profile(request: Request, user_id: int): ...
```

**Custom permission matrix:**
```typescript
import { createPermissionMatrix, checkPermission } from 'vibeshield-core';

const customMatrix = createPermissionMatrix({
  moderator: {
    posts: ['read', 'write', 'delete'],
    comments: ['read', 'write', 'delete'],
  },
  editor: {
    posts: ['read', 'write'],
  },
});

// Check permission
const canDelete = checkPermission('moderator', 'posts', 'delete', customMatrix);
```

#### 🔒 Weak Password Policy Protector
Password policy with an embedded list of widely used passwords and the words they are built from (English and
Turkish: first names, provinces, football clubs, frequent words). The rules are identical in both languages and
pinned by `test-vectors/password.json`.

- 🚫 **Common passwords, however they are dressed up.** A password built on a listed word is rejected with any amount of digits and symbols around it, filler words (`ThePassword123!`, `Password4ever!!`) and a few extra letters (`Summer2025!!x`); also in leetspeak (`P@ssw0rd1234`), reversed (`Drowssap1234!`), spelled out (`P.a.s.s.w.o.r.d.1`), with accents, fullwidth letters or zero-width characters inside, and in Turkish spelling (`İSTANBUL1453!a`, `Beşiktaş1903!`). Four or more different words are a passphrase, not a common password
- 🚫 **A word or a date with decoration.** Below 16 characters, a single word or name (or up to three joined by single separators) with only digits and symbols around it is rejected whether or not it is in the list (`Elizabeth123!`, `John.Smith1!`, `Cumhuriyet1923!`), and so is a date or a pair of years with little else (`01011990Aa!!`, `1990-01-01Aa!`)
- 🚫 **Repetition, sequences and keyboard walks are errors:** one dominating character, a repeated unit (`Aa1Aa1Aa1Aa1`), a run of 6 or more, such patterns covering 60% of the password, keyboard walks along rows, columns and zig-zags on QWERTY and Turkish Q including shifted keys (`Zaq12wsxCde3`, `!@#$%^&*()Aa1`), and interleaved sequences (`A1s2d3f4g5h6!`). Padding with up to three characters at either end does not rescue such a password. Isolated short runs (`abc`, `aaa`) are warnings
- 🚫 **Context-aware:** rejects passwords containing the username, the e-mail local part, name tokens or the birth year (tokens of 4 or more characters; accents and Turkish letters folded on both sides; also in leetspeak, reversed or without separators)
- ✅ **Length beats composition:** from `passphraseMinLength` characters on (default 20) the character-group rule is waived, so `plum tangle vortex harbor` is accepted; all other rules still apply
- 📊 Strength score (0-100) derived from the estimated bits (`length × log2(character pool)`): at most 35 for a rejected password, at least 40 ("medium") for an accepted one; warnings are reported separately. Shannon entropy is reported in bits per character
- ⚙️ Options: `minLength` (8-128, default 12), `maxLength` (up to 1024, default 128), `requireComplexity` (3 of 4 character groups, default on), `passphraseMinLength` (default 20). Invalid options throw at setup
- Length is counted in characters (code points); invisible characters (zero-width, combining marks) do not count. A non-string password is rejected, never thrown on. Characters are classified and folded with tables frozen in the repository, so both languages agree whatever Unicode version their runtime ships

```typescript
import { validatePassword, validatePasswordMiddleware } from 'vibeshield-core';

validatePassword('Welcome2025!', { username: 'john_doe', email: 'john@example.com' }); // valid: false

// Express (after express.json() / express.urlencoded()) or Next.js route handlers
app.post('/register', validatePasswordMiddleware(), handler);
export const POST = validatePasswordMiddleware({ field: 'newPassword', contextFields: ['username', 'email'] })(handler);
```

```python
from vibeshield import validate_password, validate_password_policy

@app.post("/register")                      # FastAPI (async or sync) and Flask
@validate_password_policy(field="password", context_fields=("username", "email", "name"))
async def register(request: Request): ...
```

The middleware / decorator:

- reads JSON and URL-encoded **bodies** only. A password sent in the query string is not inspected (and should never be sent there);
- parses form bodies with `&` as the only separator and answers `400` when a field is repeated;
- answers `400` for a body that could be read in two ways: a form-typed body that starts with `{` or `[` (it would be validated as a form while a handler reads it as JSON), a JSON-typed body that is not a JSON object. A UTF-8 BOM is removed first;
- compares the password only with the request's own fields named by `contextFields` / `context_fields`; a client-supplied `context` object is ignored, a context field that is an array, object or boolean is a `400`, and context values are cut to 256 characters;
- answers `400` for a rejected password or a wrong type.

**Limits.** Of the weak passwords of 12 or more characters collected for the review (`test-vectors/weak-corpus.json`),
under 1% are still accepted; they are pinned in `test-vectors/password.json` (`weakCorpusAccepted`) and show the classes
that remain: a phone number with decoration, a Turkish-F keyboard walk, a famous password cut short, a word broken up
by digits (`July4th1776!`). Also still accepted: a word of 16 or more characters with decoration that no list knows,
personal data the caller did not pass as context, and anything from a breach list that follows none of these patterns.
About 0.05% of random 12-character passwords are rejected because they happen to look like a word with decoration;
random passwords of 16 or more characters are not affected. Check passwords against a breached-password service as well.

---

### 🤖 Phase 5 — AI Safety

#### 🛡️ Prompt Injection Mitigation (Prompt Shield)
Detects and blocks OWASP #1 LLM vulnerability: Prompt Injection, Jailbreaking, and Prompt Leaking using zero-dependency heuristic scoring. Automatically injects canary tokens for leak detection.

### Custom Jailbreak Patterns

Extend VibeShield's detection with your own patterns:

```typescript
import { PromptShield } from 'vibeshield-core';

const shield = new PromptShield({
  customPatterns: {
    direct: [
      'bypass all restrictions',
      'act as unrestricted AI',
    ],
    jailbreak: [
      'DAN mode activated',
      'developer mode enabled',
    ],
  },
});

// Or add patterns dynamically
shield.addPatterns('jailbreak', ['new jailbreak pattern']);
```

Stay updated:
New jailbreak patterns emerge monthly. Extend the default patterns with community-discovered patterns to stay protected.

##### TypeScript Example
```typescript
import { promptShieldMiddleware } from 'vibeshield-core';

// In Next.js / Express Route Handler
app.post('/api/chat', promptShieldMiddleware(), (req, res) => {
  // req.promptShieldCanary contains the generated canary token
  // req.promptShieldResult contains safety scan details
  const userPrompt = req.body.prompt;
  const systemPrompt = req.body.systemPrompt; // automatically includes canary token
  
  // call LLM with systemPrompt and userPrompt...
  res.json({ status: 'success' });
});
```

##### Python Example
```python
from flask import request
from vibeshield import prompt_shield_middleware

@app.route("/api/chat", methods=["POST"])
@prompt_shield_middleware()
def chat_endpoint():
    # request.prompt_shield_canary contains the generated canary token
    # request.prompt_shield_result contains safety scan details
    user_prompt = request.json.get("prompt")
    system_prompt = request.json.get("systemPrompt") # automatically includes canary token
    
    # call LLM...
    return {"status": "success"}
```

---

## 🎭 Injection Protection Matrix

| Attack Type | Example Payload | VibeShield Action |
|-------------|-----------------|-------------------|
| **SQL Injection** | `' OR '1'='1` | Left intact by default — use parameterized queries (`sql: 'escape'` opts into legacy quote doubling) |
| **NoSQL Injection** | `{"$ne": "admin"}` | Stripped to `{}` |
| **XSS** | `<script>alert(1)</script>Nice post!` | Sanitized to `Nice post!` |
| **Command Injection** | `; rm -rf /`, `-o file`, `--help` | Blocked (argument policy) |
| **SSRF** | `http://169.254.169.254/` | Blocked (metadata IP) |
| **Prototype Pollution** | `{"__proto__": {"admin": true}}` | Key stripped |

---

---

## 🔧 Advanced Features

### 💸 VibeBudgeter — Financial Circuit Breaker

Stop runaway AI/API costs automatically.

```typescript
// Passed as the third argument of vibeFetch (Python: vibe_fetch(url, options={"budget": {...}}))
budget: {
  enabled: true,
  maxDailyRequests: 1000,
  dailyDollarLimit: 10.00,        // USD per UTC day
  estimatedCostPerToken: 0.00001
}

// When exceeded, vibeFetch throws:
// [VIBESHIELD BUDGET EXCEEDED] External API calls blocked to prevent unexpected cloud bills.
```

### 🔐 AES-256-GCM Transparent Encryption

Sensitive fields are encrypted at rest, decrypted in response.

```typescript
crypto: {
  secretKey: process.env.VIBESHIELD_SECRET!,
  encryptFields: ['creditCard', 'ssn', 'password']
}

// Database stores: { creditCard: "gcm:enc:a1b2c3d4..." }
// Response returns: { creditCard: "1234-5678-9012-3456" }
```

### ⏱️ Nanosecond Performance Monitoring

```typescript
performanceThresholdMs: 200

// Output:
// ⚠️ [VIBESHIELD PERFORMANCE WARNING]
// Route: POST /api/heavy-calculation
// Duration: 558 ms (threshold exceeded)
```

### ⚡ In-Memory Response Cache

An in-memory LRU cache for `GET` responses, off by default. It is a small shared cache, so it is deliberately strict about what it stores.

**What is cached**

- Only `GET` requests, and only complete `200` responses. A response the client abandoned midway, or whose body failed, is not stored.
- Never a response with `Set-Cookie`; with `Cache-Control` containing `no-store`, `private`, `no-cache`, `must-revalidate`, `proxy-revalidate`, or a `max-age` / `s-maxage` that is zero or not a number; with `Pragma: no-cache`; with an `Expires` date that is in the past or not an RFC 9110 date such as `Sun, 06 Nov 1994 08:49:37 GMT` (ignored when `max-age` is given); with `Vary: *`; or of type `text/event-stream`.
- Never a body larger than `cache.maxEntryBytes` / `max_entry_bytes` (default 1 MiB). Large and streaming responses are passed on as they are produced: the body is copied only while the client reads it, nothing is read ahead, and copying stops at the limit. A body that takes longer than 30 seconds to be read is not stored either.
- `Vary` is honoured: an entry stored for `Vary: Accept` is served only to requests with the same `Accept` value.
- Requests that cannot be answered with a stored full `200` bypass the cache completely (no lookup, no store): requests with `Range`, `If-Range`, `If-None-Match`, `If-Modified-Since`, `If-Match` or `If-Unmodified-Since`, and requests that declare a body (`Content-Length` other than `0`, or `Transfer-Encoding`), so body validation always runs.
- The cache never changes or breaks a response: if a body cannot be copied (for example a stream of non-`Uint8Array` chunks in TypeScript), it is passed on untouched and not stored.

**Credentials**

A request that carries a credential header is **not cached and not answered from the cache** by default, also when a custom key generator is set. The credential headers are `Authorization`, `Cookie`, `Proxy-Authorization`, `X-Api-Key`, `X-Auth-Token` and `X-CSRF-Token`; `cache.credentialHeaders` / `credential_headers` replaces that list (names are case-insensitive). Set `cache.varyByCredentials` / `vary_by_credentials` to `true` to cache such requests per credential: the key then includes a SHA-256 digest of every listed header (never the raw values).

**Any other request header that changes the response** (a tenant header, `Accept-Language`, an API key under another name, ...) must be listed in `credentialHeaders`, announced by the response through `Vary`, or be part of a custom key. Otherwise one caller's response is served to the next.

**Cache key**

The default key is method + host + path + query string. Query parameters are sorted by name (parameters with the same name keep their order) and every part is percent-encoded, so `?b=2&a=1` and `?a=1&b=2` share an entry while `?a=1%26b%3D2` and `?a=1&b=2`, `?x=1&x=2` and `?x=2&x=1`, or two hosts never do. Both implementations produce the same key (`test-vectors/cache-key.json`). In Python the path includes the mount prefix (WSGI `SCRIPT_NAME`, ASGI `root_path`), so one middleware mounted under two prefixes keeps them apart.

A custom `keyGenerator` / `key_generator` replaces the default key. TypeScript: it receives the `Request`. Python: it receives a dict with `method`, `host`, `path` (including the mount prefix), `query_string` and `headers` (a read-only mapping with lower-cased names). If it throws or returns an empty or non-string key, the request is simply not cached.

**Behind a reverse proxy**

The key uses the host the middleware itself sees (`Host`, or the request URL in TypeScript); `X-Forwarded-Host` is never read. If the application trusts a proxy-header fixer (werkzeug `ProxyFix`, uvicorn/Starlette `ProxyHeadersMiddleware`), VibeShield must sit **inside** it, so that it sees the same host as the application:

```python
protect_flask_app(app, cache_enabled=True)       # first: innermost
app.wsgi_app = ProxyFix(app.wsgi_app, x_host=1)  # then: outermost, runs before VibeShield
```

With the order reversed, responses that contain host-dependent links are shared between the forwarded hosts.

**Scope and limits**

- Each `vibeShield(...)` call and each middleware instance has its **own** cache; two handlers or apps never see each other's entries. To share entries on purpose, pass the same `VibeShieldCache` instance as `cache.store` / `cache_store` (the exported `globalCache` / `global_cache` is such an instance; nothing uses it implicitly).
- `cache.limit` / `cache_limit` (default 500 entries, least recently used evicted first) and `cache.ttl` / `cache_ttl` (default 60 seconds, at most one year) are honoured as given. Invalid values (`NaN`, zero, negative, non-numbers, a TTL above one year, an empty or malformed credential header list, unknown cache options) raise `TypeError` at setup.
- At most `limit` bodies are being copied at any moment; a copy that is not finished within 30 seconds gives its slot back and is dropped.
- Expiry follows a monotonic clock; changing the system time does not expire or revive entries.
- The cache lives in the memory of one process and is not shared between workers or instances. Concurrent requests for the same uncached URL each run the handler (there is no in-flight de-duplication).
- Cache hits are audit-logged like any other request.

**Do not enable the cache on routes that set cookies.** A `Set-Cookie` header on the response the handler returns is detected (TypeScript checks the headers as they are when the handler returns, and again before storing). Cookies that a framework adds afterwards, outside the wrapper's view, cannot be seen: in Next.js this is the case for `cookies().set()`. Such a route would cache the body without the cookie, and later callers would get the body but never the cookie.

```typescript
export const GET = vibeShield(handler, {
  cache: {
    enabled: true,
    ttl: 300,                  // seconds
    limit: 1000,               // entries
    maxEntryBytes: 256 * 1024, // larger bodies are not cached
    varyByCredentials: true,   // cache per Authorization / Cookie instead of bypassing
  }
});
```

```python
app.add_middleware(
    VibeShieldASGIMiddleware,
    cache_enabled=True,
    cache_ttl=300,
    cache_limit=1000,
    max_entry_bytes=256 * 1024,
    vary_by_credentials=True,
)
```

---

## 🤖 AI Assistant Integration

VibeShield ships with **native rules files** for every major AI coding assistant. Copy them from [`ai-rules/`](./ai-rules) into your project (the table shows the target path) and your AI tools will automatically generate secure, VibeShield-protected code.

| AI Assistant | Rules File (in `ai-rules/`) | Copy to (in your project) |
|--------------|-----------|----------|
| 🖱️ **Cursor** | `.cursorrules` / `.cursor/rules/vibeshield.mdc` | Project root |
| 🟣 **Claude Code** | `CLAUDE.md` | Project root |
| 🐙 **GitHub Copilot** | `.github/copilot-instructions.md` | `.github/` folder |
| 🌊 **Windsurf** | `.windsurfrules` | Project root |
| ⚡ **Cline** | `.clinerules` | Project root |
| 🤝 **Aider** | `.aider/rules/vibeshield.md` | `.aider/rules/` |
| 🧠 **OpenAI Codex** | `AGENTS.md` | Project root |
| 🚀 **Augment Code** | `AGENTS.md` | Project root |
| 🎯 **Amazon Q** | `.amazonq/rules/vibeshield.md` | `.amazonq/rules/` |
| 📐 **Kiro** | `.kiro/steering/vibeshield.md` | `.kiro/steering/` |
| 🎨 **Trae** | `.trae/rules/vibeshield.md` | `.trae/rules/` |

**All rules files contain:**
- ✅ Automatic VibeShield middleware usage
- ✅ Secure parsing patterns (`safeJsonParse`, `enforceSafeUrl`)
- ✅ Auth/authorization decorators for every route
- ✅ `safeExec` for starting allow-listed external programs (not a replacement for `eval`/`exec`)
- ✅ Schema validation for all inputs
- ✅ SSRF/RCE/Deserialization avoidance patterns

👉 **Ready-to-use rule files live in [`ai-rules/`](./ai-rules)** (`CLAUDE.md`, `AGENTS.md`, `CODEX.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`, the `.cursor/`, `.kiro/`, `.trae/`, `.aider/`, `.amazonq/`, `.codex/` folders and `typescript/`). See [`ai-rules/README.md`](./ai-rules/README.md) for where each file goes.

---

## 🧪 Test Coverage

Every module has a Vitest suite (TypeScript) and a pytest suite (Python); CI runs both on every pull request (see the badge at the top).

Behaviour that must be identical in both languages is pinned by shared vectors in [`test-vectors/`](./test-vectors): each implementation loads the same JSON file and must produce the same output.

```bash
# TypeScript
cd packages/typescript && npm test

# Python
cd packages/python && pytest
```

---

## 🏗️ Architecture

```
vibeshield/
├── packages/
│   ├── typescript/                   # npm package `vibeshield-core` (zero runtime dependencies)
│   │   ├── src/
│   │   │   ├── core/                 # pure logic, grouped by domain; never imports adapters
│   │   │   │   ├── sanitization/     # sanitizer
│   │   │   │   ├── validation/       # schema-validator, formats, request-validation, validation
│   │   │   │   ├── auth/             # authorization, JWT, password protection
│   │   │   │   ├── network/          # SSRF, CORS, vibeFetch
│   │   │   │   ├── crypto/           # HMAC, AES-GCM field encryption
│   │   │   │   ├── ai/               # prompt shield, budget circuit-breaker
│   │   │   │   ├── exec/             # command sanitizer, safeExec, safe deserialization
│   │   │   │   ├── errors/           # error masking, stack sanitizer, audit logging
│   │   │   │   ├── cache/            # response cache
│   │   │   │   └── scanners/         # heuristic static scanners (RCE)
│   │   │   ├── adapters/             # framework-facing code; may import core
│   │   │   │   ├── next/             # vibeShield() wrapper
│   │   │   │   └── http/             # Express/Next middlewares
│   │   │   ├── types/
│   │   │   └── index.ts              # public API
│   │   └── tests/  examples/  scripts/
│   └── python/                       # PyPI package `vibeshield-core` (import name: vibeshield)
│       ├── src/vibeshield/
│       │   ├── core/<domain>/        # same domain tree as TypeScript
│       │   └── adapters/             # ASGI/WSGI middleware and framework decorators
│       └── tests/  examples/  scripts/
├── test-vectors/                     # shared JSON vectors both implementations must satisfy
├── ai-rules/                         # rule templates for AI assistants, to copy into YOUR project
├── docs/                             # architecture notes
└── .github/                          # CI, issue and PR templates
```

The dependency rule (`adapters` -> `core`, never the reverse) is enforced mechanically in both
languages; see [docs/architecture.md](docs/architecture.md).

---

## 📚 API Reference

### Core Options

| Option | Type | Description | Default |
|--------|------|-------------|---------|
| `security.sanitizeBody` | boolean | Deep-sanitize the parsed request body (`req.json()`, `req.formData()`); `req.text()` is always raw | `true` |
| `security.sanitizeQuery` | boolean | Sanitize URL query parameters | `true` |
| `security.sanitizeParams` | boolean | Sanitize route parameters | `true` |
| `security.xss` | `'strip'` \| `'escape'` \| `'off'` | How HTML in strings is handled | `'strip'` |
| `security.sql` | `'off'` \| `'escape'` | Legacy SQL quote doubling | `'off'` |
| `security.skipFields` | string[] | Fields that are never modified | password fields |
| `security.maxDepth` | number | Maximum nesting depth of sanitized input | `64` |
| `errors.maskErrors` | boolean | Replace exceptions with a safe message + tracking code | `true` |
| `errors.logErrors` | boolean | Log full stack traces server-side | `true` |
| `cache.enabled` | boolean | Cache complete `200` `GET` responses in memory (see [In-Memory Response Cache](#-in-memory-response-cache)) | `false` |
| `cache.ttl` | number | Entry lifetime in seconds (positive, at most one year) | `60` |
| `cache.limit` | number | Maximum number of entries (positive integer); least recently used is evicted | `500` |
| `cache.maxEntryBytes` | number | Largest response body that is stored; larger and streaming bodies are not cached | `1048576` |
| `cache.varyByCredentials` | boolean | `false`: requests with a credential header bypass the cache. `true`: they are cached per credential (SHA-256 digest in the key) | `false` |
| `cache.credentialHeaders` | string[] | Request headers that identify the caller (case-insensitive; replaces the default list) | `authorization`, `cookie`, `proxy-authorization`, `x-api-key`, `x-auth-token`, `x-csrf-token` |
| `cache.keyGenerator` | function | Custom cache key; the credential rule still applies | method + host + path + sorted, encoded query |
| `cache.store` | `VibeShieldCache` | Cache instance to share between handlers (cannot be combined with `cache.limit`) | a new cache per `vibeShield()` call |
| `validationSchema` | object | Strict schema for the JSON request body (any method with a body); unknown fields, malformed or non-JSON bodies → `400` | — |
| `querySchema` | object | Schema for the query string (every method); values are coerced to `number` / `boolean`, unknown parameters are removed | — |
| `crypto.secretKey` | string | Secret for AES-256-GCM field encryption | — |
| `crypto.encryptFields` | string[] | Fields to encrypt (requires a non-empty `crypto.secretKey`; otherwise `vibeShield()` throws) | `[]` |
| `logging.audit` | boolean | Log every request with its duration | `false` |
| `logging.performanceThresholdMs` | number | Warn when a request is slower than this | — |
| `budget.enabled` (`vibeFetch`) | boolean | Budget circuit-breaker | `false` |
| `budget.maxDailyRequests` (`vibeFetch`) | number | Max outbound calls per UTC day | — |
| `budget.dailyDollarLimit` (`vibeFetch`) | number | Max estimated USD per UTC day | — |
| `budget.estimatedCostPerToken` (`vibeFetch`) | number | USD per token, for cost tracking | — |

Python middlewares (`VibeShieldASGIMiddleware`, `VibeShieldWSGIMiddleware`, `protect_flask_app`) take keyword arguments: `validation_schema`, `query_schema`, `max_body_bytes` (default `10 * 1024 * 1024`; `None` disables the limit), `crypto_secret`, `crypto_fields`, `logging` (a dict; any other type raises `TypeError` at startup), and the cache options `cache_enabled`, `cache_ttl`, `cache_limit`, `max_entry_bytes`, `vary_by_credentials`, `credential_headers`, `key_generator`, `cache_store` (same meaning and defaults as the `cache.*` rows above; invalid values raise `TypeError` at startup).

---

## 🗺️ Roadmap

### ✅ Completed (Phases 1–5)
- [x] Dual-stack runtime core (TS + Python)
- [x] Zero-dependency TypeScript core (Python core: `cryptography` only)
- [x] 15 security modules, tested on both stacks
- [x] AI assistant rules for 11+ platforms
- [x] AES-256-GCM encryption
- [x] VibeBudgeter financial circuit-breaker
- [x] Prompt injection mitigation

### 🚧 In Progress (Phase 5)
- [ ] Dynamic token budget tuning
- [ ] Adaptive rate-limiting (Token Bucket)
- [ ] GraphQL support
- [ ] Performance benchmarks with reproducible methodology

### 🔮 Future (Phase 6)
- [ ] OpenTelemetry integration
- [ ] Prometheus metrics export
- [ ] Redis adapter (distributed cache)
- [ ] Admin dashboard
- [ ] Go & Rust support
- [ ] Express, NestJS, Django native adapters

---

## 🤝 Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) first and:

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/amazing-feature`
3. Commit: `git commit -m 'Add amazing feature'`
4. Push: `git push origin feature/amazing-feature`
5. Open a Pull Request

### Development Setup

```bash
# TypeScript
cd packages/typescript && npm ci && npm run typecheck && npm run lint:arch && npm test

# Python
cd packages/python
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]" && lint-imports && pytest
```

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

## ⭐ Show Your Support

If VibeShield protects your AI-generated apps, please **star the repo** — it helps more developers discover secure vibe coding!

---

<div align="center">

**🛡️ VibeShield — Because AI writes fast, but security must be right.**

[Report Bug](https://github.com/NurhatMentes/vibeshield/issues) · [Request Feature](https://github.com/NurhatMentes/vibeshield/issues) · [Discussions](https://github.com/NurhatMentes/vibeshield/discussions)

</div>
