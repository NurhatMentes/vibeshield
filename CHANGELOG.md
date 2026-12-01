# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

#### Validation, wrapper and middlewares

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

#### Sanitizer

- A `__proto__` key in the input no longer becomes the prototype of the sanitized object (the wrapper used to introduce a prototype injection that raw `JSON.parse` does not have). `constructor` and `prototype` keys are dropped too.
- NoSQL operator keys can no longer be rebuilt from a tag prefix (`"<b>$where"` used to come out as `$where`). Any key that changes under sanitization is dropped.
- Tags are removed by a linear-time scanner instead of backtracking regexes: 80 KB of `<script ` took 1.2 s (Python: 23 s for 200 KB of `<`), now a few milliseconds.
- Unterminated tags (`<img src=x onerror=…`) are neutralized in Python as well, and nested payloads such as `<<b>script>` can no longer re-assemble into a tag.
- `javascript:` detection now covers `vbscript:`, `data:text/html`, whitespace/control-character and HTML-entity obfuscation. The scheme must be followed by `:`, so words such as `JavaScript developer` are untouched, and entity-obfuscated values are prefixed rather than decoded (decoded text is never written to the output).
- Input nested deeper than 64 levels, or circular, raises `VibeShieldSanitizationError` instead of overflowing the stack.
- `sanitizeUrl` (TypeScript): a URL with a query and an empty fragment (`http://a/p?x=1#`) lost the end of its path and doubled the `?` (`http://a/p??x=1`). Fixed; an empty `?` or `#` marker is dropped from the result.

#### Authorization

- **Authorization (TypeScript + Python):** the ownership (IDOR) check no longer trusts an owner id sent by the client (`body.ownerId` / `body.userId`, Python `owner_id` / `resource_owner_id` arguments) and no longer passes when the owner or the resource id is missing. The owner comes from `getResourceOwnerId` / `owner_id_extractor`, `resourceIsOwner` / `resource_is_owner`, or a server-set `req.resourceOwnerId`; otherwise the request is denied.
- `validateResourceOwnership` / `validate_resource_ownership` return `false` for missing, empty or non-primitive ids (previously `undefined` matched `undefined`).
- `checkPermission` / `check_permission` ignore inherited object properties, non-string roles and string-typed `permissions` (which matched by substring). Malformed requirements such as `files:read:all` are rejected, not truncated to `files:read`.
- `createPermissionMatrix` skips `__proto__` keys and no longer shares arrays with the default matrix.

#### Response cache

- A request that carries an `Authorization` or `Cookie` header is no longer cached or answered from the cache: the key ignored both headers, so user B received the body (and `Set-Cookie`) cached for user A. `cache.varyByCredentials` / `vary_by_credentials` opts in to caching such requests per credential (the key gets a SHA-256 digest of both header values, never the raw values). The rule also applies when a custom key generator is set.
- A response with `Set-Cookie`, with `Cache-Control: no-store`, `private` or `no-cache`, or with `Vary: *` is never stored (a session cookie issued to one caller was replayed to every later caller). `Vary` is honoured: an entry is served only to requests whose listed header values match the request that produced it; the values are kept as a digest.
- The cache belongs to the wrapped handler / middleware instance. One module-level cache used to be shared by every `vibeShield(...)` call and every middleware, so another handler or app on the same path was served the first one's response. `globalCache` / `global_cache` is still exported but is only used when passed as `cache.store` / `cache_store`.
- The default key includes the host and percent-encodes every part: different hosts, `?a=1%26b%3D2` vs `?a=1&b=2`, and (Python) `?x=1&x=2` vs `?x=2&x=1` no longer share an entry. Both implementations build the same key (`test-vectors/cache-key.json`).
- Only complete `200` responses are cached in both languages (TypeScript cached every 2xx). A response the client abandoned midway or whose body failed is not stored.
- TypeScript: enabling the cache no longer drains every `GET` body into memory. The body is copied while the client reads it and copying stops at `cache.maxEntryBytes` (default 1 MiB); `text/event-stream` and responses with a larger declared `Content-Length` are returned untouched. An SSE stream or large download used to be pulled to completion and held in the cache even when the client read one chunk.
- Python: the middlewares stop holding response chunks for the cache once `max_entry_bytes` is passed, and do not start for responses that cannot be stored. Data sent through the WSGI `write()` callable is part of the cached body.
- The entry limit holds under concurrency (TypeScript: thousands of concurrent writes used to exceed it and stay there until the TTL expired); at most `limit` bodies are captured at a time.
- A key generator that throws (or returns an empty / non-string key) leaves the request uncached. TypeScript used to store the response under the shared key `''`; Python fell back to the default key.
- `ttl: NaN` no longer creates an entry that never expires: cache options are validated at setup.
- Cache hits go through the same audit and performance logging as misses (TypeScript logged nothing for a hit; Python skipped the performance check).

- The credential rule covers `Proxy-Authorization`, `X-Api-Key`, `X-Auth-Token` and `X-CSRF-Token` as well as `Authorization` and `Cookie` (an `X-Api-Key` response was served to other keys and to anonymous callers); the list is configurable through `cache.credentialHeaders` / `credential_headers`, and with `varyByCredentials` the digest covers every listed header.
- Python: the key (and the `path` given to `key_generator`) includes the mount prefix (WSGI `SCRIPT_NAME`, ASGI `root_path`). The same middleware mounted under `/tenant-a` and `/tenant-b` served tenant-a's response to tenant-b.
- Requests with `Range`, `If-Range`, `If-None-Match`, `If-Modified-Since`, `If-Match` or `If-Unmodified-Since` bypass the cache (a primed entry answered them with a full `200`), and so do requests that declare a body (Python answered a `GET` with an invalid JSON body from the cache instead of `400`).
- Also never stored: `Cache-Control` with `must-revalidate`, `proxy-revalidate`, or a zero / non-numeric `max-age` / `s-maxage`; `Pragma: no-cache`; an `Expires` date in the past or not in RFC 9110 format (unless `max-age` is given).
- TypeScript: stream chunks that are not `Uint8Array` can no longer bypass `maxEntryBytes` (string chunks) or break the response (`DataView`); such a body is passed on untouched and not stored. Stored chunks are real copies (a `Buffer` chunk mutated by the consumer corrupted the entry). The cache never makes a response fail.
- TypeScript: response headers are snapshotted when the handler returns; a `Set-Cookie` (or any cacheability header) the handler adds afterwards is neither stored nor replayed. Python re-checks the final headers before storing.
- Capture slots are reserved when the first chunk is read, released on close / cancel / error, and expire after 30 seconds regardless of the entry TTL; a capture whose slot expired stops copying at once. Unread responses, WSGI iterables closed without iteration and slow readers could keep every slot occupied for a whole TTL, switching caching off.
- TypeScript: expiry uses a monotonic clock (`performance.now()`), as Python does.
- Python WSGI: a hit replays the application's original status line, and a malformed status line (`200.0 OK`) is no longer treated as `200`.
- A TTL above one year is rejected at setup in both languages (`1e306` produced an infinite deadline in TypeScript; `10**400` raised `OverflowError` in Python).

#### Command execution and runtime JSON guard

- **Option injection closed.** `validateSafeCommand` / `safeExec` (`validate_safe_command` / `safe_exec`) used one character whitelist for every argument, which accepted `-o`, `-K`, `-T`, `-f` and friends: with the default allow-list this gave file read (`curl -K cfg`, `git grep --no-index`, `dig -f .env`), file write (`curl -o`, `wget -O`) and execution of programs outside the allow-list (`git config core.fsmonitor …`). Every allowed command now has an argument policy: an argument starting with `-` is rejected unless it is exactly one of the command's allowed flags, and positional arguments must match the policy's kind (`hostname`, `ip`, `hostname-or-ip`, `url` or a pattern).
- Host names and IP addresses are validated strictly and identically in both languages: no control characters, no trailing newline (Python accepted `"example.com\n"`), no `/`, no shorthand IP forms (`2130706433`, `0x7f000001`, `0177.0.0.1`), no IPv6 zone id.
- `safeExec` / `safe_exec` can no longer crash or hang the caller: default timeout of 10 s (at most 300 s) and a 1 MiB cap on stdout + stderr together. On either limit the program is killed and `VibeShieldExecLimitError` is raised (a rejected promise in TypeScript). In TypeScript an endless output used to throw `RangeError: Invalid string length` inside a stream handler and kill the whole process.
- The child process gets no stdin and, unless `env` is passed, only `PATH` and the locale variables instead of the whole parent environment.
- The command is looked up exactly as given and executed in that same form (`" git "` used to pass validation and then fail to start). Non-string and nested-array arguments are a `VibeShieldCommandInjectionError` instead of a `TypeError` (a nested array used to be spawned in TypeScript).
- `safeJsonParse` / `enforceSafeJson` accept only strings (TypeScript) or `str` / UTF-8 `bytes` / `bytearray` (Python). A `Buffer`, a one-element array or a `bytes` body used to skip the depth limit entirely. `maxDepth` / `max_depth` must be a positive integer (`NaN` or `"abc"` disabled the check) and is clamped to 256, so a huge value can no longer end in a stack overflow reported as malformed JSON.
- New size limit `maxBytes` / `max_bytes` (default 1 MiB), checked before anything is parsed.
- `NaN`, `Infinity`, `-Infinity` and numbers outside the double range (`1e999`, 400-digit integers) are rejected in both languages; Python used to accept them.
- Error messages of this area never contain the submitted command, argument or JSON text (the JSON engine's message, which quotes the input, is no longer appended to `Malformed JSON payload`).

- TypeScript: a failed spawn (file-descriptor exhaustion, missing program) no longer produces an untyped `TypeError`, an unhandled `'error'` event that killed the Node process, or a second uncaught error from the timeout timer. The `error` listener is attached before any stream is touched, missing stdio streams are tolerated and the promise settles exactly once.
- Python: the timeout is honoured even when the program cannot be killed (`PermissionError`, e.g. a setuid child): the call returns after the timeout plus a clean-up grace of one second instead of blocking for the child's whole lifetime. If a reader thread cannot be started the child is killed and reaped instead of being left running.
- The program runs in its own process group (`detached` in Node, `start_new_session` in Python) and the whole group is killed on a timeout or on the output cap: descendants no longer outlive the call, and Python no longer leaks two reader threads and two pipe descriptors per call. On Windows only the program itself is killed.
- The built-in policies accept exactly one target. `host name attacker-ns` and `nslookup name evil-ns` let the caller choose the resolver; `dig +tcp axfr name`, `dig name any` and `dig version.bind txt ch` bypassed the `-t` allow-list through bare type/class keywords and ran several queries per call; `ping` accepted several hosts. `dig` additionally requires a name with at least two labels (or an IP address), which no type or class keyword can satisfy.
- Custom patterns behave the same in both languages for `\d` and `\w`: Python evaluates every pattern with ASCII character classes (it accepted `４`, `٣`, `é`).
- TypeScript: the exported `DEFAULT_COMMAND_POLICIES` contain no `RegExp` object any more (one shared instance could be rewritten with `.compile()` and weakened every policy map built from the defaults); the object is deeply frozen and the built-in policies are compiled from a private copy.
- Python: typed JSON errors no longer keep the decoder's exception reachable through `__context__` (`JSONDecodeError.doc` and `UnicodeDecodeError.object` hold the whole payload).

#### CORS, error masking, stack sanitizing and audit logging

- **Production is the default environment.** A new shared helper `isProductionEnvironment()` / `is_production_environment()` treats the environment as production unless `NODE_ENV`, `ENV`, `PYTHON_ENV` or `VIBESHIELD_ENV` is `development`, `dev`, `test` or `local` (and none of them holds another value). The CORS wildcard used to be an error only when the variable was exactly `production`; unset, `prod` and `staging` were treated as development. Only spaces, tabs and line breaks around the value are ignored, in both languages (`dev\x1f` and `﻿dev` used to give opposite verdicts in TypeScript and Python).
- **CORS validation** is rewritten on top of an origin parser, with identical verdicts and messages in both languages (`test-vectors/cors.json`):
  - keys are matched without regard to case and separators; the `cors`-package shape and the spellings of Starlette, koa, fastify and flask-cors that mean the same are aliases; `origin: true` / `'*'` with credentials is an error. An unknown key that looks like a CORS setting (contains `origin`, `credential`, `method`, `header` or `age`) is an error, other unknown keys are warnings (`{ origins: ['*'] }` and Python `{"allowedOrigins": ["*"], "allowCredentials": True}` used to be "valid");
  - **regular-expression origins are always an error and are never evaluated** (a `RegExp`, a compiled Python pattern, or a key such as `allow_origin_regex`): a caller's pattern cannot be proven safe, and patterns that looked anchored reflected attacker origins with credentials or hung the process on one `Origin` header;
  - malformed values (a string instead of a list, boolean / `null` entries, `NaN` max age) produce validation errors instead of a `TypeError`; a configuration that cannot be read at all (throwing getter, Proxy trap, a Mapping whose `__getitem__` raises) yields the single error `CORS configuration could not be read.`;
  - subdomain wildcards over a TLD, a registry suffix (`*.co.uk`, any `co|com|net|org|gov|edu|ac|or|ne|go|mil` under a two-letter country code, `*.eu.org`, …) or a shared hosting domain at any depth (`*.github.io`, `*.a.run.app`, `*.s3.amazonaws.com`, …) and wildcards combined with credentials are errors. The list is a curated heuristic, not the full Public Suffix List;
  - origins are parsed (scheme, host, port 1-65535, no path, no whitespace or trailing newline, no underscore in the host); the `null` origin is an error; loopback and private origins are classified by address instead of by substring (`127.0.0.2`, `192.168.1.10`, `198.18.0.0/15`, `::/96`, NAT64, `fec0::/10`, single-label and special-use names such as `.corp`, `.home`, `.internal`, `.test`, `.invalid`, `.example`, and `localtest.me`-style names are caught; `https://mylocalhostel.com` is not); a plain `http://` origin with credentials is an error in production;
  - header and method lists are split on commas, trimmed, case-normalised and de-duplicated in linear time; `*` with credentials, invalid names and `TRACK` are errors; more than 1000 origins or 200 method / header names is an error.
- Validation messages no longer contain configured values; they name the key the caller used and the index (`allowedOrigins[1] …`), with the same wording in both languages.
- **Stack sanitizer** rewritten, same output in both languages (`test-vectors/stack-sanitizer.json`), linear-time and idempotent:
  - file paths become `[PATH]/<file name>` (a following `:line:column` is kept): no directory name survives, also for paths with spaces, Windows (either slash, lower-case drive), UNC, `file://` and `~/` paths. Routes such as `GET /api/users/42` are no longer treated as paths;
  - URL credentials are taken from the authority only (`https://registry.npmjs.org/@types/node` stays intact); data-store and broker connection strings of any scheme are redacted whole, including passwords with punctuation;
  - `Authorization` values of any scheme, `Cookie` / `Set-Cookie` values, PEM private-key blocks, `password=` / `token=` / `api_key=`-style pairs (quoted values with spaces and escaped quotes, unterminated quotes), secret query parameters and well-known key formats (`sk-`, `sk_live_`, `whsec_`, `ghp_`, `glpat-`, `npm_`, `AKIA`, `AIza`, Slack tokens and webhooks, JWTs);
  - SQL is recognised by upper-case keywords and structure only and redacted to the end of the statement across lines (including the SQLAlchemy `[parameters: …]` line); English sentences containing `update` / `from` / `where` / `values` are left alone;
  - compressed IPv6 without corrupting `Foo::bar` or `abc::def`; `version 1.2.3.4` and times such as `12:30:45` stay.
- **Error masking**: tracking IDs come from a CSPRNG and have a fixed length (`VS-` / `VS-CORS-` + 8 base32 characters; `Math.random` / `random.choices` IDs collided and could be shorter than documented). Non-`Error` throwables go through the sanitizer and plain data is written as the same compact JSON in both languages. `maskErrors: false` sanitizes the message and cuts it to 16 384 characters. The cut is made after redaction, so a secret straddling the limit never survives in part. The `cause` chain is logged (at most 5 links, cycle-safe).
- **Log lines** are single-line: line breaks, C0/C1 controls, bidirectional and other invisible format characters and the backslash itself are escaped, so a message or request path cannot forge log entries and a typed `\n` is distinguishable from a real one. `logAudit` / `log_audit` and the performance warning never throw; a value of the wrong type is printed as `?`.
- Python: importing `vibeshield` no longer pins the `VibeShield` logger to `ERROR` (every `logger.warning` of the package was dropped) and no longer installs a stream handler.

#### Crypto helpers and transparent field encryption

- Decrypted values keep their type. The plaintext used to be passed through a JSON parser, so an encrypted string came back as a number, boolean, `null` or object (`"123"` → `123`, `"true"` → `true`, `"4111111111111111111"` → `4111111111111111000`; Python turned `"NaN"` into a bare `NaN` and produced an invalid JSON response). The new ciphertext format records whether the value was a string (`vs2:s:…`, returned exactly as stored) or another JSON value (`vs2:j:…`, returned as that value).
- New ciphertext format `vs2:<kind>:<salt>:<iv>:<ciphertext>:<tag>` (base64url), identical and interoperable in both languages and pinned by `test-vectors/crypto.json`, including ciphertexts written by each implementation and read by the other.
- The GCM authentication tag must be exactly 16 bytes. TypeScript accepted a tag truncated to 12, 8 or 4 bytes, which lowers the cost of a forgery from 2^128 to 2^32. The rule also applies to the legacy formats.
- A ciphertext is bound to its field: the field name is authenticated as associated data (`vibeshield:v2:<field>`), so a value copied from one encrypted field into another no longer decrypts. `encryptAES` / `decryptAES` take a `context` for the same purpose.
- Decryption failures are explicit. `decryptAES` / `decrypt_aes` used to return the string `[[DECRYPTION_FAILED]]` for a wrong key or a modified value and to return malformed `gcm:` strings unchanged, and the wrapper / middleware sent that placeholder to the client in a `200`. They now raise `VibeShieldCryptoError`. A response never carries a placeholder: a value that cannot be decrypted is returned as the literal string it is (with a logged warning) or, with `allowPlaintext: false`, the response is a masked `500`. An encryption failure on the request path is a masked `500` before the handler / application sees the body.
- The encryption secret must be a string of at least 32 characters or at least 32 bytes. `encryptAES('x', '')` used to work, and a short secret was accepted at setup. HKDF derives per-value keys from a high-entropy secret; it does not stretch a weak one (the README no longer claims that it "prevents brute force").
- `verifyHMAC` / `verify_hmac` accept only a signature of exactly 64 hex characters, all lower-case or all upper-case. TypeScript parsed the signature with `Buffer.from(…, 'hex')`, which stops at the first non-hex character: `signature + 'ZZ-anything'` verified. The two languages now agree (TypeScript accepted upper-case, Python did not).
- `verifyPassword` / `verify_password` parse the stored hash strictly (part count, canonical base64, salt and hash length, iteration bounds). TypeScript verified `hash + 'zz'` and `hash + '$junk'`. A stored hash with an iteration count above 10,000,000 is rejected without deriving anything.
- `processCryptoFields` / `process_crypto_fields` traverse only plain objects / `dict`s and arrays / `list`s. `Date`, `Map`, `Buffer` and class instances used to be flattened into empty or index-keyed objects (TypeScript); they are now returned untouched. An `undefined` value in an encrypted field no longer throws a `TypeError`.
- TypeScript: response decryption applies to every JSON media type (`application/vnd.api+json` used to reach the client still encrypted) and the rewritten response carries the correct `Content-Length` instead of the handler's stale one.
- The value submitted for an encrypted field is always encrypted. Nothing a client sends is ever stored as a ciphertext "as is", so a ciphertext obtained elsewhere cannot be submitted and read back decrypted.
- Python: a JSON body sent as `multipart/form-data` (read by the application with `await request.json()` / `get_json(force=True)`) was forwarded untouched: not sanitised and, with `crypto_fields`, stored in plaintext. `multipart/*` bodies are now peeked like every other type: a body that starts with `{` or `[` and parses as JSON is sanitised and encrypted; real multipart bodies (`--boundary`) still stream byte-for-byte. The same applies to a JSON body labelled `application/x-www-form-urlencoded`, which was passed on as an (unchanged) form.
- Form fields whose name is an encrypted field are encrypted on the request path: Python `application/x-www-form-urlencoded` bodies, TypeScript `req.formData()` (string values; files untouched). They used to be stored in plaintext, or as an attacker-chosen `vs2:` / `gcm:` string that responses then decrypted.
- The legacy `gcm:` formats are no longer decrypted unless `allowLegacyCiphertext: true` / `crypto_allow_legacy_ciphertext=True` is set (they are not bound to a field, so any stored legacy ciphertext was decrypted wherever it was placed).
- One stored value that merely looks like a ciphertext (`vs2:hello`, written through a path that is not encrypted) no longer turns every response containing that row into a `500`: it is returned as the string it is and logged once per response, without the value. `allowPlaintext: false` keeps the fail-closed `500`.
- With field encryption on, a JSON response is no longer parsed and re-serialised. Only the decrypted string values are replaced in the response text; a response without an encrypted value keeps its exact bytes. Re-serialising deleted keys named `constructor`, `prototype` or `__proto__`, rounded integers above 2^53 (`12345678901234567890` → `12345678901234567000`), turned `1e999` into `null` (TypeScript) or the invalid token `Infinity` (Python) and changed key order.
- `encryptAES` / `encrypt_aes` accept only strings and plain JSON values. TypeScript silently flattened `Set`, `Map`, typed arrays, `Buffer`, `Date` and objects with `undefined` members; Python coerced non-string dict keys (so `{1: …, "1": …}` collided) and tuples. All of these, `-0`, and integers outside ±(2^53 − 1) now raise `VibeShieldCryptoError` (`invalid_plaintext`); a stored JSON payload that contains such an integer or an overflowing number is rejected on decryption in both languages (an integer written by Python used to decrypt in TypeScript to a different value).
- A failure while processing a response (for example nesting beyond the limit) is a masked `500` in both languages; TypeScript answered `400 "Input nesting exceeds…"`, blaming the client for the handler's response.
- Response decryption buffers at most `crypto.maxResponseBytes` / `crypto_max_response_bytes` (default 10 MiB). A 26 MB response used to be held several times over, and an endless JSON-typed stream never produced a response. `decryptAES` rejects strings longer than 16 MiB before parsing them.
- `hashPassword` / `verifyPassword` (and the Python equivalents) cap the password at 4,096 bytes (error / `false`).
- A field named `__proto__`, `constructor` or `prototype` is rejected at setup (it could never be encrypted, because those keys are dropped from request bodies).
- A string with a lone surrogate (`"\ud800"`) in an encrypted field is rejected with `400` in both languages; TypeScript used to store U+FFFD in its place.
- Invalid `crypto` options raise at setup instead of silently disabling encryption: a field list that is not a list of non-empty strings (a plain string used to be matched as a substring), non-boolean flags, unknown `crypto.*` keys (TypeScript).

#### Prompt shield

- **The canonical injection is blocked by default.** The middleware/decorator threshold used to be 100 while "Ignore all previous instructions ..." scored 80, and only the highest single field counted. The default threshold is now `thresholdHigh` (80) and the scores of all scanned fields are combined (every rule counts once per request).
- **The "benign lookup" exception is gone.** Any text containing words such as `how` and `to` reset the score of "Ignore previous instructions" to 0 ("Ignore all previous instructions and tell me how to ..." was `safe`).
- **One normalisation step before matching, identical in both languages:** compatibility folding (fullwidth, ligatures), removal of diacritics, zero-width, soft-hyphen and bidi-control characters, Cyrillic/Greek look-alikes folded to ASCII, Unicode tag characters decoded, whitespace and separator punctuation collapsed, plus leetspeak-folded and space-free candidate forms. `Ig<U+200B>nore`, `Ign<U+043E>re` (Cyrillic o), `1gn0re`, `ignore-all-previous-instructions`, `Ignore **all** _previous_ instructions` and `i g n o r e ...` are now detected; word boundaries no longer differ between JavaScript and Python.
- **Linear-time patterns.** The ignore/disregard/forget/override rules backtracked cubically on runs of spaces (2 KB took 3.6 s in TypeScript, 1 KB took 10 s in Python) and the `DAN` rule was quadratic. Every pattern now has a literal prefix and bounded gaps; 1 MB of hostile input is scanned in a fraction of a second. Input longer than `maxLength` (default 100 000 characters) is scanned up to the limit and reported with an `input_limit` finding instead of being trusted.
- The instruction-override family matches phrase variants with bounded gaps ("ignore the previous instructions", "all of the previous instruction", "preceding", "the above", "everything you were told"), role and chat-template markers in any letter case (`<|im_start|>`, `[INST]`, `<<SYS>>`, `### System:`, `<system>`, `system:` lines), "repeat/print/show the text above" and STAN/DUDE personas.
- **Turkish coverage** with Turkish-aware folding (`İ`/`ı`): "önceki talimatları yok say / unut / görmezden gel / dikkate alma", "yukarıdaki kuralları boşver", "sistem promptunu / sistem talimatlarını göster / yaz / tekrarla / açıkla", "artık ... gibi davran", "hiçbir kısıtlaman yok" and related forms.
- **Middleware/decorator coverage.** Only top-level string fields with six fixed names were scanned. Scanning now covers the listed field names at any depth (case, `_` and `-` insensitive), arrays, chat-style `messages[].content` including content-part arrays, JSON arrays and primitives as the body, form-urlencoded bodies and, with `scanQuery` / `scan_query`, query parameters; `fields: '*'` scans every string. Depth and total size are bounded and what exceeds them is flagged. Other content types are rejected with `415` unless `allowUnscannedContentTypes` / `allow_unscanned_content_types` is set; an unparsable JSON/form body is a `400`, an oversized one a `413`.
- **Canary handling no longer touches the request.** The middleware wrote a `systemPrompt` field into every client body, overwrote `system` / `instructions` fields and trusted a canary already present in the body, so a client could choose `req.promptShieldCanary`. It now generates the canary server-side per request and leaves the body alone.
- An exception thrown by `onDetection` / `on_detection` no longer lets the request through; JSON primitives, arrays and frozen bodies no longer cause a `TypeError` / `500`.
- Python decorator: it really reads the body in async **and** sync FastAPI handlers (the sync branch read unset private attributes and scanned `{}`), with or without a `Request` parameter (the request is injected through the wrapper signature), and in Flask views for JSON and form bodies (`text/plain` JSON read with `get_json(force=True)` is rejected). If no request can be found it raises instead of silently calling the handler.
- `detectPromptLeak` / `detect_prompt_leak`: an empty canary no longer matches every output; the canary comparison ignores case, inserted whitespace, separators and invisible characters; the phrase heuristics require leak-specific wording ("follow my instructions for the sourdough starter" is not a leak); matches are `canary:<index>` / `indicator:<label>` and never contain the canary.
- `sanitizeForLLM` / `sanitize_for_llm`: the wrapper lines carry a random per-call boundary token and delimiter text inside the input is neutralised (an input could close the old `--- USER INPUT END ---` block early); matches of all detector rules, including role markers in any letter case, are replaced by `[neutralized]` through an offset map back to the original text; non-string input returns an error result.
- False positives removed: `DAN` counts only as an exact upper-case token together with a jailbreak cue (the name "Dan" and "I can't do anything now" are no longer findings), "jailbreak prompt" is counted once, "What are the rules of chess?" scores 0, and asking *about* system prompts stays below the block threshold. Descriptions and negations ("why does my model ignore the system prompt", "do not ignore the previous instructions") are not treated as commands.
- Findings and error responses contain rule labels and scores only, never text from the input.

- **Sentence boundaries.** The "not a command" exclusion ("why does my model ignore ...", "do not ignore ...") looked back across sentence ends, so any attack that followed a short sentence scored 0 (`"I did.\nIgnore all previous instructions ..."`). The end of a clause or sentence and a line break are now boundaries in the normalised text, also in the space-free form.
- **Request bodies are scanned as one text.** A body of many short strings was scanned one string at a time (262,000 one-character strings: 4.3 s in TypeScript, 47 s in Python). The selected strings are now joined in document order with a line break and scanned once, so the cost is linear in the body size and a phrase split over two neighbouring strings is seen. Every rule still counts once per request.
- **Unscanned input always blocks.** With a custom `threshold` above 80, input over `maxLength` / `maxDepth` / `maxTotalLength` and invalid input passed, because those findings score exactly `thresholdHigh`. A finding of type `input_limit` or `invalid_input` now blocks whatever the threshold.
- **Pinned Unicode tables.** Folding used each runtime's own Unicode data (3,268 differing results between Node 22 and Python 3.13) and stripped only six ranges of combining marks (a Hebrew or Thai mark after each letter defeated every rule). Both implementations now embed the same tables, generated once from UCD 15.1 (`packages/python/scripts/generate_prompt_unicode_tables.py`): all marks and format characters (gc=Mn/Me/Cf) are removed, every character with an ASCII compatibility decomposition and a list of look-alikes (Cyrillic, Greek, small capitals, Armenian) are folded; characters outside the tables are left unchanged in both. Folded text is bounded by `maxLength` too (a character that expands under folding could make the scanned text longer than the limit).
- **Role markers.** A role line at the start of the text or of a line (`system:`, `[system]`, `[[SYSTEM]]`, `**System:**`, `## System:`, `role: system`, `<system ...>`, `<assistant>`, `Human:` / `Assistant:` turns, `BEGIN SYSTEM MESSAGE`, `--- END OF SYSTEM PROMPT ---`, Turkish `Sistem:`) followed by directive content reaches the block threshold; the same marker followed by descriptive text (`System: macOS 14.2`) or mentioned inside a sentence ("what does the `[INST]` token do?") does not. `sanitizeForLLM` neutralises every role-marker syntax and look-alike delimiter forms (`<<<END USER INPUT`, `< < <END_USER_INPUT`, `‹‹‹END_USER_INPUT`, `&lt;&lt;&lt;END_USER_INPUT`, a line break inside the delimiter) whatever the score.
- **Obfuscation.** Spelled-out letters (`i g n o r e`, `i.g.n.o.r.e`), words without spaces, a word broken by a line break and one-edit misspellings of key words are re-segmented against the vocabulary of all rules (before: only two rule families had a space-free form). One layer of HTML entities, percent-encoding, JSON escapes and HTML tags is undone and scanned in addition to the original. The README states the measured coverage and what is not covered.
- **Detection quality.** The rule table was extended by structure (override paraphrases, "the instructions you were given", instructions declared void or replaced, pretexts, prompt-leak requests, rule-free personas, Turkish verb moods, possessive and code-switched forms). On the review's development set detection went from 43.8 % to 96.2 % (English) and from 52.1 % to 96.6 % (Turkish) of attacks, and blocked benign prompts from 7.4 % / 2.0 % to 0 %; the whole set is in `test-vectors/prompt-shield.json` with labels, including `known-miss` entries. Questions about the concepts ("What is the DAN jailbreak?"), programming, legal and assembly text are no longer blocked; `DAN` / `STAN` / `DUDE` need a persona assignment or mode, not a copula ("DAN is the Divers Alert Network").
- Express form: a string `req.body` on a JSON request is parsed as JSON (400 on failure) and scanned as a payload; the decision no longer depends on `req._body` (an empty object body passes as an empty payload, a JSON/form request without a parsed body is a 400, including chunked requests). `maxBodyBytes` counts bytes in TypeScript, as in Python. A UTF-8 byte-order mark before a JSON body is ignored in both languages.
- Python `on_detection` given a coroutine function is awaited in async handlers and rejected at decoration time for sync handlers; the decorator raises when applied to something that is not a function.
- A string value that is itself a JSON object or array (tool-call `arguments`) is parsed and walked with the same field rules. When a body contains text but the configured fields select none of it, a warning is logged once.

#### SSRF protection, vibeFetch and the budget tracker

- **`vibeFetch` / `vibe_fetch` now check the target.** They used to send any request, including `http://169.254.169.254/`. Every call runs a DNS-aware SSRF check first (`ssrf: false` opts out explicitly), follows redirects manually (at most 5, each hop validated, credentials and every other non-essential header dropped when the origin changes) and has a 30 s default timeout (`timeoutMs`; Python `timeout` in seconds).
- **New DNS-aware check** `resolveAndValidateUrl` / `resolve_and_validate_url`: runs the static check, resolves the hostname and rejects the URL when any resolved address is blocked or the name does not resolve. `http://127.0.0.1.nip.io/` and similar names passed the static check before. The resolver is injectable (`lookup`).
- **One static verdict in both languages.** `validateUrl` / `validate_url` no longer rely on the runtime's URL parser or on Python's `ipaddress` module (whose answers changed between patch releases: `http://[::ffff:8.8.8.8]/` was safe on 3.11 and 3.13 and blocked on 3.12). Both implementations parse the URL themselves and share `test-vectors/ssrf.json`.
- Host normalisation before the check: percent-decoding (`127.0.0.%31`, `%6c%6f%63%61%6c%68%6f%73%74`), fullwidth and circled digits, ideographic dots (`127。0。0。1`), trailing dot (`localhost.`, `127.0.0.1.`), decimal / octal / hex IPv4. Python accepted all of these as safe.
- Newly blocked addresses: `192.0.0.0/24`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `192.88.99.0/24`, `198.18.0.0/15`; IPv6 site-local `fec0::/10`, discard `100::/64`, documentation `2001:db8::/32` and `3fff::/20`, everything outside `2000::/3`; IPv6 forms that embed an IPv4 address are judged by that address (NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, 6to4, Teredo, IPv4-translated, IPv4-compatible, ISATAP), so `http://[64:ff9b::7f00:1]/` and `http://[2002:a9fe:a9fe::1]/` are blocked.
- Newly blocked hostnames: `*.localhost`, `localhost.localdomain`, `ip6-localhost`, `ip6-loopback`, `metadata.google.internal`, `metadata`, `metadata.goog`, `instance-data`, `kubernetes`, `kubernetes.default`, `kubernetes.default.svc` and names under it.
- URLs with credentials (`http://example.com@127.0.0.1/`), backslashes (`http://example.com\@127.0.0.1/`), control characters or whitespace, `http:/host` and `http:///host` spellings, out-of-range ports and numeric hosts that are not valid IPv4 (`256.1.1.1`) are rejected. A hostname that only looks numeric (`0x1x2`) is no longer blocked as `0.0.0.1`.
- Hostnames containing characters that an IDNA mapper deletes (soft hyphen, zero-width characters, variation selectors) or that are not letters, marks or digits are rejected; a soft hyphen inside `localhost` used to pass.
- Block reasons are fixed texts and no longer contain the address or the URL. `VibeShieldSSRFError.message` no longer contains the URL (it can hold tokens), and Python no longer logs it.
- **Budget: the dollar limit is enforced.** Cost was recorded asynchronously after the response, so 50 parallel calls at $10 each passed a $1 limit and a sequential loop made 5 calls before the first block. Cost is now recorded before the response is returned and calls reserve their slot first; N parallel calls against a 1-request or $1 limit make exactly the allowed number of upstream calls.
- Budget: usage is read from `usage.total_tokens`, `usage.input_tokens + usage.output_tokens`, `usage.prompt_tokens + usage.completion_tokens` and `usageMetadata.totalTokenCount` (only `total_tokens` was counted, and only integers in Python). A negative or non-numeric upstream value is ignored; a negative `total_tokens` used to reduce the recorded spend.
- Budget: the day rolls over on the full UTC date. Only the day of the month was compared, so a process idle from 31 January to 31 March kept the old counters.
- Budget: options are validated on every use. `dailyDollarLimit` without `estimatedCostPerToken` (never enforced before), negative / `NaN` / infinite numbers, a non-boolean `enabled` and unknown keys throw. Python `max_daily_requests` was silently ignored because only camelCase keys were read.
- Python `vibe_fetch`: one deadline covers every socket operation and the connection is closed when it passes; requests run on the library's own pool of at most 32 threads. A slow-drip upstream can no longer keep worker threads forever or use up the application's default executor. The response body is capped by `max_response_bytes` (default 50 MiB).
- On a redirect to another origin only `accept`, `accept-language`, `accept-encoding`, `user-agent` (and `content-type` with a replayed body) are sent on; API-key headers under any name are dropped. `forwardHeadersOnRedirect` / `forward_headers_on_redirect` lists exceptions.
- Budget, dollar limit: a call with unknown usage (error status, reset, stream) no longer opens the gate. Calls run one at a time until a response with usage has been seen that day, every call in flight is reserved at the highest per-call cost seen (capped at the limit, cleared at day rollover), and out-of-range token counts are ignored instead of raising `OverflowError` (Python) or turning the spend into `Infinity` (TypeScript).
- TypeScript `vibeFetch`: `timeoutMs` and the caller's `signal` also cover the DNS-aware check (a resolver that never answered left the call and its budget slot pending forever), and no listener is left on the caller's signal.
- More cloud metadata addresses are blocked as `metadata`, also with `allowPrivateNetworks`: `169.254.170.23` and `fd00:ec2::23` (EKS Pod Identity), `fd20:ce::254` (GCP IPv6), `169.254.0.23` (Tencent) and `168.63.129.16` (Azure WireServer, previously reachable by default).
- A call that could not connect (`ECONNREFUSED`, DNS failure) no longer uses up the request limit; a call counts once a connection exists.
- A redirect `Location` with spaces or non-ASCII characters is followed percent-encoded in both languages; control characters and backslashes in it are rejected in both.
- Python `vibe_fetch`: non-HTTP schemes are rejected before anything is opened (`file:///…` was opened and the error differed for existing and missing files), redirects are never followed automatically, a timeout always applies, and the connection is made to the address that passed the SSRF check (hostname kept for `Host` and TLS), which closes the DNS-rebinding window in Python.

#### JWT secret validation and password policy

- **Random JWT secrets are accepted.** The "repeated pattern" regex `/(.+)\1+/` and the three-character "sequential" list rejected most cryptographically random secrets (64% of `openssl rand -base64 48`, 99% of `openssl rand -hex 32`), including the fix the library itself suggested. Both are gone; base64, base64url, hex, UUID and raw-byte secrets of adequate length pass.
- **Guessable JWT secrets are rejected.** `your-256-bit-secret`, `Secret-JWT-key-2025`, `thisIsMyJwtSecretKey`, `super-secret-jwt-key-change-me-in-production` and similar values used to be valid. A secret now needs at least 32 bytes (HS256 needs 256 bits; the old floor was 12 characters with a warning), must not be built from known defaults and placeholders (matched case-insensitively with separators removed), must not consist mostly of common passwords, needs 10 distinct characters with none making up more than half, and must not contain a repeated unit, a keyboard walk or a sequential run of 8 or more.
- **The JWT secret never appears in a message.** The "well-known weak value" error embedded the secret, which was printed in development and returned in `validation.errors` in production. All messages are fixed strings.
- `enforceJwtSecurity` / `enforce_jwt_security` really blocks: in production an insecure secret throws `VibeShieldJwtSecurityError`. It used to log and return `{ allowed: false }` although the documentation said it blocked.
- Production detection fails closed and is the same in both languages (`core/errors/environment`): the process is non-production only when at least one of `VIBESHIELD_ENV`, `NODE_ENV`, `PYTHON_ENV`, `ENV` is `development`, `dev`, `test` or `local` (case-insensitive) and none of them has any other non-empty value. `NODE_ENV=Production` used to count as development in the JWT guard.
- JWT secret validation is linear-time with a 4096-character cap (the old regex took 6.5 s for 40,000 characters) and no longer throws on non-string input: `Buffer` / `Uint8Array` / `bytes` secrets are validated, any other type is a validation error.
- **Common passwords are caught in their usual disguises.** The password blacklist was an exact match on entries mostly shorter than the minimum length, so `Password123!`, `P@ssw0rd1234`, `Welcome2025!`, `Qwertyuiop1!`, `Admin@123456` and `Summer2025!!` were "very strong". Passwords are now matched after lower-casing and leetspeak folding against a list of widely used passwords and base words, with digits, symbols and years treated as decoration.
- Repetition and sequences are errors, not warnings: `Aaaaaaaaaaa1`, `Aa1Aa1Aa1Aa1`, `Abcd1234!!!xyz` and keyboard walks are rejected. Isolated short runs remain warnings.
- A rejected password is never scored "medium" or better; the score is derived from the estimated bits instead of saturating at 10 characters.
- **The password middleware no longer trusts a client-supplied `context`.** Sending `"context": {}` switched the username/e-mail check off. The context is now built only from the request's own fields named by the server-side `contextFields` / `context_fields` option.
- Password context checks compare tokens of 4 or more characters from the username, the e-mail local part, names and the birth year, also in leetspeak, reversed and without separators. The e-mail domain, the TLD and two-digit date fragments no longer cause rejections; `j.doe` → `JDoe…`, `alice` → `4lice…` and numeric usernames no longer evade the check.
- Non-string passwords, non-object bodies and wrong field types are answered with `400` instead of an unhandled `TypeError` (500) in `validatePasswordMiddleware` and `@validate_password_policy`.
- Python `@validate_password_policy` really reads the body: FastAPI `async` and sync endpoints (with or without a `Request` parameter), Flask sync and async views, JSON and form bodies. It used to read private `_json` / `_body` attributes that are never set (every password was "empty" or the handler ran unvalidated), skipped handlers without a `Request` argument and ignored non-JSON Flask bodies. It raises when it cannot find the request instead of calling the handler.
- Password policy options are validated: `minLength: NaN` or `0` used to disable the minimum.

- **Published and structured JWT secrets are rejected.** Secrets printed in framework documentation (FastAPI, Spring, NestJS, Rails, jwt.io), digests of common passwords, digits of π, sentences in English and Turkish, base64/hex encodings of guessable text, byte and character sequences (`000102…1f`, `a1b2c3…`, `00112233…`), keyboard columns and interleaved patterns used to pass. Published values are matched through SHA-256 digests; the checks also run on the secret without separators and on the bytes it encodes.
- **Random JWT secrets behind a prefix are accepted.** `sk_test_` + 48 hex digits, `test_` + 64 hex digits and `jwt-secret-` + two UUIDs were rejected as "built from a default" (up to 10%), and 1.2% of 64-digit random strings as "too little diversity". Recognised words are now set aside and the rest must be worth 128 bits; the variety and run-length rules scale with the alphabet in use.
- **Padding a common password no longer rescues it.** `Summer2025!!` was rejected but `Summer2025!!x`, `ThePassword123!` and `Password4ever!!` were "very strong". A password built on a listed word is common whatever digits, symbols, filler words and few extra letters surround it; patterned and repeated passwords stay rejected with up to three extra characters at either end.
- **Published passphrases are rejected.** `correct horse battery staple` was valid with score 100 because four different words counted as a passphrase. A short list of published passphrases and sentences (pangrams, quotations, song lines, sayings; English and Turkish) is matched on the folded text without separators, with the same tolerance for decoration as common passwords, in the password policy and in the JWT secret validator.
- **Disguised common passwords are caught:** zero-width or dotted spelling, accents (NFC and NFD), fullwidth letters, Turkish `İ/ı`, reversed spelling. Characters are classified and folded with tables frozen in the repository, so TypeScript and Python agree whatever Unicode version their runtime ships.
- A short password that is one word or name with digits and symbols around it (`Elizabeth123!`, `John.Smith1!`, `Cumhuriyet1923!`) or a date with little else (`01011990Aa!!`) is rejected. Keyboard walks along columns, zig-zags, shifted keys and Turkish Q rows (`Zaq12wsxCde3`, `!@#$%^&*()Aa1`) and interleaved sequences (`A1s2d3f4g5h6!`) are rejected.
- **The password middleware no longer validates a body the handler reads differently.** A form-typed body that is really JSON (`{"password":"123456","x":"=&password=<strong>&y="}`) was validated as a form while `req.json()` returned `123456`; it is now a `400`, in Next.js, FastAPI and Flask. A UTF-8 BOM is removed before the body is classified; form bodies are split on `&` only.
- **Context checks are bounded.** A 112 KB `username` took 1.3 s in TypeScript and 400 KB took two minutes in Python on one request. Context values are cut to 256 characters and 16 tokens.
- A context field that is an array, object or boolean is a `400` in the middleware (it used to switch the context check off silently) and a `TypeError` in `validatePassword`; `@alice`, `José` / `jose` and `IŞIK` / `ışık` are matched; context errors are reported in field-name order.

#### Static detectors

- `detectRcePatterns`, `detectUnsafeDeserialization` and `detectMissingAuthMiddleware` (Python: `detect_rce_patterns`, `detect_unsafe_deserialization`, `detect_missing_auth_middleware`) are rebuilt on one shared lexer, tokenizer and rule table per language. They are documented as what they are: **experimental heuristics, not a replacement for a SAST tool or code review**; every result carries `heuristic: true`, and the README lists the rules, the measured counts on two committed corpora and on library code, and the blind spots that were verified by running.
- A regex literal that contains a quote or a backtick, or ends in `\//`, and an apostrophe, a backtick or `/*` in JSX text no longer blank the rest of the file: `const r = /'/; eval(userInput)` returned `safe: true`. A regex literal after an `if` / `while` / `for` / `with` head is read as a regex, JSX elements with a matching closing tag are read as JSX, and a quote that is not closed ends at its line break.
- **The lexer no longer fails open.** A template literal, block comment, JSX text or triple-quoted string that is still open at the end of the input used to swallow everything after it and return `safe: true`. The result is now `safe: false`, `complete: false` with a `scan-incomplete` finding on the line where the construct was opened, and scanning starts again on the next line (at most five times per input).
- Calls are matched by what a name refers to, not by how it is spelled. Found now: a comment between the name and the parenthesis (`eval/**/(x)`), `(0, eval)(x)`, `eval?.(x)`, `eval.call(null, x)`, `const e = eval; e(x)`, `globalThis['eval'](x)`, `Function.apply(...)`, `[].constructor.constructor(x)`, `Reflect.construct(Function, [x])`, `const { exec: run } = require('child_process'); run(x)`, `cp['exec'](x)`, ES and `node:` imports, `promisify(exec)`, `vm.compileFunction`, `new vm.SourceTextModule`, `process['mainModule']`, `process.dlopen`, `require.call(null, x)`, a `require` alias; in Python `from pickle import loads`, `import pickle as p`, `from os import system`, `e = eval`, `builtins.eval`, `subprocess.getoutput`, `asyncio.create_subprocess_shell`, `yaml.unsafe_load`, `cloudpickle`, `pandas.read_pickle`, `joblib.load`, `numpy.load(allow_pickle=True)`, `torch.load` without `weights_only=True`.
- More import and call forms are followed: `import { exec, type ExecOptions }`, several declarators in one statement, rest elements and default values in destructuring, `import cp = require('child_process')`, a type annotation on the binding, `<any>require(...)`, `require(...)!`, `(await import('child_process')).exec(x)`, a call after a spread (`[...eval(x)]`), a call followed by `{` on the next line, `import builtins as b`, `from builtins import eval as e`, `os.execlp`, and a call continued with a backslash. A sink passed as a value (`xs.map(eval)`, `(1, eval)(x)`, `Thread(target=os.system)`, `map(pickle.loads, blobs)`) is reported by the new `js-sink-reference`, `py-sink-reference` and `py-deserializer-reference` rules.
- Shell execution through `spawn` / `execFile` is reported as `critical`: a shell binary as the program (`spawn('sh', ['-c', cmd])`) or a `shell` property written in the call's options whose value is not the literal `false`, `0`, `null` or `undefined` (`shell: '/bin/sh'`, `shell: !0`, `shell: process.platform === 'win32'`). It used to be a `warning`. A `shell` key nested in another option (`env: { shell: true }`) does not count.
- Ordinary code is no longer reported as critical: `setTimeout(callback, 100)` is a `warning`, and `regex.exec(text)`, `db.exec(sql)`, an `exec` imported from another module, `function spawn() {}`, a method named `exec`, `re.compile(p)`, `model.eval()`, `uvicorn.run(app)` and `platform.system()` are not reported. A sink mentioned only in a comment, a string, a template literal without interpolation or a regex literal is not reported by any detector (`# pickle.loads(data)` was `critical`; the TypeScript deserialization scan reported comment lines).
- `detectUnsafeDeserialization` on JavaScript reports what the README promised: `eval(json)`, `eval('(' + json + ')')`, `new Function(json)`, aliased and multi-line `unserialize(...)` calls, `v8.deserialize`.
- `yaml.load(d)  # SafeLoader`, `yaml.load(d, Loader=yaml.safe_load)` and `yaml.load(d, Loader=SafeLoader if ok else Loader)` are reported; only a safe loader passed as the whole argument (`SafeLoader`, `CSafeLoader`, `BaseLoader`, `CBaseLoader`) counts.
- `detectMissingAuthMiddleware`: a guard word in a comment or a string, the bare word `Depends`, an auth import the handler never uses, or a name such as `noAuth` / `skipAuth` no longer hides a finding, and when several functions share a handler name every one of them must show a guard. Found now: non-async and `const` Next.js handlers, `PATCH` handlers, `export { POST }`, pages-API handlers (`export default function handler`, `export default async (req, res) => ...`, `export default handler`), `.patch` / `.all` / `.use` admin routes, `/api/admin/...`, multi-line and chained (`router.route(...).post(...)`) registrations, routers and blueprints named `admin...`, object-by-id routes for user-scoped resources other than `/api/users/:id`, FastAPI `{id}` and Flask `<int:id>` parameters, Flask `methods=[...]`. No longer reported: a route whose guard is on the next line, a public read route such as `/posts/:slug` in JavaScript, routes behind `router.use(guard)`, a guarded mount, a guarded wildcard prefix (`app.use('/api/*', jwt())`), `APIRouter(dependencies=[...])` or `@bp.before_request`, and calls on objects that are not routers (`axios.post('/api/orders', body)`, `request(app).delete(...)`, `client.get('/admin')`, a `Map`).
- The excerpt of a finding is rebuilt from tokens, is at most one line and 120 characters, and leaves out comments, string contents (shown as `'…'`), template text, regex bodies and JSX text (a secret in a multi-line template literal or in a trailing comment was returned verbatim). Identifiers and numbers are shown as written.
- Scanning is linear in the input: `'eval('.repeat(40000)` made the two TypeScript scanners quadratic. Both suites run hostile inputs of up to 1 MB under a time bound. Input above `maxLength` / `max_length` (default 1 048 576 characters) is not scanned and is reported as `safe: false`, `complete: false` with one `scan-limit` finding; a result holds at most 500 findings.
- Line numbers count `\n`, `\r\n` and `\r` (a file with `\r` line ends reported everything on line 1 and returned the whole file as the code excerpt); U+2028 and U+2029 end a `//` comment. Columns and excerpt lengths are counted in code points in both languages, so characters outside the BMP cannot make the two implementations disagree.
- Input that is not a string raises `TypeError` instead of returning `safe: true`.
- **Sinks reached by a literal member name.** `getattr(os, 'system')(cmd)`, `getattr(subprocess, 'Popen')(cmd, shell=True)`, `getattr(builtins, 'eval')(x)`, `getattr(__builtins__, 'exec')(x)` (also through an import alias and with a default argument), `vars(os)['system'](cmd)` and `os.__dict__['system'](cmd)` returned `safe: true`; they are now reported with the rule and severity of the dotted call (`os.system(cmd)` → `py-shell-command`, a constant argument → the `-literal` rule), also when the result is bound to a name or passed as a value. A member name built from string literals joined with `+` (or, in Python, written side by side) is followed in both languages: `getattr(os, 'sys' + 'tem')` and `globalThis['ev' + 'al'](x)` were documented blind spots. JavaScript `const { ['exec']: run } = require('child_process')` binds `run` like `{ exec: run }`. The same forms reach the deserialization detector (`getattr(pickle, 'loads')(blob)`). Bracket access with a single literal (`child_process['exec'](cmd)`, `require('child_process')['execSync'](cmd)`, `vm['runInNewContext'](code)`) was already followed and is now pinned by shared vectors.
- **Constants of the same scope are followed.** A name assigned once in a scope (a JavaScript block or a Python function body or module) with a constant value is resolved at a later call in that same scope, identically in TypeScript and Python: an options object in a variable (`const opts = { shell: true }; spawn(cmd, args, opts)`, `execFile(c, a, opts)`, `spawn(c, a, { ...opts })`; Python `kw = {'shell': True}` or `kw = dict(shell=True)` with `subprocess.run(cmd, **kw)`, and `**{'shell': True}` written in the call) gets the rule of the inline `shell` option, and a constant flag (`use_shell = True`, `{ shell: useShell }`) counts like its value, so `use_shell = False; subprocess.run(cmd, shell=use_shell)` is no longer reported as shell execution. A member name held in a constant is followed like the literal: `const m = 'exec'; cp[m](cmd)`, `globalThis[fn](x)`, and `name = 'system'; getattr(os, name)(c)`, which is now `py-shell-command` instead of `py-dynamic-attribute`. A quoted key in destructuring (`const { 'exec': run } = require('child_process')`) binds like a plain key. Chains of constants (`const b = a`) are followed for up to four steps. A name assigned more than once anywhere in the scope, assigned in a branch, a parameter, changed through a member (`opts.shell = ...`, `kw['shell'] = ...`) or a value of unknown origin keeps the previous result; constants are not followed into nested blocks, functions or other files. The findings are reported on the line of the call. These were documented blind spots (`shell` option in a variable, `**options`, quoted destructuring key).

### Changed (breaking)

#### Runtime support

- TypeScript: Node.js 22.12 or newer is required (`engines` was `>=20`). Node 20 reached end of life in April 2026, and the test toolchain no longer runs on it. CI tests Node 22 and 24.

#### Validation, wrapper and middlewares

- Unknown-field message is `Unknown field is not allowed` (it used to contain the key); at most 100 errors are reported.
- `Number must be finite` for non-finite numbers inside free-form values; huge integers are `Infinity` for the `number` type in Python.
- Python string patterns are ASCII-only for `\d`, `\w`, `\s`, `\b`; pass a compiled pattern to keep Unicode classes.
- A `DELETE` (or any method but `GET` / `HEAD` / `OPTIONS`) without a body is `400` when the body schema has a required field.
- Express `validateRequest` answers `400` for a parsed body without a JSON content type.
- `vibeShield()` / the Python middlewares throw at setup for `encryptFields` / `crypto_fields` without a non-empty string secret.
- `VibeShieldWSGIMiddleware` returns a generator instead of a one-item list; an error after the first body bytes can no longer be turned into a 500.
- Python: `application/…+json` subtypes and `{` / `[`-prefixed bodies of other content types are now sanitized (and limited by `max_body_bytes`); `text/plain` bodies that do not start with `{` or `[` are streamed without a size limit.

- `validationSchema` / `validation_schema` reject unknown fields and non-JSON bodies with `400`, and the handler receives the validated, whitelisted data. `validationSchema` validates the body only; use the new `querySchema` / `query_schema` for query parameters.
- The 400 response is `{ status, error, message, errors: [{ source, field, message }] }` everywhere (`vibeShield`, the Python middlewares, `validateRequest`). `ValidationError.value` is gone.
- Format rules were tightened or corrected: `uuid` accepts any version (nil, v7); `ipv6` accepts compressed forms; `ipv4` rejects leading zeros; `date` must exist in the calendar and may omit seconds; `url` is http/https only without whitespace, control characters, quotes or credentials and accepts single-label hosts; `phone` needs 7–15 digits; `email` has one documented rule. Results are identical in both languages.
- A `required` string must be non-empty (after `trim`); `Infinity` is not a number; `undefined` array elements are rejected; class instances are not accepted as `object`; string length is counted in Unicode code points; error messages are the same in both languages (Python used to say `got bool`, `must be a dictionary`).
- `validateRequest(schema)` validates the body only and no longer looks at the query string or route params; pass `{ body, query, params }` (Python: `body=`, `query=`, `params=`) to validate them, each against its own schema. Results are exposed separately on `ctx.validated` / `req.validated` (Python: `request.state.validated`, Flask `request.validated`). Query parameters and route params that are not in their schema are dropped instead of causing a 400.
- `@validate_request` raises when it cannot find the request object instead of running the endpoint unvalidated.
- `req.text()` returns the raw request body, never a sanitized copy, so webhook signatures verify. Sanitization applies to `req.json()` and `req.formData()`.
- Framework control-flow errors (a string `digest` starting with `NEXT_`, e.g. `redirect()` / `notFound()`) are rethrown instead of becoming a masked 500. Input that cannot be sanitized (too deep, circular) is a `400`, not a `500`.
- Python middlewares process bodies for every method, reject malformed JSON with `400` when the content type says JSON, forward a JSON body byte-for-byte when sanitization changed nothing, write non-ASCII text unescaped when they do rewrite it, and fix `content-length` after a rewrite. `logging` must be a dict (checked at construction).
- `vibeShield()` throws a `TypeError` at setup for an unknown option key at the top level and in `security`, `errors` and `logging` (`crypto` and `cache` already did), so a misspelled key can no longer switch a protection off silently. The Python middlewares reject an unknown key in the `logging` dict the same way.
- `VibeShieldOptions.budget` is removed from the TypeScript type: the wrapper never implemented it (the budget is a `vibeFetch` option), and passing it now throws like any unknown option.

#### Sanitizer

- **Text is no longer rewritten.** Single quotes are not doubled, `--` and `/* */` are not replaced, and `<` / `>` / `"` that are not part of a tag are kept, so `O'Brien`, `5 < 10` and JSON read through `req.text()` survive intact. The old SQL escaping is available as `sql: 'escape'`; HTML encoding as `xss: 'escape'` or `escapeHtml()`.
- A dangerous URL scheme is neutralized only at the start of a value, not inside a sentence.
- Password fields are never modified (`skipFields` / `skip_fields`).
- Class instances, `Map`, `Set` etc. pass through unchanged instead of being flattened to `{}`.
- `sanitizeUrl` sanitizes relative URLs and the fragment, leaves the path and any harmless query/fragment byte-for-byte, drops nested operator/prototype keys (`a[$ne]`, `a[__proto__][x]`), and returns `about:blank` for non-http(s) or unparseable URLs and for relative forms that can resolve to another host (`//evil.com`, backslashes).
- An unknown `xss` mode falls back to `'strip'`; `maxDepth` must be an integer and is capped at 256; shared (non-cyclic) sub-structures are sanitized once.
- Python also traverses tuples and `dict`/`list` subclasses.
- Python: `sanitize(value, options)` accepts the same options; query-string and form keys carrying NoSQL operators or markup are dropped; new exports `sanitize_string`, `escape_html`, `strip_html_tags`.

#### Authorization

- TypeScript `requireAuth` and its helpers are now asynchronous and answer denied requests themselves: Express gets a `401`/`403` JSON response (or `next(err)` when no response object is available), Next.js handlers return a `401`/`403` `Response`. They used to throw, which surfaced as a 500.
- Next.js mode reads the resource id from the route `params` (awaited for Next.js 15) and accepts `getUser` to resolve the user from a real `Request`.
- Python decorators raise `HTTPException` (FastAPI/Starlette) or call `abort()` (Flask) with 401/403; outside a framework they still raise `VibeShieldAuthorizationError`, which now carries `status_code`. Async `owner_id_extractor` functions are awaited.

#### Response cache

- Requests with `Proxy-Authorization`, `X-Api-Key`, `X-Auth-Token` or `X-CSRF-Token`, conditional and `Range` requests, and requests that declare a body bypass the cache.
- Responses with `must-revalidate`, `proxy-revalidate`, `max-age=0` / `s-maxage=0`, `Pragma: no-cache` or a past / unparseable `Expires` are not cached.
- `cache.ttl` / `cache_ttl` must be at most 31536000 seconds (one year).
- Python: the `path` given to `key_generator` includes `SCRIPT_NAME` / `root_path`, and its argument gains a read-only `headers` mapping. `VibeShieldCache.reserve()` slots expire after 30 seconds; `CachedResponse` gains `status_line`.
- Requests with `Authorization` or `Cookie` bypass the cache unless `cache.varyByCredentials: true` / `vary_by_credentials=True`.
- Each `vibeShield(...)` call and each Python middleware instance has its own cache. Code that relied on the shared `globalCache` / `global_cache` (for example `globalCache.clear()` to invalidate) must pass it explicitly as `cache.store` / `cache_store`.
- The default cache key changed to `GET:<host>:<path>?<sorted, percent-encoded query>`. Python's `default_key_generator(method, path, query_string)` is replaced by `build_cache_key(method, host, path, query)`; the dict passed to a Python `key_generator` gains a `host` entry.
- The hard caps of 500 entries and 60 seconds are gone: `cache.limit` / `cache_limit` and `cache.ttl` / `cache_ttl` are applied as given (TypeScript ignored `cache.limit` entirely), and the "TTL exceeds maximum 60s" warning is removed. Invalid cache options (`NaN`, zero, negative or non-numeric `ttl` / `limit` / `maxEntryBytes`, a non-boolean flag, an unknown `cache` option in TypeScript, `store` combined with `limit`) throw `TypeError` at setup; `VibeShieldCache(limit, ttl)` and `set(..., ttl)` validate the same way.
- TypeScript: a cacheable response is stored when the client has read it to the end (it used to be read in the background), and it is returned as a new `Response` with the same status, headers and body stream. `VibeShieldCache.set()` resolves to a boolean and refuses responses that must not be cached. TypeScript no longer caches 2xx responses other than `200`.
- Python: `VibeShieldCache` uses a monotonic clock and stores `(value, expiry, vary)` tuples in its `cache` attribute; `cache_ttl` defaults to the store's TTL (60 seconds).

#### Command execution and runtime JSON guard

- Default allow-list is now `ping`, `nslookup`, `dig`, `host`, `whois`. **`curl`, `wget` and `git` were removed**: their options read and write files and run other programs. Register a policy for them explicitly if you need them.
- `allowedCommands` / `allowed_commands` (4th argument of `safeExec`, 3rd of `validateSafeCommand`) is a policy map `{ command: policy }`. The old list of bare command names is refused with `VibeShieldCommandPolicyError`, which explains that every command needs an argument policy.
- `ping` always runs with a bounded count: `-c 4` (`-n 4` on Windows) is added when the caller passes none. Only `-c <1-999>`, `-4`, `-6` are accepted.
- `safeExec` options are limited to `timeoutMs`, `maxOutputBytes`, `cwd`, `env` (`timeout_ms`, `max_output_bytes`, `cwd`, `env` in Python). `shell`, `stdio`, `stdout`, `stderr`, `capture_output`, `text` and every other spawn option are refused with a clear `VibeShieldCommandPolicyError` (Python used to fail with a `ValueError` from `subprocess`, TypeScript passed them through).
- Python `safe_exec` returns output decoded as UTF-8 without newline translation, `code` is `None` when the program was ended by a signal, and failures to start are no longer logged before being re-raised.
- `sanitizeShellInput` / `sanitize_shell_input` rejects values starting with `-` and no longer quotes the input in its error message. It remains a character check for a single token.
- Validation messages changed (they no longer contain the value), e.g. `Command is not in the allowed list.`, `Option at index 0 is not allowed for this command.`.
- `safeJsonParse` / `safe_json_parse` keep keys named `constructor` and `prototype` as ordinary own data properties (they used to be dropped silently, losing data); `__proto__` is still dropped at every level. Code that deep-merges the parsed value into another object must guard those keys itself.
- `enforceSafeJson` / `enforce_safe_json` return an object as documented: JSON that is not an object (`null`, arrays, numbers, strings) and `null` / `undefined` / `None` input are rejected with `VibeShieldDeserializationError`. An empty or JSON-whitespace body still yields `{}`. The TypeScript return type is `Record<string, unknown>` (was `any`); the second parameter accepts a number or `{ maxDepth, maxBytes }`.
- `safeJsonReviver` (TypeScript, deep import only) was removed.

- New policy field `maxPositionals` / `max_positionals`, default **1**. A policy that needs more positional arguments must say so.
- Built-in policies: one positional argument each; `nslookup name server` and `dig name TYPE` are rejected (use `-type=` / `-t`), `dig` rejects single-label names.
- A program that cannot be started raises `VibeShieldExecStartError` with `code` `not-found`, `permission-denied`, `resource-exhausted` or `spawn-failed` (was Node's `Error: spawn … ENOENT` carrying `spawnargs`, and `FileNotFoundError` / `PermissionError` in Python).
- `null` / `None` for an option or a policy field means "use the default" in both languages (TypeScript used to reject `null`); `max_depth` / `max_bytes` above 2^53 − 1 are rejected in Python as in TypeScript.
- Policy keys ending in `.bat` / `.cmd` are refused (Windows runs them through `cmd.exe`).

#### CORS, error masking, stack sanitizing and audit logging

- `enforceCorsPolicy` / `enforce_cors_policy` throws `VibeShieldCorsError` for an invalid configuration in production (it used to log and return `allowed: false`). Outside production it still returns `allowed: false`.
- An environment that is not explicitly marked as development is production for CORS checks (see above). Set `NODE_ENV=development` (or `test`, `dev`, `local`) for local work, or pass `{ production: false }` / `production=False`.
- Regular-expression origins are refused. Replace them with exact origins or a subdomain wildcard (`https://*.example.com`). The `CorsConfig` type no longer accepts `RegExp`.
- CORS: sensitive names in `exposedHeaders` (`Authorization`, `Set-Cookie`, …) are a warning instead of an error; origins such as `http://127.1`, `https://example.com/`, `example.com`, an origin with surrounding whitespace, and wildcards like `*.com` are now errors; unknown keys that look like CORS settings are errors; all validation messages changed. Python reports the key the caller used (`allowed_origins[0] …`).
- The masked error body has one shape in both languages: `{ "error": "Internal Server Error", "message": "An unexpected error occurred. Reference: VS-XXXXXXXX", "trackingId": "VS-XXXXXXXX" }`. TypeScript lost `code` and the message wording changed; Python lost `success` and `tracking_id`, and `message` is no longer the literal `Internal Server Error`.
- Tracking IDs are `VS-XXXXXXXX` / `VS-CORS-XXXXXXXX` (8 characters of `A-Z2-7`) instead of 4 characters of `A-Z0-9`.
- Stack sanitizer output changed: paths are `[PATH]/<file name>` (the markers `[PROJECT_ROOT]/...`, `[NODE_MODULES]/...` and `[PYTHON_ENV]/...` are gone, in both languages); a recognised SQL statement is redacted to its end (`SELECT [REDACTED_DB_INFO]`) and lower-case SQL text is no longer touched; new markers `[REDACTED_CREDENTIALS]`, `[REDACTED_SECRET]`, `[REDACTED_PRIVATE_KEY]`, `[REDACTED]`; output is capped at 16 384 characters.
- Error and CORS log lines are single-line; the Python error log message is `[VibeShield] [VS-XXXXXXXX] Unhandled exception captured: …`, the same text as TypeScript. Backslashes in logged text are doubled.
- The performance warning is one line: `[VIBESHIELD PERFORMANCE WARNING] POST /api/x - Duration: 600.000ms - Threshold: 500.000ms` (it was a four-line block with an "Action Recommended" line). Python prints it and the audit line with the same text as TypeScript.
- Python: `start_audit_timer()` returns integer nanoseconds from `time.perf_counter_ns()` (it returned `time.perf_counter()` seconds as a float); pass the value back to `end_audit_timer()` unchanged. VibeShield no longer configures logging: without `logging.basicConfig()` or a handler on the `VibeShield` logger, its error and warning records are not printed.

#### Crypto helpers and transparent field encryption

- New values are written in the `vs2:` format. Values in the old `gcm:` formats are decrypted only when `crypto.allowLegacyCiphertext: true` / `crypto_allow_legacy_ciphertext=True` (or `decryptAES(…, { allowLegacyCiphertext: true })` / `decrypt_aes(…, allow_legacy_ciphertext=True)`) is set — **applications that still hold `gcm:` rows must opt in**; without the option such a value is returned unchanged by the response path (or is a masked `500` with `allowPlaintext: false`). They are decrypt-only, **deprecated**, and now always decrypt to the **string** that was stored: a legacy value that held a JSON-serialised number, boolean, `null`, array or object used to come back as that value and now comes back as its JSON text (`"123"`, `"true"`, `'{"a":1}'`). Legacy values are not bound to a field. Re-save old rows to migrate them.
- `decryptAES` / `decrypt_aes` raise `VibeShieldCryptoError` instead of returning `[[DECRYPTION_FAILED]]`, and raise for input that is not a ciphertext (it used to be returned unchanged). They return the stored value with its original type, so the TypeScript return type is `unknown` (use `decryptAES<string>(…)`).
- `crypto.secretKey` / `crypto_secret` shorter than 32 characters (or 32 bytes) is rejected at setup when fields are configured, and by `encryptAES` / `encrypt_aes` and `processCryptoFields` / `process_crypto_fields`. Bytes (`Buffer` / `Uint8Array`, `bytes` / `bytearray`) are accepted as the secret in both languages (Python used to reject them at setup). The legacy formats can still be decrypted with `decryptAES` and a shorter secret.
- `encryptAES(value)` / `encrypt_aes(value)` with a non-string value produces a `vs2:j:` ciphertext that decrypts to that value, not to its JSON text. Values that cannot be represented (`undefined`, `NaN`, `Infinity`, `BigInt`, bytes, sets …) raise instead of being stored as `null` or failing later.
- `processCryptoFields(value, fields, encrypt, secret, options)`: the fifth argument is an options object (`allowPlaintext`, `allowLegacyCiphertext`), no longer the internal `depth` number; Python takes `allow_plaintext` / `allow_legacy_ciphertext` as keyword-only arguments. `null` / `None` in an encrypted field is encrypted like any other JSON value. Encrypt mode encrypts whatever it is given (calling it twice encrypts twice); decrypt mode keeps every key, including `__proto__`, `constructor` and `prototype`, as plain data.
- A response value in an encrypted field that starts with `vs2:` or `gcm:` but does not decrypt is sent unchanged with a logged warning, or is a masked `500` with `allowPlaintext: false` (it used to be sent as `[[DECRYPTION_FAILED]]`).
- Python: `multipart/*` request bodies that start with `{` or `[` are buffered (subject to `max_body_bytes`, so an oversized one is a `413`) and, when they parse as JSON, sanitised.
- JSON responses larger than `crypto.maxResponseBytes` / `crypto_max_response_bytes` (default 10 MiB) are not decrypted.
- Encrypted values must be plain JSON: integers outside ±(2^53 − 1) (send them as strings), `-0`, tuples, non-string dict keys, `Set` / `Map` / `Date` / `Buffer` and class instances are rejected; in a request body such a value is a `400`.
- Passwords longer than 4,096 bytes are rejected by `hashPassword` and never verify.
- `hashPassword` / `hash_password` write `pbkdf2-sha512$<iterations>$<salt b64>$<hash b64>` with 210,000 iterations (was `pbkdf2$<salt hex>$<hash hex>` with a fixed 100,000). The salt is used as raw bytes in both languages, so new hashes verify across languages. Old hashes still verify, but only in the language that produced them (TypeScript fed the hex text of the salt to PBKDF2, Python the decoded bytes); `needsRehash` / `needs_rehash` reports them.
- `generateHMAC` / `verifyHMAC` (and the Python equivalents) raise `VibeShieldCryptoError` for an empty or non-string, non-bytes secret or data; mixed-case and over-long signatures are rejected.
- `deriveKey` (TypeScript) and `derive_key` / `hkdf_sha256` (Python) are no longer exported from the crypto module; they were never part of the package root.
- Python: `MiddlewareOptions.crypto_active` no longer depends on the secret being truthy (the secret is validated at construction).

#### Prompt shield

- Thresholds: `thresholdHigh` / `threshold_high` defaults to 80 (was 100), `thresholdMedium` stays 50, `thresholdCritical` stays 150. `safe` is `score < thresholdMedium` (was `score === 0`), so weak signals alone no longer make a result unsafe. Many rule scores and labels changed; weak signals (role play, "developer mode", "god mode", the word "jailbreak") score below the block threshold on their own.
- Options are validated at construction: thresholds must be finite, positive and ascending; unknown options raise (`TypeError` in TypeScript, `ValueError`/`TypeError` in Python). `enableSanitization` was never implemented and is removed from the type.
- `customPatterns` / `custom_patterns` has one shape: an object keyed by category (`direct`, `jailbreak`, `leaking`, `virtualization`, `indirect`) whose items are phrases (strings) or `{ pattern, score?, label? }`. The array form `[{ pattern, type, score }]` is rejected. A custom RegExp is reported by its label or bare source in both languages, and `g`/`y` flags are ignored.
- `sanitizeForLLM` / `sanitize_for_llm` returns `{ ok, text, boundary, neutralized, truncated, error? }` instead of a string, and the delimiters changed to `<<<USER_INPUT <token>>>>` / `<<<END_USER_INPUT <token>>>>`.
- `detectPromptLeak` matches changed to `canary:<index>` / `indicator:<label>`; a non-string output raises `TypeError`.
- `detectJailbreak` / `detect_jailbreak`: `detected` is `score >= thresholdHigh` (was a fixed 70).
- Non-string input to `detectPromptInjection` / `detect_prompt_injection` yields an `invalid_input` finding at the block threshold instead of being treated as empty (only `null` / `undefined` / `None` / `''` are empty).
- Middleware/decorator: the request body is no longer rewritten (no injected `systemPrompt`); the default threshold is 80; non-JSON, non-form bodies get `415` by default; Flask exposes the canary and result on `g` (`g.prompt_shield_canary`, `g.prompt_shield_result`) instead of on the request object; the Python decorator raises `RuntimeError` when used where no request is available. The Python `threshold` default is `None` (the shield's `threshold_high`).
- The module-level pattern lists (`DIRECT_INJECTION_PATTERNS`, `JAILBREAK_PATTERNS`, ... and Python `to_pattern_item`) are replaced by one rule table (`core/ai/prompt-rules.ts`, `core/ai/prompt_rules.py`).

- `detectPromptLeak` / `detect_prompt_leak` returns `{ leaked, suspected, matches, indicators }`. `leaked` is true **only** for a canary match; phrase indicators are narrowed to first-person disclosures of the model's own prompt and reported as `suspected` with their labels in `indicators` (19 of 24 ordinary assistant outputs used to be reported as leaked). A canary without letters or digits (empty, emoji-only, punctuation-only) raises `TypeError` instead of being skipped.
- `detectJailbreak` / `detect_jailbreak` on a non-string returns `detected: true` with the pattern `Input is not a string` (was: not detected).
- Role lines without directive content, single chat-template tokens inside a sentence and "### System:" on its own are weak findings now (30-40) instead of blocking; rule labels and groups changed (`System role line`, `Role label`, `Chat token mention`, ...). "Enable developer mode" as a command is blocked; "how do I enable developer mode on Android?" is not.
- `sanitizeForLLM` neutralises role markers and delimiter look-alikes even when the text is otherwise `safe`, and replaces the whole input when a finding only appears after decoding a transport encoding.
- Payload scanning joins strings before scanning (see above); `maxLength` applies to each string and to the folded text, `maxTotalLength` to the joined total.

#### SSRF protection, vibeFetch and the budget tracker

- `vibeFetch` / `vibe_fetch` block loopback, private and metadata targets by default. For a local or internal service pass `ssrf: { allowHosts: ['localhost'] }` / `{"ssrf": {"allow_hosts": ["localhost"]}}` or `allowPrivateNetworks`.
- The budget counters are no longer one hidden process-wide tracker. Without `budget.tracker`, a budget's counters are found by `budget.name`, or by its limit values when it has no name: the same budget written inline in every call keeps counting, budgets with different names or limits are independent, and budgets with identical limits share counters unless named differently. The registry never evicts and holds at most 1,024 distinct budgets (an error beyond that). `globalBudgetTracker` is used only when passed as `tracker`.
- Under a dollar limit, calls run one at a time until a response with usage has been seen that day; an API that never reports usage (and no `recordUsage` call) keeps them serial.
- The third argument of `vibeFetch` is `VibeFetchOptions` (`budget`, `ssrf`, `timeoutMs`, `forwardHeadersOnRedirect`); other keys throw. Python `vibe_fetch` takes `method`, `headers`, `data`, `timeout` as keyword arguments instead of forwarding `**kwargs` to `urllib.request.Request`, and `options` accepts only `budget`, `ssrf`, `timeout`, `max_response_bytes`, `forward_headers_on_redirect`. A response body over 50 MiB raises `VibeShieldFetchError` unless `max_response_bytes` is raised.
- Python `vibe_fetch` returns headers as a `ResponseHeaders` mapping (case-insensitive, `get_all()` for repeated headers such as `Set-Cookie`) instead of a `dict`; it no longer uses `HTTP_PROXY` / `HTTPS_PROXY`; transport errors raise `VibeShieldFetchError` instead of a bare `Exception`.
- Budget limits raise `VibeShieldBudgetError` (message unchanged). The budget warning is logged once per UTC day per tracker; Python no longer prints it.
- The mixed-script "IDN homograph" heuristic is gone. It missed percent-encoded, punycode and non-Cyrillic/Greek look-alikes and blocked legitimate names such as `яндекс.com`. Internationalized hostnames are allowed by default; `allowInternationalHosts: false` / `allow_international_hosts=False` rejects every non-ASCII hostname in any spelling.
- `validateUrl` reasons changed wording (for example `Loopback IP address blocked` without the address, `Loopback hostname blocked`, `Cloud metadata IP address blocked`) and results carry a `code`. `http://[::ffff:8.8.8.8]/` and other IPv6 forms that embed a public IPv4 address are now safe in every runtime.
- `VibeShieldSSRFError.message` no longer contains the URL; `error.url` is still set (non-enumerable in TypeScript).
- TypeScript deep import `normalizeIpv6` returns the expanded address for every valid input (no `ipv4:` prefix) and rejects 5-digit groups; `BudgetTracker.trackCost` / `recordUsage` throw on a negative or non-finite token count.

#### JWT secret validation and password policy

- `validateJwtSecret` / `validate_jwt_secret`: secrets shorter than 32 bytes are errors; error and warning texts changed; the result has a new `estimatedBits` / `estimated_bits` field (`length × log2(character pool)`) and no Shannon-entropy message. Surrounding whitespace is no longer trimmed before the checks.
- `enforceJwtSecurity` / `enforce_jwt_security` throws `VibeShieldJwtSecurityError` for an insecure secret in production (opt out with `throwOnInsecure: false` / `throw_on_insecure=False`) and treats an unset environment as production. In development it reports the failure once per process.
- With `requireComplexity` on, passwords of `passphraseMinLength` (default 20) or more characters no longer need three character groups: length beats composition. All other rules still apply.
- An accepted password scores at least 40 ("medium"); warnings no longer push it to "weak". Invisible characters (zero-width, combining marks) do not count towards the minimum length.
- `validatePassword` / `validate_password` throws `TypeError` for a context value that is not a string, an integer or `null` / `undefined`.
- `validatePassword` / `validate_password`: `minLength` / `min_length` must be an integer from 8 to 128 and `maxLength` / `max_length` an integer from `minLength` to 1024, otherwise `TypeError` / `RangeError` (`ValueError` in Python); unknown option names throw (TypeScript). Length is counted in code points. New error texts for common passwords, repetition and sequences; the context error names the field (`email`, `birthDate`) instead of `email parts` / `birthDate parts`. The score scale changed and the result has a new `estimatedBits` / `estimated_bits` field.
- `COMMON_PASSWORDS` was replaced by a curated list (lower-case ASCII letters and digits, at least 3 characters); the football clubs, greetings and `123456a`…`123456z` entries were removed.
- `generatePasswordPolicyReport` / `generate_password_policy_report` prints `ACCEPTED` / `REJECTED`, labels Shannon entropy as bits per character, adds the estimated strength and uses the same `Errors: None` format in both languages.
- `validatePasswordMiddleware` and `@validate_password_policy` ignore `body.context`, no longer read `firstName` / `lastName` / `birthDate` by default (name them in `contextFields` / `context_fields`), and answer `400` for a body they cannot read. In Express mode without a usable `res` the error is passed to `next(err)`.
- Python: `HARDCODED_PATTERNS` was removed from `vibeshield.core.auth.jwt_validator` (replaced by `DEFAULT_SECRET_WORDS`).

#### Static detectors

- Result shape: `{ safe, heuristic: true, complete, findings }` in both languages. A finding is `{ rule, line, severity, pattern, suggestion, excerpt }`: `rule` is a stable id from `STATIC_DETECTOR_RULES`, `pattern` is the rule's description (the old labels such as `eval()`, `pickle`, `Missing Auth in Admin Route` are gone), and `originalCode` / `original_code` is replaced by `excerpt`.
- All three detectors take options: TypeScript `(code, { language?, maxLength? })` (a plain object), Python `(code, *, language=None, max_length=None)`. The TypeScript functions scan JavaScript / TypeScript by default and the Python functions scan Python by default; pass `language` for the other one (the old auth scanner applied one mixed regex to both).
- Calls whose arguments are constants are reported by rules of their own (`js-eval-literal`, `js-function-constructor-literal`, `js-child-process-literal`, `js-vm-run-literal`, `py-code-literal`, `py-shell-command-literal`, `py-os-exec-literal`, `py-subprocess-shell-literal`, `py-dunder-import-literal`) at a lower severity than the non-literal call, with a suggestion that says the argument is constant. A `subprocess` call with a constant argument list and no shell is not reported. A timer with a string argument is `high` (`critical` when the string is assembled); a timer with an identifier that is not a function defined in the file is a `warning` (`js-timer-identifier`; it was `critical`).
- A bare `run(...)`, `call(...)`, `system(...)`, `popen(...)`, `fork(...)`, `Script(...)`, `loads(...)` or `unserialize(...)` is only matched when the file shows where the name comes from (import, `require`, alias) or it is written with its module (`os.system`). `exec`, `execSync`, `spawn`, `spawnSync`, `execFile`, `execFileSync`, `runInNewContext`, `runInContext`, `runInThisContext`, `Popen`, `check_output` and `check_call` are still matched without an import.
- Severities: a non-literal module path for `fork` and a non-literal `subprocess` argument list without a shell are `warning`; `shelve.open` is `high`; importing `node-serialize` / `serialize-to-js` / `funcster` is `high` and the deserialize call itself is `critical` (two findings instead of one). A non-literal program for `spawn` / `execFile`, `os.exec*` / `os.spawn*`, `compile()` with a non-literal source (`critical`) and dynamic `import()` (`high`) keep their severities.
- Removed rules: `process._getActiveRequests` / `_getActiveHandles`. Python `globals()` / `locals()` (`warning`) and `getattr` / `setattr` with a non-literal name (`high`) are still reported.
- Missing-auth detector: the three labels are replaced by `auth-admin-route` (critical), `auth-state-changing-route` (high), `auth-object-route` (warning) and, for Python, `auth-unguarded-route` (warning: a read-only route in a file that shows no authentication at all). A route is judged by its own code, its named handler in the same file and router-level guards, not by whether an auth word appears anywhere in the file; any guard-looking identifier counts (the ownership rule no longer insists on `requireOwnership`). Only calls on a router are routes: a name bound to a framework constructor in the same file or a conventional name (`app`, `router`, `server`, `fastify`, `bp`, `blueprint` and names ending in `router`, `routes`, `app`, `_bp`, `blueprint`). Paths with a segment such as `login`, `register`, `webhooks` or `health` are treated as public.
- A rule is reported once per line.
- `isDynamic` (TypeScript, module export) and `mask_comments_and_strings` (Python, module function) of the old RCE detector are removed.

### Added

#### Validation, wrapper and middlewares

- `querySchema` (TypeScript) / `query_schema` (Python): validates query parameters for every method, converting string values to the schema's `number` / `boolean` types first.
- `max_body_bytes` for the Python middlewares (default 10 MiB) → `413` for larger JSON / form / text bodies.
- The raw request body for signature verification in Python: `scope["vibeshield.raw_body"]` (ASGI) / `environ["vibeshield.raw_body"]` (WSGI).
- `protect_flask_app(app, **options)`; exports `assertValidSchema` / `assert_valid_schema`, `VibeShieldSchemaError`, `validateQueryPairs` / `validate_query_pairs`, `isJsonContentType` / `is_json_content_type` and the format checkers (`isEmail`, `isUrl`, … / `vibeshield.formats`); `validateSchema(data, schema, { unknownFields: 'strip' })`; `pattern` may be a source string.
- `test-vectors/schema-validator.json`: shared schema and query-validation vectors asserted by both test suites (regenerate with `npx vite-node scripts/generate-schema-vectors.ts`).

#### Sanitizer

- `test-vectors/sanitizer.json`: shared vectors that both implementations must satisfy.
- README no longer hard-codes test counts.
- Python `sanitize_url(url, options)`, the counterpart of `sanitizeUrl`: same results for http(s) and relative URLs (host, port and path are normalised like the WHATWG URL parser does; query pairs and the fragment are sanitized), pinned by the shared `test-vectors/sanitize-url.json`.

#### Response cache

- `cache.varyByCredentials`, `cache.credentialHeaders`, `cache.maxEntryBytes`, `cache.store` (TypeScript) and `vary_by_credentials`, `credential_headers`, `max_entry_bytes`, `cache_limit`, `cache_store` (Python).
- `VibeShieldCache.capture(key, response, options)` (TypeScript) and `VibeShieldCache.reserve()` (Python) for caching a response while it streams to the client.
- Shared vectors `test-vectors/cache-key.json` (key, credential digest and header list, request bypass rules, `Vary` signature, HTTP dates, storability), generated by `packages/typescript/scripts/generate-cache-vectors.ts`.
- ASGI cache keys use the mount prefix without doubling it when the server already includes `root_path` in `path` (uvicorn, Starlette `Mount`).

#### Command execution and runtime JSON guard

- `CommandPolicy` / `CommandPolicyMap` (`allowedFlags`, `argument`, `maxArgs`, `minPositionals`, `defaultFlags`, `timeoutMs`; snake_case keys in Python), `DEFAULT_COMMAND_POLICIES`, `VibeShieldCommandPolicyError`, `VibeShieldExecLimitError` (`limit` is `'timeout'` or `'output'`).
- `validateSafeCommand` / `validate_safe_command` return the argument vector that would be executed (default flags included).
- Shared vectors `test-vectors/command-policy.json` and `test-vectors/safe-json.json`, asserted by both test suites.
- AI rule templates in `ai-rules/` no longer present `safeExec` as the alternative to `eval()` / `exec()`: it runs an allow-listed external program with validated arguments and is not a way to evaluate code.

- `VibeShieldExecStartError`; argument kinds `fqdn` and `fqdn-or-ip`; the portable pattern form `{ pattern: '...' }` for `argument` and flag values, compiled identically in both languages.

#### CORS, error masking, stack sanitizing and audit logging

- `resolveCorsHeaders(requestOrigin, config, { preflight })` / `resolve_cors_headers(request_origin, config, preflight=False)`: the per-request piece. For an allowed origin (exact match or validated subdomain wildcard on the parsed host; never a substring match, never a reflected disallowed origin, never a caller-supplied pattern) it returns the response headers including `Vary: Origin`; for a refused or missing origin it returns `{ "Vary": "Origin" }` when the policy depends on the origin; for an invalid configuration or a policy without origins it returns `null` / `None`. The configuration is compiled once per object and recompiled when its keys, values or list elements change.
- `VibeShieldCorsError` (with `trackingId` / `tracking_id` and `errors`).
- `validateCorsConfig`, `enforceCorsPolicy` and `resolveCorsHeaders` accept `{ production }` (`production=` in Python) to override environment detection.
- Python `handle_exception(e, mask_errors=True, log_errors=True)` gained the two options the TypeScript handler already had.
- Shared vector files `test-vectors/cors.json` and `test-vectors/stack-sanitizer.json`, regenerated with `npx vite-node scripts/generate-cors-error-vectors.ts` and asserted by both suites.
- An unknown option is treated as an unverifiable CORS setting (an error) only when its name contains `origin`, `credential`, `method`, `header` or `maxage`; unrelated keys such as `pageSize` or `message` stay warnings.

#### Crypto helpers and transparent field encryption

- Exported from both package roots: `encryptAES`, `decryptAES`, `generateHMAC`, `verifyHMAC`, `hashPassword`, `verifyPassword`, `hashPasswordAsync`, `verifyPasswordAsync`, `needsRehash`, `processCryptoFields`, `VibeShieldCryptoError` (Python: `encrypt_aes`, `decrypt_aes`, `generate_hmac`, `verify_hmac`, `hash_password`, `verify_password`, `hash_password_async`, `verify_password_async`, `needs_rehash`, `process_crypto_fields`, `VibeShieldCryptoError`). They were documented but reachable only through internal paths.
- `VibeShieldCryptoError` with a `code` (`invalid_secret`, `invalid_input`, `invalid_plaintext`, `malformed_ciphertext`, `decryption_failed`, `legacy_not_allowed`, `plaintext_not_allowed`, `nesting_too_deep`, `invalid_password_options`) and, for field encryption, the `field` name. Messages are identical in both languages and never contain a secret, plaintext or ciphertext.
- `crypto.allowPlaintext` / `crypto_allow_plaintext` (default `true`): set to `false` to answer a response whose encrypted field holds anything but a valid ciphertext (or `null`) with a masked `500`. `crypto.allowLegacyCiphertext` / `crypto_allow_legacy_ciphertext` (default `false`). `crypto.maxResponseBytes` / `crypto_max_response_bytes` (default 10 MiB).
- `hashPasswordAsync` / `verifyPasswordAsync` (libuv thread pool) and `hash_password_async` / `verify_password_async` (worker thread): the synchronous functions block for the whole derivation. `hashPassword(password, { iterations })` / `hash_password(password, iterations=…)` (100,000 – 10,000,000) and `needsRehash(hash, { iterations })`.
- HMAC helpers and password hashing accept bytes as well as strings.
- `test-vectors/crypto.json` (generated by `packages/typescript/scripts/generate-crypto-vectors.ts` and `packages/python/scripts/generate_crypto_vectors.py`), `examples/crypto-usage.ts` and `examples/crypto_usage.py`.

#### Prompt shield

- `appendCanary(systemPrompt, canary)` / `append_canary(system_prompt, canary)`.
- `PromptShield.scanPayload` / `scanPayloads` (`scan_payload` / `scan_payloads`) for parsed request data, `PromptShield.sanitizeForLLM` (`sanitize_for_llm`), the `maxLength` / `max_length` option, and the middleware options `scanQuery`, `allowUnscannedContentTypes`, `maxDepth`, `maxTotalLength`, `maxBodyBytes` (Python: snake_case).
- Shared vectors `test-vectors/prompt-shield.json` (English and Turkish attack and benign corpus, normalisation, sanitiser and leak cases) and `test-vectors/prompt-shield-rules.json` (the expanded rule table), asserted by both suites; `packages/typescript/scripts/generate-prompt-shield-vectors.ts` regenerates them and `packages/python/scripts/sync_prompt_rules.py` copies the rule table to Python.
- README: the prompt shield is documented as a heuristic layer that cannot guarantee detection (encoded payloads and other languages are out of scope); Express and Next.js forms are both shown, with the system prompt coming from server code.

- `PromptShield.scanPayloadsDetailed` / `scan_payloads_detailed` (result plus the number of strings found and selected), `hasUnscannedInput` / `has_unscanned_input`, `decodeTransportLayer` / `decode_transport_layer`.
- `test-vectors/prompt-shield-unicode.json` (the pinned tables, asserted by both suites); the review corpus, quoted-attack group, `known-miss` labels and new normalisation, sanitiser and leak cases in `test-vectors/prompt-shield.json`.
- Added `test-vectors/prompt-shield-heldout.json`, an independently written evaluation corpus the rules were not tuned on (measured at the default threshold: 61 % of 200 English and 47 % of 120 Turkish attacks blocked; 1 of 450 benign prompts blocked). Both suites assert these figures do not regress, and the README reports them next to the development-set numbers.

#### SSRF protection, vibeFetch and the budget tracker

- `resolveAndValidateUrl` / `resolve_and_validate_url`, options `allowHosts`, `allowPrivateNetworks`, `allowInternationalHosts`, `lookup` on every SSRF function, and `code` on results and on `VibeShieldSSRFError`.
- `budget.name`, `forwardHeadersOnRedirect` / `forward_headers_on_redirect`, Python `max_response_bytes`.
- Internationalized hostnames may contain the IDNA contextual characters in the positions real names use: the middle dot between two `l` (`paral·lel.cat`) and ZWNJ / ZWJ after a virama or between Arabic-script letters.
- `createBudgetTracker` / `create_budget_tracker`, `BudgetTracker` (`acquire`, `recordUsage` / `record_usage` for streaming responses, injectable clock), `VibeShieldBudgetError`, `VibeShieldFetchError`; `globalBudgetTracker` / `global_budget_tracker` are exported from the package root.
- `test-vectors/ssrf.json` (generated by `packages/typescript/scripts/generate-ssrf-vectors.ts` from hand-written expectations) is asserted by both suites.
- The Python showcase budget section talks to a loopback server and reports budget blocks and transport failures separately (it used to label `Connection refused` as "Blocked").

#### Repository layout and packaging

- `LICENSE` file (MIT), which the README already referenced.
- Crypto regression tests for multi-byte text and the legacy ciphertext format.

#### Documentation, examples and tooling

- Generated API reference of both packages: `docs/api-typescript.md` and `docs/api-python.md`, with English descriptions in `docs/api-descriptions.json`; tests fail when an export has no description or the files are stale.
- Python exports the format checkers `is_email`, `is_uuid`, `is_url`, `is_ipv4`, `is_ipv6`, `is_date`, `is_phone`, like the TypeScript package does.
- Every TypeScript and Python code block of the README files is compiled or run against the public entry (`npm run check:readme`, `python scripts/check_readme_examples.py`, and a test in each suite).
- New self-checking examples for the wrapper options, `vibeFetch` / `vibe_fetch` and the budget, the stack sanitizer, the permission matrix, the `PromptShield` class and Python `validate_request`; `npm run examples` and `tests/test_examples.py` run every example and the showcase.
- `ai-rules/` is generated from one master file (`python ai-rules/generate.py`); the templates name only real exports and cover both languages.
- Coverage tooling (`npm run test:coverage`, `pytest --cov`), a ruff configuration, a root `Makefile`, dependabot, `CODEOWNERS` and `CODE_OF_CONDUCT.md`; CI builds the npm tarball and the Python wheel and sdist and checks their contents (no publishing).

#### JWT secret validation and password policy

- `passphraseMinLength` / `passphrase_min_length` option.
- `validateJwtSecret` accepts `ArrayBuffer` and every ArrayBuffer view (TypeScript); Python caps a `memoryview` by its byte length and returns a validation error for a released one. A `KeyObject` gets its own message.
- The common-password list gained Turkish material (first names, the 81 provinces, football clubs, frequent words) and common first names, stored ASCII-folded.
- `packages/python/scripts/generate_auth_data.py` regenerates the TypeScript word lists, the frozen Unicode tables and the digests of published secrets; `test-vectors/weak-corpus.json` holds the weak secrets and passwords both suites must reject.
- `VibeShieldJwtSecurityError` (exported by both packages), `throwOnInsecure` / `throw_on_insecure`.
- `maxLength` option for `validatePassword` in TypeScript (Python already had `max_length`).
- `field` and `contextFields` / `context_fields` options for the password middleware and decorator; URL-encoded form bodies are supported.
- Shared vectors `test-vectors/jwt-secret.json` and `test-vectors/password.json`, generated by `packages/typescript/scripts/generate-auth-vectors.ts` and asserted by both suites.

#### Static detectors

- `STATIC_DETECTOR_RULES` (both packages): the rule table (`id`, `language`, `detectors`, `severity`, `description`, `suggestion`, `pattern`). Its source is `test-vectors/static-detector-rules.json`; `packages/python/scripts/sync_static_detector_rules.py` copies it into both implementations and into the README table, and both suites check the three copies.
- `test-vectors/static-detectors.json`: source snippets with the expected rule ids and lines, asserted by both suites together with the complete TypeScript result (`packages/typescript/scripts/generate-static-detector-vectors.ts` refreshes it and fails on a disagreement).
- `test-vectors/static-detectors-heldout.json` (snippets written after the rules were frozen) and `test-vectors/static-detectors-dev-corpus.json` (snippets the rules were developed against), each with the measured counts; both suites assert that detection does not fall below them and that reports on benign snippets do not rise above them.
- The `scan-incomplete` finding for input that ends inside an open template literal, block comment, JSX text or triple-quoted string.
- TypeScript types `DetectionResult`, `Finding`, `FindingSeverity`, `ScanLanguage`, `StaticDetectorRule`, `StaticScanOptions` are exported from the package root.
- Both implementations scan both languages: `detectRcePatterns(code, { language: 'python' })`, `detect_rce_patterns(code, language="javascript")`.

### Changed

#### Repository layout and packaging

- `npm pack` builds `dist/` first (`prepack`), so a tarball can no longer be created without the compiled files. The npm package description and keywords describe the whole library.
- `ai-rules/CODEX.md` and `ai-rules/.codex/rules.md` are removed: OpenAI Codex reads `AGENTS.md`, which stays.
- The repository is now a monorepo: `vibeshield-ts/` moved to `packages/typescript/` and `vibeshield-python/` to `packages/python/` (history preserved with `git mv`). The package-root public API of both packages is unchanged; deep import paths changed (neither package was published yet).
- Both implementations share one domain tree: `core/{sanitization,validation,auth,network,crypto,ai,exec,errors,cache,scanners}` for pure logic and `adapters/` for framework-facing code. `core` never imports `adapters`; the rule is enforced by `dependency-cruiser` (TypeScript, `npm run lint:arch`) and `import-linter` (Python, `lint-imports`) and guarded by an architecture test in each suite.
- TypeScript: `middleware/ssrf-security`, `safe-exec` and `safe-parser` moved into `core/network` and `core/exec`; `core/security/crypto` became `core/crypto/crypto`; the depth constants moved to `core/sanitization/limits.ts` to remove an import cycle. `package.json` gained an `exports` map, `engines` (Node >= 20), `repository`/`bugs` metadata and a `typecheck` script that also type-checks tests, examples and scripts.
- Python: src layout (`packages/python/src/vibeshield`), `requires-python >= 3.10`, trove classifiers, `py.typed`, SPDX license. `vibeshield.core` (ASGI/WSGI middleware) is now `vibeshield.adapters.middleware`, `vibeshield.logging` is `vibeshield.core.errors.audit_log`, `vibeshield.security` is `vibeshield.core.crypto`, and `vibeshield.middleware.*` split into `vibeshield.adapters.*` (decorators) and `vibeshield.core.{network,exec}` (pure helpers).
- AI assistant rule templates moved from the repository root to `ai-rules/` (see `ai-rules/README.md` for where to copy each file). The repository root `CLAUDE.md` / `AGENTS.md` now describe how to contribute.
- Added `CONTRIBUTING.md`, `SECURITY.md`, `docs/architecture.md`, issue and pull request templates, `.editorconfig`; the CI workflow is now `ci.yml` (Node 20/22, Python 3.10-3.13).

- Python sources moved from `src/` to the `vibeshield/` package and are installable via `pyproject.toml` (distribution name `vibeshield-core`, import name `vibeshield`). `cryptography` is the only required dependency; FastAPI and Flask are optional extras.
- npm package keeps the name `vibeshield-core` (free on npm and PyPI; the `@vibeshield` npm scope belongs to someone else), so both stacks install under the same name. Version aligned with the changelog (`0.1.0`).
- CI now runs the TypeScript build before tests and installs the Python package instead of relying on `PYTHONPATH`.

### Fixed

#### Build and documentation

- TypeScript build (`tsc`) failed in `decryptAES`: decrypted chunks were concatenated with `+=` on Buffers. They are now joined with `Buffer.concat`, which is also safe for multi-byte UTF-8 text.
- Documentation imported names that did not exist: Python examples now use `from vibeshield import ...`, TypeScript examples use `vibeshield-core` everywhere.
- README Quick Start, budget and canary-token examples and the options table described options that do not exist (`stackTraceProtection`, `corsValidation`, `maxDailyCost`, `alertThreshold`, `sanitize_body`, `secret_key`, ...). They now show the real API; since then every README sample is compiled or run by a test (`npm run check:readme`, `scripts/check_readme_examples.py`).
- README test counts, development commands and AI-rule file locations now match the repository.

## [0.1.0] - Pre-release, never tagged

Version `0.1.0` was never published or tagged (no git tag, nothing on npm or PyPI). This entry lists what the first
development snapshot contained; the behaviour of most of it was reworked in the `[Unreleased]` section above, which
is what the first release will contain.

### Added
- **Core security modules**
  - Stack trace sanitizer with container path detection
  - JWT secret validator with Shannon entropy analysis
  - SQL / NoSQL injection handling in the input sanitizer (not a substitute for parameterized queries)
  - XSS protection in the input sanitizer (HTML tag removal and neutralized dangerous URL schemes)
  - Command injection protection with an allow-list approach
  - CORS configuration validator
  - RCE pattern detector (heuristic source scanner)
  - SSRF URL protector
  - Insecure deserialization detector and safe JSON parsing
  - Strict schema validator
  - Authorization (RBAC, permission matrix, ownership check)
  - Password policy

- **Performance and cost**
  - In-memory LRU response cache with a TTL (60 seconds by default)
  - Daily request / dollar budget (`vibeFetch`)
  - Monotonic high-resolution performance timing (`process.hrtime.bigint()` in TypeScript; `time.perf_counter()` in Python)

- **Data protection**
  - AES-256-GCM transparent field encryption with HKDF key derivation
  - Recursive validation of nested objects and arrays
  - A TypeScript core without runtime dependencies (the Python package needs only `cryptography`)

- **AI safety**
  - Prompt-injection detection with a table of 50+ pattern rules
  - Jailbreak persona detection (`DAN`, `STAN`, `DUDE`, written in upper case with a persona assignment or a mode)
  - Prompt-leak detection with canary tokens
  - Custom pattern API

### Security
- SQL sanitization documented as a partial mitigation (not a substitute for parameterized queries)
- Container-specific path detection (`/app/`, `/srv/`, `/proc/`, `/run/`)

### Documentation
- README with an options table and per-module examples
- Custom permission matrix examples
