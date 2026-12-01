import type { FieldSchema, FieldType, SchemaDefinition } from '../core/validation/schema-validator.js';
import type { VibeShieldCache } from '../core/cache/cache.js';

export interface SecurityOptions {
  /**
   * Automatically deep-sanitize the request body (e.g. req.json(), req.formData(), req.text()).
   * @default true
   */
  sanitizeBody?: boolean;

  /**
   * Automatically sanitize the URL query parameters (searchParams).
   * @default true
   */
  sanitizeQuery?: boolean;

  /**
   * Automatically sanitize route parameters (context.params).
   * @default true
   */
  sanitizeParams?: boolean;

  /**
   * How HTML is handled in string values.
   * - `'strip'`: remove HTML tags (script/style with their content) and neutralize dangerous URL schemes. Other text is left intact.
   * - `'escape'`: keep the text but HTML-encode `& < > " '`.
   * - `'off'`: do not touch strings.
   * @default 'strip'
   */
  xss?: 'strip' | 'escape' | 'off';

  /**
   * Legacy SQL escaping (doubles single quotes, rewrites `--` and comment markers).
   * It changes legitimate text such as `O'Brien` and is not a substitute for parameterized queries.
   * @default 'off'
   */
  sql?: 'off' | 'escape';

  /**
   * Field names whose string values are never modified.
   * @default password fields (`password`, `newPassword`, `current_password`, ...)
   */
  skipFields?: string[];

  /**
   * Maximum nesting depth of sanitized input; deeper input is rejected.
   * @default 64
   */
  maxDepth?: number;
}

export interface CacheOptions {
  /**
   * Enable in-memory caching of `GET` responses. Only complete `200` responses without `Set-Cookie`,
   * without `Cache-Control: no-store | private | no-cache`, without `Vary: *` and other than
   * `text/event-stream` are stored. Requests with a body, `Range` or a conditional header
   * (`If-None-Match`, `If-Modified-Since`, ...) bypass the cache.
   * @default false
   */
  enabled?: boolean;

  /**
   * Time-To-Live in seconds for cached responses. Must be a positive number of at most one year (31536000).
   * @default 60
   */
  ttl?: number;

  /**
   * Maximum number of entries; the least recently used entry is evicted. Must be a positive integer.
   * Cannot be combined with `store` (the store has its own limit).
   * @default 500
   */
  limit?: number;

  /**
   * Largest response body (in bytes) that is stored. Larger and streaming bodies are passed on to
   * the client untouched and are not cached. Must be a positive integer.
   * @default 1048576 (1 MiB)
   */
  maxEntryBytes?: number;

  /**
   * How requests that carry a credential header (see `credentialHeaders`) are treated.
   * - `false`: they are never cached and never answered from the cache.
   * - `true`: they are cached per credential (the key includes a SHA-256 digest of the header values).
   * @default false
   */
  varyByCredentials?: boolean;

  /**
   * Request headers that identify the caller (case-insensitive names). Replaces the default list.
   * Any other request header that changes the response must be listed here, announced by the
   * response through `Vary`, or be part of a custom `keyGenerator`.
   * @default ['authorization', 'cookie', 'proxy-authorization', 'x-api-key', 'x-auth-token', 'x-csrf-token']
   */
  credentialHeaders?: string[];

  /**
   * Custom cache key generator. The default key is method + host + path + the query parameters sorted
   * by name. A generator that throws or returns an empty / non-string key makes the request uncached.
   * The credential rule (`varyByCredentials`) applies in addition to it.
   */
  keyGenerator?: (req: Request) => string;

  /**
   * The cache instance to use. By default every `vibeShield(...)` call gets its own cache; pass the
   * same `VibeShieldCache` (for example `globalCache`) to several handlers to share entries.
   */
  store?: VibeShieldCache;
}

export interface ErrorOptions {
  /**
   * Mask runtime exceptions with a safe error message and a tracking ID (`VS-XXXXXXXX`).
   * With `false` the client receives the error message, still passed through the stack-trace sanitizer.
   * @default true
   */
  maskErrors?: boolean;

  /**
   * Log the sanitized stack trace and `cause` chain (one line, with the tracking ID) to the server console.
   * @default true
   */
  logErrors?: boolean;
}

export interface CryptoOptions {
  /**
   * Secret for AES-256-GCM field encryption: a string of at least 32 characters or a Buffer /
   * Uint8Array of at least 32 bytes, generated randomly (`openssl rand -base64 32`). Per-value keys
   * are derived from it with HKDF, which is NOT a password-stretching function: a guessable secret
   * stays guessable. `vibeShield()` throws at setup when `encryptFields` is set and the secret is unusable.
   */
  secretKey: string | Uint8Array;

  /**
   * Object keys (e.g. "creditCard", "ssn") to encrypt in parsed JSON request bodies and decrypt in
   * JSON responses. Types are preserved: a string comes back as the same string, a number as a number.
   * Do not list password fields; passwords are hashed (`hashPasswordAsync`), not encrypted.
   */
  encryptFields?: string[];

  /**
   * Response path: a value in an encrypted field that is not a ciphertext written by this library
   * (a row written before encryption was enabled, or user-supplied text that only looks like a
   * ciphertext) is passed through unchanged; for the latter a warning is logged. Set to `false` to
   * answer such a response with a masked 500 instead.
   * @default true
   */
  allowPlaintext?: boolean;

  /**
   * Response path: also decrypt the deprecated `gcm:` ciphertext formats written by earlier
   * versions (they are not bound to their field). Enable only while such rows still exist; new
   * values are always written as `vs2:`.
   * @default false
   */
  allowLegacyCiphertext?: boolean;

  /**
   * Largest JSON response (bytes) that is buffered for field decryption. A larger response (by its
   * declared `Content-Length` or by the bytes actually read) is passed through undecrypted with a
   * logged warning, or answered with a masked 500 when `allowPlaintext` is `false`.
   * @default 10485760 (10 MiB)
   */
  maxResponseBytes?: number;
}

// Tek doğrulama motoru `core/validation/schema-validator.ts` içindedir; bu adlar geriye dönük uyumluluk içindir.
export type ValidatorType = FieldType;
export type ValidationRule = FieldSchema;
export type ValidationSchema = SchemaDefinition;

export interface LoggingOptions {
  /**
   * Log every request and its precise duration to the console.
   * @default false
   */
  audit?: boolean;

  /**
   * Threshold in milliseconds. If execution time exceeds this, a VIBESHIELD PERFORMANCE WARNING is logged.
   * @default undefined
   */
  performanceThresholdMs?: number;
}

/** A slot held by one in-flight call. Exactly one of `settle` / `release` should be called; later calls are ignored. */
export interface BudgetReservation {
  /** Records the tokens the call used (omit when unknown) and frees the slot. */
  settle(tokens?: number): void;
  /** Frees the slot and gives the request back: the call never reached the upstream service. */
  release(): void;
}

/** The part of a budget tracker that `vibeFetch` uses. Implemented by `BudgetTracker`. */
export interface BudgetTrackerLike {
  acquire(options?: BudgetOptions, signal?: AbortSignal): Promise<BudgetReservation>;
  recordUsage(tokens: number, options?: BudgetOptions): void;
}

export interface BudgetOptions {
  /**
   * Enable the VibeBudgeter shield for external requests. Must be a boolean.
   */
  enabled: boolean;

  /**
   * Name of the budget. Budgets with the same name share one set of counters; give two budgets with
   * identical limits different names to keep them apart. Without a name, the limit values are the key.
   */
  name?: string;

  /**
   * Maximum allowed external API calls per UTC day (non-negative integer).
   */
  maxDailyRequests?: number;

  /**
   * Estimated dollar cost per LLM token (finite, non-negative).
   * Required when `dailyDollarLimit` is set.
   */
  estimatedCostPerToken?: number;

  /**
   * Maximum estimated dollar amount allowed per UTC day (finite, non-negative).
   */
  dailyDollarLimit?: number;

  /**
   * Tracker that holds the counters. Without it, `vibeFetch` uses the tracker registered for `name`,
   * or for the limit values when no name is given.
   */
  tracker?: BudgetTrackerLike;
}

/** One address returned by a DNS lookup: the address text, or an object with an `address` field. */
export type SsrfLookupAddress = string | { address: string; family?: number };

export interface SsrfOptions {
  /**
   * Hostnames (or IP literals) that are always allowed, compared exactly after normalisation.
   * An allowed host is neither range-checked nor resolved.
   */
  allowHosts?: string[];

  /**
   * Allow loopback, private, carrier-grade NAT, link-local, unique-local and site-local addresses and
   * `localhost` / cluster-internal names. Cloud metadata endpoints stay blocked.
   * @default false
   */
  allowPrivateNetworks?: boolean;

  /**
   * Allow hostnames with non-ASCII labels (Unicode, punycode or percent-encoded spelling).
   * Set to `false` to reject every internationalized hostname.
   * @default true
   */
  allowInternationalHosts?: boolean;

  /**
   * DNS resolver used by `resolveAndValidateUrl` and `vibeFetch`: returns every address of a hostname.
   * Defaults to `dns.promises.lookup(host, { all: true })`. Ignored by the static `validateUrl`.
   */
  lookup?: (hostname: string) => Promise<SsrfLookupAddress[]> | SsrfLookupAddress[];
}

export interface UrlValidationResult {
  safe: boolean;
  /** Fixed description of the block. Never contains the submitted URL. */
  reason?: string;
  /** Machine-readable form of `reason`, for example `loopback` or `forbidden_protocol`. */
  code?: string;
}

export interface ResolvedUrlValidationResult extends UrlValidationResult {
  /** Canonical form of the URL (ASCII host, default port removed). Only set when `safe`. */
  url?: string;
  /** The addresses the hostname resolved to at check time. Empty for an allow-listed host. */
  addresses?: string[];
}

/** Third argument of `vibeFetch`. Unknown keys throw. */
export interface VibeFetchOptions {
  budget?: BudgetOptions;

  /**
   * SSRF policy for the request and every redirect hop. The check is on by default;
   * `false` turns it off explicitly.
   */
  ssrf?: false | SsrfOptions;

  /**
   * Milliseconds allowed until the final response headers arrive (DNS, redirects and budget
   * accounting included). Reading the returned body is not covered; pass your own `signal` for that.
   * @default 30000
   */
  timeoutMs?: number;

  /**
   * Request headers that may follow a redirect to another origin. By default only `accept`,
   * `accept-language`, `accept-encoding`, `user-agent` (and `content-type` when the body is sent again)
   * cross origins; every other header, including API-key headers, is dropped.
   */
  forwardHeadersOnRedirect?: string[];
}

export interface VibeShieldOptions {
  security?: SecurityOptions;
  crypto?: CryptoOptions;
  cache?: CacheOptions;
  errors?: ErrorOptions;
  /**
   * Strict schema for the JSON request body (any method that carries a body).
   * Unknown fields, malformed JSON and non-JSON content types are answered with 400;
   * `req.json()` returns the validated, whitelisted data.
   */
  validationSchema?: ValidationSchema;

  /**
   * Schema for the URL query parameters (every method). String values are coerced to the
   * schema's `number` / `boolean` types before checking; parameters that are not in the schema
   * are removed from `req.url`.
   */
  querySchema?: ValidationSchema;
  logging?: LoggingOptions;
  budget?: BudgetOptions;
}
