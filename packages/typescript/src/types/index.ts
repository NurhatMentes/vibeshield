import type { FieldSchema, FieldType, SchemaDefinition } from '../core/validation/schema-validator.js';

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
   * Enable in-memory caching for GET requests.
   * @default false
   */
  enabled?: boolean;

  /**
   * Time-To-Live in seconds for cached responses. Max limit is 60 seconds.
   * @default 60
   */
  ttl?: number;

  /**
   * Maximum number of items in the in-memory cache. Max limit is 500 records.
   * @default 500
   */
  limit?: number;

  /**
   * Custom cache key generator. Falls back to default `method:url` key.
   */
  keyGenerator?: (req: Request) => string;
}

export interface ErrorOptions {
  /**
   * Mask runtime exceptions with a safe error message and custom tracking code (VS-XXXX).
   * @default true
   */
  maskErrors?: boolean;

  /**
   * Log full error stack traces with tracking IDs to the server console.
   * @default true
   */
  logErrors?: boolean;
}

export interface CryptoOptions {
  /**
   * Secret key used for HMAC signing and AES-256 encryption.
   */
  secretKey: string;

  /**
   * List of specific object keys (e.g., "creditCard", "ssn") to automatically encrypt in request bodies and decrypt in responses.
   */
  encryptFields?: string[];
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
   * Tracker that holds the counters. Share one tracker between calls that must draw from the same budget.
   * Without it, `vibeFetch` keeps one tracker per options object (by identity), so pass the SAME object on
   * every call: an object literal written inline in the call creates a fresh budget each time.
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
