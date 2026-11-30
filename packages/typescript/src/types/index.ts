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

export interface BudgetOptions {
  /**
   * Enable the VibeBudgeter shield for external requests.
   * @default false
   */
  enabled: boolean;

  /**
   * Maximum allowed external API calls per UTC day.
   */
  maxDailyRequests?: number;

  /**
   * Estimated dollar cost per LLM token.
   */
  estimatedCostPerToken?: number;

  /**
   * Maximum estimated dollar amount allowed per UTC day.
   */
  dailyDollarLimit?: number;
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
