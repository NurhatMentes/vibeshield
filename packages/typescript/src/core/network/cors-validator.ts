/**
 * VibeShield CORS Security Validator
 *
 * Detects insecure CORS configurations commonly produced by AI code generators.
 * Zero external dependencies.
 *
 * Tasarım notları:
 * - Hem bu kütüphanenin anahtarları (`allowedOrigins`, `allowCredentials`, ...) hem de yaygın
 *   `cors` paketi biçimi (`origin`, `credentials`, `methods`) tanınır; tanınmayan anahtar sessizce
 *   yok sayılmaz, uyarı olarak bildirilir (yanlış yazılmış bir anahtar korumayı devre dışı bırakmasın).
 * - Her değerin türü denetlenir; bozuk yapılandırma `TypeError` fırlatmaz, doğrulama hatası üretir.
 * - Hata iletileri yapılandırmadaki değerleri yankılamaz, girdiyi anahtar ve sıra numarasıyla gösterir.
 *   İletiler Python sürümüyle birebir aynıdır (`test-vectors/cors.json`).
 *
 * @module cors-validator
 */

import { isProductionEnvironment } from '../errors/environment.js';
import { isLocalOrigin, OriginRejection, ParsedOrigin, parseOrigin, serializeOrigin } from './cors-origin.js';
import { inspectPatternSource, matchesUnrelatedOrigin, PatternRejection } from './cors-pattern.js';

export type CorsOriginEntry = string | RegExp;

export interface CorsConfig {
  /** Allowed origins: `https://app.example.com`, `https://*.example.com`, an anchored RegExp, or `*`. */
  allowedOrigins?: CorsOriginEntry | CorsOriginEntry[] | null;
  allowedMethods?: string | string[] | null;
  allowedHeaders?: string | string[] | null;
  exposedHeaders?: string | string[] | null;
  allowCredentials?: boolean | null;
  maxAge?: number | null;
  /** `cors`-package spelling of `allowedOrigins`; `true` means "reflect any origin". */
  origin?: boolean | CorsOriginEntry | CorsOriginEntry[] | null;
  /** `cors`-package spelling of `allowCredentials`. */
  credentials?: boolean | null;
  /** `cors`-package spelling of `allowedMethods`. */
  methods?: string | string[] | null;
}

export interface CorsValidationOptions {
  /** Overrides environment detection (`isProductionEnvironment()`). */
  production?: boolean;
}

export interface CorsValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
}

/** A subdomain wildcard entry: any host below `host` with the same scheme and port. */
export interface CorsWildcardOrigin {
  scheme: string;
  host: string;
  port: number | null;
}

/** Validated, normalised policy used by `resolveCorsHeaders`. */
export interface CorsPolicy {
  allowAnyOrigin: boolean;
  exactOrigins: ReadonlySet<string>;
  wildcardOrigins: ReadonlyArray<CorsWildcardOrigin>;
  originPatterns: ReadonlyArray<(origin: string) => boolean>;
  allowCredentials: boolean;
  allowedMethods: ReadonlyArray<string>;
  allowedHeaders: ReadonlyArray<string>;
  exposedHeaders: ReadonlyArray<string>;
  maxAge: number | null;
}

export interface CompiledCorsConfig {
  validation: CorsValidationResult;
  /** `null` whenever the configuration has errors. */
  policy: CorsPolicy | null;
}

type OptionName = 'allowedOrigins' | 'allowCredentials' | 'allowedMethods' | 'allowedHeaders' | 'exposedHeaders' | 'maxAge';

/** Every accepted spelling of each option; the first one found in the config wins. */
const OPTION_ALIASES: Readonly<Record<OptionName, ReadonlyArray<string>>> = {
  allowedOrigins: ['allowedOrigins', 'allowed_origins', 'allow_origins', 'origin', 'origins'],
  allowCredentials: ['allowCredentials', 'allow_credentials', 'credentials', 'supports_credentials'],
  allowedMethods: ['allowedMethods', 'allowed_methods', 'allow_methods', 'methods'],
  allowedHeaders: ['allowedHeaders', 'allowed_headers', 'allow_headers'],
  exposedHeaders: ['exposedHeaders', 'exposed_headers', 'expose_headers'],
  maxAge: ['maxAge', 'max_age'],
};

/** `cors`-package options that do not affect the policy; accepted without a warning. */
const IGNORED_OPTIONS: ReadonlySet<string> = new Set(['preflightContinue', 'optionsSuccessStatus']);

const OPTION_BY_KEY: ReadonlyMap<string, OptionName> = new Map(
  (Object.keys(OPTION_ALIASES) as OptionName[]).flatMap((option) =>
    OPTION_ALIASES[option].map((alias) => [alias, option] as [string, OptionName]),
  ),
);

const SENSITIVE_EXPOSED_HEADERS: ReadonlyArray<string> = [
  'authorization',
  'proxy-authorization',
  'set-cookie',
  'cookie',
  'x-api-key',
  'x-csrf-token',
  'x-forwarded-for',
  'x-real-ip',
];

const DANGEROUS_METHODS: ReadonlyArray<string> = ['TRACE', 'CONNECT', 'TRACK'];
const DESTRUCTIVE_METHODS: ReadonlyArray<string> = ['DELETE', 'PATCH'];

export const MAX_SAFE_MAX_AGE = 86400; // 24 hours
const MAX_ORIGINS_WITHOUT_WARNING = 20;

/** RFC 9110 `token`: the only characters allowed in method and header names. */
const HTTP_TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const PRINTABLE_KEY = /^[A-Za-z0-9_.-]{1,64}$/;

const ORIGIN_MESSAGES: Readonly<Record<OriginRejection, string>> = {
  whitespace: 'must not contain whitespace or control characters.',
  null: 'allows the "null" origin, which sandboxed documents and local files all share.',
  scheme: 'must start with http:// or https://.',
  path: 'must be scheme://host[:port] without a path, query, fragment or credentials.',
  host: 'has an invalid host name.',
  port: 'has an invalid port (expected 1-65535 without leading zeros).',
  'ip-form': 'uses a non-canonical IP address; browsers never send that form.',
  'wildcard-position': 'may use "*" only as the whole first label, as in "https://*.example.com".',
  'wildcard-suffix': 'is a subdomain wildcard over a top-level domain or public suffix; anyone can register a matching domain.',
};

const PATTERN_MESSAGES: Readonly<Record<PatternRejection, string>> = {
  unanchored: 'is a pattern that is not anchored with ^ and $; it matches look-alike domains.',
  'unescaped-dot': 'is a pattern with an unescaped "." that matches any character; write "\\." for a literal dot.',
  wildcard: 'is a pattern that lets an arbitrary prefix or suffix match; a repeated character class must be a whole label followed by "\\.".',
  'matches-unrelated': 'is a pattern that matches unrelated origins.',
  malformed: 'is a pattern that cannot be inspected.',
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value) && !(value instanceof RegExp);
}

function trimOptionalWhitespace(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && (text[start] === ' ' || text[start] === '\t')) start++;
  while (end > start && (text[end - 1] === ' ' || text[end - 1] === '\t')) end--;
  return text.slice(start, end);
}

function asciiCase(text: string, upper: boolean): string {
  // Python ile aynı sonucu vermek için yalnızca ASCII harfleri dönüştürülür.
  return upper
    ? text.replace(/[a-z]/g, (letter) => String.fromCharCode(letter.charCodeAt(0) - 32))
    : text.replace(/[A-Z]/g, (letter) => String.fromCharCode(letter.charCodeAt(0) + 32));
}

/** Collects findings and resolves which key the user wrote for each option. */
class ConfigReader {
  readonly errors: string[] = [];
  readonly warnings: string[] = [];
  private readonly keys = new Map<OptionName, string>();

  constructor(private readonly config: Record<string, unknown>) {
    for (const key of Object.keys(config)) {
      const option = OPTION_BY_KEY.get(key);
      if (option === undefined) {
        if (IGNORED_OPTIONS.has(key)) continue;
        this.warnings.push(
          PRINTABLE_KEY.test(key)
            ? `Unknown CORS option "${key}" is ignored; check the spelling.`
            : 'An unrecognised CORS option is ignored; check the spelling.',
        );
        continue;
      }
      const existing = this.keys.get(option);
      if (existing !== undefined) {
        this.errors.push(`"${existing}" and "${key}" set the same CORS option; keep only one.`);
        continue;
      }
      this.keys.set(option, key);
    }
  }

  /** The key the user wrote for this option, or the canonical name when it is absent. */
  keyOf(option: OptionName): string {
    return this.keys.get(option) ?? option;
  }

  valueOf(option: OptionName): unknown {
    const key = this.keys.get(option);
    const value = key === undefined ? undefined : this.config[key];
    return value === null ? undefined : value;
  }
}

/**
 * Credentials must be a real boolean. Anything else is an error and is treated as enabled,
 * so the remaining checks run against the worst case.
 */
function readCredentials(reader: ConfigReader): boolean {
  const value = reader.valueOf('allowCredentials');
  if (value === undefined) return false;
  if (typeof value === 'boolean') return value;
  reader.errors.push(`${reader.keyOf('allowCredentials')} must be a boolean.`);
  return true;
}

/** Reads a method/header list: strings are split on commas, trimmed, case-normalised and de-duplicated. */
function readTokenList(reader: ConfigReader, option: OptionName, kind: 'method' | 'header'): string[] {
  const key = reader.keyOf(option);
  const value = reader.valueOf(option);
  if (value === undefined) return [];

  let entries: unknown[];
  if (typeof value === 'string') {
    entries = [value];
  } else if (Array.isArray(value)) {
    entries = value;
  } else {
    reader.errors.push(`${key} must be a string or a list of strings.`);
    return [];
  }

  const tokens: string[] = [];
  let invalidName = false;
  entries.forEach((entry, index) => {
    if (typeof entry !== 'string') {
      reader.errors.push(`${key}[${index}] must be a string.`);
      return;
    }
    for (const piece of entry.split(',')) {
      const name = trimOptionalWhitespace(piece);
      if (name === '') continue;
      if (!HTTP_TOKEN.test(name)) {
        invalidName = true;
        continue;
      }
      const normalised = asciiCase(name, kind === 'method');
      if (!tokens.includes(normalised)) tokens.push(normalised);
    }
  });
  if (invalidName) {
    reader.errors.push(`${key} contains an invalid HTTP ${kind === 'method' ? 'method' : 'header'} name.`);
  }
  return tokens;
}

interface OriginRules {
  allowAnyOrigin: boolean;
  exactOrigins: Set<string>;
  wildcardOrigins: CorsWildcardOrigin[];
  originPatterns: Array<(origin: string) => boolean>;
}

function checkParsedOrigin(label: string, origin: ParsedOrigin, credentials: boolean, production: boolean, reader: ConfigReader): boolean {
  let accepted = true;
  if (origin.wildcard && credentials) {
    reader.errors.push(
      `${label} is a subdomain wildcard combined with credentials; any compromised or user-controlled subdomain could make authenticated requests.`,
    );
    accepted = false;
  }
  if (!production) return accepted;
  if (isLocalOrigin(origin)) {
    reader.errors.push(`${label} is a loopback or private-network origin, which is not allowed in production.`);
    return false;
  }
  if (origin.scheme === 'http') {
    if (credentials) {
      reader.errors.push(`${label} uses plain http:// with credentials enabled; a network attacker can act as this origin. Use https://.`);
      return false;
    }
    reader.warnings.push(`${label} uses plain http://; prefer https:// in production.`);
  }
  return accepted;
}

function checkPattern(label: string, pattern: RegExp, reader: ConfigReader, rules: OriginRules): void {
  const structural = inspectPatternSource(pattern.source);
  if (structural !== null) {
    reader.errors.push(`${label} ${PATTERN_MESSAGES[structural]}`);
    return;
  }
  // `g`/`y` bayrakları `lastIndex` durumu taşır; durumsuz bir kopya ile eşleştirilir.
  const stateless = new RegExp(pattern.source, pattern.flags.replace(/[gy]/g, ''));
  const matches = (origin: string): boolean => stateless.test(origin);
  if (matchesUnrelatedOrigin(matches)) {
    reader.errors.push(`${label} ${PATTERN_MESSAGES['matches-unrelated']}`);
    return;
  }
  rules.originPatterns.push(matches);
}

function readOrigins(reader: ConfigReader, credentials: boolean, production: boolean): OriginRules {
  const rules: OriginRules = { allowAnyOrigin: false, exactOrigins: new Set(), wildcardOrigins: [], originPatterns: [] };
  const key = reader.keyOf('allowedOrigins');
  const value = reader.valueOf('allowedOrigins');

  // Kimlik bilgisiyle "her origin" her ortamda hatadır; kimlik bilgisi yoksa yalnızca üretimde hatadır.
  const allowEveryOrigin = (subject: string): void => {
    if (credentials) {
      reader.errors.push(`${subject} every origin while credentials are enabled; any website could make authenticated requests. List explicit origins.`);
    } else if (production) {
      reader.errors.push(`${subject} every origin, which is not allowed in production. List explicit origins.`);
    } else {
      reader.warnings.push(`${subject} every origin. This is tolerated outside production only.`);
      rules.allowAnyOrigin = true;
    }
  };

  let entries: unknown[];
  if (value === undefined || value === false) {
    entries = [];
  } else if (value === true) {
    allowEveryOrigin(`${key}: true reflects`);
    return rules;
  } else if (typeof value === 'string' || value instanceof RegExp) {
    entries = [value];
  } else if (Array.isArray(value)) {
    entries = value;
  } else if (typeof value === 'function') {
    reader.errors.push(`${key} is a function; dynamic origin callbacks cannot be validated. Use a list of origins.`);
    return rules;
  } else {
    reader.errors.push(`${key} must be a string, a regular expression or a list of them.`);
    return rules;
  }

  let wildcard = false;
  entries.forEach((entry, index) => {
    const label = `${key}[${index}]`;
    if (entry instanceof RegExp) {
      checkPattern(label, entry, reader, rules);
    } else if (typeof entry !== 'string') {
      reader.errors.push(`${label} must be a string or a regular expression.`);
    } else if (entry === '*') {
      wildcard = true;
    } else {
      const parsed = parseOrigin(entry);
      if (!parsed.ok) {
        reader.errors.push(`${label} ${ORIGIN_MESSAGES[parsed.reason]}`);
      } else if (checkParsedOrigin(label, parsed.origin, credentials, production, reader)) {
        if (parsed.origin.wildcard) {
          rules.wildcardOrigins.push({ scheme: parsed.origin.scheme, host: parsed.origin.host, port: parsed.origin.port });
        } else {
          rules.exactOrigins.add(serializeOrigin(parsed.origin));
        }
      }
    }
  });

  if (wildcard) allowEveryOrigin('Wildcard origin "*" allows');
  if (entries.length === 0) {
    reader.warnings.push('No allowed origins are configured; every cross-origin request will be refused.');
    if (credentials) reader.warnings.push('Credentials are enabled but no origins are configured.');
  } else if (entries.length > MAX_ORIGINS_WITHOUT_WARNING) {
    reader.warnings.push(`Large number of allowed origins (${entries.length}); review whether all of them are still needed.`);
  }
  return rules;
}

function checkMethods(reader: ConfigReader, methods: string[], credentials: boolean, production: boolean): void {
  const key = reader.keyOf('allowedMethods');
  const dangerous = DANGEROUS_METHODS.filter((method) => methods.includes(method));
  if (dangerous.length > 0) {
    reader.errors.push(`${key} allows dangerous HTTP methods: ${dangerous.join(', ')}. They must never be enabled for CORS.`);
  }
  if (methods.includes('*')) {
    if (credentials) {
      reader.errors.push(`${key} contains "*" while credentials are enabled; browsers do not treat it as a wildcard then. List the methods.`);
    } else {
      reader.warnings.push(`${key} contains "*", which allows every HTTP method.`);
    }
  }
  const destructive = DESTRUCTIVE_METHODS.filter((method) => methods.includes(method));
  if (destructive.length > 0 && production) {
    reader.warnings.push(`${key} allows state-changing methods (${destructive.join(', ')}); make sure every such route is authorised.`);
  }
}

function checkHeaderWildcard(reader: ConfigReader, option: OptionName, headers: string[], credentials: boolean): void {
  if (headers.includes('*') && credentials) {
    reader.errors.push(`${reader.keyOf(option)} contains "*" while credentials are enabled; browsers do not treat it as a wildcard then. List the headers.`);
  }
}

function checkExposedHeaders(reader: ConfigReader, headers: string[], credentials: boolean): void {
  const key = reader.keyOf('exposedHeaders');
  checkHeaderWildcard(reader, 'exposedHeaders', headers, credentials);
  if (headers.includes('*') && !credentials) {
    reader.warnings.push(`${key} contains "*", which exposes every response header to scripts.`);
  }
  const sensitive = SENSITIVE_EXPOSED_HEADERS.filter((header) => headers.includes(header));
  if (sensitive.length > 0) {
    reader.warnings.push(`${key} exposes sensitive response headers to scripts: ${sensitive.join(', ')}.`);
  }
}

function readMaxAge(reader: ConfigReader): number | null {
  const key = reader.keyOf('maxAge');
  const value = reader.valueOf('maxAge');
  if (value === undefined) return null;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
    reader.errors.push(`${key} must be a finite non-negative integer (seconds).`);
    return null;
  }
  if (value > MAX_SAFE_MAX_AGE) {
    reader.warnings.push(`${key} exceeds ${MAX_SAFE_MAX_AGE} seconds (24 hours); stale preflight answers hide configuration changes.`);
    return MAX_SAFE_MAX_AGE;
  }
  return value;
}

/**
 * Validates a CORS configuration and, when it has no errors, compiles it into a policy.
 * Never throws for malformed input.
 */
export function compileCorsConfig(config: unknown, options: CorsValidationOptions = {}): CompiledCorsConfig {
  if (config === undefined || config === null) {
    return { validation: { valid: false, errors: ['CORS configuration is missing.'], warnings: [] }, policy: null };
  }
  if (!isPlainObject(config)) {
    return { validation: { valid: false, errors: ['CORS configuration must be an object.'], warnings: [] }, policy: null };
  }
  const production = typeof options.production === 'boolean' ? options.production : isProductionEnvironment();

  const reader = new ConfigReader(config);
  const allowCredentials = readCredentials(reader);
  const origins = readOrigins(reader, allowCredentials, production);

  const allowedMethods = readTokenList(reader, 'allowedMethods', 'method');
  checkMethods(reader, allowedMethods, allowCredentials, production);
  const allowedHeaders = readTokenList(reader, 'allowedHeaders', 'header');
  checkHeaderWildcard(reader, 'allowedHeaders', allowedHeaders, allowCredentials);
  const exposedHeaders = readTokenList(reader, 'exposedHeaders', 'header');
  checkExposedHeaders(reader, exposedHeaders, allowCredentials);
  const maxAge = readMaxAge(reader);

  const validation = { valid: reader.errors.length === 0, errors: reader.errors, warnings: reader.warnings };
  if (!validation.valid) return { validation, policy: null };
  return {
    validation,
    policy: { ...origins, allowCredentials, allowedMethods, allowedHeaders, exposedHeaders, maxAge },
  };
}

/**
 * Validates a CORS configuration for security issues.
 *
 * @param config - The CORS configuration to validate
 * @param options - `production` overrides environment detection
 * @returns {CorsValidationResult} Validation result with errors and warnings
 */
export function validateCorsConfig(config: CorsConfig | null | undefined, options?: CorsValidationOptions): CorsValidationResult {
  return compileCorsConfig(config, options).validation;
}
