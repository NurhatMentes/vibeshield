/**
 * VibeShield CORS Security Validator
 *
 * Detects insecure CORS configurations commonly produced by AI code generators.
 * Zero external dependencies.
 *
 * Tasarım notları:
 * - Anahtarlar büyük/küçük harf ve ayraç (`_`, `-`) gözetmeden eşleştirilir; bu kütüphanenin
 *   adları, `cors` paketi ve yaygın çatıların (Starlette, koa, fastify, flask-cors) aynı anlama
 *   gelen adları tanınır. CORS ayarına benzeyen ama tanınmayan bir anahtar HATADIR: gerçek CORS
 *   katmanı onu uygularken doğrulayıcı görmezden gelirse verilen "geçerli" kararı yanıltıcı olur.
 * - Düzenli ifadeyle verilen origin her zaman hatadır ve hiçbir zaman çalıştırılmaz: çağıranın
 *   deseninin güvenli olduğu kanıtlanamaz (çapasız desenler, taklit alan adları, ReDoS).
 * - Her değerin türü denetlenir; bozuk yapılandırma (fırlatan getter, Proxy) istisna sızdırmaz.
 * - Hata iletileri yapılandırmadaki değerleri yankılamaz, girdiyi anahtar ve sıra numarasıyla gösterir.
 *   İletiler Python sürümüyle birebir aynıdır (`test-vectors/cors.json`).
 *
 * @module cors-validator
 */

import { isProductionEnvironment } from '../errors/environment.js';
import { isLocalOrigin, OriginRejection, ParsedOrigin, parseOrigin, serializeOrigin } from './cors-origin.js';

export interface CorsConfig {
  /** Allowed origins: `https://app.example.com`, `https://*.example.com`, or `*`. Regular expressions are refused. */
  allowedOrigins?: string | string[] | null;
  allowedMethods?: string | string[] | null;
  allowedHeaders?: string | string[] | null;
  exposedHeaders?: string | string[] | null;
  allowCredentials?: boolean | null;
  maxAge?: number | null;
  /** `cors`-package spelling of `allowedOrigins`; `true` means "reflect any origin". */
  origin?: boolean | string | string[] | null;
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

type OptionName = 'allowedOrigins' | 'allowCredentials' | 'allowedMethods' | 'allowedHeaders' | 'exposedHeaders' | 'maxAge' | 'originPattern';

/**
 * Accepted spellings of each option, written without case and separators
 * (`allowed_origins`, `Allowed-Origins` and `allowedOrigins` are all `allowedorigins`).
 */
const OPTION_ALIASES: Readonly<Record<OptionName, ReadonlyArray<string>>> = {
  allowedOrigins: ['allowedorigins', 'alloworigins', 'allowedorigin', 'alloworigin', 'origin', 'origins', 'corsallowedorigins', 'corsorigins'],
  allowCredentials: ['allowcredentials', 'credentials', 'supportscredentials', 'corsallowcredentials', 'corssupportscredentials'],
  allowedMethods: ['allowedmethods', 'allowmethods', 'methods', 'corsallowmethods', 'corsmethods'],
  allowedHeaders: ['allowedheaders', 'allowheaders', 'corsallowheaders'],
  exposedHeaders: ['exposedheaders', 'exposeheaders', 'corsexposeheaders'],
  maxAge: ['maxage', 'corsmaxage', 'corspreflightmaxage'],
  originPattern: ['alloworiginregex', 'allowedoriginregex', 'originregex', 'allowedoriginpatterns', 'corsallowedoriginregexes', 'corsoriginregex'],
};

/** Options of other CORS layers that do not change which origin may read what; accepted silently. */
const IGNORED_OPTIONS: ReadonlySet<string> = new Set([
  'preflightcontinue', 'optionssuccessstatus', 'keepheadersonerror', 'hideoptionsroute', 'strictpreflight', 'preflight',
  'varyheader', 'alwayssend', 'automaticoptions', 'interceptexceptions',
]);

/** An unknown key that contains one of these is a CORS setting this validator does not understand. */
const CORS_LOOKING_FRAGMENTS: ReadonlyArray<string> = ['origin', 'credential', 'method', 'header', 'maxage'];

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
/** Hard limits: a larger list is a configuration mistake (or an attempt to slow the validator down). */
export const MAX_ORIGINS = 1000;
export const MAX_LIST_NAMES = 200;

/** RFC 9110 `token`: the only characters allowed in method and header names. */
const HTTP_TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const PRINTABLE_KEY = /^[A-Za-z0-9_.-]{1,64}$/;
const KEY_SEPARATORS = /[_-]/g;

const PATTERN_ORIGIN_MESSAGE =
  'Regular-expression origins cannot be verified. List exact origins or use a subdomain wildcard such as https://*.example.com.';
export const UNREADABLE_CONFIG_MESSAGE = 'CORS configuration could not be read.';

const ORIGIN_MESSAGES: Readonly<Record<OriginRejection, string>> = {
  whitespace: 'must not contain whitespace or control characters.',
  null: 'allows the "null" origin, which sandboxed documents and local files all share.',
  scheme: 'must start with http:// or https://.',
  path: 'must be scheme://host[:port] without a path, query, fragment or credentials.',
  host: 'has an invalid host name.',
  underscore: 'has an underscore in its host name; host names may only contain letters, digits and hyphens.',
  port: 'has an invalid port (expected 1-65535 without leading zeros).',
  'ip-form': 'uses a non-canonical IP address; browsers never send that form.',
  'wildcard-position': 'may use "*" only as the whole first label, as in "https://*.example.com".',
  'wildcard-suffix':
    'is a subdomain wildcard over a top-level domain, public suffix or shared hosting domain; anyone can register a matching host.',
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value) && !isRegularExpression(value);
}

/** True for RegExp objects of any realm and for subclasses; nothing of the object is called. */
function isRegularExpression(value: unknown): boolean {
  return value instanceof RegExp || Object.prototype.toString.call(value) === '[object RegExp]';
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

function normaliseKey(key: string): string {
  return asciiCase(key, false).replace(KEY_SEPARATORS, '');
}

/** Collects findings and resolves which key the user wrote for each option. */
class ConfigReader {
  readonly errors: string[] = [];
  readonly warnings: string[] = [];
  private readonly keys = new Map<OptionName, string>();

  constructor(private readonly config: Record<string, unknown>) {
    for (const key of Object.keys(config)) {
      const normalised = normaliseKey(key);
      const option = OPTION_BY_KEY.get(normalised);
      const shown = PRINTABLE_KEY.test(key) ? `"${key}"` : null;
      if (option === undefined) {
        if (IGNORED_OPTIONS.has(normalised)) continue;
        if (CORS_LOOKING_FRAGMENTS.some((fragment) => normalised.includes(fragment))) {
          this.errors.push(
            shown === null
              ? 'An option that looks like a CORS setting is not understood; it cannot be validated. Use the documented option names.'
              : `Option ${shown} looks like a CORS setting but is not understood; it cannot be validated. Use the documented option names.`,
          );
        } else {
          this.warnings.push(
            shown === null
              ? 'An unrecognised CORS option is ignored; check the spelling.'
              : `Unknown CORS option ${shown} is ignored; check the spelling.`,
          );
        }
        continue;
      }
      const existing = this.keys.get(option);
      if (existing !== undefined) {
        this.errors.push(
          shown === null || !PRINTABLE_KEY.test(existing)
            ? 'Two keys set the same CORS option; keep only one.'
            : `"${existing}" and ${shown} set the same CORS option; keep only one.`,
        );
        continue;
      }
      this.keys.set(option, key);
    }
  }

  /** The key the user wrote for this option, or the canonical name when it is absent. */
  keyOf(option: OptionName): string {
    const key = this.keys.get(option);
    return key !== undefined && PRINTABLE_KEY.test(key) ? key : option;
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
  const tooMany = `${key} has more than ${MAX_LIST_NAMES} names.`;
  if (entries.length > MAX_LIST_NAMES) {
    reader.errors.push(tooMany);
    return [];
  }

  const tokens = new Set<string>();
  let invalidName = false;
  for (let index = 0; index < entries.length; index++) {
    const entry = entries[index];
    if (typeof entry !== 'string') {
      reader.errors.push(`${key}[${index}] must be a string.`);
      continue;
    }
    for (const piece of entry.split(',')) {
      const name = trimOptionalWhitespace(piece);
      if (name === '') continue;
      if (!HTTP_TOKEN.test(name)) {
        invalidName = true;
        continue;
      }
      tokens.add(asciiCase(name, kind === 'method'));
      if (tokens.size > MAX_LIST_NAMES) {
        reader.errors.push(tooMany);
        return [];
      }
    }
  }
  if (invalidName) {
    reader.errors.push(`${key} contains an invalid HTTP ${kind === 'method' ? 'method' : 'header'} name.`);
  }
  return [...tokens];
}

interface OriginRules {
  allowAnyOrigin: boolean;
  exactOrigins: Set<string>;
  wildcardOrigins: CorsWildcardOrigin[];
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

function readOrigins(reader: ConfigReader, credentials: boolean, production: boolean): OriginRules {
  const rules: OriginRules = { allowAnyOrigin: false, exactOrigins: new Set(), wildcardOrigins: [] };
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

  // `allow_origin_regex` gibi bir anahtar değeri ne olursa olsun (metin, desen) doğrulanamaz.
  if (reader.valueOf('originPattern') !== undefined) {
    reader.errors.push(`${reader.keyOf('originPattern')}: ${PATTERN_ORIGIN_MESSAGE}`);
  }

  let entries: unknown[];
  if (value === undefined || value === false) {
    entries = [];
  } else if (value === true) {
    allowEveryOrigin(`${key}: true reflects`);
    return rules;
  } else if (typeof value === 'string') {
    entries = [value];
  } else if (isRegularExpression(value)) {
    reader.errors.push(`${key}: ${PATTERN_ORIGIN_MESSAGE}`);
    return rules;
  } else if (Array.isArray(value)) {
    entries = value;
  } else if (typeof value === 'function') {
    reader.errors.push(`${key} is a function; dynamic origin callbacks cannot be validated. Use a list of origins.`);
    return rules;
  } else {
    reader.errors.push(`${key} must be a string or a list of strings.`);
    return rules;
  }
  if (entries.length > MAX_ORIGINS) {
    reader.errors.push(`${key} has more than ${MAX_ORIGINS} entries.`);
    return rules;
  }

  let wildcard = false;
  for (let index = 0; index < entries.length; index++) {
    const entry = entries[index];
    const label = `${key}[${index}]`;
    if (typeof entry !== 'string') {
      // Desen nesnesinin hiçbir üyesi okunmaz ya da çağrılmaz.
      reader.errors.push(isRegularExpression(entry) ? `${label}: ${PATTERN_ORIGIN_MESSAGE}` : `${label} must be a string.`);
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
  }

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

function failed(message: string): CompiledCorsConfig {
  return { validation: { valid: false, errors: [message], warnings: [] }, policy: null };
}

function compile(config: Record<string, unknown>, production: boolean): CompiledCorsConfig {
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
 * Validates a CORS configuration and, when it has no errors, compiles it into a policy.
 * Never throws: a configuration that cannot even be read (a getter or Proxy trap that throws)
 * yields the single error `CORS configuration could not be read.`
 */
export function compileCorsConfig(config: unknown, options: CorsValidationOptions = {}): CompiledCorsConfig {
  try {
    if (config === undefined || config === null) return failed('CORS configuration is missing.');
    if (!isPlainObject(config)) return failed('CORS configuration must be an object.');
    const production = typeof options?.production === 'boolean' ? options.production : isProductionEnvironment();
    return compile(config, production);
  } catch {
    return failed(UNREADABLE_CONFIG_MESSAGE);
  }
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
