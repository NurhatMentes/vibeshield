/**
 * VibeShield CORS Security Enforcement
 *
 * `enforceCorsPolicy` refuses insecure configurations (throws in production) and
 * `resolveCorsHeaders` is the runtime piece: it decides, per request, whether the `Origin`
 * is allowed and which response headers to send.
 *
 * @module cors-security
 */

import { isProductionEnvironment } from '../errors/environment.js';
import { generateTrackingId } from '../errors/tracking-id.js';
import { parseOrigin, serializeOrigin } from './cors-origin.js';
import { compileCorsConfig, CompiledCorsConfig, CorsConfig, CorsPolicy, CorsValidationOptions, CorsValidationResult } from './cors-validator.js';

export interface CorsSecurityCheckResult {
  allowed: boolean;
  trackingId: string;
  validation: CorsValidationResult;
}

export interface ResolveCorsOptions extends CorsValidationOptions {
  /** Add the preflight-only headers (`Allow-Methods`, `Allow-Headers`, `Max-Age`). */
  preflight?: boolean;
}

/** Thrown by `enforceCorsPolicy` in production when the configuration has errors. */
export class VibeShieldCorsError extends Error {
  readonly trackingId: string;
  readonly errors: ReadonlyArray<string>;

  constructor(trackingId: string, errors: ReadonlyArray<string>) {
    super(`CORS configuration rejected (${trackingId}): ${errors.length} security error(s).`);
    this.name = 'VibeShieldCorsError';
    this.trackingId = trackingId;
    this.errors = errors;
  }
}

/**
 * Enforces CORS security policy.
 *
 * An invalid configuration is refused: in production this throws `VibeShieldCorsError`
 * (the application must not start with it), elsewhere it returns `allowed: false`.
 * Findings are logged with a tracking ID; messages never contain configuration values.
 *
 * @param config - The CORS configuration to enforce
 * @returns {CorsSecurityCheckResult} Security check result with tracking ID
 */
export function enforceCorsPolicy(config: CorsConfig | null | undefined, options: CorsValidationOptions = {}): CorsSecurityCheckResult {
  const production = typeof options?.production === 'boolean' ? options.production : isProductionEnvironment();
  const trackingId = generateTrackingId('VS-CORS-');
  const { validation } = compileCorsConfig(config, { production });

  for (const error of validation.errors) {
    console.error(`[VibeShield] [${trackingId}] CORS error: ${error}`);
  }
  for (const warning of validation.warnings) {
    console.warn(`[VibeShield] [${trackingId}] CORS warning: ${warning}`);
  }

  if (!validation.valid && production) {
    throw new VibeShieldCorsError(trackingId, validation.errors);
  }
  return { allowed: validation.valid, trackingId, validation };
}

// ---------------------------------------------------------------------------
// Compiled-policy cache
// ---------------------------------------------------------------------------

interface CachedPolicy {
  production: boolean;
  /** Shallow snapshot of the configuration: keys, values and the elements of its lists. */
  snapshot: unknown[];
  compiled: CompiledCorsConfig;
}

/** Lists longer than this are invalid anyway; their elements are not snapshotted. */
const MAX_SNAPSHOT_LIST = 1024;
const POLICY_CACHE = new WeakMap<object, CachedPolicy[]>();

function snapshotOf(config: object): unknown[] {
  const snapshot: unknown[] = [];
  for (const key of Object.keys(config)) {
    const value = (config as Record<string, unknown>)[key];
    snapshot.push(key, value);
    if (Array.isArray(value)) {
      snapshot.push(value.length);
      if (value.length <= MAX_SNAPSHOT_LIST) for (let index = 0; index < value.length; index++) snapshot.push(value[index]);
    }
  }
  return snapshot;
}

function sameSnapshot(left: unknown[], right: unknown[]): boolean {
  if (left.length !== right.length) return false;
  for (let index = 0; index < left.length; index++) if (!Object.is(left[index], right[index])) return false;
  return true;
}

/**
 * Compiles a configuration once per object. Her istekte yeniden doğrulamak yerine yapılandırma
 * nesnesinin sığ bir görüntüsü karşılaştırılır; anahtarlar, değerler ya da liste öğeleri
 * değiştiyse politika yeniden derlenir (eski politika asla kullanılmaz).
 */
function compiledPolicy(config: unknown, production: boolean): CompiledCorsConfig {
  if (typeof config !== 'object' || config === null) return compileCorsConfig(config, { production });
  let snapshot: unknown[];
  try {
    snapshot = snapshotOf(config);
  } catch {
    return compileCorsConfig(config, { production }); // okunamayan yapılandırma: tek hata, önbellek yok
  }
  let entries = POLICY_CACHE.get(config);
  if (entries === undefined) {
    entries = [];
    POLICY_CACHE.set(config, entries);
  }
  const cached = entries.find((entry) => entry.production === production);
  if (cached !== undefined && sameSnapshot(cached.snapshot, snapshot)) return cached.compiled;
  const compiled = compileCorsConfig(config, { production });
  const fresh: CachedPolicy = { production, snapshot, compiled };
  POLICY_CACHE.set(config, [...entries.filter((entry) => entry.production !== production), fresh]);
  return compiled;
}

function allowedOrigin(policy: CorsPolicy, requestOrigin: string): string | null {
  const parsed = parseOrigin(requestOrigin);
  if (!parsed.ok || parsed.origin.wildcard) return null;
  const { origin } = parsed;
  // Karşılaştırma ham metinle değil, ayrıştırılıp yeniden yazılmış kanonik biçimle yapılır.
  const canonical = serializeOrigin(origin);

  if (policy.exactOrigins.has(canonical)) return canonical;
  if (origin.hostKind === 'name') {
    const underWildcard = policy.wildcardOrigins.some(
      (entry) => entry.scheme === origin.scheme && entry.port === origin.port && origin.host.endsWith(`.${entry.host}`),
    );
    if (underWildcard) return canonical;
  }
  return null;
}

/**
 * Returns the CORS response headers for a request.
 *
 * - Allowed origin: `Access-Control-Allow-Origin` (the canonical origin, never the raw header),
 *   `Vary: Origin`, plus credentials / exposed headers and, with `preflight: true`, the preflight headers.
 * - Refused, malformed or missing origin while the policy lists origins: `{ Vary: 'Origin' }` only,
 *   so a shared cache never serves this answer to another origin.
 * - Invalid configuration, or a policy that allows no origin at all: `null`.
 *
 * The origin is matched on its parsed form (exact match, or a validated subdomain wildcard on the
 * host); nothing is matched by substring and no caller-supplied pattern is ever evaluated.
 * The configuration is compiled once per object; create a new object to change it wholesale
 * (changed keys, values and list elements are detected).
 *
 * @param requestOrigin - Value of the request's `Origin` header
 * @param config - The CORS configuration
 * @param options - `preflight: true` adds the preflight-only headers
 */
export function resolveCorsHeaders(
  requestOrigin: string | null | undefined,
  config: CorsConfig | null | undefined,
  options: ResolveCorsOptions = {},
): Record<string, string> | null {
  const production = typeof options?.production === 'boolean' ? options.production : isProductionEnvironment();
  const { policy } = compiledPolicy(config, production);
  if (policy === null) return null;

  const headers: Record<string, string> = {};
  if (policy.allowAnyOrigin) {
    if (typeof requestOrigin !== 'string') return null;
    // Doğrulama, "her origin" ile kimlik bilgisinin birlikte kullanılmasını zaten reddeder.
    headers['Access-Control-Allow-Origin'] = '*';
  } else {
    const origin = typeof requestOrigin === 'string' ? allowedOrigin(policy, requestOrigin) : null;
    if (origin === null) {
      const originDependent = policy.exactOrigins.size > 0 || policy.wildcardOrigins.length > 0;
      return originDependent ? { Vary: 'Origin' } : null;
    }
    headers['Access-Control-Allow-Origin'] = origin;
    headers['Vary'] = 'Origin';
    if (policy.allowCredentials) headers['Access-Control-Allow-Credentials'] = 'true';
  }
  if (policy.exposedHeaders.length > 0) headers['Access-Control-Expose-Headers'] = policy.exposedHeaders.join(', ');

  if (options?.preflight === true) {
    if (policy.allowedMethods.length > 0) headers['Access-Control-Allow-Methods'] = policy.allowedMethods.join(', ');
    if (policy.allowedHeaders.length > 0) headers['Access-Control-Allow-Headers'] = policy.allowedHeaders.join(', ');
    if (policy.maxAge !== null) headers['Access-Control-Max-Age'] = String(policy.maxAge);
  }
  return headers;
}
