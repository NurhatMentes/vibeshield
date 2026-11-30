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
import { compileCorsConfig, CorsConfig, CorsPolicy, CorsValidationOptions, CorsValidationResult } from './cors-validator.js';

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
  const production = typeof options.production === 'boolean' ? options.production : isProductionEnvironment();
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

function isOriginAllowed(policy: CorsPolicy, requestOrigin: string): string | null {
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
  return policy.originPatterns.some((matches) => matches(canonical)) ? canonical : null;
}

/**
 * Returns the CORS response headers for a request, or `null` when the origin is not allowed
 * (also for a missing/malformed `Origin` and for a configuration that fails validation).
 *
 * The allowed origin is matched on its parsed form (exact match, validated subdomain wildcard
 * on the host, or an inspected pattern); an origin that is not allowed is never reflected.
 * `Vary: Origin` is included whenever the answer depends on the request origin.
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
  const { policy } = compileCorsConfig(config, options);
  if (policy === null || typeof requestOrigin !== 'string') return null;

  const headers: Record<string, string> = {};
  if (policy.allowAnyOrigin) {
    // Doğrulama, "her origin" ile kimlik bilgisinin birlikte kullanılmasını zaten reddeder.
    headers['Access-Control-Allow-Origin'] = '*';
  } else {
    const allowedOrigin = isOriginAllowed(policy, requestOrigin);
    if (allowedOrigin === null) return null;
    headers['Access-Control-Allow-Origin'] = allowedOrigin;
    headers['Vary'] = 'Origin';
    if (policy.allowCredentials) headers['Access-Control-Allow-Credentials'] = 'true';
  }
  if (policy.exposedHeaders.length > 0) headers['Access-Control-Expose-Headers'] = policy.exposedHeaders.join(', ');

  if (options.preflight === true) {
    if (policy.allowedMethods.length > 0) headers['Access-Control-Allow-Methods'] = policy.allowedMethods.join(', ');
    if (policy.allowedHeaders.length > 0) headers['Access-Control-Allow-Headers'] = policy.allowedHeaders.join(', ');
    if (policy.maxAge !== null) headers['Access-Control-Max-Age'] = String(policy.maxAge);
  }
  return headers;
}
