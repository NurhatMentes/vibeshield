/**
 * VibeShield JWT Security Guard
 *
 * Validates a JWT secret before any token operation and enforces the result.
 *
 * - Production (the default when no environment variable says otherwise, see
 *   `isProductionEnvironment`): an insecure secret THROWS {@link VibeShieldJwtSecurityError},
 *   so the application cannot start with it. Pass `throwOnInsecure: false` to get
 *   `{ allowed: false }` back instead.
 * - Development / test: an insecure secret is reported once on the console and
 *   `{ allowed: false }` is returned. Pass `throwOnInsecure: true` to throw here too.
 *
 * The secret, or any part of it, is never logged and never part of an error.
 *
 * Zero external dependencies.
 */

import { isProductionEnvironment } from '../errors/environment.js';
import { validateJwtSecret, JwtValidationResult } from './jwt-validator.js';

/** Thrown by {@link enforceJwtSecurity} when the secret is insecure. Carries no secret material. */
export class VibeShieldJwtSecurityError extends Error {
  readonly trackingId: string;
  readonly errors: ReadonlyArray<string>;

  constructor(trackingId: string, errors: ReadonlyArray<string>) {
    super(`[VibeShield] [${trackingId}] Insecure JWT secret: ${errors.join(' ')}`);
    this.name = 'VibeShieldJwtSecurityError';
    this.trackingId = trackingId;
    this.errors = [...errors];
  }
}

/** Options for {@link enforceJwtSecurity}. */
export interface JwtSecurityOptions {
  /** Throw on an insecure secret. Default: `true` in production, `false` otherwise. */
  throwOnInsecure?: boolean;
}

/** Result returned by the JWT security guard. */
export interface JwtSecurityCheckResult {
  allowed: boolean;
  trackingId: string;
  validation: JwtValidationResult;
}

const SECRET_HINT = 'Set a strong secret via environment variable, e.g. export JWT_SECRET=$(openssl rand -base64 48)';

let developmentFailureReported = false;
let developmentWarningReported = false;

/** Test helper: makes the once-per-process development notices fire again. Not part of the public API. */
export function resetJwtSecurityNotices(): void {
  developmentFailureReported = false;
  developmentWarningReported = false;
}

/** Tracking ID of format VS-JWT-XXXX. It correlates log lines; it is not a secret. */
function generateJwtTrackingId(): string {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  let suffix = '';
  for (let i = 0; i < 4; i++) {
    suffix += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  return `VS-JWT-${suffix}`;
}

function readOptions(options: unknown): JwtSecurityOptions {
  if (options === undefined) return {};
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('[VibeShield] enforceJwtSecurity options must be an object');
  }
  for (const key of Object.keys(options)) {
    if (key !== 'throwOnInsecure') throw new TypeError(`[VibeShield] enforceJwtSecurity: unknown option "${key}"`);
  }
  const { throwOnInsecure } = options as JwtSecurityOptions;
  if (throwOnInsecure !== undefined && typeof throwOnInsecure !== 'boolean') {
    throw new TypeError('[VibeShield] enforceJwtSecurity: throwOnInsecure must be a boolean');
  }
  return { throwOnInsecure };
}

/**
 * Validates a JWT secret and enforces the security policy described in the file header.
 *
 * @param secret - The JWT secret (string or bytes).
 * @param options - See {@link JwtSecurityOptions}.
 * @throws {VibeShieldJwtSecurityError} for an insecure secret when `throwOnInsecure` is in effect.
 */
export function enforceJwtSecurity(secret: unknown, options?: JwtSecurityOptions): JwtSecurityCheckResult {
  const { throwOnInsecure } = readOptions(options);
  const trackingId = generateJwtTrackingId();
  const validation = validateJwtSecret(secret);
  const production = isProductionEnvironment();

  if (!validation.valid) {
    if (production) {
      console.error(
        `[VibeShield] [${trackingId}] JWT security check FAILED. ` +
          `${validation.errors.length} error(s) detected. The application must not run with an insecure JWT secret.`,
      );
    } else if (!developmentFailureReported) {
      developmentFailureReported = true;
      console.error(`[VibeShield] [${trackingId}] JWT security check FAILED:`);
      for (const err of validation.errors) console.error(`  - ${err}`);
      console.error(`  Fix: ${SECRET_HINT}`);
    }

    if (throwOnInsecure ?? production) throw new VibeShieldJwtSecurityError(trackingId, validation.errors);
    return { allowed: false, trackingId, validation };
  }

  if (validation.warnings.length > 0 && !production && !developmentWarningReported) {
    developmentWarningReported = true;
    console.warn(`[VibeShield] [${trackingId}] JWT secret warnings:`);
    for (const warn of validation.warnings) console.warn(`  - ${warn}`);
  }

  return { allowed: true, trackingId, validation };
}
