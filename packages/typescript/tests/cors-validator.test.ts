import { readFileSync } from 'node:fs';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { validateCorsConfig, CorsConfig } from '../src/core/network/cors-validator.js';
import { enforceCorsPolicy, resolveCorsHeaders, VibeShieldCorsError } from '../src/core/network/cors-security.js';
import { PUBLIC_SUFFIXES } from '../src/core/network/cors-origin.js';
import { UNRELATED_ORIGIN_PROBES } from '../src/core/network/cors-pattern.js';
import { isProductionEnvironment } from '../src/core/errors/environment.js';
import { decodeVectorValue } from '../scripts/vector-codec.js';
import { EnvironmentHandle, useEnvironment } from './support/environment.js';

const VECTORS = JSON.parse(readFileSync(new URL('../../../test-vectors/cors.json', import.meta.url), 'utf8'));

/** Malformed configurations are the point of several tests; this keeps the casts in one place. */
const malformed = (config: unknown): CorsConfig => config as CorsConfig;

// ==========================================
// 0. SHARED VECTORS (TypeScript ↔ Python parity)
// ==========================================
describe('CORS shared vectors (test-vectors/cors.json)', () => {
  it.each(VECTORS.validation as any[])('validation: $name', (entry: any) => {
    const result = validateCorsConfig(malformed(decodeVectorValue(entry.config)), { production: entry.production });
    expect(result).toEqual(entry.expected);
  });

  it.each(VECTORS.resolve as any[])('resolve: $name', (entry: any) => {
    const headers = resolveCorsHeaders(entry.origin, malformed(decodeVectorValue(entry.config)), {
      production: entry.production,
      preflight: entry.preflight,
    });
    expect(headers).toEqual(entry.expected);
  });

  it('embeds the same public-suffix list and probes as the vectors', () => {
    expect([...PUBLIC_SUFFIXES]).toEqual(VECTORS.publicSuffixes);
    expect([...UNRELATED_ORIGIN_PROBES]).toEqual(VECTORS.unrelatedOriginProbes);
  });

  it('never echoes a configured origin, header or method value in a message', () => {
    for (const entry of VECTORS.validation) {
      const text = [...entry.expected.errors, ...entry.expected.warnings].join('\n');
      expect(text).not.toMatch(/app\.example|admin\.example|evil|127\.0|192\.168|localhost:|X-A|a=b/);
    }
  });
});

// ==========================================
// 1. CORS VALIDATOR — CORE VALIDATION TESTS
// ==========================================
describe('CORS Config Validator', () => {
  let environment: EnvironmentHandle;

  beforeEach(() => {
    environment = useEnvironment();
    // Default to development unless explicitly set
    environment.set({ NODE_ENV: 'development' });
  });

  afterEach(() => {
    environment.restore();
  });

  // ── Missing / Undefined Config ───────────────────────────────────────
  it('should reject undefined config', () => {
    const result = validateCorsConfig(undefined);
    expect(result.valid).toBe(false);
    expect(result.errors.length).toBeGreaterThan(0);
    expect(result.errors[0]).toContain('missing');
  });

  it('should reject null config', () => {
    const result = validateCorsConfig(null);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain('missing');
  });

  // ── Valid Minimal Config ─────────────────────────────────────────────
  it('should accept a valid minimal config with explicit origins', () => {
    const result = validateCorsConfig({
      allowedOrigins: ['https://example.com'],
    });
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  // ── Wildcard Origin ──────────────────────────────────────────────────
  it('should warn on wildcard origin in development', () => {
    environment.set({ NODE_ENV: 'development' });
    const result = validateCorsConfig({
      allowedOrigins: ['*'],
    });
    expect(result.valid).toBe(true);
    expect(result.warnings.some(w => w.includes('Wildcard origin'))).toBe(true);
  });

  it('should error on wildcard origin in production', () => {
    environment.set({ NODE_ENV: 'production' });
    const result = validateCorsConfig({
      allowedOrigins: ['*'],
    });
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.includes('Wildcard origin'))).toBe(true);
  });

  // CORS-2: yalnızca tam olarak "production" değil, geliştirme olarak işaretlenmemiş her ortam üretimdir.
  it.each([
    ['unset', {}],
    ['prod', { NODE_ENV: 'prod' }],
    ['staging', { NODE_ENV: 'staging' }],
    ['PRODUCTION', { NODE_ENV: 'PRODUCTION' }],
    ['empty', { NODE_ENV: '' }],
    ['development overridden by VIBESHIELD_ENV=production', { NODE_ENV: 'development', VIBESHIELD_ENV: 'production' }],
  ])('CORS-2: should error on wildcard origin when NODE_ENV is %s', (_label, values) => {
    environment.set(values);
    expect(isProductionEnvironment()).toBe(true);
    const result = validateCorsConfig({ allowedOrigins: ['*'] });
    expect(result.valid).toBe(false);
    expect(resolveCorsHeaders('https://anything.example', { allowedOrigins: ['*'] })).toBeNull();
  });

  it.each([
    ['NODE_ENV=dev', { NODE_ENV: 'dev' }],
    ['NODE_ENV=TEST', { NODE_ENV: 'TEST' }],
    ['ENV=local', { ENV: 'local' }],
    ['PYTHON_ENV=development', { PYTHON_ENV: 'development' }],
    ['VIBESHIELD_ENV= Development ', { VIBESHIELD_ENV: ' Development ' }],
  ])('CORS-2: %s is a non-production environment', (_label, values) => {
    environment.set(values);
    expect(isProductionEnvironment()).toBe(false);
    expect(validateCorsConfig({ allowedOrigins: ['*'] }).valid).toBe(true);
  });

  it('should always error on wildcard origin with credentials', () => {
    environment.set({ NODE_ENV: 'production' });
    const result = validateCorsConfig({
      allowedOrigins: ['*'],
      allowCredentials: true,
    });
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.includes('Wildcard origin "*"') && e.includes('credentials'))).toBe(true);
  });

  it('should error on wildcard + credentials even in development', () => {
    environment.set({ NODE_ENV: 'development' });
    const result = validateCorsConfig({
      allowedOrigins: ['*'],
      allowCredentials: true,
    });
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.includes('credentials'))).toBe(true);
  });

  // ── Origin Format Validation ─────────────────────────────────────────
  it('should reject origin without protocol', () => {
    const result = validateCorsConfig({
      allowedOrigins: ['example.com'],
    });
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.includes('must start with http:// or https://'))).toBe(true);
  });

  it('should reject origin with trailing slash', () => {
    const result = validateCorsConfig({
      allowedOrigins: ['https://example.com/'],
    });
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.includes('without a path'))).toBe(true);
  });

  it('should accept http origins', () => {
    const result = validateCorsConfig({
      allowedOrigins: ['http://example.com'],
    });
    expect(result.valid).toBe(true);
  });

  it('should accept https origins', () => {
    const result = validateCorsConfig({
      allowedOrigins: ['https://example.com'],
    });
    expect(result.valid).toBe(true);
  });

  it('should accept origins with port numbers', () => {
    const result = validateCorsConfig({
      allowedOrigins: ['https://example.com:8080'],
    });
    expect(result.valid).toBe(true);
  });

  // ── Localhost in Production ──────────────────────────────────────────
  it('should error on localhost origin in production', () => {
    environment.set({ NODE_ENV: 'production' });
    const result = validateCorsConfig({
      allowedOrigins: ['http://localhost:3000'],
    });
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.includes('loopback or private-network'))).toBe(true);
  });

  it('should error on 127.0.0.1 origin in production', () => {
    environment.set({ NODE_ENV: 'production' });
    const result = validateCorsConfig({
      allowedOrigins: ['http://127.0.0.1:3000'],
    });
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.includes('loopback or private-network'))).toBe(true);
  });

  it('should allow localhost origin in development', () => {
    environment.set({ NODE_ENV: 'development' });
    const result = validateCorsConfig({
      allowedOrigins: ['http://localhost:3000'],
    });
    expect(result.valid).toBe(true);
  });

  it('CORS-6: classifies by address, not by substring', () => {
    environment.set({ NODE_ENV: 'production' });
    for (const origin of ['http://127.0.0.2:3000', 'http://192.168.1.10:3000', 'http://10.0.0.5', 'http://localtest.me', 'https://[::1]']) {
      expect(validateCorsConfig({ allowedOrigins: [origin] }).valid, origin).toBe(false);
    }
    for (const origin of ['http://127.1', 'http://2130706433']) {
      expect(validateCorsConfig({ allowedOrigins: [origin] }).errors[0], origin).toContain('non-canonical IP address');
    }
    expect(validateCorsConfig({ allowedOrigins: ['https://mylocalhostel.com'] })).toEqual({ valid: true, errors: [], warnings: [] });
    const plainHttp = validateCorsConfig({ allowedOrigins: ['http://example.com'], allowCredentials: true });
    expect(plainHttp.valid).toBe(false);
    expect(plainHttp.errors[0]).toContain('plain http:// with credentials');
  });

  // ── No Origins ───────────────────────────────────────────────────────
  it('should warn when no origins are specified', () => {
    const result = validateCorsConfig({
      allowedOrigins: [],
    });
    expect(result.valid).toBe(true);
    expect(result.warnings.some(w => w.includes('No allowed origins'))).toBe(true);
  });

  it('should warn when allowedOrigins key is omitted', () => {
    const result = validateCorsConfig({});
    expect(result.valid).toBe(true);
    expect(result.warnings.some(w => w.includes('No allowed origins'))).toBe(true);
  });

  // ── Sensitive Exposed Headers ────────────────────────────────────────
  // Replaced expectation: exposing these headers is reported as a warning (design decision 2),
  // because an allow-listed origin reading a response header is sometimes intended.
  it('should warn when authorization header is exposed', () => {
    const result = validateCorsConfig({
      allowedOrigins: ['https://example.com'],
      exposedHeaders: ['Authorization'],
    });
    expect(result.warnings.some(w => w.includes('sensitive response headers') && w.includes('authorization'))).toBe(true);
  });

  it('should warn when set-cookie header is exposed', () => {
    const result = validateCorsConfig({
      allowedOrigins: ['https://example.com'],
      exposedHeaders: ['Set-Cookie'],
    });
    expect(result.warnings.some(w => w.includes('set-cookie'))).toBe(true);
  });

  it('should allow non-sensitive exposed headers like content-type', () => {
    const result = validateCorsConfig({
      allowedOrigins: ['https://example.com'],
      exposedHeaders: ['Content-Type', 'X-Request-Id'],
    });
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
    expect(result.warnings).toHaveLength(0);
  });

  it('CORS-5: trims, splits and recognises "*" in header and method lists', () => {
    const base = { allowedOrigins: ['https://example.com'] };
    expect(validateCorsConfig({ ...base, exposedHeaders: [' Authorization', 'Set-Cookie '] }).warnings).toHaveLength(1);
    expect(validateCorsConfig({ ...base, exposedHeaders: ['Authorization, Set-Cookie'] }).warnings[0]).toContain('authorization, set-cookie');
    expect(validateCorsConfig({ ...base, allowedMethods: [' TRACE'] }).valid).toBe(false);
    expect(validateCorsConfig({ ...base, allowedMethods: ['GET,TRACE,CONNECT'] }).errors[0]).toContain('TRACE, CONNECT');
    expect(validateCorsConfig({ ...base, allowedMethods: ['*'] }).warnings[0]).toContain('every HTTP method');
    for (const key of ['allowedHeaders', 'exposedHeaders', 'allowedMethods'] as const) {
      const result = validateCorsConfig({ ...base, allowCredentials: true, [key]: ['*'] });
      expect(result.valid, key).toBe(false);
      expect(result.errors[0]).toContain(`${key} contains "*" while credentials are enabled`);
    }
  });

  // ── Dangerous HTTP Methods ───────────────────────────────────────────
  it('should error when TRACE method is allowed', () => {
    const result = validateCorsConfig({
      allowedOrigins: ['https://example.com'],
      allowedMethods: ['GET', 'TRACE'],
    });
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.includes('TRACE'))).toBe(true);
  });

  it('should error when CONNECT method is allowed', () => {
    const result = validateCorsConfig({
      allowedOrigins: ['https://example.com'],
      allowedMethods: ['GET', 'CONNECT'],
    });
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.includes('CONNECT'))).toBe(true);
  });

  // ── Destructive Methods ──────────────────────────────────────────────
  it('should warn on DELETE/PATCH in production', () => {
    environment.set({ NODE_ENV: 'production' });
    const result = validateCorsConfig({
      allowedOrigins: ['https://example.com'],
      allowedMethods: ['GET', 'DELETE', 'PATCH'],
    });
    expect(result.valid).toBe(true);
    expect(result.warnings.some(w => w.includes('state-changing methods (DELETE, PATCH)'))).toBe(true);
  });

  it('should not warn on DELETE/PATCH in development', () => {
    environment.set({ NODE_ENV: 'development' });
    const result = validateCorsConfig({
      allowedOrigins: ['https://example.com'],
      allowedMethods: ['GET', 'DELETE', 'PATCH'],
    });
    expect(result.warnings).toHaveLength(0);
  });

  // ── maxAge ───────────────────────────────────────────────────────────
  it('should error on negative maxAge', () => {
    const result = validateCorsConfig({
      allowedOrigins: ['https://example.com'],
      maxAge: -1,
    });
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.includes('non-negative'))).toBe(true);
  });

  it('CORS-7: should error on NaN, fractional and non-numeric maxAge', () => {
    for (const maxAge of [Number.NaN, Number.POSITIVE_INFINITY, 1.5, '600', true]) {
      const result = validateCorsConfig(malformed({ allowedOrigins: ['https://example.com'], maxAge }));
      expect(result.errors, String(maxAge)).toEqual(['maxAge must be a finite non-negative integer (seconds).']);
    }
  });

  it('should warn on excessive maxAge', () => {
    const result = validateCorsConfig({
      allowedOrigins: ['https://example.com'],
      maxAge: 172800,
    });
    expect(result.valid).toBe(true);
    expect(result.warnings.some(w => w.includes('exceeds 86400 seconds'))).toBe(true);
  });

  it('should accept normal maxAge without issues', () => {
    const result = validateCorsConfig({
      allowedOrigins: ['https://example.com'],
      maxAge: 3600,
    });
    expect(result.valid).toBe(true);
    expect(result.warnings).toHaveLength(0);
  });

  // ── Credentials Without Origins ──────────────────────────────────────
  it('should warn when credentials are enabled without origins', () => {
    const result = validateCorsConfig({
      allowCredentials: true,
    });
    expect(result.valid).toBe(true);
    expect(result.warnings.some(w => w.includes('Credentials are enabled but no origins'))).toBe(true);
  });

  // ── Too Many Origins ─────────────────────────────────────────────────
  it('should warn when more than 20 origins are specified', () => {
    const origins = Array.from({ length: 21 }, (_, i) => `https://app${i}.example.com`);
    const result = validateCorsConfig({
      allowedOrigins: origins,
    });
    expect(result.warnings.some(w => w.includes('Large number of allowed origins (21)'))).toBe(true);
  });

  // ── Full Valid Production Config ─────────────────────────────────────
  it('should accept a fully valid production config with no errors', () => {
    environment.set({ NODE_ENV: 'production' });
    const result = validateCorsConfig({
      allowedOrigins: ['https://app.example.com', 'https://admin.example.com'],
      allowedMethods: ['GET', 'POST', 'PUT'],
      allowedHeaders: ['Content-Type', 'Authorization'],
      exposedHeaders: ['X-Request-Id'],
      allowCredentials: true,
      maxAge: 3600,
    });
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  // ── Audit findings ───────────────────────────────────────────────────
  it('CORS-1: rejects subdomain wildcards over a TLD or public suffix, and with credentials', () => {
    environment.set({ NODE_ENV: 'production' });
    for (const origin of ['*.com', '*.co.uk', 'https://*.com.tr', 'https://*.github.io', '*.vercel.app']) {
      const result = validateCorsConfig({ allowedOrigins: [origin], allowCredentials: true });
      expect(result.valid, origin).toBe(false);
      expect(result.errors[0]).toContain('top-level domain or public suffix');
    }
    const withCredentials = validateCorsConfig({ allowedOrigins: ['https://*.example.com'], allowCredentials: true });
    expect(withCredentials.valid).toBe(false);
    expect(withCredentials.errors[0]).toContain('subdomain wildcard combined with credentials');
    expect(validateCorsConfig({ allowedOrigins: ['https://*.example.com'] }).valid).toBe(true);
  });

  it('CORS-3: understands the cors-package shape', () => {
    environment.set({ NODE_ENV: 'production' });
    expect(validateCorsConfig({ origin: '*', credentials: true }).valid).toBe(false);
    const reflect = validateCorsConfig({ origin: true, credentials: true });
    expect(reflect.valid).toBe(false);
    expect(reflect.errors[0]).toContain('origin: true reflects every origin while credentials are enabled');
    expect(validateCorsConfig({ origin: ['https://app.example.com'], credentials: true, methods: 'GET,POST' })).toEqual({
      valid: true,
      errors: [],
      warnings: [],
    });
  });

  it('CORS-4: malformed values produce validation errors, never a TypeError', () => {
    const cases: unknown[] = [
      { allowedOrigins: '*' },
      { allowedOrigins: [/example\.com$/] },
      { allowedOrigins: [true] },
      { allowedOrigins: [null, undefined, 1, {}, []] },
      { allowedOrigins: ['https://example.com'], exposedHeaders: [undefined] },
      { allowedOrigins: 42 },
      { allowedOrigins: () => true },
      { allowedOrigins: ['https://example.com'], allowedMethods: {}, allowedHeaders: 3, maxAge: {} },
      'text',
      42,
      [],
      Symbol('x'),
    ];
    for (const config of cases) {
      expect(() => validateCorsConfig(malformed(config))).not.toThrow();
      expect(() => resolveCorsHeaders('https://example.com', malformed(config))).not.toThrow();
    }
    environment.set({ NODE_ENV: 'production' });
    expect(validateCorsConfig(malformed({ allowedOrigins: '*' })).valid).toBe(false);
    expect(validateCorsConfig({ allowedOrigins: [/example\.com$/] }).errors[0]).toContain('not anchored');
    expect(validateCorsConfig(malformed({ allowedOrigins: [true] })).errors).toEqual(['allowedOrigins[0] must be a string or a regular expression.']);
    expect(validateCorsConfig(malformed({ allowedOrigins: ['https://example.com'], exposedHeaders: [undefined] })).errors).toEqual([
      'exposedHeaders[0] must be a string.',
    ]);
  });

  it('CORS-7: rejects non-hostnames and out-of-range ports', () => {
    const result = validateCorsConfig({ allowedOrigins: ['https://...', 'https://-', 'http://a..b:99999999', '*..', '*.-'] });
    expect(result.errors).toHaveLength(5);
  });

  it('G-27: rejects an origin with a trailing newline and names the key the caller used', () => {
    expect(validateCorsConfig({ allowedOrigins: ['https://example.com\n'] }).errors).toEqual([
      'allowedOrigins[0] must not contain whitespace or control characters.',
    ]);
    expect(validateCorsConfig(malformed({ exposed_headers: [5] })).errors).toEqual(['exposed_headers[0] must be a string.']);
  });

  it('P-44 / R4: unknown keys are reported instead of silently ignored', () => {
    const result = validateCorsConfig(malformed({ orgins: ['*'], allowedOrigins: ['https://example.com'] }));
    expect(result.warnings).toEqual(['Unknown CORS option "orgins" is ignored; check the spelling.']);
    environment.set({ NODE_ENV: 'production' });
    // README'nin eskiden gösterdiği anahtar artık tanınır ve joker karakter yakalanır.
    expect(validateCorsConfig(malformed({ origins: ['*'] })).valid).toBe(false);
  });

  it('accepts an explicit production override', () => {
    environment.set({ NODE_ENV: 'development' });
    expect(validateCorsConfig({ allowedOrigins: ['*'] }, { production: true }).valid).toBe(false);
    environment.set({ NODE_ENV: 'production' });
    expect(validateCorsConfig({ allowedOrigins: ['*'] }, { production: false }).valid).toBe(true);
  });

  it('inspects RegExp origins in linear time', () => {
    const hostile = new RegExp(`^https://${'(a+)+'.repeat(50)}\\.example\\.com$`);
    const started = performance.now();
    validateCorsConfig({ allowedOrigins: [hostile, new RegExp(`^${'a'.repeat(100_000)}$`)] });
    expect(performance.now() - started).toBeLessThan(1000);
  });
});

// ==========================================
// 2. CORS SECURITY ENFORCEMENT TESTS
// ==========================================
describe('CORS Security Enforcement', () => {
  let environment: EnvironmentHandle;

  beforeEach(() => {
    environment = useEnvironment();
    environment.set({ NODE_ENV: 'development' });
    vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.spyOn(console, 'warn').mockImplementation(() => {});
  });

  afterEach(() => {
    environment.restore();
    vi.restoreAllMocks();
  });

  it('should return a tracking ID with VS-CORS prefix', () => {
    const result = enforceCorsPolicy({
      allowedOrigins: ['https://example.com'],
    });
    expect(result.trackingId).toMatch(/^VS-CORS-[A-Z2-7]{8}$/);
  });

  it('CORS-8: the tracking ID has a fixed length and comes from a CSPRNG', () => {
    const random = vi.spyOn(Math, 'random').mockReturnValue(0);
    const getRandomValues = vi.spyOn(globalThis.crypto, 'getRandomValues');
    const ids = new Set<string>();
    for (let i = 0; i < 2000; i++) {
      const { trackingId } = enforceCorsPolicy({ allowedOrigins: ['https://example.com'] });
      expect(trackingId).toMatch(/^VS-CORS-[A-Z2-7]{8}$/);
      ids.add(trackingId);
    }
    expect(ids.size).toBe(2000);
    expect(random).not.toHaveBeenCalled();
    expect(getRandomValues).toHaveBeenCalledTimes(2000);
  });

  it('should block invalid CORS config and return allowed=false', () => {
    const result = enforceCorsPolicy({
      allowedOrigins: ['*'],
      allowCredentials: true,
    });
    expect(result.allowed).toBe(false);
    expect(result.trackingId).toMatch(/^VS-CORS-[A-Z2-7]{8}$/);
    expect(result.validation.valid).toBe(false);
  });

  it('should allow valid config and return allowed=true', () => {
    const result = enforceCorsPolicy({
      allowedOrigins: ['https://example.com'],
      allowedMethods: ['GET', 'POST'],
      allowCredentials: true,
      maxAge: 3600,
    });
    expect(result.allowed).toBe(true);
    expect(result.validation.valid).toBe(true);
  });

  it('should log detailed errors in development mode for blocked config', () => {
    environment.set({ NODE_ENV: 'development' });
    const { trackingId } = enforceCorsPolicy({
      allowedOrigins: ['*'],
      allowCredentials: true,
    });

    expect((console.error as any).mock.calls).toEqual([
      [
        `[VibeShield] [${trackingId}] CORS error: Wildcard origin "*" allows every origin while credentials are enabled; any website could make authenticated requests. List explicit origins.`,
      ],
    ]);
  });

  // Replaced expectation: in production an invalid configuration used to be logged and returned
  // as `allowed: false`, which callers could ignore. It now throws (design decision 3).
  it('should refuse an invalid config in production by throwing', () => {
    environment.set({ NODE_ENV: 'production' });
    let thrown: unknown;
    try {
      enforceCorsPolicy({ allowedOrigins: ['*'], allowCredentials: true });
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(VibeShieldCorsError);
    const error = thrown as VibeShieldCorsError;
    expect(error.trackingId).toMatch(/^VS-CORS-[A-Z2-7]{8}$/);
    expect(error.errors).toHaveLength(1);
    expect(error.message).toBe(`CORS configuration rejected (${error.trackingId}): 1 security error(s).`);

    const errorCalls = (console.error as any).mock.calls.flat().join(' ');
    expect(errorCalls).toContain(error.trackingId);
  });

  it('CORS-2: refuses the wildcard when NODE_ENV is unset, "prod" or "staging"', () => {
    for (const values of [{}, { NODE_ENV: 'prod' }, { NODE_ENV: 'staging' }]) {
      environment.set(values);
      expect(() => enforceCorsPolicy({ allowedOrigins: ['*'] })).toThrow(VibeShieldCorsError);
    }
  });

  it('should log warnings in development for valid but suboptimal config', () => {
    environment.set({ NODE_ENV: 'development' });
    const { trackingId } = enforceCorsPolicy({
      allowedOrigins: ['*'],
    });

    expect((console.warn as any).mock.calls).toEqual([
      [`[VibeShield] [${trackingId}] CORS warning: Wildcard origin "*" allows every origin. This is tolerated outside production only.`],
    ]);
  });

  describe('Wildcard Subdomain Support', () => {
    it('should allow subdomain wildcards', () => {
      const result = validateCorsConfig({
        allowedOrigins: ['https://example.com', '*.example.com'],
      });
      expect(result.valid).toBe(true);
      expect(result.errors).toHaveLength(0);
    });

    it('should reject invalid subdomain wildcards', () => {
      const result = validateCorsConfig({
        allowedOrigins: ['*example.com'],
      });
      expect(result.valid).toBe(false);
      expect(result.errors[0]).toContain('must start with http:// or https://');
    });
  });
});

// ==========================================
// 3. RUNTIME RESOLUTION (R5: the README says CORS is "blocked", so something must decide per request)
// ==========================================
describe('resolveCorsHeaders', () => {
  const config: CorsConfig = {
    allowedOrigins: ['https://app.example.com', 'https://*.tenant.example.org'],
    allowCredentials: false,
    allowedMethods: ['GET', 'POST'],
    allowedHeaders: ['Content-Type'],
    maxAge: 600,
  };
  const production = { production: true };

  it('returns headers for an allowed origin and null otherwise', () => {
    expect(resolveCorsHeaders('https://app.example.com', config, production)).toEqual({
      'Access-Control-Allow-Origin': 'https://app.example.com',
      Vary: 'Origin',
    });
    expect(resolveCorsHeaders('https://evil.example', config, production)).toBeNull();
    expect(resolveCorsHeaders(undefined, config, production)).toBeNull();
  });

  it('never matches by substring or suffix of the raw string', () => {
    for (const origin of [
      'https://app.example.com.evil.com',
      'https://evilapp.example.com',
      'https://evil.com/https://app.example.com',
      'https://app.example.com@evil.com',
      'https://eviltenant.example.org',
      'https://x.tenant.example.org.evil.com',
      'https://tenant.example.org',
      'http://x.tenant.example.org',
    ]) {
      expect(resolveCorsHeaders(origin, config, production), origin).toBeNull();
    }
    expect(resolveCorsHeaders('https://x.tenant.example.org', config, production)).not.toBeNull();
  });

  it('T15: the test environment helper restores an unset variable as unset', () => {
    const outer = useEnvironment();
    outer.set({});
    expect('NODE_ENV' in process.env).toBe(false);

    const inner = useEnvironment();
    inner.set({ NODE_ENV: 'production', VIBESHIELD_ENV: 'dev' });
    expect(process.env.NODE_ENV).toBe('production');
    inner.restore();
    // `process.env.NODE_ENV = undefined` burada "undefined" metnini bırakırdı.
    expect('NODE_ENV' in process.env).toBe(false);
    expect('VIBESHIELD_ENV' in process.env).toBe(false);

    outer.restore();
    expect(process.env.NODE_ENV).toBe('test');
  });

  it('never reflects a header-injection attempt', () => {
    expect(resolveCorsHeaders('https://app.example.com\r\nSet-Cookie: a=b', config, production)).toBeNull();
    const headers = resolveCorsHeaders('https://app.example.com', malformed({ ...config, allowedHeaders: ['X-A\r\nX-B: 1'] }), {
      production: true,
      preflight: true,
    });
    expect(headers).toBeNull();
  });

  it('adds preflight headers only when asked', () => {
    expect(resolveCorsHeaders('https://app.example.com', config, { production: true, preflight: true })).toEqual({
      'Access-Control-Allow-Origin': 'https://app.example.com',
      Vary: 'Origin',
      'Access-Control-Allow-Methods': 'GET, POST',
      'Access-Control-Allow-Headers': 'content-type',
      'Access-Control-Max-Age': '600',
    });
  });

  it('returns null for every origin when the configuration is invalid', () => {
    const invalid = { allowedOrigins: ['https://app.example.com', '*'], allowCredentials: true };
    expect(resolveCorsHeaders('https://app.example.com', invalid, { production: false })).toBeNull();
  });

  it('is not affected by the lastIndex state of a global RegExp', () => {
    const pattern = /^https:\/\/[a-z]+\.example\.com$/g;
    const patternConfig = { allowedOrigins: [pattern] };
    for (let i = 0; i < 4; i++) {
      expect(resolveCorsHeaders('https://shop.example.com', patternConfig, production)).not.toBeNull();
    }
    expect(pattern.lastIndex).toBe(0);
  });

  it('works with a real Request/Response pair', async () => {
    const handler = (request: Request): Response => {
      const cors = resolveCorsHeaders(request.headers.get('origin'), config, production);
      return new Response('ok', { headers: cors ?? {} });
    };
    const allowed = handler(new Request('https://api.example.com/data', { headers: { Origin: 'https://app.example.com' } }));
    expect(allowed.headers.get('access-control-allow-origin')).toBe('https://app.example.com');
    expect(allowed.headers.get('vary')).toBe('Origin');
    const refused = handler(new Request('https://api.example.com/data', { headers: { Origin: 'https://evil.example' } }));
    expect(refused.headers.get('access-control-allow-origin')).toBeNull();
  });
});
