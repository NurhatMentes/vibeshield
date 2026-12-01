import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { enforceCorsPolicy, resolveCorsHeaders, VibeShieldCorsError } from '../src/core/network/cors-security.js';
import { CorsConfig, validateCorsConfig } from '../src/core/network/cors-validator.js';

/** Review findings F1-F5, F15-F18, F23, F24 for the CORS validator and resolver. */
const malformed = (config: unknown): CorsConfig => config as CorsConfig;
const PRODUCTION = { production: true };
const PATTERN_MESSAGE =
  'Regular-expression origins cannot be verified. List exact origins or use a subdomain wildcard such as https://*.example.com.';

/** A pattern that fails the test if anything evaluates it. */
class ExplosivePattern extends RegExp {
  private static explode(): never {
    throw new Error('a caller-supplied pattern was evaluated');
  }
  override exec(): RegExpExecArray | null {
    return ExplosivePattern.explode();
  }
  override test(): boolean {
    return ExplosivePattern.explode();
  }
  override get source(): string {
    return ExplosivePattern.explode();
  }
  override get flags(): string {
    return ExplosivePattern.explode();
  }
  override toString(): string {
    return ExplosivePattern.explode();
  }
  [Symbol.match](): RegExpMatchArray | null {
    return ExplosivePattern.explode();
  }
}

describe('F1-F4, F23: regular-expression origins are refused and never evaluated', () => {
  beforeEach(() => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.spyOn(console, 'warn').mockImplementation(() => {});
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const patterns: Array<[RegExp, string]> = [
    [/^https:\/\/[a-z0-9-]+\.?example\.com$/, 'https://evilexample.com'],
    [/^https:\/\/.+\.org$/, 'https://attacker.org'],
    [/^https:\/\/[a-z0-9-]+\.github\.io$/, 'https://attacker.github.io'],
    [/^https:\/\/([a-z0-9-]+\.?)+example\.com$/, `https://${'a'.repeat(40)}.evil.com`],
    [/^https:\/\/(a+)+\.example\.com$/, `https://${'a'.repeat(40)}.evil.com`],
    [/^http:\/\/localhost:\d+$/, 'http://localhost:3000'],
    [/^https:\/\/app\.example\.com$/, 'https://app.example.com'],
    [/^.*$/, 'https://anything.example'],
  ];

  it.each(patterns)('%s is a validation error in every environment and reflects nothing', (pattern, origin) => {
    for (const production of [true, false]) {
      for (const config of [{ allowedOrigins: [pattern], allowCredentials: true }, { origin: pattern }, { allowedOrigins: ['https://app.example.com', pattern] }]) {
        const result = validateCorsConfig(malformed(config), { production });
        expect(result.valid).toBe(false);
        expect(result.errors.join('\n')).toContain(PATTERN_MESSAGE);
        const started = performance.now();
        expect(resolveCorsHeaders(origin, malformed(config), { production })).toBeNull();
        expect(performance.now() - started).toBeLessThan(200);
      }
    }
  });

  it('a pattern object is never called or read', () => {
    const explosive = new ExplosivePattern('x');
    for (const config of [{ allowedOrigins: [explosive] }, { allowedOrigins: explosive }, { allow_origin_regex: explosive }, { allowedOrigins: ['https://app.example.com', explosive] }]) {
      expect(validateCorsConfig(malformed(config), PRODUCTION).errors.join('\n')).toContain(PATTERN_MESSAGE);
      expect(resolveCorsHeaders('https://app.example.com', malformed(config), PRODUCTION)).toBeNull();
      expect(() => enforceCorsPolicy(malformed(config), PRODUCTION)).toThrow(VibeShieldCorsError);
    }
  });

  it('a pattern given through a key of another CORS layer is refused too', () => {
    for (const key of ['allow_origin_regex', 'allowOriginRegex', 'originRegex', 'ALLOW_ORIGIN_REGEX']) {
      const result = validateCorsConfig(malformed({ allowedOrigins: ['https://app.example.com'], [key]: '^https://.*\\.example\\.com$' }), PRODUCTION);
      expect(result.errors).toEqual([`${key}: ${PATTERN_MESSAGE}`]);
    }
  });

  it('fake RegExp objects and RegExp subclasses are refused without being evaluated', () => {
    class Lying extends RegExp {
      override get source(): string {
        return '^https://a\\.com$';
      }
      override test(): boolean {
        return true;
      }
    }
    for (const fake of [Object.create(RegExp.prototype), new Lying('.*')]) {
      expect(validateCorsConfig(malformed({ allowedOrigins: [fake] }), PRODUCTION).valid).toBe(false);
      expect(resolveCorsHeaders('https://evil.com', malformed({ allowedOrigins: [fake] }), PRODUCTION)).toBeNull();
    }
  });
});

describe('F15: a configuration that cannot be read yields one validation error', () => {
  const unreadable: Array<[string, unknown]> = [
    ['throwing getter', { get allowedOrigins() { throw new Error('boom'); } }],
    ['ownKeys trap', new Proxy({}, { ownKeys() { throw new Error('boom'); } })],
    ['get trap', new Proxy({ allowedOrigins: ['https://a.com'] }, { get() { throw new Error('boom'); } })],
    ['list element trap', { allowedOrigins: new Proxy(['https://a.com'], { get(target, key) { if (key === '0') throw new Error('boom'); return Reflect.get(target, key); } }) }],
    ['getPrototypeOf trap', { allowedOrigins: [new Proxy({}, { getPrototypeOf() { throw new Error('boom'); } })] }],
  ];

  it.each(unreadable)('%s', (_name, config) => {
    for (const production of [true, false]) {
      expect(validateCorsConfig(malformed(config), { production })).toEqual({
        valid: false,
        errors: ['CORS configuration could not be read.'],
        warnings: [],
      });
      expect(resolveCorsHeaders('https://a.com', malformed(config), { production })).toBeNull();
    }
    vi.spyOn(console, 'error').mockImplementation(() => {});
    expect(() => enforceCorsPolicy(malformed(config), PRODUCTION)).toThrow(VibeShieldCorsError);
    expect(enforceCorsPolicy(malformed(config), { production: false }).allowed).toBe(false);
    vi.restoreAllMocks();
  });

  it('inherited and non-plain configurations do not open anything', () => {
    for (const config of [Object.create({ allowedOrigins: ['https://evil.com'] }), new Map([['allowedOrigins', ['*']]])]) {
      expect(resolveCorsHeaders('https://evil.com', malformed(config), { production: false })).toBeNull();
    }
  });
});

describe('F16: keys of other CORS layers', () => {
  it('unrelated keys that merely contain "age" stay warnings', () => {
    const base = { allowedOrigins: ['https://app.example.com'] };
    for (const key of ['pageSize', 'message', 'language', 'storage', 'imageUrl']) {
      const result = validateCorsConfig({ ...base, [key]: 1 } as CorsConfig, { production: true });
      expect(result.valid, key).toBe(true);
      expect(result.warnings.length, key).toBeGreaterThan(0);
    }
    const misspelt = validateCorsConfig({ ...base, maxAgeSeconds: 600 } as CorsConfig, { production: true });
    expect(misspelt.valid).toBe(false);
  });

  it('spellings that mean the same are aliases, whatever their case or separators', () => {
    for (const config of [
      { allowOrigins: ['*'], allowCredentials: true },
      { AllowedOrigins: ['*'], Credentials: true },
      { 'allow-origins': ['*'], ALLOW_CREDENTIALS: true },
      { Origin: '*', supports_credentials: true },
      { CORS_ALLOWED_ORIGINS: ['*'], CORS_ALLOW_CREDENTIALS: true },
    ]) {
      const result = validateCorsConfig(malformed(config), PRODUCTION);
      expect(result.valid, JSON.stringify(config)).toBe(false);
      expect(result.errors[0]).toContain('every origin while credentials are enabled');
    }
    const koa = validateCorsConfig(malformed({ origin: 'https://a.example.com', allowMethods: 'TRACE', allowHeaders: '*', exposeHeaders: '*', credentials: true }), PRODUCTION);
    expect(koa.errors).toHaveLength(3);
  });

  it('an unknown key that looks like a CORS setting is an error, an unrelated one a warning', () => {
    const result = validateCorsConfig(malformed({ allowedOrigins: ['https://a.example.com'], allow_all_origins: true, logLevel: 'debug' }), PRODUCTION);
    expect(result).toEqual({
      valid: false,
      errors: ['Option "allow_all_origins" looks like a CORS setting but is not understood; it cannot be validated. Use the documented option names.'],
      warnings: ['Unknown CORS option "logLevel" is ignored; check the spelling.'],
    });
    for (const key of ['originWhitelist', 'allowedOriginz', 'withCredentials', 'methodOverride', 'customHeaders', 'preflightMaxAge']) {
      expect(validateCorsConfig(malformed({ allowedOrigins: ['https://a.example.com'], [key]: 1 }), PRODUCTION).valid, key).toBe(false);
    }
  });

  it('a key is never echoed unless it is a plain identifier', () => {
    const result = validateCorsConfig(malformed({ 'origin\n[VibeShield] forged': '*' }), PRODUCTION);
    expect(result.errors.join('\n')).not.toContain('forged');
  });
});

describe('F17: Vary: Origin for refused and missing origins', () => {
  const config = { allowedOrigins: ['https://app.example.com'], allowCredentials: true, allowedMethods: ['GET'] };

  it('returns only Vary when the policy depends on the origin', () => {
    for (const origin of ['https://evil.example', undefined, null, '', 'null', 'not an origin', 42]) {
      expect(resolveCorsHeaders(origin as never, config, PRODUCTION)).toEqual({ Vary: 'Origin' });
      expect(resolveCorsHeaders(origin as never, config, { production: true, preflight: true })).toEqual({ Vary: 'Origin' });
    }
  });

  it('returns null when nothing depends on the origin', () => {
    expect(resolveCorsHeaders('https://app.example.com', { allowedOrigins: [] }, PRODUCTION)).toBeNull();
    expect(resolveCorsHeaders('https://app.example.com', {}, PRODUCTION)).toBeNull();
    expect(resolveCorsHeaders(undefined, { allowedOrigins: ['*'] }, { production: false })).toBeNull();
    expect(resolveCorsHeaders('https://app.example.com', { allowedOrigins: ['*'], allowCredentials: true }, { production: false })).toBeNull();
  });
});

describe('F18: the policy is compiled once and bounded', () => {
  it('repeated calls with the same configuration object do not validate again', () => {
    const config = { allowedOrigins: Array.from({ length: 1000 }, (_, index) => `https://h${index}.example.com`) };
    resolveCorsHeaders('https://h5.example.com', config, PRODUCTION);
    const started = performance.now();
    for (let index = 0; index < 2000; index++) {
      expect(resolveCorsHeaders('https://h999.example.com', config, PRODUCTION)).not.toBeNull();
    }
    // 2000 uncached validations of 1000 origins take seconds; cached lookups a few dozen milliseconds.
    expect(performance.now() - started).toBeLessThan(1500);
  });

  it('a changed configuration is never answered from the old policy', () => {
    const config: { allowedOrigins: string[]; allowCredentials?: boolean } = { allowedOrigins: ['https://old.example.com'] };
    expect(resolveCorsHeaders('https://old.example.com', config, PRODUCTION)).toHaveProperty('Access-Control-Allow-Origin');

    config.allowedOrigins[0] = 'https://new.example.com'; // element replaced in place
    expect(resolveCorsHeaders('https://old.example.com', config, PRODUCTION)).toEqual({ Vary: 'Origin' });
    expect(resolveCorsHeaders('https://new.example.com', config, PRODUCTION)).toHaveProperty('Access-Control-Allow-Origin');

    config.allowedOrigins.push('*'); // list grown: now invalid in production
    expect(resolveCorsHeaders('https://new.example.com', config, PRODUCTION)).toBeNull();

    config.allowedOrigins = ['https://third.example.com']; // value replaced
    expect(resolveCorsHeaders('https://new.example.com', config, PRODUCTION)).toEqual({ Vary: 'Origin' });

    config.allowCredentials = true; // key added
    expect(resolveCorsHeaders('https://third.example.com', config, PRODUCTION)).toHaveProperty('Access-Control-Allow-Credentials', 'true');
  });

  it('production and development verdicts are cached separately', () => {
    const config = { allowedOrigins: ['http://localhost:3000'] };
    expect(resolveCorsHeaders('http://localhost:3000', config, { production: false })).toHaveProperty('Access-Control-Allow-Origin');
    expect(resolveCorsHeaders('http://localhost:3000', config, PRODUCTION)).toBeNull();
    expect(resolveCorsHeaders('http://localhost:3000', config, { production: false })).toHaveProperty('Access-Control-Allow-Origin');
  });

  it('oversized lists are refused quickly', () => {
    const started = performance.now();
    expect(validateCorsConfig({ allowedOrigins: Array.from({ length: 100_000 }, (_, index) => `https://h${index}.example.com`) }, PRODUCTION).errors).toEqual([
      'allowedOrigins has more than 1000 entries.',
    ]);
    const names = Array.from({ length: 60_000 }, (_, index) => `x-h${index}`);
    expect(validateCorsConfig({ allowedOrigins: ['https://a.example.com'], allowedHeaders: names.join(',') }, PRODUCTION).errors).toEqual([
      'allowedHeaders has more than 200 names.',
    ]);
    expect(validateCorsConfig({ allowedOrigins: ['https://a.example.com'], exposedHeaders: names }, PRODUCTION).errors).toEqual([
      'exposedHeaders has more than 200 names.',
    ]);
    // 200 ad, 60 000 kez yinelenmiş: tekilleştirme doğrusal olmalı.
    const repeated = Array.from({ length: 200 }, (_, index) => `x-h${index % 150}`).join(',').repeat(300);
    expect(validateCorsConfig({ allowedOrigins: ['https://a.example.com'], allowedHeaders: repeated }, PRODUCTION).valid).toBe(true);
    expect(performance.now() - started).toBeLessThan(1000);
  });
});

describe('F5 / F24 / F23: suffixes, local networks and underscores', () => {
  it('F5: wildcards over hosting platforms and registry suffixes are refused', () => {
    for (const base of ['run.app', 'a.run.app', 'cloudfunctions.net', 'up.railway.app', 'app.github.dev', 'hf.space', 'co.th', 'gov.in', 'ne.kr', 'uk.com', 'eu.org', 'blogspot.co.uk', 'mil.br']) {
      const result = validateCorsConfig({ allowedOrigins: [`https://*.${base}`] }, PRODUCTION);
      expect(result.valid, base).toBe(false);
      expect(result.errors[0]).toContain('public suffix or shared hosting domain');
    }
    expect(validateCorsConfig({ allowedOrigins: ['https://*.example.co.th', 'https://*.shop.example.com'] }, PRODUCTION).valid).toBe(true);
  });

  it('F24: special-use names and further private ranges are local in production', () => {
    for (const origin of ['https://wiki.corp', 'https://nas.home', 'https://portal.intranet', 'https://db.private', 'https://x.invalid', 'https://www.example', 'https://198.18.0.1', 'https://[::10.0.0.1]', 'https://[64:ff9b::808:808]', 'https://[fec0::1]']) {
      expect(validateCorsConfig({ allowedOrigins: [origin] }, PRODUCTION).errors, origin).toEqual([
        'allowedOrigins[0] is a loopback or private-network origin, which is not allowed in production.',
      ]);
      expect(validateCorsConfig({ allowedOrigins: [origin] }, { production: false }).valid, origin).toBe(true);
    }
    expect(validateCorsConfig({ allowedOrigins: ['https://198.20.0.1', 'https://corp.example.com'] }, PRODUCTION).valid).toBe(true);
  });

  it('F23: an underscore in the host name gets a precise message', () => {
    expect(validateCorsConfig({ allowedOrigins: ['https://my_app.example.com'] }, PRODUCTION).errors).toEqual([
      'allowedOrigins[0] has an underscore in its host name; host names may only contain letters, digits and hyphens.',
    ]);
  });
});
