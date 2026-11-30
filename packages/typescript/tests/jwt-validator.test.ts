import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  DEFAULT_SECRET_WORDS,
  FILLER_WORDS,
  JWT_SECRET_MESSAGES,
  validateJwtSecret,
} from '../src/core/auth/jwt-validator.js';
import {
  enforceJwtSecurity,
  resetJwtSecurityNotices,
  VibeShieldJwtSecurityError,
} from '../src/core/auth/jwt-security.js';
import { ENVIRONMENT_VARIABLES, isProductionEnvironment } from '../src/core/errors/environment.js';

const VECTORS = JSON.parse(readFileSync(new URL('../../../test-vectors/jwt-secret.json', import.meta.url), 'utf8'));

const STRONG_SECRET = 'q83vZ1mXh0F7yT2cKp9LdRw4sNb6JgUeAoPiVtYx5Hk=';

function secretOf(testCase: any): unknown {
  if (testCase.secretAbsent) return undefined;
  if (testCase.secretHex !== undefined) return new Uint8Array(Buffer.from(testCase.secretHex, 'hex'));
  return testCase.secret;
}

function sha256OfWords(words: Iterable<string>): string {
  return createHash('sha256').update([...words].sort().join('\n'), 'utf8').digest('hex');
}

/** Deterministic byte source (mulberry32), so a failing sample can be reproduced. */
function seededBytes(seed: number): (length: number) => Buffer {
  let state = seed >>> 0;
  const next = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) & 0xff;
  };
  return (length) => Buffer.from(Array.from({ length }, next));
}

function uuidV4(bytes: Buffer): string {
  const b = Buffer.from(bytes);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const hex = b.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

const RANDOM_FORMATS: Record<string, (bytes: (length: number) => Buffer) => string> = {
  'base64(32 bytes)': (bytes) => bytes(32).toString('base64'),
  'base64(48 bytes)': (bytes) => bytes(48).toString('base64'),
  'hex(32 bytes)': (bytes) => bytes(32).toString('hex'),
  'hex(64 bytes)': (bytes) => bytes(64).toString('hex'),
  'UUIDv4 pair': (bytes) => uuidV4(bytes(16)) + uuidV4(bytes(16)),
  'base64url(32 bytes)': (bytes) => bytes(32).toString('base64url'),
};

describe('JWT Secret Validator', () => {
  describe('shared vectors (test-vectors/jwt-secret.json)', () => {
    for (const testCase of VECTORS.cases) {
      it(testCase.name, () => {
        const result = validateJwtSecret(secretOf(testCase));
        expect(result).toEqual(testCase.expected);
        expect(result.valid).toBe(testCase.accept);
      });
    }

    it('word lists match the pinned hashes', () => {
      expect(sha256OfWords(DEFAULT_SECRET_WORDS)).toBe(VECTORS.wordLists.defaultSecretWordsSha256);
      expect(sha256OfWords(FILLER_WORDS)).toBe(VECTORS.wordLists.fillerWordsSha256);
    });
  });

  describe('random secrets are accepted (JWT-1, P-30, R19, T8)', () => {
    let seed = 20261130;
    for (const [name, generate] of Object.entries(RANDOM_FORMATS)) {
      it(`accepts 5000 secrets of ${name}`, () => {
        const bytes = seededBytes(seed++);
        const rejected: string[] = [];
        for (let i = 0; i < 5000; i++) {
          const result = validateJwtSecret(generate(bytes));
          if (!result.valid) rejected.push(`#${i}: ${result.errors.join(' | ')}`);
        }
        expect(rejected).toEqual([]);
      });
    }

    it('accepts fresh CSPRNG output in every format, as strings and as bytes', () => {
      const fresh = (length: number) => randomBytes(length);
      for (const generate of Object.values(RANDOM_FORMATS)) {
        // 200 taze örnek: yanlış ret olasılığı örnek başına ~1e-7'nin altında.
        for (let i = 0; i < 200; i++) expect(validateJwtSecret(generate(fresh)).valid).toBe(true);
      }
      for (let i = 0; i < 200; i++) {
        const result = validateJwtSecret(randomBytes(32));
        expect(result).toEqual({ valid: true, errors: [], warnings: [], estimatedBits: 256 });
      }
    });

    it('accepts the output of the documented fix without warnings', () => {
      const result = validateJwtSecret(randomBytes(48).toString('base64'));
      expect(result.valid).toBe(true);
      expect(result.warnings).toEqual([]);
    });

    it('no default word can occur in a hex string (they would reject random hex secrets)', () => {
      for (const word of DEFAULT_SECRET_WORDS) expect(/^[0-9a-f]+$/.test(word)).toBe(false);
    });
  });

  describe('human-made secrets are rejected (JWT-2, JWT-3)', () => {
    const human = VECTORS.cases.filter((testCase: any) => testCase.group === 'human');

    it('rejects every secret of the fixed human-made list', () => {
      expect(human.length).toBeGreaterThanOrEqual(60);
      const accepted = human.filter((testCase: any) => validateJwtSecret(testCase.secret).valid);
      expect(accepted.map((testCase: any) => testCase.name)).toEqual([]);
    });

    it('rejects the jwt.io default and the other audit examples', () => {
      for (const secret of [
        'your-256-bit-secret',
        'Secret-JWT-key-2025',
        'changeme-jwt-2025!',
        'thisIsMyJwtSecretKey',
        '1q2w3e4r5t6y7u8i',
        'keyboard-cat-2025',
        'abdfhjlnprtv',
      ]) {
        expect(validateJwtSecret(secret).valid).toBe(false);
      }
    });

    it('requires 32 bytes: a 12-character random string is an error, not a warning', () => {
      const result = validateJwtSecret('aZ3$kP9!mQxT');
      expect(result.valid).toBe(false);
      expect(result.errors).toContain(JWT_SECRET_MESSAGES.tooShort);
    });

    it('rejects long secrets built from default words', () => {
      const result = validateJwtSecret('super-secret-jwt-key-change-me-in-production');
      expect(result.errors).toEqual([JWT_SECRET_MESSAGES.defaultValue]);
    });
  });

  describe('basic rejections', () => {
    it('should reject undefined secret', () => {
      const result = validateJwtSecret(undefined);
      expect(result.valid).toBe(false);
      expect(result.errors.some((e) => e.includes('undefined'))).toBe(true);
    });

    it('should reject null secret', () => {
      expect(validateJwtSecret(null).errors).toEqual([JWT_SECRET_MESSAGES.undefined]);
    });

    it('should reject empty string secret', () => {
      const result = validateJwtSecret('');
      expect(result.valid).toBe(false);
      expect(result.errors.some((e) => e.includes('empty'))).toBe(true);
    });

    it('should reject whitespace-only secret', () => {
      const result = validateJwtSecret('     ');
      expect(result.valid).toBe(false);
      expect(result.errors.some((e) => e.includes('empty') || e.includes('whitespace'))).toBe(true);
    });

    for (const weak of ['secret', '123456', 'ChangeMe', 'jwt_secret', 'password', 'aaaaaaaaaa', '1111111111', 'abcabcabcabc']) {
      it(`should reject ${JSON.stringify(weak)}`, () => {
        expect(validateJwtSecret(weak).valid).toBe(false);
      });
    }

    it('should reject an all-digit secret of sufficient length', () => {
      const result = validateJwtSecret('83920174650219384756102938475610');
      expect(result.valid).toBe(false);
      expect(result.errors).toEqual([JWT_SECRET_MESSAGES.lowStrength]);
    });

    it('should accept a strong 32+ character mixed secret', () => {
      const result = validateJwtSecret('aB3$xYz!qW8#mL2@pQ7&nK4*jR9^tF1%');
      expect(result.valid).toBe(true);
      expect(result.errors).toHaveLength(0);
    });

    it('should accept a secret with unicode and special characters', () => {
      const result = validateJwtSecret('şğüöçıİĞÜÖÇŞ∂ƒ©˙∆˚¬…æ≈');
      expect(result.valid).toBe(true);
    });
  });

  describe('input types (JWT-4)', () => {
    it('accepts Buffer and Uint8Array secrets', () => {
      const bytes = randomBytes(32);
      expect(validateJwtSecret(bytes).valid).toBe(true);
      expect(validateJwtSecret(new Uint8Array(bytes)).valid).toBe(true);
    });

    it('applies the same checks to a text secret passed as bytes', () => {
      const text = 'super-secret-jwt-key-change-me-in-production';
      expect(validateJwtSecret(Buffer.from(text))).toEqual(validateJwtSecret(text));
    });

    it.each([
      ['number', 12345678901234567890],
      ['boolean', true],
      ['array', [STRONG_SECRET]],
      ['object', { secret: STRONG_SECRET }],
      ['function', () => STRONG_SECRET],
      ['symbol', Symbol('secret')],
      ['bigint', 123n],
      ['ArrayBuffer', new ArrayBuffer(32)],
    ])('returns a validation error for %s instead of throwing', (_name, value) => {
      expect(validateJwtSecret(value)).toEqual({
        valid: false,
        errors: [JWT_SECRET_MESSAGES.unsupportedType],
        warnings: [],
        estimatedBits: 0,
      });
    });
  });

  describe('estimated strength', () => {
    it('reports length x log2(pool), not per-character Shannon entropy', () => {
      expect(validateJwtSecret('9f2c4e7a1b8d3f60c5e2a7b4d9f1038e6c2b5a7d4e9f1c3b8a6d0e2f5c7b9a14').estimatedBits).toBe(
        Math.floor(64 * Math.log2(36)),
      );
      expect(validateJwtSecret(STRONG_SECRET).estimatedBits).toBe(Math.floor(44 * Math.log2(95)));
    });

    it('counts astral characters once (JWT-7)', () => {
      const result = validateJwtSecret('😀😁😂🤣😃😄😅😆😉😊😋😎😍😘🥰😗');
      expect(result.estimatedBits).toBe(16 * 7);
      expect(result.errors).toEqual([JWT_SECRET_MESSAGES.lowStrength]);
    });

    it('treats fullwidth digits like any other non-ASCII character (G-37)', () => {
      const result = validateJwtSecret('１２３４５６７８９０１２３４５６７８９０');
      expect(result.errors).toEqual([JWT_SECRET_MESSAGES.repeatedUnit]);
    });
  });

  describe('messages never contain the secret (JWT-5)', () => {
    const secrets = ['Super_Secret', 'your_secret_here', 'changeme', 'my-Unique-Marker-Zq7 secret key', 'qwertyuiopasdfghjklzxcvbnm1234567890'];

    it('keeps the secret and its normalised form out of errors and warnings', () => {
      for (const secret of secrets) {
        const text = JSON.stringify(validateJwtSecret(secret)).toLowerCase();
        expect(text).not.toContain(secret.toLowerCase());
        expect(text).not.toContain(secret.toLowerCase().replace(/[^a-z0-9]/g, ''));
        expect(text).not.toContain('marker');
      }
    });

    it('uses only fixed messages', () => {
      const allowed = new Set<string>(Object.values(JWT_SECRET_MESSAGES));
      for (const testCase of VECTORS.cases) {
        for (const message of [...testCase.expected.errors, ...testCase.expected.warnings]) {
          expect(allowed.has(message)).toBe(true);
        }
      }
    });
  });

  describe('linear time (JWT-6)', () => {
    it('rejects over-long input without analysing it', () => {
      const started = performance.now();
      const allDistinct = Array.from({ length: 1_000_000 }, (_, i) => String.fromCodePoint(0x4e00 + (i % 20000))).join('');
      const built = performance.now() - started;
      const before = performance.now();
      expect(validateJwtSecret(allDistinct).errors).toEqual([JWT_SECRET_MESSAGES.tooLong]);
      expect(validateJwtSecret('a'.repeat(1_000_000)).errors).toEqual([JWT_SECRET_MESSAGES.tooLong]);
      expect(validateJwtSecret(new Uint8Array(1_000_000)).errors).toEqual([JWT_SECRET_MESSAGES.tooLong]);
      expect(performance.now() - before).toBeLessThan(Math.max(50, built));
    });

    it('handles hostile input at the length cap quickly', () => {
      const hostile = [
        Array.from({ length: 4096 }, (_, i) => String.fromCodePoint(0x4e00 + i)).join(''),
        'ab'.repeat(2048),
        `${'a'.repeat(4095)}b`,
        'secret'.repeat(682),
        'abcdefghijklmnopqrstuvwxyz'.repeat(157),
      ];
      const before = performance.now();
      const verdicts = hostile.map((secret) => validateJwtSecret(secret).valid);
      expect(performance.now() - before).toBeLessThan(500);
      // Hepsi farklı 4096 karakter gerçekten güçlüdür; diğerleri reddedilir.
      expect(verdicts).toEqual([true, false, false, false, false]);
    });
  });
});

describe('isProductionEnvironment', () => {
  for (const { env, production } of VECTORS.environment) {
    it(`${JSON.stringify(env)} -> ${production ? 'production' : 'non-production'}`, () => {
      expect(isProductionEnvironment(env)).toBe(production);
    });
  }

  it('is production when nothing is set (fail closed)', () => {
    expect(isProductionEnvironment({})).toBe(true);
  });
});

describe('JWT Security Guard', () => {
  const saved: Record<string, string | undefined> = {};
  let errorSpy: any;
  let warnSpy: any;

  function setEnvironment(value: string | undefined): void {
    for (const name of ENVIRONMENT_VARIABLES) delete process.env[name];
    if (value !== undefined) process.env.NODE_ENV = value;
  }

  function logged(): string {
    return [...errorSpy.mock.calls, ...warnSpy.mock.calls].map((call: unknown[]) => call.join(' ')).join('\n');
  }

  beforeEach(() => {
    for (const name of ENVIRONMENT_VARIABLES) saved[name] = process.env[name];
    setEnvironment('test');
    resetJwtSecurityNotices();
    errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
  });

  afterEach(() => {
    for (const name of ENVIRONMENT_VARIABLES) {
      if (saved[name] === undefined) delete process.env[name];
      else process.env[name] = saved[name];
    }
    errorSpy.mockRestore();
    warnSpy.mockRestore();
  });

  describe('development', () => {
    it('should block insecure secrets and return allowed=false', () => {
      const result = enforceJwtSecurity('secret');
      expect(result.allowed).toBe(false);
      expect(result.trackingId).toMatch(/^VS-JWT-[A-Z0-9]{4}$/);
      expect(result.validation.valid).toBe(false);
    });

    it('should allow strong secrets and return allowed=true', () => {
      const result = enforceJwtSecurity(STRONG_SECRET);
      expect(result.allowed).toBe(true);
      expect(result.trackingId).toMatch(/^VS-JWT-[A-Z0-9]{4}$/);
      expect(errorSpy).not.toHaveBeenCalled();
      expect(warnSpy).not.toHaveBeenCalled();
    });

    it('reports the failure with details, once per process', () => {
      enforceJwtSecurity('weak');
      const first = errorSpy.mock.calls.length;
      expect(first).toBeGreaterThan(0);
      expect(logged()).toContain(JWT_SECRET_MESSAGES.tooShort);
      enforceJwtSecurity('weak');
      enforceJwtSecurity('another weak one');
      expect(errorSpy.mock.calls.length).toBe(first);
    });

    it('throws when throwOnInsecure is true', () => {
      expect(() => enforceJwtSecurity('secret', { throwOnInsecure: true })).toThrow(VibeShieldJwtSecurityError);
    });

    it('warns once about a valid secret below 256 bits', () => {
      const result = enforceJwtSecurity('aB3$xYz!qW8#mL2@pQ7&nK4*jR9^tF1%');
      expect(result.allowed).toBe(true);
      expect(warnSpy).toHaveBeenCalled();
      const count = warnSpy.mock.calls.length;
      enforceJwtSecurity('aB3$xYz!qW8#mL2@pQ7&nK4*jR9^tF1%');
      expect(warnSpy.mock.calls.length).toBe(count);
    });
  });

  describe('production (JWT-8, T8)', () => {
    it.each([['production'], ['Production'], ['PRODUCTION'], [undefined], ['staging'], ['']])(
      'throws for an insecure secret when NODE_ENV is %s',
      (value) => {
        setEnvironment(value);
        let thrown: unknown;
        try {
          enforceJwtSecurity('secret');
        } catch (error) {
          thrown = error;
        }
        expect(thrown).toBeInstanceOf(VibeShieldJwtSecurityError);
        const error = thrown as VibeShieldJwtSecurityError;
        expect(error.name).toBe('VibeShieldJwtSecurityError');
        expect(error.trackingId).toMatch(/^VS-JWT-[A-Z0-9]{4}$/);
        expect(error.errors.length).toBeGreaterThan(0);
        expect(error.message).toContain(error.trackingId);
      },
    );

    it('throws for undefined, wrong types and short secrets', () => {
      setEnvironment('production');
      for (const secret of [undefined, null, 42, {}, 'short', Buffer.from('short')]) {
        expect(() => enforceJwtSecurity(secret)).toThrow(VibeShieldJwtSecurityError);
      }
    });

    it('returns allowed=false instead of throwing when throwOnInsecure is false', () => {
      setEnvironment('production');
      const result = enforceJwtSecurity('secret', { throwOnInsecure: false });
      expect(result.allowed).toBe(false);
      expect(result.validation.valid).toBe(false);
    });

    it('allows random secrets, as string and as Buffer, without logging', () => {
      setEnvironment('production');
      expect(enforceJwtSecurity(randomBytes(48).toString('base64')).allowed).toBe(true);
      expect(enforceJwtSecurity(randomBytes(32).toString('hex')).allowed).toBe(true);
      expect(enforceJwtSecurity(randomBytes(32)).allowed).toBe(true);
      expect(errorSpy).not.toHaveBeenCalled();
      expect(warnSpy).not.toHaveBeenCalled();
    });

    it('logs one generic line with the tracking ID on every failure', () => {
      setEnvironment('production');
      for (let i = 0; i < 2; i++) expect(() => enforceJwtSecurity('secret')).toThrow();
      expect(errorSpy).toHaveBeenCalledTimes(2);
      expect(String(errorSpy.mock.calls[0][0])).toMatch(/^\[VibeShield\] \[VS-JWT-[A-Z0-9]{4}\] JWT security check FAILED/);
    });
  });

  describe('the secret never leaks (JWT-5)', () => {
    const leaky = ['Super_Secret', 'your_secret_here', 'MyUniqueMarkerZq7-secret', 'changeme'];

    it.each([['test'], ['Production'], ['production'], [undefined]])('NODE_ENV=%s: not in logs, results or errors', (value) => {
      for (const secret of leaky) {
        setEnvironment(value);
        resetJwtSecurityNotices();
        let output = '';
        try {
          output = JSON.stringify(enforceJwtSecurity(secret));
        } catch (error) {
          const jwtError = error as VibeShieldJwtSecurityError;
          output = `${jwtError.message}\n${jwtError.stack}\n${JSON.stringify(jwtError.errors)}`;
        }
        const everything = `${output}\n${logged()}`.toLowerCase();
        expect(everything).not.toContain(secret.toLowerCase());
        expect(everything).not.toContain('marker');
        expect(everything).not.toContain('super_secret');
      }
    });
  });

  describe('options are validated', () => {
    it.each([[{ throwOnInsecure: 'yes' }], [{ throwOnInsecur: true }], [null], ['strict'], [[true]]])(
      'throws TypeError for %j',
      (options) => {
        expect(() => enforceJwtSecurity(STRONG_SECRET, options as any)).toThrow(TypeError);
      },
    );
  });
});
