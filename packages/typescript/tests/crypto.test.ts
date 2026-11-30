import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';
import {
  generateHMAC,
  verifyHMAC,
  hashPassword,
  hashPasswordAsync,
  verifyPassword,
  verifyPasswordAsync,
  needsRehash,
  encryptAES,
  decryptAES,
  processCryptoFields,
  VibeShieldCryptoError,
  CRYPTO_ERROR_MESSAGES,
  PBKDF2_DEFAULT_ITERATIONS,
} from '../src/core/crypto/crypto.js';
import { sealForTestVectors } from '../src/core/crypto/aes.js';
import { VibeShieldSanitizationError } from '../src/core/sanitization/sanitizer.js';

interface InvalidCase {
  name: string;
  ciphertext: any;
  context?: string;
  secret?: string;
  allowLegacyCiphertext?: boolean;
  code: string;
}

const vectors = JSON.parse(readFileSync(new URL('../../../test-vectors/crypto.json', import.meta.url), 'utf8')) as {
  messages: Record<string, string>;
  secret: string;
  seal: { name: string; value: unknown; context: string; secretHex?: string; saltHex: string; ivHex: string; ciphertext: string }[];
  invalid: InvalidCase[];
  legacy: { valid: { name: string; secret: string; ciphertext: string; value: string }[]; invalid: InvalidCase[] };
  hmac: { name: string; data: string; secret: string; signature: string }[];
  password: {
    valid: { name: string; password: string; hash: string; needsRehash: boolean }[];
    invalid: { name: string; password: string; hash: string }[];
    legacy: Record<'typescript' | 'python', { password: string; hash: string }>;
  };
  interop: Record<'typescript' | 'python', { ciphertexts: { value: unknown; context: string; ciphertext: string }[]; passwords: { password: string; hash: string }[] }>;
};

const secretKey = 'super_secret_key_for_testing_purposes';
const FAST = { iterations: 100_000 };

function codeOf(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(VibeShieldCryptoError);
    expect((error as VibeShieldCryptoError).message).toBe(CRYPTO_ERROR_MESSAGES[(error as VibeShieldCryptoError).code]);
    return (error as VibeShieldCryptoError).code;
  }
  return 'no error';
}

describe('VibeShield Crypto Engine (TypeScript)', () => {
  it('should sign and verify HMAC-SHA256 signatures', () => {
    const payload = JSON.stringify({ userId: 123, role: 'admin' });
    const signature = generateHMAC(payload, secretKey);

    expect(verifyHMAC(payload, signature, secretKey)).toBe(true);
    expect(verifyHMAC(payload, signature, 'wrong_key')).toBe(false);
    expect(verifyHMAC('{"userId":123,"role":"user"}', signature, secretKey)).toBe(false);
  });

  it('should hash and verify passwords using PBKDF2', () => {
    const password = 'my_secure_password';
    const hashStr = hashPassword(password);

    expect(hashStr.startsWith(`pbkdf2-sha512$${PBKDF2_DEFAULT_ITERATIONS}$`)).toBe(true);
    expect(verifyPassword(password, hashStr)).toBe(true);
    expect(verifyPassword('wrong_password', hashStr)).toBe(false);
  });

  it('should encrypt and decrypt strings using AES-256-GCM', () => {
    const plainText = 'sensitive_credit_card_data';
    const cipherText = encryptAES(plainText, secretKey);

    expect(cipherText.startsWith('vs2:s:')).toBe(true);
    expect(cipherText).not.toContain(plainText);

    const decrypted = decryptAES(cipherText, secretKey);
    expect(decrypted).toBe(plainText);
  });

  it('should round-trip multi-byte UTF-8 text (Turkish, emoji, long payloads)', () => {
    const plainText = 'Şifreli çağrı: ığüşöç İĞÜŞÖÇ 🛡️🔐 '.repeat(200);
    expect(decryptAES(encryptAES(plainText, secretKey), secretKey)).toBe(plainText);
  });

  it('should decrypt the legacy 5-part format (SHA-256 derived key)', () => {
    const plainText = 'eski biçim: çok baytlı veri 🔑';
    const key = crypto.createHash('sha256').update(secretKey).digest();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([cipher.update(plainText, 'utf8'), cipher.final()]);
    const legacy = `gcm:enc:${encrypted.toString('base64')}:${iv.toString('base64')}:${cipher.getAuthTag().toString('base64')}`;

    expect(decryptAES(legacy, secretKey)).toBe(plainText);
  });

  it('should recursively encrypt specified fields in an object', () => {
    const data = {
      id: 1,
      user: {
        name: 'Alice',
        ssn: '123-45-678',
      },
      metadata: [
        { key: 'creditCard', value: '1234' },
        { creditCard: '5555-4444-3333-2222' }
      ]
    };

    const encryptedData = processCryptoFields(data, ['ssn', 'creditCard'], true, secretKey);

    expect(encryptedData.id).toBe(1);
    expect(encryptedData.user.name).toBe('Alice');

    // SSN should be encrypted
    expect(encryptedData.user.ssn).toContain('vs2:');
    expect(encryptedData.user.ssn).not.toBe('123-45-678');

    // Nested array creditCard should be encrypted
    expect(encryptedData.metadata[1].creditCard).toContain('vs2:');
    expect(encryptedData.metadata[1].creditCard).not.toBe('5555-4444-3333-2222');
  });

  it('should recursively decrypt specified fields in an object', () => {
    const cipherText = encryptAES('123-45-678', secretKey, { context: 'ssn' });
    const data = {
      user: { ssn: cipherText },
      unrelated: 'plain'
    };

    const decryptedData = processCryptoFields(data, ['ssn'], false, secretKey);

    expect(decryptedData.user.ssn).toBe('123-45-678');
    expect(decryptedData.unrelated).toBe('plain');
  });

  it('should generate different keys/ciphertexts for different salts (HKDF)', () => {
    const plainText = 'sensitive_credit_card_data';
    const cipherText1 = encryptAES(plainText, secretKey);
    const cipherText2 = encryptAES(plainText, secretKey);

    expect(cipherText1).not.toBe(cipherText2);
    expect(cipherText1.split(':')[2]).not.toBe(cipherText2.split(':')[2]);
    expect(cipherText1.split(':')[3]).not.toBe(cipherText2.split(':')[3]);
    expect(decryptAES(cipherText1, secretKey)).toBe(plainText);
    expect(decryptAES(cipherText2, secretKey)).toBe(plainText);
  });

  it('should support backward compatibility with old hex format', () => {
    const oldCipherText = "gcm:c6c0606fc58701be32942917:9ff2c70aadfd38acb838e97fb07324ff:6319b2944d";
    const decrypted = decryptAES(oldCipherText, "secret");
    expect(decrypted).toBe("hello");
  });
});

describe('ciphertext format v2 (test-vectors/crypto.json)', () => {
  const secretFor = (entry: { secretHex?: string }) => (entry.secretHex ? Buffer.from(entry.secretHex, 'hex') : vectors.secret);

  it('error messages are the shared ones', () => {
    expect({ ...CRYPTO_ERROR_MESSAGES }).toEqual(vectors.messages);
  });

  it.each(vectors.seal)('seals and opens: $name', (entry) => {
    const secret = secretFor(entry);
    const sealed = sealForTestVectors(entry.value, secret, entry.context, Buffer.from(entry.saltHex, 'hex'), Buffer.from(entry.ivHex, 'hex'));
    expect(sealed).toBe(entry.ciphertext);
    const opened = decryptAES(entry.ciphertext, secret, { context: entry.context });
    expect(opened).toStrictEqual(entry.value);
    expect(typeof opened).toBe(typeof entry.value);
  });

  it.each(vectors.seal)('round-trips through encryptAES with a fresh salt and IV: $name', (entry) => {
    const secret = secretFor(entry);
    const first = encryptAES(entry.value, secret, { context: entry.context });
    expect(first).not.toBe(entry.ciphertext);
    expect(first.startsWith(typeof entry.value === 'string' ? 'vs2:s:' : 'vs2:j:')).toBe(true);
    expect(decryptAES(first, secret, { context: entry.context })).toStrictEqual(entry.value);
  });

  it.each(vectors.invalid)('rejects: $name', (entry) => {
    const secret = entry.secret ?? vectors.secret;
    const options = { context: entry.context ?? 'ssn', allowLegacyCiphertext: entry.allowLegacyCiphertext };
    expect(codeOf(() => decryptAES(entry.ciphertext, secret, options))).toBe(entry.code);
  });

  it('K-02: a tag of any length other than 16 bytes never decrypts', () => {
    const cipherText = encryptAES('attack at dawn', secretKey);
    const parts = cipherText.split(':');
    const tag = Buffer.from(parts[5], 'base64url');
    for (let length = 0; length <= 20; length++) {
      if (length === 16) continue;
      const resized = Buffer.concat([tag, Buffer.alloc(4)]).subarray(0, length);
      const forged = [...parts.slice(0, 5), resized.toString('base64url')].join(':');
      expect(codeOf(() => decryptAES(forged, secretKey))).toBe('malformed_ciphertext');
    }
  });

  it('K-03: every single-byte change of a ciphertext is detected', () => {
    const cipherText = encryptAES('attack at dawn', secretKey, { context: 'ssn' });
    const parts = cipherText.split(':');
    for (const index of [2, 3, 4, 5]) {
      const bytes = Buffer.from(parts[index], 'base64url');
      for (let offset = 0; offset < bytes.length; offset++) {
        const changed = Buffer.from(bytes);
        changed[offset] ^= 0x80;
        const forged = parts.map((part, at) => (at === index ? changed.toString('base64url') : part)).join(':');
        expect(codeOf(() => decryptAES(forged, secretKey, { context: 'ssn' }))).toBe('decryption_failed');
      }
    }
  });

  it('K-03: failures never return a placeholder or the input', () => {
    const cipherText = encryptAES('x', secretKey);
    expect(() => decryptAES(cipherText, 'another_secret_key_of_at_least_32_chars')).toThrow(VibeShieldCryptoError);
    expect(() => decryptAES('gcm:aa:bb', secretKey)).toThrow(VibeShieldCryptoError);
    expect(() => decryptAES('plain text', secretKey)).toThrow(VibeShieldCryptoError);
    expect(decryptAES(encryptAES('[[DECRYPTION_FAILED]]', secretKey), secretKey)).toBe('[[DECRYPTION_FAILED]]');
  });

  it('K-05: the context is bound as associated data', () => {
    const alice = encryptAES('ALICE-SSN', secretKey, { context: 'ssn' });
    expect(decryptAES(alice, secretKey, { context: 'ssn' })).toBe('ALICE-SSN');
    for (const context of ['iban', 'SSN', 'ssn ', '', undefined]) {
      expect(codeOf(() => decryptAES(alice, secretKey, { context }))).toBe('decryption_failed');
    }
    expect(codeOf(() => decryptAES(alice, secretKey, { context: 5 as any }))).toBe('invalid_input');
    expect(codeOf(() => encryptAES('x', secretKey, { context: '\ud800' }))).toBe('invalid_input');
  });

  it.each([
    ['empty string', ''],
    ['31 characters', 'a'.repeat(31)],
    ['31 bytes', Buffer.alloc(31, 7)],
    ['empty bytes', new Uint8Array(0)],
    ['undefined', undefined],
    ['null', null],
    ['number', 12345678901234567890123456789012],
    ['object', { length: 64 }],
    ['array', new Array(40).fill('a')],
    ['lone surrogate', `${'a'.repeat(40)}\ud800`],
  ])('W-04 / K-05: encryptAES rejects an unusable secret (%s)', (_name, secret) => {
    expect(codeOf(() => encryptAES('x', secret as any))).toBe('invalid_secret');
    expect(codeOf(() => processCryptoFields({ ssn: 'x' }, ['ssn'], true, secret as any))).toBe('invalid_secret');
  });

  it('accepts a 32-character string, 32 astral characters and 32 bytes as the secret', () => {
    for (const secret of ['a'.repeat(32), '🔐'.repeat(32), Buffer.alloc(32, 1), new Uint8Array(32).fill(2)]) {
      expect(decryptAES(encryptAES('x', secret), secret)).toBe('x');
    }
    // 16 astral characters are 32 UTF-16 units but only 16 characters (Python counts the same way).
    expect(codeOf(() => encryptAES('x', '🔐'.repeat(16)))).toBe('invalid_secret');
    // A string secret and its UTF-8 bytes are the same key.
    expect(decryptAES(encryptAES('x', secretKey), Buffer.from(secretKey, 'utf8'))).toBe('x');
  });

  it.each([
    ['undefined', undefined],
    ['NaN', NaN],
    ['Infinity', Infinity],
    ['nested NaN', { a: [NaN] }],
    ['BigInt', 10n],
    ['function', () => 1],
    ['symbol', Symbol('x')],
    ['lone surrogate', 'a\ud800'],
  ])('refuses to encrypt a value it could not give back (%s)', (_name, value) => {
    expect(codeOf(() => encryptAES(value, secretKey))).toBe('invalid_plaintext');
  });

  it('refuses a circular value', () => {
    const loop: any = {};
    loop.self = loop;
    expect(codeOf(() => encryptAES(loop, secretKey))).toBe('invalid_plaintext');
  });

  it('a lone surrogate nested in a JSON value survives the round trip', () => {
    const value = { note: 'a\ud800b' };
    expect(decryptAES(encryptAES(value, secretKey), secretKey)).toStrictEqual(value);
  });

  it('errors never contain the secret, the plaintext or the ciphertext', () => {
    const cipherText = encryptAES('TOP-SECRET-PLAINTEXT', secretKey);
    for (const run of [
      () => decryptAES(cipherText, 'another_secret_key_of_at_least_32_chars'),
      () => decryptAES(`${cipherText}x`, secretKey),
      () => encryptAES('TOP-SECRET-PLAINTEXT', 'short-secret'),
      () => processCryptoFields({ ssn: cipherText }, ['ssn'], false, secretKey),
    ]) {
      try {
        run();
        expect.unreachable();
      } catch (error) {
        const text = `${(error as Error).message} ${(error as Error).stack}`;
        expect(text).not.toContain('TOP-SECRET-PLAINTEXT');
        expect(text).not.toContain(cipherText.split(':')[4]);
        expect(text).not.toContain('short-secret');
        expect(text).not.toContain(secretKey);
      }
    }
  });
});

describe('legacy gcm: formats are decrypt-only', () => {
  it.each(vectors.legacy.valid)('decrypts to the stored string: $name', (entry) => {
    const value = decryptAES(entry.ciphertext, entry.secret);
    expect(value).toBe(entry.value);
    expect(typeof value).toBe('string');
    expect(decryptAES(entry.ciphertext, entry.secret, { context: 'any field', allowLegacyCiphertext: true })).toBe(entry.value);
    expect(codeOf(() => decryptAES(entry.ciphertext, entry.secret, { allowLegacyCiphertext: false }))).toBe('legacy_not_allowed');
  });

  it.each(vectors.legacy.invalid)('rejects: $name', (entry) => {
    const options = { context: entry.context, allowLegacyCiphertext: entry.allowLegacyCiphertext };
    expect(codeOf(() => decryptAES(entry.ciphertext, entry.secret ?? vectors.secret, options))).toBe(entry.code);
  });

  it('new values are never written in a legacy format', () => {
    expect(encryptAES('x', secretKey).startsWith('vs2:')).toBe(true);
    expect(processCryptoFields({ ssn: 'x' }, ['ssn'], true, secretKey).ssn.startsWith('vs2:')).toBe(true);
  });

  it('allowLegacyCiphertext must be a boolean', () => {
    expect(codeOf(() => decryptAES(vectors.legacy.valid[0].ciphertext, vectors.secret, { allowLegacyCiphertext: 'no' as any }))).toBe('invalid_input');
  });
});

describe('cross-language interoperability', () => {
  it.each(['typescript', 'python'] as const)('decrypts ciphertexts written by the %s implementation', (language) => {
    const { ciphertexts } = vectors.interop[language];
    expect(ciphertexts.length).toBeGreaterThan(0);
    for (const entry of ciphertexts) {
      expect(decryptAES(entry.ciphertext, vectors.secret, { context: entry.context })).toStrictEqual(entry.value);
      expect(codeOf(() => decryptAES(entry.ciphertext, vectors.secret, { context: `${entry.context}-other` }))).toBe('decryption_failed');
    }
  });

  it.each(['typescript', 'python'] as const)('verifies password hashes written by the %s implementation', (language) => {
    const { passwords } = vectors.interop[language];
    expect(passwords.length).toBeGreaterThan(0);
    for (const entry of passwords) {
      expect(verifyPassword(entry.password, entry.hash)).toBe(true);
      expect(verifyPassword(`${entry.password}x`, entry.hash)).toBe(false);
    }
  });
});

describe('processCryptoFields', () => {
  const fields = ['ssn', 'card', 'flag', 'nul', 'zip', 'n', 'obj'];

  it('K-01 / P-32 / G-34: every type survives the round trip exactly', () => {
    const data = {
      ssn: '123456789',
      card: '4111111111111111111',
      flag: 'true',
      nul: 'null',
      zip: '1e3',
      n: 'NaN',
      obj: '{"a":1}',
      nested: [{ ssn: 123, flag: true, nul: null, zip: 1.5, n: 0, obj: { a: [1, '2'] }, card: ['4111', 4111] }],
    };
    const encrypted = processCryptoFields(data, fields, true, secretKey);
    for (const key of fields) {
      expect(encrypted[key].startsWith('vs2:s:')).toBe(true);
      expect(encrypted.nested[0][key].startsWith('vs2:j:')).toBe(true);
    }
    expect(JSON.stringify(encrypted)).not.toContain('4111');
    expect(processCryptoFields(encrypted, fields, false, secretKey)).toStrictEqual(data);
    expect(processCryptoFields(JSON.parse(JSON.stringify(encrypted)), fields, false, secretKey)).toStrictEqual(data);
  });

  it('with crypto on, {"ssn":"123"} comes back as the string "123"', () => {
    const stored = processCryptoFields({ ssn: '123' }, ['ssn'], true, secretKey);
    expect(processCryptoFields(stored, ['ssn'], false, secretKey)).toStrictEqual({ ssn: '123' });
  });

  it('K-05: a ciphertext moved to another field does not decrypt', () => {
    const alice = processCryptoFields({ ssn: 'ALICE-SSN', note: 'hello' }, ['ssn', 'note'], true, secretKey);
    const swapped = { ssn: alice.note, note: alice.ssn };
    expect(codeOf(() => processCryptoFields(swapped, ['ssn', 'note'], false, secretKey))).toBe('decryption_failed');
    try {
      processCryptoFields(swapped, ['ssn', 'note'], false, secretKey);
    } catch (error) {
      expect((error as VibeShieldCryptoError).field).toBe('ssn');
    }
  });

  it('K-05: only plain objects and arrays are traversed; other objects pass through untouched', () => {
    class Account {
      ssn = 'instance';
    }
    const date = new Date(0);
    const map = new Map([['ssn', 'in a map']]);
    const buffer = Buffer.from('hi');
    const account = new Account();
    const bare = Object.assign(Object.create(null), { ssn: 'bare' });
    for (const encrypt of [true, false]) {
      const out = processCryptoFields({ d: date, m: map, b: buffer, a: account, bare, list: [date] }, ['ssn'], encrypt, secretKey);
      expect(out.d).toBe(date);
      expect(out.m).toBe(map);
      expect(out.b).toBe(buffer);
      expect(out.a).toBe(account);
      expect(out.list[0]).toBe(date);
      expect(processCryptoFields(date, ['ssn'], encrypt, secretKey)).toBe(date);
    }
    const out = processCryptoFields({ bare }, ['ssn'], true, secretKey);
    expect(out.bare.ssn.startsWith('vs2:')).toBe(true);
  });

  it('K-05: undefined values are skipped, primitives pass through', () => {
    const out = processCryptoFields({ ssn: undefined, name: 'a' }, ['ssn'], true, secretKey);
    expect(out).toStrictEqual({ ssn: undefined, name: 'a' });
    expect(processCryptoFields({ ssn: undefined }, ['ssn'], false, secretKey, { allowPlaintext: false })).toStrictEqual({ ssn: undefined });
    for (const value of [null, undefined, 'text', 5, true]) {
      expect(processCryptoFields(value, ['ssn'], true, secretKey)).toBe(value);
    }
  });

  it('null is encrypted like any other JSON value', () => {
    const out = processCryptoFields({ ssn: null }, ['ssn'], true, secretKey);
    expect(out.ssn.startsWith('vs2:j:')).toBe(true);
    expect(processCryptoFields(out, ['ssn'], false, secretKey)).toStrictEqual({ ssn: null });
  });

  it('never creates prototype keys and bounds the depth', () => {
    const input = JSON.parse('{"__proto__":{"admin":true},"a":{"constructor":1,"prototype":2,"ssn":"1"}}');
    for (const encrypt of [true, false]) {
      const out = processCryptoFields(input, ['ssn'], encrypt, secretKey);
      expect(Object.keys(out)).toEqual(['a']);
      expect(Object.keys(out.a)).toEqual(['ssn']);
      expect(out.admin).toBeUndefined();
      expect(Object.getPrototypeOf(out)).toBe(Object.prototype);
    }
    let deep: unknown = { ssn: 'x' };
    for (let i = 0; i < 400; i++) deep = [deep];
    expect(() => processCryptoFields(deep, ['ssn'], true, secretKey)).toThrow(VibeShieldSanitizationError);
  });

  it('does not encrypt twice a value that already authenticates for its field', () => {
    const once = processCryptoFields({ ssn: '123', list: [{ ssn: 5 }] }, ['ssn'], true, secretKey);
    const twice = processCryptoFields(once, ['ssn'], true, secretKey);
    expect(twice).toStrictEqual(once);
    expect(processCryptoFields(twice, ['ssn'], false, secretKey)).toStrictEqual({ ssn: '123', list: [{ ssn: 5 }] });
  });

  it('a vs2: look-alike that does not authenticate is ordinary text and is encrypted', () => {
    const fake = 'vs2:s:AAAA:AAAA:AAAA:AAAA';
    const foreign = encryptAES('other field', secretKey, { context: 'iban' });
    const otherKey = encryptAES('other key', 'another_secret_key_of_at_least_32_chars', { context: 'ssn' });
    for (const value of [fake, foreign, otherKey, 'vs2:', 'gcm:enc:AAAA:AAAA:AAAA:AAAA']) {
      const stored = processCryptoFields({ ssn: value }, ['ssn'], true, secretKey);
      expect(stored.ssn).not.toBe(value);
      expect(processCryptoFields(stored, ['ssn'], false, secretKey)).toStrictEqual({ ssn: value });
    }
  });

  it('decrypt mode: allowPlaintext (default true) passes non-encrypted values, false rejects them', () => {
    const legacyRow = { ssn: '123-45-6789', list: [{ ssn: 5 }, { ssn: { a: 1 } }] };
    expect(processCryptoFields(legacyRow, ['ssn'], false, secretKey)).toStrictEqual(legacyRow);
    expect(processCryptoFields(legacyRow, ['ssn'], false, secretKey, { allowPlaintext: true })).toStrictEqual(legacyRow);
    for (const value of ['123-45-6789', 5, true, { a: 1 }, ['x'], '']) {
      expect(codeOf(() => processCryptoFields({ ssn: value }, ['ssn'], false, secretKey, { allowPlaintext: false }))).toBe('plaintext_not_allowed');
    }
    // `null` holds nothing to protect and an encrypted value still decrypts.
    const stored = processCryptoFields({ ssn: '1' }, ['ssn'], true, secretKey);
    expect(processCryptoFields({ ...stored, other: null, list: [{ ssn: null }] }, ['ssn'], false, secretKey, { allowPlaintext: false })).toStrictEqual({
      ssn: '1',
      other: null,
      list: [{ ssn: null }],
    });
  });

  it('decrypt mode: a value with a ciphertext prefix that does not decrypt is always an error', () => {
    const stored = processCryptoFields({ ssn: '1' }, ['ssn'], true, secretKey);
    for (const allowPlaintext of [true, false]) {
      for (const value of [`${stored.ssn}x`, 'vs2:', 'gcm:', 'gcm:enc:AAAA:AAAA:AAAA:AAAA', 'vs2:s:AAAA:AAAA:AAAA:AAAA']) {
        expect(codeOf(() => processCryptoFields({ ssn: value }, ['ssn'], false, secretKey, { allowPlaintext }))).toBe('malformed_ciphertext');
      }
      expect(codeOf(() => processCryptoFields(stored, ['ssn'], false, 'another_secret_key_of_at_least_32_chars', { allowPlaintext }))).toBe(
        'decryption_failed'
      );
    }
  });

  it('decrypt mode: legacy ciphertexts decrypt to strings by default and are rejected with allowLegacyCiphertext: false', () => {
    const legacyDigits = vectors.legacy.valid.find((entry) => entry.value === '123')!;
    const row = { ssn: legacyDigits.ciphertext };
    expect(processCryptoFields(row, ['ssn'], false, vectors.secret)).toStrictEqual({ ssn: '123' });
    expect(codeOf(() => processCryptoFields(row, ['ssn'], false, vectors.secret, { allowLegacyCiphertext: false }))).toBe('legacy_not_allowed');
  });

  it.each([
    ['a string instead of a list', 'ssn'],
    ['a non-string entry', ['ssn', 5]],
    ['an empty name', ['']],
    ['undefined', undefined],
    ['an object', { ssn: true }],
  ])('rejects an invalid field list (%s)', (_name, invalid) => {
    expect(() => processCryptoFields({ ssn: 'x' }, invalid as any, true, secretKey)).toThrow(TypeError);
  });

  it('rejects invalid options instead of ignoring them', () => {
    const run = (options: any, encrypt: any = false) => () => processCryptoFields({ ssn: 'x' }, ['ssn'], encrypt, secretKey, options);
    expect(run({ allowPlaintext: 'no' })).toThrow(TypeError);
    expect(run({ allowLegacyCiphertext: 0 })).toThrow(TypeError);
    expect(run({ allowPlainText: false })).toThrow(/unknown field encryption option/);
    expect(run(3)).toThrow(TypeError); // the old positional `depth` argument
    expect(run(null)).toThrow(TypeError);
    expect(run({}, 'yes')).toThrow(TypeError);
  });
});

describe('HMAC helpers (K-04 / G-33)', () => {
  it.each(vectors.hmac)('matches the shared vector: $name', (entry) => {
    expect(generateHMAC(entry.data, entry.secret)).toBe(entry.signature);
    expect(generateHMAC(Buffer.from(entry.data, 'utf8'), Buffer.from(entry.secret, 'utf8'))).toBe(entry.signature);
    expect(verifyHMAC(entry.data, entry.signature, entry.secret)).toBe(true);
    expect(verifyHMAC(entry.data, entry.signature.toUpperCase(), entry.secret)).toBe(true);
  });

  it('accepts exactly 64 hex characters and nothing else', () => {
    const data = 'payload';
    const signature = generateHMAC(data, secretKey);
    expect(signature).toMatch(/^[0-9a-f]{64}$/);
    const mixed = signature.replace(/[a-f]/, (letter) => letter.toUpperCase());
    expect(mixed).not.toBe(signature);
    const malformed: unknown[] = [
      `${signature}ZZ-anything`,
      `${signature}a`,
      `${signature}00`,
      signature.slice(0, 63),
      signature.slice(0, 62),
      signature.slice(0, 8),
      '',
      ` ${signature}`,
      `${signature}\n`,
      `0x${signature.slice(2)}`,
      mixed,
      `${signature.slice(0, 63)}g`,
      `${signature.slice(0, 63)}٣`,
      undefined,
      null,
      123,
      Buffer.from(signature, 'hex'),
      [signature],
    ];
    for (const candidate of malformed) expect(verifyHMAC(data, candidate as any, secretKey)).toBe(false);
  });

  it('rejects a signature with one flipped bit', () => {
    const signature = generateHMAC('payload', secretKey);
    const last = signature.at(-1) === '0' ? '1' : '0';
    expect(verifyHMAC('payload', signature.slice(0, 63) + last, secretKey)).toBe(false);
  });

  it.each([
    ['empty secret', 'data', ''],
    ['undefined secret', 'data', undefined],
    ['numeric secret', 'data', 5],
    ['undefined data', undefined, 'secret'],
    ['object data', { a: 1 }, 'secret'],
    ['lone surrogate in data', 'a\ud800', 'secret'],
  ])('throws for unusable input instead of signing something else (%s)', (_name, data, secret) => {
    expect(() => generateHMAC(data as any, secret as any)).toThrow(VibeShieldCryptoError);
    expect(() => verifyHMAC(data as any, 'a'.repeat(64), secret as any)).toThrow(VibeShieldCryptoError);
  });
});

describe('password hashing (K-04 / G-32)', () => {
  it('writes pbkdf2-sha512$<iterations>$<salt b64>$<hash b64> with a 16-byte random salt', () => {
    const first = hashPassword('pw', FAST);
    const second = hashPassword('pw', FAST);
    const parts = first.split('$');
    expect(parts).toHaveLength(4);
    expect(parts[0]).toBe('pbkdf2-sha512');
    expect(parts[1]).toBe('100000');
    expect(Buffer.from(parts[2], 'base64')).toHaveLength(16);
    expect(Buffer.from(parts[3], 'base64')).toHaveLength(64);
    expect(first).not.toBe(second);
    expect(verifyPassword('pw', first)).toBe(true);
    expect(verifyPassword('pw', second)).toBe(true);
    expect(verifyPassword(Buffer.from('pw'), first)).toBe(true);
  });

  it.each(vectors.password.valid)('verifies the shared vector: $name', (entry) => {
    expect(verifyPassword(entry.password, entry.hash)).toBe(true);
    expect(verifyPassword(`${entry.password} `, entry.hash)).toBe(false);
    expect(needsRehash(entry.hash)).toBe(entry.needsRehash);
  });

  it.each(vectors.password.invalid)('rejects: $name', async (entry) => {
    const started = performance.now();
    expect(verifyPassword(entry.password, entry.hash)).toBe(false);
    expect(await verifyPasswordAsync(entry.password, entry.hash)).toBe(false);
    // Dev yineleme sayıları türetme yapılmadan reddedilir (tek doğrulama işlemciyi kilitleyemez).
    expect(performance.now() - started).toBeLessThan(5000);
  });

  it('a huge iteration count is rejected without deriving anything', () => {
    const [, , salt, hash] = vectors.password.valid[0].hash.split('$');
    const started = performance.now();
    for (const iterations of ['10000001', '4294967295', '99999999', '9'.repeat(300)]) {
      expect(verifyPassword('x', `pbkdf2-sha512$${iterations}$${salt}$${hash}`)).toBe(false);
    }
    expect(performance.now() - started).toBeLessThan(50);
  });

  it('verifyPassword never throws for malformed input', () => {
    const good = vectors.password.valid[0];
    for (const stored of [undefined, null, 5, {}, [], 'x'.repeat(100_000), `${good.hash}${'$'.repeat(5000)}`]) {
      expect(verifyPassword(good.password, stored as any)).toBe(false);
    }
    for (const candidate of [undefined, null, 5, {}, 'a\ud800']) {
      expect(verifyPassword(candidate as any, good.hash)).toBe(false);
    }
  });

  it('verifies old hashes of this language only and reports them through needsRehash', () => {
    const own = vectors.password.legacy.typescript;
    const other = vectors.password.legacy.python;
    expect(verifyPassword(own.password, own.hash)).toBe(true);
    expect(verifyPassword('wrong', own.hash)).toBe(false);
    expect(needsRehash(own.hash)).toBe(true);
    // Python eski biçimde tuzu bayt olarak kullanıyordu: o özetler burada doğrulanmaz (belgelenmiştir).
    expect(verifyPassword(other.password, other.hash)).toBe(false);
  });

  it('needsRehash: legacy, weaker than the target, or not a hash at all', () => {
    const weak = hashPassword('pw', FAST);
    expect(needsRehash(weak)).toBe(true);
    expect(needsRehash(weak, FAST)).toBe(false);
    expect(needsRehash(weak, { iterations: 100_001 })).toBe(true);
    expect(needsRehash('not a hash')).toBe(true);
    expect(needsRehash(undefined as any)).toBe(true);
    expect(needsRehash(hashPassword('pw'))).toBe(false);
  });

  it.each([
    ['below the minimum', { iterations: 99_999 }],
    ['zero', { iterations: 0 }],
    ['above the maximum', { iterations: 10_000_001 }],
    ['fraction', { iterations: 150_000.5 }],
    ['NaN', { iterations: NaN }],
    ['string', { iterations: '210000' }],
    ['unknown option', { rounds: 210_000 }],
    ['not an object', 210_000],
    ['null', null],
  ])('rejects invalid options (%s)', async (_name, options) => {
    expect(codeOf(() => hashPassword('pw', options as any))).toBe('invalid_password_options');
    expect(codeOf(() => needsRehash('x', options as any))).toBe('invalid_password_options');
    await expect(hashPasswordAsync('pw', options as any)).rejects.toMatchObject({ code: 'invalid_password_options' });
  });

  it.each([
    ['empty', ''],
    ['undefined', undefined],
    ['number', 12345],
    ['lone surrogate', 'pw\ud800'],
  ])('refuses to hash an unusable password (%s)', async (_name, password) => {
    expect(codeOf(() => hashPassword(password as any, FAST))).toBe('invalid_input');
    await expect(hashPasswordAsync(password as any, FAST)).rejects.toMatchObject({ code: 'invalid_input' });
  });

  it('async variants produce and verify the same format without blocking the event loop', async () => {
    let ticks = 0;
    const timer = setInterval(() => ticks++, 1);
    const hash = await hashPasswordAsync('pässwörd', { iterations: 400_000 });
    const verified = await verifyPasswordAsync('pässwörd', hash);
    clearInterval(timer);
    expect(ticks).toBeGreaterThan(0);
    expect(verified).toBe(true);
    expect(hash.startsWith('pbkdf2-sha512$400000$')).toBe(true);
    expect(verifyPassword('pässwörd', hash)).toBe(true);
    expect(await verifyPasswordAsync('wrong', hash)).toBe(false);
    expect(await verifyPasswordAsync('pässwörd', hashPassword('pässwörd', FAST))).toBe(true);
  });
});
