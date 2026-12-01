/**
 * Regenerates `test-vectors/crypto.json`. Both test suites (vitest and pytest) assert every case.
 *
 * The deterministic sections (`seal`, `invalid`, `legacy`, `hmac`, `password`) are computed HERE with
 * `node:crypto` primitives, independently of `src/core/crypto`, so that a mistake in the library
 * cannot write itself into the vectors. `interop.typescript` holds ciphertexts and hashes produced by
 * the TypeScript library (random salt / IV, so it changes on every run); `interop.python` is kept
 * as-is and is rewritten by `packages/python/scripts/generate_crypto_vectors.py`.
 *
 * Run with: npx vite-node scripts/generate-crypto-vectors.ts
 * then:     (cd ../python && python scripts/generate_crypto_vectors.py)
 */

import crypto from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { CRYPTO_ERROR_MESSAGES, encryptAES, hashPassword } from '../src/core/crypto/crypto.js';

const target = new URL('../../../test-vectors/crypto.json', import.meta.url);

const SECRET = 'vector-secret-0123456789-abcdefghijklmnopqrstuvwxyz';
const OTHER_SECRET = 'another-secret-0123456789-abcdefghijklmnopqrstuvwx';
const BYTES_SECRET_HEX = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';

const fixed = (label: string, length: number): Buffer => crypto.createHash('sha256').update(label).digest().subarray(0, length);
const b64url = (bytes: Buffer): string => bytes.toString('base64url');

function sealRaw(kind: 's' | 'j', plaintext: string, secret: string | Buffer, context: string, salt: Buffer, iv: Buffer, tagLength = 16): string {
  const key = Buffer.from(crypto.hkdfSync('sha256', secret, salt, `vibeshield-encryption-v2:${kind}`, 32));
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: tagLength });
  cipher.setAAD(Buffer.from(`vibeshield:v2:${context}`, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return `vs2:${kind}:${[salt, iv, encrypted, cipher.getAuthTag()].map(b64url).join(':')}`;
}

function sealV2(value: unknown, secret: string | Buffer, context: string, salt: Buffer, iv: Buffer, tagLength = 16): string {
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  return sealRaw(typeof value === 'string' ? 's' : 'j', text, secret, context, salt, iv, tagLength);
}

/** A `j` ciphertext whose authenticated payload is exactly `json` (what another implementation could have written). */
const storedJson = (json: string): string => sealRaw('j', json, SECRET, 'n', fixed(`salt:raw:${json}`, 16), fixed(`iv:raw:${json}`, 12));

// --- seal: fixed inputs -> exact ciphertext; decrypting gives back `value` with the same type ---

const sealValues: { name: string; value: unknown; context?: string; secretHex?: string }[] = [
  { name: 'plain string', value: '123-45-6789', context: 'ssn' },
  { name: 'digit string stays a string', value: '123', context: 'ssn' },
  { name: 'long digit string keeps every digit', value: '4111111111111111111', context: 'card' },
  { name: 'string "true"', value: 'true', context: 'flag' },
  { name: 'string "null"', value: 'null', context: 'flag' },
  { name: 'string "1e3"', value: '1e3', context: 'zip' },
  { name: 'string "NaN"', value: 'NaN', context: 'f' },
  { name: 'string "Infinity"', value: 'Infinity', context: 'f' },
  { name: 'string with surrounding spaces', value: ' 7 ', context: 'f' },
  { name: 'string that looks like JSON', value: '{"a":1}', context: 'f' },
  { name: 'empty string', value: '', context: 'f' },
  { name: 'the old failure placeholder is ordinary text', value: '[[DECRYPTION_FAILED]]', context: 'f' },
  { name: 'multi-byte text', value: 'Şifreli çağrı: ığüşöç İĞÜŞÖÇ 🛡️🔐', context: 'not' },
  { name: 'no context', value: 'no context' },
  { name: 'non-ASCII context', value: 'x', context: 'kullanıcı.şifre' },
  { name: 'number', value: 123, context: 'ssn' },
  { name: 'zero', value: 0, context: 'n' },
  { name: 'negative fraction', value: -1.5, context: 'n' },
  { name: 'true', value: true, context: 'flag' },
  { name: 'false', value: false, context: 'flag' },
  { name: 'null', value: null, context: 'flag' },
  { name: 'array', value: [1, 'a', null, true], context: 'list' },
  { name: 'object', value: { a: { b: [1, 2] }, c: 'ç' }, context: 'obj' },
  { name: 'empty object', value: {}, context: 'obj' },
  { name: 'bytes secret', value: 'bytes secret', context: 'ssn', secretHex: BYTES_SECRET_HEX },
];

const seal = sealValues.map(({ name, value, context = '', secretHex }) => {
  const salt = fixed(`salt:${name}`, 16);
  const iv = fixed(`iv:${name}`, 12);
  const secret = secretHex ? Buffer.from(secretHex, 'hex') : SECRET;
  return {
    name,
    value,
    context,
    ...(secretHex ? { secretHex } : {}),
    saltHex: salt.toString('hex'),
    ivHex: iv.toString('hex'),
    ciphertext: sealV2(value, secret, context, salt, iv),
  };
});

// --- invalid: every one must raise VibeShieldCryptoError with exactly this code ---

const baseSalt = fixed('salt:base', 16);
const baseIv = fixed('iv:base', 12);
const base = sealV2('attack at dawn', SECRET, 'ssn', baseSalt, baseIv);
const [, , saltPart, ivPart, dataPart, tagPart] = base.split(':');

const flipFirstByte = (part: string): string => {
  const bytes = Buffer.from(part, 'base64url');
  bytes[0] ^= 0x01;
  return b64url(bytes);
};
const v2 = (kind: string, salt: string, iv: string, data: string, tag: string): string => `vs2:${kind}:${salt}:${iv}:${data}:${tag}`;
const tagBytes = Buffer.from(tagPart, 'base64url');

type Invalid = { name: string; ciphertext: unknown; context?: string; secret?: string; allowLegacyCiphertext?: boolean; code: string };

const invalid: Invalid[] = [
  { name: 'wrong key', ciphertext: base, secret: OTHER_SECRET, code: 'decryption_failed' },
  { name: 'wrong context (ciphertext moved to another field)', ciphertext: base, context: 'iban', code: 'decryption_failed' },
  { name: 'missing context', ciphertext: base, context: '', code: 'decryption_failed' },
  { name: 'tampered ciphertext', ciphertext: v2('s', saltPart, ivPart, flipFirstByte(dataPart), tagPart), code: 'decryption_failed' },
  { name: 'tampered IV', ciphertext: v2('s', saltPart, flipFirstByte(ivPart), dataPart, tagPart), code: 'decryption_failed' },
  { name: 'tampered tag', ciphertext: v2('s', saltPart, ivPart, dataPart, flipFirstByte(tagPart)), code: 'decryption_failed' },
  { name: 'tampered salt', ciphertext: v2('s', flipFirstByte(saltPart), ivPart, dataPart, tagPart), code: 'decryption_failed' },
  { name: 'kind switched from s to j', ciphertext: v2('j', saltPart, ivPart, dataPart, tagPart), code: 'decryption_failed' },
  { name: 'truncated ciphertext', ciphertext: v2('s', saltPart, ivPart, b64url(Buffer.from(dataPart, 'base64url').subarray(0, 5)), tagPart), code: 'decryption_failed' },
  ...[12, 8, 4, 0].map((length) => ({
    name: `tag truncated to ${length} bytes`,
    ciphertext: v2('s', saltPart, ivPart, dataPart, b64url(tagBytes.subarray(0, length))),
    code: 'malformed_ciphertext',
  })),
  // Geçerli kısa etiket: eski kod bunu kabul ediyordu (K-02).
  ...[12, 8, 4].map((length) => ({
    name: `genuine ${length}-byte tag made with authTagLength ${length}`,
    ciphertext: sealV2('attack at dawn', SECRET, 'ssn', baseSalt, baseIv, length),
    code: 'malformed_ciphertext',
  })),
  { name: 'tag extended to 17 bytes', ciphertext: v2('s', saltPart, ivPart, dataPart, b64url(Buffer.concat([tagBytes, Buffer.from([0])]))), code: 'malformed_ciphertext' },
  { name: 'IV of 11 bytes', ciphertext: v2('s', saltPart, b64url(baseIv.subarray(0, 11)), dataPart, tagPart), code: 'malformed_ciphertext' },
  { name: 'IV of 16 bytes', ciphertext: v2('s', saltPart, b64url(fixed('iv16', 16)), dataPart, tagPart), code: 'malformed_ciphertext' },
  { name: 'salt of 15 bytes', ciphertext: v2('s', b64url(baseSalt.subarray(0, 15)), ivPart, dataPart, tagPart), code: 'malformed_ciphertext' },
  { name: 'empty salt', ciphertext: v2('s', '', ivPart, dataPart, tagPart), code: 'malformed_ciphertext' },
  { name: 'unknown kind', ciphertext: v2('x', saltPart, ivPart, dataPart, tagPart), code: 'malformed_ciphertext' },
  { name: 'empty kind', ciphertext: v2('', saltPart, ivPart, dataPart, tagPart), code: 'malformed_ciphertext' },
  { name: 'padded base64url', ciphertext: v2('s', `${saltPart}==`, ivPart, dataPart, tagPart), code: 'malformed_ciphertext' },
  { name: 'standard base64 alphabet', ciphertext: v2('s', saltPart, ivPart, '+/+/', tagPart), code: 'malformed_ciphertext' },
  { name: 'non-canonical base64url (unused bits set)', ciphertext: v2('s', `${saltPart.slice(0, -1)}h`, ivPart, dataPart, tagPart), code: 'malformed_ciphertext' },
  { name: 'trailing junk in the tag', ciphertext: `${base}ZZ-anything`, code: 'malformed_ciphertext' },
  { name: 'whitespace inside a part', ciphertext: v2('s', saltPart, ivPart, `${dataPart} `, tagPart), code: 'malformed_ciphertext' },
  { name: 'trailing newline', ciphertext: `${base}\n`, code: 'malformed_ciphertext' },
  { name: 'part count 1', ciphertext: 'vs2:', code: 'malformed_ciphertext' },
  { name: 'part count 2', ciphertext: 'vs2:s', code: 'malformed_ciphertext' },
  { name: 'part count 3', ciphertext: `vs2:s:${saltPart}`, code: 'malformed_ciphertext' },
  { name: 'part count 4', ciphertext: `vs2:s:${saltPart}:${ivPart}`, code: 'malformed_ciphertext' },
  { name: 'part count 5', ciphertext: `vs2:s:${saltPart}:${ivPart}:${dataPart}`, code: 'malformed_ciphertext' },
  { name: 'part count 7', ciphertext: `${base}:${tagPart}`, code: 'malformed_ciphertext' },
  { name: 'part count 8', ciphertext: `${base}::`, code: 'malformed_ciphertext' },
  { name: 'plain text is not a ciphertext', ciphertext: 'attack at dawn', code: 'malformed_ciphertext' },
  { name: 'empty string', ciphertext: '', code: 'malformed_ciphertext' },
  { name: 'upper-case prefix', ciphertext: `VS2${base.slice(3)}`, code: 'malformed_ciphertext' },
  { name: 'not a string (number)', ciphertext: 12345, code: 'malformed_ciphertext' },
  { name: 'not a string (null)', ciphertext: null, code: 'malformed_ciphertext' },
  { name: 'secret shorter than 32 characters', ciphertext: base, secret: 'short-secret', code: 'invalid_secret' },
  { name: 'empty secret', ciphertext: base, secret: '', code: 'invalid_secret' },
  // F8: bir `j` yükündeki güvenli aralık dışı tam sayı ya da sonlu olmayan sayı reddedilir (diller farklı değer okurdu).
  ...['9007199254740992', '-9007199254740992', '[12345678901234567890]', '{"a":{"b":[1,-9007199254740993]}}', '1e999', '[-1e999]', 'NaN'].map(
    (json) => ({ name: `stored JSON ${json}`, ciphertext: storedJson(json), context: 'n', code: 'decryption_failed' })
  ),
];

// --- plaintext: what encryptAES accepts as a non-string value (each `json` is parsed by the test suite) ---

const plaintext = {
  // encryptAES(JSON.parse(json)) must raise invalid_plaintext
  rejected: [
    { name: 'integer above the safe range', json: '9007199254740992' },
    { name: 'integer below the safe range', json: '-9007199254740992' },
    { name: '20-digit integer', json: '12345678901234567890' },
    { name: 'unsafe integer nested in an array', json: '[1,{"a":[9007199254740993]}]' },
    { name: 'overflowing number', json: '1e999' },
    { name: 'negative zero', json: '-0.0' },
  ],
  // decryptAES(encryptAES(JSON.parse(json))) equals JSON.parse(json)
  accepted: [
    { name: 'largest safe integer', json: '9007199254740991' },
    { name: 'smallest safe integer', json: '-9007199254740991' },
    { name: 'zero', json: '0' },
    { name: 'fraction', json: '-1.5' },
    { name: 'a large integer sent as a string', json: '{"id":"12345678901234567890"}' },
    { name: 'mixed plain values', json: '{"a":[1,2.5,"x",null,true,{}],"b":{"c":[]}}' },
  ],
  // decryptAES(ciphertext, secret, { context: 'n' }) equals JSON.parse(json): payloads another implementation may write
  stored: ['9007199254740991', '-9007199254740991', '1e+21', '1.5e300', '[1.0,2.50]', '{"id":"12345678901234567890"}', '{"__proto__":{"a":1},"constructor":2}'].map(
    (json) => ({ name: `stored JSON ${json}`, json, ciphertext: storedJson(json) })
  ),
};

// --- legacy: decrypt-only formats; the value is always the string that was stored ---

function legacyHkdf(text: string, secret: string, label: string, tagLength = 16): string {
  const salt = fixed(`legacy-salt:${label}`, 16);
  const iv = fixed(`legacy-iv:${label}`, 12);
  const key = Buffer.from(crypto.hkdfSync('sha256', secret, salt, 'vibeshield-encryption-v1', 32));
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: tagLength });
  const encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  return `gcm:enc:${salt.toString('base64')}:${encrypted.toString('base64')}:${iv.toString('base64')}:${cipher.getAuthTag().toString('base64')}`;
}

function legacySha(text: string, secret: string, label: string, hex: boolean): string {
  const iv = fixed(`legacy-iv:${label}`, 12);
  const key = crypto.createHash('sha256').update(secret).digest();
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return hex
    ? `gcm:${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`
    : `gcm:enc:${encrypted.toString('base64')}:${iv.toString('base64')}:${tag.toString('base64')}`;
}

const legacyHkdfBase = legacyHkdf('eski biçim: çok baytlı veri 🔑', SECRET, 'hkdf');
const legacy = {
  valid: [
    { name: '6-part HKDF', secret: SECRET, ciphertext: legacyHkdfBase, value: 'eski biçim: çok baytlı veri 🔑' },
    { name: '6-part HKDF holding JSON-looking text stays a string', secret: SECRET, ciphertext: legacyHkdf('123', SECRET, 'digits'), value: '123' },
    { name: '6-part HKDF holding a serialised object stays a string', secret: SECRET, ciphertext: legacyHkdf('{"a":1}', SECRET, 'object'), value: '{"a":1}' },
    { name: '6-part HKDF, empty string', secret: SECRET, ciphertext: legacyHkdf('', SECRET, 'empty'), value: '' },
    { name: '5-part SHA-256', secret: SECRET, ciphertext: legacySha('legacy five', SECRET, 'five', false), value: 'legacy five' },
    { name: '4-part hex', secret: SECRET, ciphertext: legacySha('legacy hex', SECRET, 'hex', true), value: 'legacy hex' },
    { name: '4-part hex with a short secret (old data stays readable)', secret: 'secret', ciphertext: 'gcm:c6c0606fc58701be32942917:9ff2c70aadfd38acb838e97fb07324ff:6319b2944d', value: 'hello' },
  ],
  invalid: ((): Invalid[] => {
    const parts = legacyHkdfBase.split(':');
    const withTag = (tag: Buffer): string => [...parts.slice(0, 5), tag.toString('base64')].join(':');
    const tag = Buffer.from(parts[5], 'base64');
    const flipped = Buffer.from(parts[3], 'base64');
    flipped[0] ^= 0x01;
    const cases: Invalid[] = [
      { name: 'legacy rejected when allowLegacyCiphertext is false', ciphertext: legacyHkdfBase, allowLegacyCiphertext: false, code: 'legacy_not_allowed' },
      { name: 'legacy rejected by default', ciphertext: legacyHkdfBase, code: 'legacy_not_allowed' },
      { name: 'legacy hex rejected by default', ciphertext: 'gcm:c6c0606fc58701be32942917:9ff2c70aadfd38acb838e97fb07324ff:6319b2944d', secret: 'secret', code: 'legacy_not_allowed' },
      { name: 'legacy wrong key', ciphertext: legacyHkdfBase, secret: OTHER_SECRET, code: 'decryption_failed' },
      { name: 'legacy tampered ciphertext', ciphertext: [...parts.slice(0, 3), flipped.toString('base64'), ...parts.slice(4)].join(':'), code: 'decryption_failed' },
      { name: 'legacy tag truncated to 12 bytes', ciphertext: withTag(tag.subarray(0, 12)), code: 'malformed_ciphertext' },
      { name: 'legacy tag truncated to 4 bytes', ciphertext: withTag(tag.subarray(0, 4)), code: 'malformed_ciphertext' },
      { name: 'legacy genuine 4-byte tag', ciphertext: legacyHkdf('eski biçim: çok baytlı veri 🔑', SECRET, 'hkdf', 4), code: 'malformed_ciphertext' },
      { name: 'legacy tag extended to 17 bytes', ciphertext: withTag(Buffer.concat([tag, Buffer.from([0])])), code: 'malformed_ciphertext' },
      { name: 'legacy trailing junk', ciphertext: `${legacyHkdfBase}ZZ-anything`, code: 'malformed_ciphertext' },
      { name: 'legacy all-A parts', ciphertext: 'gcm:enc:AAAA:AAAA:AAAA:AAAA', code: 'malformed_ciphertext' },
      { name: 'legacy part count 3', ciphertext: 'gcm:aa:bb', code: 'malformed_ciphertext' },
      { name: 'legacy part count 2', ciphertext: 'gcm:aa', code: 'malformed_ciphertext' },
      { name: 'legacy part count 1', ciphertext: 'gcm:', code: 'malformed_ciphertext' },
      { name: 'legacy part count 7', ciphertext: `${legacyHkdfBase}:AAAA`, code: 'malformed_ciphertext' },
      { name: 'legacy hex with a non-hex character', ciphertext: 'gcm:c6c0606fc58701be32942917:9ff2c70aadfd38acb838e97fb07324fZ:6319b2944d', secret: 'secret', code: 'malformed_ciphertext' },
      { name: 'legacy hex with a truncated tag', ciphertext: 'gcm:c6c0606fc58701be32942917:9ff2c70a:6319b2944d', secret: 'secret', code: 'malformed_ciphertext' },
      { name: 'legacy empty secret', ciphertext: legacyHkdfBase, secret: '', code: 'invalid_secret' },
    ];
    // The legacy formats are opt-in: every other case is decrypted with allowLegacyCiphertext: true.
    return cases.map((entry, index) => (index < 3 ? entry : { ...entry, allowLegacyCiphertext: true }));
  })(),
};

// --- HMAC ---

const hmacCases = [
  { name: 'ASCII', data: '{"userId":123,"role":"admin"}', secret: 'whsec_test' },
  { name: 'multi-byte data and secret', data: 'çağrı 🔐', secret: 'gizli-anahtar-ş' },
  { name: 'empty data', data: '', secret: SECRET },
].map((entry) => ({ ...entry, signature: crypto.createHmac('sha256', entry.secret).update(entry.data, 'utf8').digest('hex') }));

// --- Passwords: pbkdf2-sha512$<iterations>$<salt b64>$<hash b64>, salt used as raw bytes ---

function passwordHash(password: string, iterations: number, salt: Buffer, hashLength = 64): string {
  const hash = crypto.pbkdf2Sync(Buffer.from(password, 'utf8'), salt, iterations, hashLength, 'sha512');
  return `pbkdf2-sha512$${iterations}$${salt.toString('base64')}$${hash.toString('base64')}`;
}

const passwordSalt = fixed('password-salt', 16);
const goodHash = passwordHash('correct horse battery staple', 100000, passwordSalt);
const [, , goodSalt, goodDigest] = goodHash.split('$');
const legacySaltHex = fixed('legacy-password-salt', 16).toString('hex');
const legacyPassword = 'my_secure_password';

const password = {
  valid: [
    { name: 'minimum iterations', password: 'correct horse battery staple', hash: goodHash, needsRehash: true },
    { name: 'default iterations', password: 'pässwörd-🔑', hash: passwordHash('pässwörd-🔑', 210000, fixed('password-salt-2', 16)), needsRehash: false },
    { name: '32-byte salt', password: 'long salt', hash: passwordHash('long salt', 100000, fixed('password-salt-3', 32)), needsRehash: true },
  ],
  // verifyPassword(password, hash) must be false for every entry, quickly (no derivation with a huge count).
  invalid: [
    { name: 'wrong password', password: 'wrong', hash: goodHash },
    { name: 'trailing junk', password: 'correct horse battery staple', hash: `${goodHash}zz` },
    { name: 'extra part', password: 'correct horse battery staple', hash: `${goodHash}$junk` },
    { name: 'missing hash part', password: 'correct horse battery staple', hash: `pbkdf2-sha512$100000$${goodSalt}` },
    { name: 'empty string', password: 'correct horse battery staple', hash: '' },
    { name: 'unknown algorithm', password: 'correct horse battery staple', hash: `pbkdf2-sha256$100000$${goodSalt}$${goodDigest}` },
    { name: 'iterations with a leading zero', password: 'correct horse battery staple', hash: `pbkdf2-sha512$0100000$${goodSalt}$${goodDigest}` },
    { name: 'iterations in exponent form', password: 'correct horse battery staple', hash: `pbkdf2-sha512$1e5$${goodSalt}$${goodDigest}` },
    { name: 'iterations with a sign', password: 'correct horse battery staple', hash: `pbkdf2-sha512$+100000$${goodSalt}$${goodDigest}` },
    { name: 'iterations below the minimum', password: 'x', hash: passwordHash('x', 99999, passwordSalt) },
    { name: 'a single iteration', password: 'x', hash: passwordHash('x', 1, passwordSalt) },
    { name: 'iterations above the maximum', password: 'x', hash: `pbkdf2-sha512$10000001$${goodSalt}$${goodDigest}` },
    { name: 'huge iteration count', password: 'x', hash: `pbkdf2-sha512$4294967295$${goodSalt}$${goodDigest}` },
    { name: 'absurd iteration count', password: 'x', hash: `pbkdf2-sha512$${'9'.repeat(40)}$${goodSalt}$${goodDigest}` },
    { name: 'salt is not base64', password: 'correct horse battery staple', hash: `pbkdf2-sha512$100000$!!!!$${goodDigest}` },
    { name: 'salt without padding', password: 'correct horse battery staple', hash: `pbkdf2-sha512$100000$${goodSalt.replace(/=+$/, '')}$${goodDigest}` },
    { name: 'salt shorter than 16 bytes', password: 'x', hash: passwordHash('x', 100000, passwordSalt.subarray(0, 8)) },
    { name: 'empty salt', password: 'x', hash: passwordHash('x', 100000, Buffer.alloc(0)) },
    { name: 'hash shorter than 64 bytes', password: 'x', hash: passwordHash('x', 100000, passwordSalt, 32) },
    { name: 'hash as hex', password: 'correct horse battery staple', hash: `pbkdf2-sha512$100000$${goodSalt}$${Buffer.from(goodDigest, 'base64').toString('hex')}` },
    { name: 'hash with a trailing newline', password: 'correct horse battery staple', hash: `${goodHash}\n` },
    { name: 'legacy with a short salt', password: legacyPassword, hash: `pbkdf2$abcd$${'0'.repeat(128)}` },
    { name: 'legacy with upper-case hex', password: legacyPassword, hash: `pbkdf2$${legacySaltHex.toUpperCase()}$${'A'.repeat(128)}` },
    { name: 'legacy with a non-hex character', password: legacyPassword, hash: `pbkdf2$${legacySaltHex}$${'z'.repeat(128)}` },
  ],
  // Old `pbkdf2$<salt hex>$<hash hex>` hashes verify only in the language that produced them:
  // TypeScript fed the hex TEXT of the salt to PBKDF2, Python the decoded bytes.
  legacy: {
    typescript: {
      password: legacyPassword,
      hash: `pbkdf2$${legacySaltHex}$${crypto.pbkdf2Sync(legacyPassword, legacySaltHex, 100000, 64, 'sha512').toString('hex')}`,
    },
    python: {
      password: legacyPassword,
      hash: `pbkdf2$${legacySaltHex}$${crypto.pbkdf2Sync(legacyPassword, Buffer.from(legacySaltHex, 'hex'), 100000, 64, 'sha512').toString('hex')}`,
    },
  },
};

// --- interop: produced by the library itself ---

const interopValues: { value: unknown; context: string }[] = [
  { value: '123', context: 'ssn' },
  { value: 'Şifreli 🔐', context: 'not' },
  { value: '', context: 'empty' },
  { value: 123, context: 'ssn' },
  { value: null, context: 'flag' },
  { value: [1, 'a', { b: true }], context: 'list' },
];

const previous = existsSync(target) ? JSON.parse(readFileSync(target, 'utf8')) : {};

const vectors = {
  description:
    'Shared crypto vectors. Deterministic sections are generated by packages/typescript/scripts/generate-crypto-vectors.ts with node:crypto primitives; interop.typescript by the TypeScript library, interop.python by packages/python/scripts/generate_crypto_vectors.py. seal: sealing value (a string -> kind s, anything else -> kind j) with the secret (or secretHex bytes), context, salt and IV gives exactly ciphertext, and decrypting ciphertext gives value with the same type. invalid / legacy.invalid: decryptAES(ciphertext, secret ?? the top-level secret, { context ?? "ssn", allowLegacyCiphertext (omitted = the default, false) }) raises VibeShieldCryptoError with this code. plaintext.rejected: encrypting the value parsed from json raises invalid_plaintext; plaintext.accepted: it round-trips; plaintext.stored: a j ciphertext (context "n") whose payload is exactly json decrypts to the parsed json. legacy.valid: decrypt-only formats, readable only with allowLegacyCiphertext: true; value is always a string. hmac: generateHMAC(data, secret) == signature. password.valid: verifyPassword is true and needsRehash as given; password.invalid: verifyPassword is false; password.legacy: each language verifies only its own old hashes. interop: ciphertexts (decrypt with the top-level secret and the given context) and password hashes written by each implementation. messages: error message per code.',
  messages: CRYPTO_ERROR_MESSAGES,
  secret: SECRET,
  seal,
  invalid,
  plaintext,
  legacy,
  hmac: hmacCases,
  password,
  interop: {
    typescript: {
      ciphertexts: interopValues.map(({ value, context }) => ({ value, context, ciphertext: encryptAES(value, SECRET, { context }) })),
      passwords: [{ password: 'typescript-pässwörd', hash: hashPassword('typescript-pässwörd', { iterations: 100000 }) }],
    },
    python: previous.interop?.python ?? { ciphertexts: [], passwords: [] },
  },
};

writeFileSync(target, `${JSON.stringify(vectors, null, 2)}\n`);
console.log(`wrote ${seal.length} seal, ${invalid.length + legacy.invalid.length} invalid, ${legacy.valid.length} legacy vectors`);
