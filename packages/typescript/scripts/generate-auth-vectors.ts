/**
 * Regenerates `test-vectors/jwt-secret.json` and `test-vectors/password.json` from the
 * TypeScript implementation. Both test suites (vitest and pytest) assert every case, so the
 * Python implementation must produce identical results and messages.
 *
 * Every case states the intended verdict (`accept`). The generator refuses to write a file
 * when the implementation disagrees, so a regression cannot be blessed by regenerating.
 *
 * Run with: npx vite-node scripts/generate-auth-vectors.ts
 */

import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { isProductionEnvironment } from '../src/core/errors/environment.js';
import { DEFAULT_SECRET_WORDS, FILLER_WORDS, validateJwtSecret } from '../src/core/auth/jwt-validator.js';
import { DICTIONARY_WORDS } from '../src/core/auth/word-dictionary.js';
import { PUBLISHED_PHRASES } from '../src/core/auth/published-phrases.js';
import { KNOWN_SECRET_DIGESTS, MATH_CONSTANT_DIGITS } from '../src/core/auth/known-secret-digests.js';
import * as unicodeTables from '../src/core/auth/unicode-tables.js';
import {
  COMMON_PASSWORDS,
  generatePasswordPolicyReport,
  validatePassword,
} from '../src/core/auth/password-protector.js';

type Json = any;

function sha256OfWords(words: Iterable<string>): string {
  return createHash('sha256').update([...words].sort().join('\n'), 'utf8').digest('hex');
}

// ── JWT secrets ─────────────────────────────────────────────────────────

interface JwtCase {
  name: string;
  /** JSON value passed as the secret (strings, and wrong types such as numbers or objects). */
  secret?: Json;
  /** Hex of a byte secret (Uint8Array / bytes). */
  secretHex?: string;
  /** The secret is undefined / None. */
  secretAbsent?: true;
  group?: 'human';
  accept: boolean;
}

/** Secrets a person would type or copy from a tutorial. Every one of them must be rejected. */
const HUMAN_MADE_SECRETS: string[] = [
  'secret',
  'password',
  'changeme',
  'mysecret',
  'jwt_secret',
  'your-256-bit-secret',
  'Secret-JWT-key-2025',
  'changeme-jwt-2025!',
  'thisIsMyJwtSecretKey',
  '1q2w3e4r5t6y7u8i',
  'keyboard-cat-2025',
  'keyboard cat',
  'abdfhjlnprtv',
  'supersecret',
  'Super_Secret',
  'your_secret_here',
  'aZ3$kP9!mQxT',
  'aB3$xYz!qW8#',
  'super-secret-jwt-key-change-me-in-production',
  'this-is-my-super-secret-jwt-signing-key-2025',
  'ThisIsAVeryLongSecretKeyForJwtTokenSigning123',
  'your-256-bit-secret-your-256-bit-secret',
  'my_super_secret_jwt_key_please_change_me_now',
  'please-change-this-secret-before-deploying!!',
  'jwt-secret-key-for-development-only-do-not-use',
  'JWT_SECRET_KEY_SHOULD_BE_AT_LEAST_32_CHARACTERS',
  'replace-this-with-a-real-secret-in-production',
  'default-secret-key-default-secret-key-2024',
  'example-secret-key-example-secret-key-1234',
  'test-secret-test-secret-test-secret-test-1',
  'MySecretKeyMySecretKeyMySecretKeyMySecretKey',
  'placeholder_jwt_secret_replace_me_before_prod',
  'TODO: generate a real jwt secret for production',
  'password-password-password-password-1234',
  'Password123!Password123!Password123!Pass',
  'admin-admin-admin-admin-admin-admin-admin',
  'the-secret-key-nobody-will-ever-guess-2025',
  'my-app-jwt-token-signing-secret-key-v1.0.0',
  'insecure-dev-secret-do-not-use-in-production',
  'dummy-jwt-secret-for-local-testing-purposes',
  'node-express-jwt-auth-secret-key-2024-prod',
  'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
  '0000000000000000000000000000000000000000',
  'abababababababababababababababababababab',
  'abcabcabcabcabcabcabcabcabcabcabcabcabcabc',
  'abcdefghijklmnopqrstuvwxyzabcdefghijklmnop',
  'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd',
  '0123456789abcdef0123456789abcdef',
  '01234567890123456789012345678901',
  '12345678901234567890123456789012',
  '98765432109876543210987654321098',
  '31415926535897932384626433832795',
  'qwertyuiopasdfghjklzxcvbnm1234567890',
  'QWERTYUIOPASDFGHJKLZXCVBNMqwertyuiop',
  '1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.',
  '1q2w3e4r5t6y7u8i9o0p1q2w3e4r5t6y7u8i',
  'zxcvbnm,./asdfghjkl;qwertyuiop[]1234',
  'Xk9$mQ2#vL5@Xk9$mQ2#vL5@Xk9$mQ2#vL5@',
  'aaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbcdefghijKLMN',
  '                                        ',
  'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx',
  'secretsecretsecretsecretsecretsecretsecret',
  'letmein-letmein-letmein-letmein-letmein!',
  'iloveyou-jwt-secret-key-2025-production!!',
  'dragonmonkeyfootballsummer123456baseball',
  'iloveyou-sunshine-princess-football-2025',
  'MonkeyDragonShadowMasterSuperman2024!!',
];

const JWT_CASES: JwtCase[] = [
  { name: 'undefined secret', secretAbsent: true, accept: false },
  { name: 'JSON null secret', secret: null, accept: false },
  { name: 'number is an unsupported type', secret: 1234567890123456, accept: false },
  { name: 'boolean is an unsupported type', secret: true, accept: false },
  { name: 'array is an unsupported type', secret: ['Zq7pV2mX9cT4bN8kL1wR6yH3dF5gJ0sA'], accept: false },
  { name: 'object is an unsupported type', secret: { key: 'Zq7pV2mX9cT4bN8kL1wR6yH3dF5gJ0sA' }, accept: false },
  { name: 'empty string', secret: '', accept: false },
  { name: 'whitespace only', secret: ' \t\n  ', accept: false },
  { name: 'empty bytes', secretHex: '', accept: false },
  { name: 'longer than 4096 characters', secret: 'aB3$'.repeat(1025), accept: false },
  { name: 'exactly 4096 random-looking characters is not too long', secret: 'kT7#'.repeat(1024), accept: false },
  { name: 'bytes longer than 4096', secretHex: 'a1b2'.repeat(2049), accept: false },

  // Random secrets in the usual encodings (fixed samples; the property tests draw fresh ones).
  { name: 'openssl rand -base64 32', secret: 'q83vZ1mXh0F7yT2cKp9LdRw4sNb6JgUeAoPiVtYx5Hk=', accept: true },
  {
    name: 'openssl rand -base64 48',
    secret: 'Jf8sL2pQx7Vn4Tz0Wc9Rb6Yh3Md5Gk1Au+Eo/NiXtSvPyHqZwCrBlDmFjKgUe2a8',
    accept: true,
  },
  {
    name: 'openssl rand -hex 32',
    secret: '9f2c4e7a1b8d3f60c5e2a7b4d9f1038e6c2b5a7d4e9f1c3b8a6d0e2f5c7b9a14',
    accept: true,
  },
  {
    name: 'two UUIDv4 values',
    secret: '3f2b8c1e-7a4d-4e9f-b6c2-0d5a8e1f7b39a7c4e2d1-5b8f-4c3a-9e6d-2f0b7a1c8e54',
    accept: true,
  },
  { name: 'base64url without padding', secret: 'Zq7pV2mX9cT4bN8kL1wR6yH3dF5gJ0sA-_uEiOoPxYz', accept: true },
  { name: 'doubled characters and short sequences are fine (JWT-1)', secret: 'xK9$mQ2@vL7!pR4#eeabc123XYZ00wWtTuUiIoOpP', accept: true },
  { name: '32 random printable characters: valid, below 256 bits', secret: 'aB3$xYz!qW8#mL2@pQ7&nK4*jR9^tF1%', accept: true },
  { name: '32 hex characters (16 bytes): valid with a warning', secret: '9f2c4e7a1b8d3f60c5e2a7b4d9f1038e', accept: true },
  { name: '31 random characters are one byte short', secret: 'aB3$xYz!qW8#mL2@pQ7&nK4*jR9^tF1', accept: false },
  { name: '32 random digits are below 128 bits', secret: '83920174650219384756102938475610', accept: false },
  { name: 'multi-byte characters count as UTF-8 bytes', secret: 'şğüöçıİĞÜÖÇŞ∂ƒ©˙∆˚¬…æ≈', accept: true },
  { name: '16 distinct emoji are 64 bytes (JWT-7)', secret: '😀😁😂🤣😃😄😅😆😉😊😋😎😍😘🥰😗', accept: false },
  { name: 'fullwidth digits are not ASCII digits (G-37)', secret: '１２３４５６７８９０１２３４５６７８９０', accept: false },
  {
    name: '32 random bytes',
    secretHex: '48240b4f4dc2c957946293210ba9ff8fb3801b9300072f8682f4428f3afc1461',
    accept: true,
  },
  { name: '31 random bytes', secretHex: 'dbb89559a1fac53c102ad79bda1f70b0be609c2c03e453901db3c2686fd4df', accept: false },
  { name: '32 zero bytes', secretHex: '00'.repeat(32), accept: false },
  {
    name: 'bytes of a default text secret',
    secretHex: Buffer.from('super-secret-jwt-key-change-me-in-production', 'utf8').toString('hex'),
    accept: false,
  },
  {
    name: 'a default word inside a long random secret does not reject it',
    secret: 'test-q83vZ1mXh0F7yT2cKp9LdRw4sNb6JgUeAoPiVtYx5Hk',
    accept: true,
  },
  { name: 'a few common words inside a random secret do not reject it', secret: 'dragon-q83vZ1mXh0F7yT2cKp9LdRw4sNb6JgUeAoPi-monkey', accept: true },
  { name: 'known limit: a long passphrase of words the validator does not know passes', secret: 'plum-tangle-vortex-harbor-lantern-quartz', accept: true },
  // M1: published values and digests.
  { name: 'FastAPI documentation secret', secret: '09d25e094faa6ca2556c818166b7a9563b93f7099f6f0f4caa6cf63b88e8d3e7', accept: false },
  { name: 'Spring tutorial secret', secret: '404E635266556A586E3272357538782F413F4428472B4B6250645367566B5970', accept: false },
  { name: 'NestJS documentation constant', secret: 'DO NOT USE THIS VALUE. INSTEAD, CREATE A COMPLEX SECRET AND KEEP IT SAFE OUTSIDE OF THE SOURCE CODE.', accept: false },
  { name: 'Rails precompile dummy', secret: 'SECRET_KEY_BASE_DUMMY_FOR_ASSET_PRECOMPILE', accept: false },
  { name: 'jwt.io sample signature', secret: 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c', accept: false },
  { name: 'example UUID with a suffix', secret: '550e8400-e29b-41d4-a716-446655440000-jwt', accept: false },
  { name: 'sha256 of "password"', secret: '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8', accept: false },
  { name: 'SHA256 of "password" in upper case', secret: '5E884898DA28047151D0E56F8DC6292773603D0D6AABBDD62A11EF721D1542D8', accept: false },
  { name: 'sha256 of the empty string', secret: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', accept: false },
  { name: 'md5 of "password"', secret: '5f4dcc3b5aa765d61d8327deb882cf99', accept: false },
  { name: 'sha1 of "admin"', secret: 'd033e22ae348aeb5660fc2140aec35850c4da997', accept: false },
  { name: 'base64 sha256 of "password"', secret: 'XohImNooBHFR0OVvjcYpJ3NgPQ1qq73WKhHvch0VQtg=', accept: false },
  { name: 'base64 of a repeated common password', secret: 'cGFzc3dvcmRwYXNzd29yZHBhc3N3b3JkcGFzc3dvcmQ=', accept: false },
  { name: 'hex of a default sentence', secret: Buffer.from('my-secret-key-my-secret-key-my-key', 'utf8').toString('hex'), accept: false },
  { name: 'digits of pi', secret: '31415926535897932384626433832795028841971693', accept: false },
  { name: 'digits of e with punctuation', secret: '2.71828182845904523536028747135266249', accept: false },
  { name: 'a JWT used as the secret', secret: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJhIjoxfQ.Zq7pV2mX9cT4bN8kL1wR6yH3dF5gJ0sA', accept: false },

  // Published passphrases and sentences.
  { name: 'xkcd passphrase with a suffix', secret: 'correct-horse-battery-staple-is-my-jwt-secret', accept: false },
  { name: 'xkcd passphrase twice', secret: 'correct horse battery staple correct horse battery staple', accept: false },
  { name: 'xkcd passphrase, capitalised with decoration', secret: 'CorrectHorseBatteryStaple-2024-!!!-#1', accept: false },
  { name: 'quotation', secret: 'To be, or not to be: that is the question.', accept: false },
  { name: 'Turkish saying twice', secret: 'Ne mutlu Türküm diyene! Ne mutlu Türküm diyene!', accept: false },
  { name: 'Turkish proverb with a year', secret: 'damlaya-damlaya-göl-olur-damlaya-2024', accept: false },
  { name: 'a published phrase beside a random secret is fine', secret: 'open sesame q83vZ1mXh0F7yT2cKp9LdRw4sNb6JgUeAoPi', accept: true },

  // M2: structured, non-random secrets.
  { name: 'doubled hex digits', secret: '00112233445566778899aabbccddeeff', accept: false },
  { name: 'hex of the bytes 0..31', secret: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', accept: false },
  { name: 'base64 of the bytes 0..47', secret: Buffer.from(Array.from({ length: 48 }, (_, i) => i)).toString('base64'), accept: false },
  { name: 'interleaved letters and digits', secret: 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6', accept: false },
  { name: 'alphabet in groups', secret: 'abcd-efgh-ijkl-mnop-qrst-uvwx-yz12-3456', accept: false },
  { name: 'doubled letters', secret: 'aabbccddeeffgghhiijjkkllmmnnoopp', accept: false },
  { name: 'digits four times each', secret: '0000111122223333444455556666777788889999', accept: false },
  { name: 'shifted keyboard columns', secret: '!QAZ2wsx#EDC4rfv%TGB6yhn&UJM8ik,', accept: false },
  { name: 'keyboard columns upwards', secret: 'zaq1xsw2cde3vfr4bgt5nhy6mju7ki8lo9', accept: false },
  { name: 'unit, separator, the same unit', secret: 'Zq7pV2mX9cT4bN8kL1wR-Zq7pV2mX9cT4bN8kL1wR', accept: false },
  { name: 'keyboard mash', secret: 'asdkjhaskjdhaskjdhaskjdhaskjdhaksjdh', accept: false },
  { name: 'Turkish alphabet', secret: 'abcçdefgğhıijklmnoöprsştuüvyz123456', accept: false },
  { name: 'dates', secret: '01-01-1990-05-05-1995-10-10-2000-12-12', accept: false },
  { name: 'bytes 0..31', secretHex: Array.from({ length: 32 }, (_, i) => i.toString(16).padStart(2, '0')).join(''), accept: false },
  { name: 'bytes 255..224', secretHex: Array.from({ length: 32 }, (_, i) => (255 - i).toString(16)).join(''), accept: false },
  { name: 'bytes in steps of 7', secretHex: Array.from({ length: 32 }, (_, i) => ((i * 7) % 256).toString(16).padStart(2, '0')).join(''), accept: false },

  // Sentences.
  { name: 'English pangram', secret: 'the quick brown fox jumps over the lazy dog', accept: false },
  { name: 'camel-cased sentence', secret: 'MyDogsNameIsMaxAndHeIsAGoodBoy2020!', accept: false },
  { name: 'Turkish sentence', secret: 'bu-cok-gizli-bir-jwt-anahtaridir-2025', accept: false },
  { name: 'leetspeak sentence', secret: 's3cr3tk3y-f0r-jwt-t0k3n-s1gn1ng-2024', accept: false },
  { name: 'unevaluated shell substitution', secret: '$(openssl rand -base64 48)-not-evaluated', accept: false },

  // M3: random secrets behind a prefix, and small alphabets.
  { name: 'sk_test_ prefix and 48 random hex digits', secret: 'sk_test_9f2c4e7a1b8d3f60c5e2a7b4d9f1038e6c2b5a7d4e9f1c3b', accept: true },
  { name: 'test_ prefix and 64 random hex digits', secret: 'test_9f2c4e7a1b8d3f60c5e2a7b4d9f1038e6c2b5a7d4e9f1c3b8a6d0e2f5c7b9a14', accept: true },
  { name: 'jwt-secret- prefix and two UUIDs', secret: 'jwt-secret-3f2b8c1e-7a4d-4e9f-b6c2-0d5a8e1f7b39a7c4e2d1-5b8f-4c3a-9e6d-2f0b7a1c8e54', accept: true },
  { name: 'secret_ prefix and base64url', secret: 'secret_Zq7pV2mX9cT4bN8kL1wR6yH3dF5gJ0sA-_uEiOoPxYz', accept: true },
  { name: '64 random digits', secret: '8392017465021938475610293847561092837465019283746501928374650913', accept: true },
  { name: '64 random digits that never use the digit 5', secret: '8392017446021938474610293847461092837464019283746401928374640913', accept: true },
  { name: 'random base32', secret: '4Y4Y2ILWCLEX4S4XYCCZ6NJX2SLTKB6DSVTBBDC5VRIGAJRVVROA', accept: true },
  { name: 'random base58', secret: '5Kb8kLf9zgWQnogidDA76MzPL6TsZZY36hWXMssSzNydYXYB9KF', accept: true },

  { name: 'descending alphabet run of 8', secret: 'Zq7pV2mX9cT4hgfedcbaL1wR6yH3dF5gJ0sAuEiO', accept: false },
  { name: 'ascending run of 7 is tolerated', secret: 'Zq7pV2mX9cT4abcdefgL1wR6yH3dF5gJ0sAuEiO', accept: true },
  { name: 'keyboard walk of 8 in upper case', secret: 'Zq7pV2mX9cT4ASDFGHJKL1wR6yH3dF5gJ0sAuEiO', accept: false },
  { name: 'one character is more than half', secret: `${'a'.repeat(33)}Zq7pV2mX9cT4bN8kL1wR6yH3dF5gJ0s`, accept: false },
  { name: 'nine distinct symbols over 37 characters are enough variety', secret: 'a1b2c3d4ea1c3e2b4d1a3b4c2d4e1b3a4c2e4', accept: true },
  { name: 'five distinct symbols are not', secret: 'a1b2ca1c2b1a2b1c2a1b2a1c2b1a2c1b2ab1c', accept: false },
  ...HUMAN_MADE_SECRETS.map(
    (secret, index): JwtCase => ({ name: `human-made secret #${index + 1}`, secret, group: 'human', accept: false }),
  ),
];

function jwtSecretOf(testCase: JwtCase): unknown {
  if (testCase.secretAbsent) return undefined;
  if (testCase.secretHex !== undefined) return new Uint8Array(Buffer.from(testCase.secretHex, 'hex'));
  return testCase.secret;
}

const ENVIRONMENT_NAMES = ['VIBESHIELD_ENV', 'NODE_ENV', 'PYTHON_ENV', 'ENV'];
const ENVIRONMENT_VALUES = ['development', 'dev', 'test', 'local', 'production', 'prod', 'staging', 'testing', ''];

const ENVIRONMENT_CASES: Array<Record<string, string>> = [
  {},
  // Her değişken, her değerle tek başına.
  ...ENVIRONMENT_NAMES.flatMap((name) => ENVIRONMENT_VALUES.map((value) => ({ [name]: value }))),
  // Her değer çifti iki farklı değişkende: karışık değerlerde üretim kazanır.
  ...ENVIRONMENT_VALUES.flatMap((first) => ENVIRONMENT_VALUES.map((second) => ({ NODE_ENV: first, VIBESHIELD_ENV: second }))),
  { NODE_ENV: 'Production' },
  { NODE_ENV: 'DEVELOPMENT' },
  { NODE_ENV: 'Dev', ENV: 'LOCAL', PYTHON_ENV: 'Test', VIBESHIELD_ENV: 'development' },
  { NODE_ENV: ' test ' },
  { NODE_ENV: '\ttest\r\n' },
  { NODE_ENV: 'test\u00a0' },
  { NODE_ENV: '\u000btest' },
  { NODE_ENV: 'TEST\u0131NG' },
  { NODE_ENV: 'development', ENV: '/etc/shrc' },
  { NODE_ENV: 'development', ENV: ' ' },
  { FLASK_ENV: 'development' },
  { NODE_ENV: 'dev elopment' },
];

// ── Passwords ───────────────────────────────────────────────────────────

interface PasswordCase {
  name: string;
  password?: Json;
  context?: Json;
  /** minLength, maxLength, requireComplexity, passphraseMinLength */
  options?: Json;
  /** Intended verdict; omitted for setup errors. */
  accept?: boolean;
  /** Invalid options: both implementations must raise at setup. */
  setupError?: true;
  /** Also pin the text of generatePasswordPolicyReport. */
  report?: true;
}

const PASSWORD_CASES: PasswordCase[] = [
  // PW-3: wrong types are rejected, not thrown on.
  { name: 'number', password: 123456789012, accept: false },
  { name: 'array', password: ['Tr0ub4dor&3Secure!'], accept: false },
  { name: 'object', password: { value: 'Tr0ub4dor&3Secure!' }, accept: false },
  { name: 'null', password: null, accept: false, report: true },
  { name: 'boolean', password: true, accept: false },
  { name: 'empty', password: '', accept: false, report: true },

  // Length, in code points.
  { name: 'too short', password: 'Short1!', accept: false },
  { name: '129 characters', password: 'aB1!x'.repeat(26).slice(0, 129), accept: false },
  { name: 'far beyond the maximum is not analysed', password: 'aB1!'.repeat(5000), accept: false },
  { name: '6 emoji + Aa1 is 9 characters (G-24)', password: '😀😁😂🤣😃😄Aa1', accept: false },
  { name: '12 astral characters with mixed classes', password: '😀😁😂🤣😃😄Kq7vTx', accept: true },
  { name: 'custom minLength 8', password: 'Kq7!vTx2', options: { minLength: 8 }, accept: true },
  { name: 'custom maxLength 16', password: 'Kq7!vTx2Lm9#pWz4R', options: { maxLength: 16 }, accept: false },
  { name: 'maxLength 200 accepts 150 characters', password: 'Kq7!vTx2Lm9#pWz'.repeat(10), options: { maxLength: 200 }, accept: false },

  // PW-5: options are validated.
  { name: 'minLength NaN-like string', options: { minLength: '12' }, setupError: true },
  { name: 'minLength 0', options: { minLength: 0 }, setupError: true },
  { name: 'minLength 7', options: { minLength: 7 }, setupError: true },
  { name: 'minLength 200', options: { minLength: 200 }, setupError: true },
  { name: 'minLength 12.5', options: { minLength: 12.5 }, setupError: true },
  { name: 'maxLength below minLength', options: { minLength: 16, maxLength: 12 }, setupError: true },
  { name: 'maxLength 5000', options: { maxLength: 5000 }, setupError: true },
  { name: 'requireComplexity not boolean', options: { requireComplexity: 'no' }, setupError: true },

  // PW-1: common passwords and their decorations.
  { name: 'Password123!', password: 'Password123!', accept: false, report: true },
  { name: 'P@ssw0rd1234', password: 'P@ssw0rd1234', accept: false },
  { name: 'Welcome2025!', password: 'Welcome2025!', accept: false },
  { name: 'Qwertyuiop1!', password: 'Qwertyuiop1!', accept: false },
  { name: 'Admin@123456', password: 'Admin@123456', accept: false },
  { name: 'Summer2025!!', password: 'Summer2025!!', accept: false },
  { name: 'password123', password: 'password123', accept: false },
  { name: 'PASSWORD123', password: 'PASSWORD123', accept: false },
  { name: 'leetspeak with 1 as l', password: 'We1c0me-2024!', accept: false },
  { name: 'leetspeak with 1 as i', password: '!L0veY0u#2024', accept: false },
  { name: 'repeated common word', password: 'passwordPASSWORD1!', accept: false },
  { name: 'two common words', password: 'Dragon-Monkey-7!', accept: false },
  { name: 'common word with stray letters', password: 'iloveyou2024!A', accept: false },
  { name: 'keyboard base word', password: 'Qwer1234asdf', accept: false },
  { name: 'folded list entry', password: 'Tru5tno1!!!!', accept: false },
  { name: 'common word is a small part only', password: 'Tr0ub4dor&3Secure!', accept: true, report: true },
  { name: 'unrelated words pass', password: 'Plum-Tangle-Vortex-93', accept: true },

  // PW-1 / R17: repetition and sequences are errors.
  { name: 'Aaaaaaaaaaa1', password: 'Aaaaaaaaaaa1', accept: false },
  { name: 'Aa1Aa1Aa1Aa1', password: 'Aa1Aa1Aa1Aa1', accept: false },
  { name: 'Abcd1234!!!xyz', password: 'Abcd1234!!!xyz', accept: false },
  { name: 'Abc123xyz!!!', password: 'Abc123xyz!!!', accept: false },
  { name: 'long alphabet run', password: 'Abcdefghijkl1234', accept: false },
  { name: 'descending run of 6', password: 'Kq7!vTx2-fedcba', accept: false },
  { name: 'keyboard column walk', password: '1qaz2wsx3edc!Q', accept: false },
  { name: 'keyboard row walk', password: 'Kq7!-asdfgh-Tx2', accept: false },
  { name: 'repeated unit with a tail', password: 'Kq7!vTKq7!vTKq', accept: false },
  { name: 'isolated short runs are warnings', password: 'Xaaa9!kLmQwz7#', accept: true, report: true },
  { name: 'no runs, no warnings', password: 'Ab1Cd2Ef3Gh4', accept: true },
  { name: 'random 16', password: 'Xk9$mQ2#vL5@wZ8!', accept: true },
  { name: 'whitespace only without complexity', password: '            ', options: { requireComplexity: false }, accept: false },
  { name: 'single character without complexity', password: 'aaaaaaaaaaaa', options: { requireComplexity: false }, accept: false },

  // Complexity groups, Unicode-aware.
  { name: 'lower case only', password: 'vkqmzwpxhgtbnr', accept: false },
  { name: 'lower case only, complexity off', password: 'vkqmzwpxhgtbnr', options: { requireComplexity: false }, accept: true },
  { name: 'upper + lower only', password: 'VkqmZwpxHgtbNr', accept: false },
  { name: 'upper + lower + digit', password: 'VkqmZwpx4gtbNr', accept: true },
  { name: 'lower + digit + special', password: 'vkqm#wpx4gtbnr', accept: true },
  { name: 'Arabic-Indic digit counts as a digit (G-24)', password: 'Vkqmzwpxhgt١', accept: true },
  { name: 'Cyrillic upper and lower case', password: 'ЖъщйФывбюЭ7ґ', accept: true },
  { name: 'Greek lower case with final sigma', password: 'Οδυσσεύς-κλπ7ψ', accept: true },

  // PW-4: context.
  { name: 'username', password: 'Passjohn_doe123!', context: { username: 'john_doe' }, accept: false },
  { name: 'first name', password: 'Kq7!john-Tx2vLm', context: { firstName: 'John' }, accept: false },
  { name: 'name tokens', password: 'Kq7!ronald-Tx2v', context: { name: 'John Ronald Doe' }, accept: false },
  { name: 'short tokens are ignored', password: 'Kq7!doe-Tx2vLm9', context: { lastName: 'Doe', username: 'jd' }, accept: true },
  { name: 'e-mail local part', password: 'Kq7!zoey-Tx2vLm', context: { email: 'zoey@mail.com' }, accept: false },
  { name: 'e-mail domain and TLD are ignored', password: 'Overcoming-Fear7!', context: { email: 'zoe@mail.com' }, accept: true },
  { name: 'e-mail domain name is ignored', password: 'Kq7!zanzibar-Tx2', context: { email: 'john.doe@zanzibar.com' }, accept: true },
  { name: 'two-digit date parts are ignored', password: 'Kq7!vTx2-15-Lm9#', context: { birthDate: '1990-05-15' }, accept: true },
  { name: 'birth year', password: 'Kq7!vTx2-1990-Lm', context: { birthDate: '1990-05-15' }, accept: false },
  { name: 'username with separators', password: 'JDoe-2025-xyzK!', context: { username: 'j.doe' }, accept: false },
  { name: 'leetspeak username', password: '4lice-2025-xyzK!', context: { username: 'alice' }, accept: false },
  { name: 'reversed username', password: 'ecila-2025-xyzK!', context: { username: 'alice' }, accept: false },
  { name: 'numeric username', password: 'Zk-90417-xyzK!w', context: { username: 90417 }, accept: false },
  { name: 'null context values are skipped', password: 'Xk9$mQ2#vL5@wZ8!', context: { username: null, email: null }, accept: true },
  // M6: a value that cannot be compared is an error, it does not silently switch the check off.
  { name: 'array context value', context: { username: ['alice'] }, setupError: true },
  { name: 'object context value', context: { name: { first: 'alice' } }, setupError: true },
  { name: 'boolean context value', context: { username: true }, setupError: true },
  { name: 'fractional context value', context: { username: 1.5 }, setupError: true },
  { name: 'leading @ handle', password: 'Kq7!alice-Tx2vLm', context: { username: '@alice' }, accept: false },
  { name: 'accented name against plain password', password: 'Kq7!jose-Tx2vLm9', context: { name: 'José Müller' }, accept: false },
  { name: 'plain name against accented password', password: 'Kq7!Müller-Tx2vL', context: { name: 'Jose Muller' }, accept: false },
  { name: 'Turkish dotless and dotted i', password: 'Kq7!ışık-Tx2vLm9', context: { name: 'IŞIK' }, accept: false },
  { name: 'Turkish capital dotted I', password: 'Kq7!İSMAİL-Tx2vL', context: { name: 'ismail' }, accept: false },
  { name: 'fields are reported in sorted order', password: 'zeta-Kq7!vTx2-alfa', context: { zeta: 'zeta', '10': 'alfa', alfa: 'alfa' }, accept: false },
  { name: 'very long context value is cut to 256 characters', password: 'Kq7!vTx2-zanzibar', context: { username: `${'q'.repeat(300)} zanzibar` }, accept: true },
  { name: 'only 16 tokens of a context value are compared', password: 'Kq7!vTx2-zanzibar', context: { name: `${'ab cd '.repeat(9)}zanzibar` }, accept: true },
  { name: 'an unpaired surrogate never matches half of a character', password: 'Kq7!vTx2-\ud83d\ude00\ude00zqw', context: { username: '\ude00\ude00zqw' }, accept: true },
  { name: 'integral float context value', password: 'Zk-90417-xyzK!w', context: { username: 90417 }, accept: false },

  // H3: padding or decorating a common word never rescues it.
  { name: 'Summer2025!!x', password: 'Summer2025!!x', accept: false },
  { name: 'ThePassword123!', password: 'ThePassword123!', accept: false },
  { name: 'BigPassword2024!', password: 'BigPassword2024!', accept: false },
  { name: 'Password4ever!!', password: 'Password4ever!!', accept: false },
  { name: 'NotPassword123!', password: 'NotPassword123!', accept: false },
  { name: 'Admin@2468#97', password: 'Admin@2468#97', accept: false },
  { name: 'Dragon2025#?=+', password: 'Dragon2025#?=+', accept: false },
  { name: 'common word with long random-looking decoration', password: 'Password7#2!9$4@6%81', accept: false },
  { name: 'reversed common word', password: 'Drowssap1234!', accept: false },
  { name: 'reversed leetspeak common word', password: 'dr0wss4P1234!', accept: false },
  { name: 'digit list entry with two letters', password: '147258369Aa!!', accept: false },
  { name: 'four different words are a passphrase', password: 'office-default-admin-hello', accept: true },
  { name: 'a common word among unrelated words is fine', password: 'Hello Sign Secret Link', accept: true },
  { name: 'digit-only entries are not leet-folded (L3)', password: 'Kq7vTx2Lm9pW!!!', accept: true },

  // M5: disguised common passwords.
  { name: 'zero-width split', password: 'pa\u200bss\u200bwo\u200brd\u200b123!A', accept: false },
  { name: 'zero-width characters do not count towards the length', password: 'Kq7!vTx2\u200b\u200b\u200b\u200b', accept: false },
  { name: 'dotted spelling', password: 'P.a.s.s.w.o.r.d.1', accept: false },
  { name: 'dashed spelling', password: 'P-a-s-s-w-o-r-d-1A', accept: false },
  { name: 'accent, NFC', password: 'P\u00e1ssword123!', accept: false },
  { name: 'accent, NFD', password: 'Pa\u0301ssword123!', accept: false },
  { name: 'fullwidth letters', password: '\uff30\uff41\uff53\uff53\uff57\uff4f\uff52\uff44123!', accept: false },
  { name: 'Turkish capital dotted I in a city name', password: 'İSTANBUL1453!a', accept: false },
  { name: 'Turkish spelling of a club', password: 'Beşiktaş1903!', accept: false },
  { name: 'a character assigned after the frozen tables is an other character (L1a)', password: 'Kq7vTx2Lm9p\u1c89', accept: true },

  // Word or date with decoration.
  { name: 'name with digits', password: 'Elizabeth123!', accept: false },
  { name: 'two names', password: 'JohnSmith123!', accept: false },
  { name: 'two names with a separator', password: 'John.Smith1!', accept: false },
  { name: 'unknown word with a year', password: 'Cumhuriyet1923!', accept: false },
  { name: 'unlisted word with decoration', password: 'Zanzibar#2931!', accept: false },
  { name: 'word rule ends at 16 characters', password: 'Zanzibarian#2931!', accept: true },
  { name: 'mixed-case random letters are not a word', password: 'zAnZibAR#2931!', accept: true },
  { name: 'date ddmmyyyy with decoration', password: '01011990Aa!!', accept: false },
  { name: 'date with separators', password: '01/01/1990Aa', accept: false },
  { name: 'ISO date', password: '1990-01-01Aa!', accept: false },
  { name: 'two years', password: '19901990Aa!!', accept: false },

  // M4: keyboard walks.
  { name: 'Zaq12wsxCde3', password: 'Zaq12wsxCde3', accept: false },
  { name: '1qazXSW@3edc', password: '1qazXSW@3edc', accept: false },
  { name: 'ZAQ!2wsxCDE#', password: 'ZAQ!2wsxCDE#', accept: false },
  { name: 'shifted digit row', password: '!@#$%^&*()Aa1', accept: false },
  { name: 'rows from both ends', password: 'qpwoeirutyQ1!', accept: false },
  { name: 'zig-zag between rows', password: 'azsxdcfvgbhn1A', accept: false },
  { name: 'interleaved row and digits', password: 'A1s2d3f4g5h6!', accept: false },
  { name: 'interleaved alphabet and digits', password: '1A2b3C4d5E6f!', accept: false },
  { name: 'Turkish Q row', password: 'Kq7!uıopğü-Tx2', accept: false },
  { name: 'doubled digit sequence', password: '112233445566Aa!', accept: false },
  { name: 'even and odd digits', password: '2468013579Aa!', accept: false },
  { name: 'two short repeated runs are only a warning (L3)', password: 'Kq7aaaTx2bbb', accept: true },

  // Published passphrases and sentences are public, however long they are.
  { name: 'xkcd passphrase', password: 'correct horse battery staple', accept: false, report: true },
  { name: 'xkcd passphrase with hyphens', password: 'correct-horse-battery-staple', accept: false },
  { name: 'xkcd passphrase, capitalised and decorated', password: 'CorrectHorseBatteryStaple1!', accept: false },
  { name: 'xkcd passphrase with underscores and a year', password: 'Correct_Horse_Battery_Staple_2024', accept: false },
  { name: 'xkcd passphrase in leetspeak', password: 'c0rrect h0rse b4ttery st4ple', accept: false },
  { name: 'xkcd passphrase with filler words', password: 'my correct horse battery staple x', accept: false },
  { name: 'English pangram', password: 'the quick brown fox jumps over the lazy dog', accept: false },
  { name: 'quotation', password: 'To be, or not to be: that is the question.', accept: false },
  { name: 'song line', password: 'never gonna give you up', accept: false },
  { name: 'sentence people type', password: 'this is my password', accept: false },
  { name: 'Turkish saying', password: 'ne mutlu türküm diyene', accept: false },
  { name: 'Turkish saying, unaccented and decorated', password: 'Ne Mutlu Turkum Diyene 1923!', accept: false },
  { name: 'Turkish proverb', password: 'Damlaya damlaya göl olur', accept: false },
  { name: 'a published phrase inside much other material is not that phrase', password: 'open sesame plum tangle vortex harbor', accept: true },

  // M7: length beats composition.
  { name: 'lower-case passphrase of 20+ characters', password: 'plum tangle vortex harbor', accept: true, report: true },
  { name: 'lower-case 19 characters still needs three groups', password: 'plumtanglevortexhar', accept: false },
  { name: 'passphraseMinLength 16', password: 'plumtanglevortex', options: { passphraseMinLength: 16 }, accept: true },
  { name: 'passphraseMinLength 30', password: 'plum tangle vortex harbor', options: { passphraseMinLength: 30 }, accept: false },
  { name: 'passphraseMinLength below minLength', options: { minLength: 16, passphraseMinLength: 12 }, setupError: true },
  { name: 'passphraseMinLength not an integer', options: { passphraseMinLength: '20' }, setupError: true },
  { name: 'passphraseMinLength 2000', options: { passphraseMinLength: 2000 }, setupError: true },

  // L2: an accepted password is never labelled weak.
  { name: 'accepted with two warnings is at least medium', password: 'Xaaa9!kLmQw#', accept: true, report: true },
  { name: 'several fields are all reported', password: 'john-smith-Kq7!vTx2', context: { username: 'smith', name: 'John', city: 'Paris' }, accept: false, report: true },
  { name: 'context does not matter when absent from the password', password: 'Xk9$mQ2#vL5@wZ8!', context: { username: 'john_doe', email: 'john.doe@example.com' }, accept: true },
];

// ── Output ──────────────────────────────────────────────────────────────

const problems: string[] = [];

function fail(message: string): void {
  problems.push(message);
}

const jwtVectors = JWT_CASES.map((testCase) => {
  const expected = validateJwtSecret(jwtSecretOf(testCase));
  if (expected.valid !== testCase.accept) fail(`JWT case "${testCase.name}" should have accept=${testCase.accept}`);
  return { ...testCase, expected };
});

const passwordVectors = PASSWORD_CASES.map((testCase) => {
  if (testCase.setupError) {
    let threw = false;
    try {
      validatePassword('Xk9$mQ2#vL5@wZ8!', testCase.context, testCase.options);
    } catch {
      threw = true;
    }
    if (!threw) fail(`password case "${testCase.name}" should be a setup error`);
    return testCase;
  }
  const expected = validatePassword(testCase.password, testCase.context, testCase.options);
  if (expected.valid !== testCase.accept) fail(`password case "${testCase.name}" should have accept=${testCase.accept}`);
  if (expected.valid !== (expected.errors.length === 0)) fail(`password case "${testCase.name}" is inconsistent`);
  if (!expected.valid && expected.score > 39) fail(`password case "${testCase.name}": rejected but scored ${expected.score}`);
  const report = testCase.report
    ? generatePasswordPolicyReport(testCase.password, testCase.context, testCase.options)
    : undefined;
  return { ...testCase, expected, ...(report === undefined ? {} : { expectedReport: report }) };
});

if (problems.length > 0) {
  throw new Error(`generate-auth-vectors: the implementation disagrees with ${problems.length} case(s):\n  ${problems.join('\n  ')}`);
}

const weakCorpus: { jwtSecrets: string[]; passwords: string[] } = JSON.parse(
  readFileSync(new URL('../../../test-vectors/weak-corpus.json', import.meta.url), 'utf8'),
);

const jwtOutput = {
  description:
    'Shared JWT secret vectors, generated by packages/typescript/scripts/generate-auth-vectors.ts. ' +
    'The secret is `secret` (any JSON value), the bytes of `secretHex`, or undefined/None when `secretAbsent` is set. ' +
    'validateJwtSecret / validate_jwt_secret must return `expected` (Python key: estimated_bits). ' +
    'Cases with group "human" are human-made secrets that must all be rejected. ' +
    '`weakCorpusAccepted` lists the entries of weak-corpus.json that are still accepted (known limits). ' +
    '`environment` pins isProductionEnvironment / is_production_environment; `wordLists` pins the SHA-256 of the sorted, newline-joined word lists.',
  wordLists: {
    defaultSecretWordsSha256: sha256OfWords(DEFAULT_SECRET_WORDS),
    fillerWordsSha256: sha256OfWords(FILLER_WORDS),
    dictionaryWordsSha256: sha256OfWords(DICTIONARY_WORDS),
    publishedPhrasesSha256: sha256OfWords(PUBLISHED_PHRASES),
    knownSecretDigestsSha256: sha256OfWords(KNOWN_SECRET_DIGESTS),
    mathConstantDigitsSha256: sha256OfWords(MATH_CONSTANT_DIGITS),
    // Frozen Unicode tables, as one hash per table over its whitespace-separated tokens.
    unicodeTablesSha256: Object.fromEntries(
      Object.entries(unicodeTables)
        .sort(([a], [b]) => (a < b ? -1 : 1))
        .map(([name, table]) => [name, sha256OfWords((table as string).split(/\s+/).filter(Boolean))]),
    ),
  },
  weakCorpusAccepted: weakCorpus.jwtSecrets.filter((secret) => validateJwtSecret(secret).valid),
  environment: ENVIRONMENT_CASES.map((env) => ({ env, production: isProductionEnvironment(env) })),
  cases: jwtVectors,
};

const passwordOutput = {
  description:
    'Shared password policy vectors, generated by packages/typescript/scripts/generate-auth-vectors.ts. ' +
    'validatePassword(password, context, options) / validate_password(password, context, min_length, max_length, require_complexity) ' +
    'must return `expected` (Python key: estimated_bits); `expectedReport` is the text of the report helper; ' +
    'cases with `setupError` must raise for the given options or context. `weakCorpusAccepted` lists the entries of weak-corpus.json that are still accepted (known limits). `commonPasswordsSha256` pins the embedded list (sorted, newline-joined).',
  commonPasswordsSha256: sha256OfWords(COMMON_PASSWORDS),
  weakCorpusAccepted: weakCorpus.passwords.filter((password) => validatePassword(password).valid),
  cases: passwordVectors,
};

for (const [file, output] of [
  ['jwt-secret.json', jwtOutput],
  ['password.json', passwordOutput],
] as const) {
  const target = new URL(`../../../test-vectors/${file}`, import.meta.url);
  writeFileSync(target, `${JSON.stringify(output, null, 2)}\n`);
  console.log(`Wrote ${output.cases.length} cases to ${target.pathname}`);
}
