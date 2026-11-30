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
import { writeFileSync } from 'node:fs';
import { isProductionEnvironment } from '../src/core/errors/environment.js';
import { DEFAULT_SECRET_WORDS, FILLER_WORDS, validateJwtSecret } from '../src/core/auth/jwt-validator.js';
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
    secretHex: '8f1c3a5e7b9d02468ace13579bdf2468f0e1d2c3b4a5968778695a4b3c2d1e0f',
    accept: true,
  },
  { name: '31 random bytes', secretHex: '8f1c3a5e7b9d02468ace13579bdf2468f0e1d2c3b4a5968778695a4b3c2d1e', accept: false },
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
  { name: 'descending alphabet run of 8', secret: 'Zq7pV2mX9cT4hgfedcbaL1wR6yH3dF5gJ0sAuEiO', accept: false },
  { name: 'ascending run of 7 is tolerated', secret: 'Zq7pV2mX9cT4abcdefgL1wR6yH3dF5gJ0sAuEiO', accept: true },
  { name: 'keyboard walk of 8 in upper case', secret: 'Zq7pV2mX9cT4ASDFGHJKL1wR6yH3dF5gJ0sAuEiO', accept: false },
  { name: 'one character is more than half', secret: `${'a'.repeat(33)}Zq7pV2mX9cT4bN8kL1wR6yH3dF5gJ0s`, accept: false },
  { name: 'nine distinct symbols', secret: 'a1b2c3d4ea1c3e2b4d1a3b4c2d4e1b3a4c2e4', accept: false },
  ...HUMAN_MADE_SECRETS.map(
    (secret, index): JwtCase => ({ name: `human-made secret #${index + 1}`, secret, group: 'human', accept: false }),
  ),
];

function jwtSecretOf(testCase: JwtCase): unknown {
  if (testCase.secretAbsent) return undefined;
  if (testCase.secretHex !== undefined) return new Uint8Array(Buffer.from(testCase.secretHex, 'hex'));
  return testCase.secret;
}

const ENVIRONMENT_CASES: Array<Record<string, string>> = [
  {},
  { NODE_ENV: 'production' },
  { NODE_ENV: 'Production' },
  { NODE_ENV: 'development' },
  { NODE_ENV: 'DEVELOPMENT' },
  { NODE_ENV: ' test ' },
  { NODE_ENV: 'dev' },
  { NODE_ENV: 'local' },
  { NODE_ENV: 'staging' },
  { NODE_ENV: '' },
  { ENV: 'dev' },
  { PYTHON_ENV: 'development' },
  { VIBESHIELD_ENV: 'test' },
  { FLASK_ENV: 'development' },
  { NODE_ENV: 'production', ENV: 'dev' },
  { NODE_ENV: 'development', VIBESHIELD_ENV: 'prod' },
  { NODE_ENV: 'staging', VIBESHIELD_ENV: 'local' },
];

// ── Passwords ───────────────────────────────────────────────────────────

interface PasswordCase {
  name: string;
  password?: Json;
  context?: Json;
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
  { name: 'e-mail domain name is ignored', password: 'Kq7!example-Tx2v', context: { email: 'john.doe@example.com' }, accept: true },
  { name: 'two-digit date parts are ignored', password: 'Kq7!vTx2-15-Lm9#', context: { birthDate: '1990-05-15' }, accept: true },
  { name: 'birth year', password: 'Kq7!vTx2-1990-Lm', context: { birthDate: '1990-05-15' }, accept: false },
  { name: 'username with separators', password: 'JDoe-2025-xyzK!', context: { username: 'j.doe' }, accept: false },
  { name: 'leetspeak username', password: '4lice-2025-xyzK!', context: { username: 'alice' }, accept: false },
  { name: 'reversed username', password: 'ecila-2025-xyzK!', context: { username: 'alice' }, accept: false },
  { name: 'numeric username', password: 'Zk-90417-xyzK!w', context: { username: 90417 }, accept: false },
  { name: 'non-string context values are ignored', password: 'Xk9$mQ2#vL5@wZ8!', context: { username: ['Xk9$'], email: null, name: { a: 1 } }, accept: true },
  { name: 'several fields are all reported', password: 'john-smith-Kq7!vTx2', context: { username: 'smith', name: 'John', city: 'Paris' }, accept: false, report: true },
  { name: 'context does not matter when absent from the password', password: 'Xk9$mQ2#vL5@wZ8!', context: { username: 'john_doe', email: 'john.doe@example.com' }, accept: true },
];

// ── Output ──────────────────────────────────────────────────────────────

function fail(message: string): never {
  throw new Error(`generate-auth-vectors: ${message}`);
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
      validatePassword('Xk9$mQ2#vL5@wZ8!', undefined, testCase.options);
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

const jwtOutput = {
  description:
    'Shared JWT secret vectors, generated by packages/typescript/scripts/generate-auth-vectors.ts. ' +
    'The secret is `secret` (any JSON value), the bytes of `secretHex`, or undefined/None when `secretAbsent` is set. ' +
    'validateJwtSecret / validate_jwt_secret must return `expected` (Python key: estimated_bits). ' +
    'Cases with group "human" are human-made secrets that must all be rejected. ' +
    '`environment` pins isProductionEnvironment / is_production_environment; `wordLists` pins the SHA-256 of the sorted, newline-joined word lists.',
  wordLists: {
    defaultSecretWordsSha256: sha256OfWords(DEFAULT_SECRET_WORDS),
    fillerWordsSha256: sha256OfWords(FILLER_WORDS),
  },
  environment: ENVIRONMENT_CASES.map((env) => ({ env, production: isProductionEnvironment(env) })),
  cases: jwtVectors,
};

const passwordOutput = {
  description:
    'Shared password policy vectors, generated by packages/typescript/scripts/generate-auth-vectors.ts. ' +
    'validatePassword(password, context, options) / validate_password(password, context, min_length, max_length, require_complexity) ' +
    'must return `expected` (Python key: estimated_bits); `expectedReport` is the text of the report helper; ' +
    'cases with `setupError` must raise for the given options. `commonPasswordsSha256` pins the embedded list (sorted, newline-joined).',
  commonPasswordsSha256: sha256OfWords(COMMON_PASSWORDS),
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
