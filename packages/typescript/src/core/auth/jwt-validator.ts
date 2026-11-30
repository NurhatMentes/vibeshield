/**
 * VibeShield JWT Secret Key Validator
 *
 * Judges whether an HMAC signing secret is usable: long enough for HS256 and not
 * guessable. It accepts essentially every cryptographically random secret of adequate
 * length (base64, base64url, hex, UUIDs, raw bytes) and rejects defaults, placeholders,
 * keyboard walks, sequences and low-diversity values.
 *
 * It is a heuristic: it cannot prove that a secret is random. A long passphrase made of
 * words this module does not know passes. Generate secrets with a CSPRNG.
 *
 * The secret, or any part of it, is never placed in a message. This module performs
 * validation only; it does NOT encode or decode JWT tokens.
 *
 * Zero external dependencies. All checks are linear in the input length.
 */

import { COMMON_PASSWORDS } from './common-passwords.js';
import {
  asciiLower,
  buildWordLookup,
  estimateStrengthBits,
  findSequenceRuns,
  fromCodePoints,
  repeatsShortUnit,
  symbolStatistics,
  toCodePoints,
  wordCoverage,
} from './secret-heuristics.js';

/** Result of a JWT secret validation check. */
export interface JwtValidationResult {
  /** Whether the secret passes all mandatory checks. */
  valid: boolean;
  /** Critical issues that must be fixed (blocks usage). */
  errors: string[];
  /** Non-critical observations the developer should review. */
  warnings: string[];
  /**
   * Upper bound of the brute-force strength: length x log2(character pool).
   * It describes a random secret of this shape; it does not measure guessability.
   */
  estimatedBits: number;
}

/** HS256 needs a key of at least 256 bits (RFC 7518, section 3.2). */
export const JWT_MIN_SECRET_BYTES = 32;
/** Longer inputs are rejected unread so every check stays cheap. */
export const JWT_MAX_SECRET_LENGTH = 4096;

const MIN_DISTINCT_SYMBOLS = 10;
const MIN_RUN_LENGTH = 8;
const MIN_RESIDUE_AFTER_DEFAULT_WORDS = 16;
const MIN_ERROR_FREE_BITS = 128;
const RECOMMENDED_BITS = 256;

export const JWT_SECRET_MESSAGES = Object.freeze({
  undefined: 'JWT secret is undefined. Provide a secret via environment variable.',
  unsupportedType: 'JWT secret must be a string or a byte array.',
  empty: 'JWT secret is empty or contains only whitespace.',
  tooLong: 'JWT secret exceeds the maximum supported length of 4096 characters.',
  tooShort: 'JWT secret is too short. HS256 requires at least 32 bytes (256 bits) of key material.',
  defaultValue:
    'JWT secret is built from a well-known default or placeholder value. Use a cryptographically random secret.',
  commonWords: 'JWT secret is mostly made of common words or passwords.',
  lowDiversity: 'JWT secret has too little character diversity.',
  repeatedUnit: 'JWT secret repeats a short unit.',
  sequence: 'JWT secret contains a keyboard walk or a long sequential run.',
  lowStrength: 'JWT secret has an estimated strength below 128 bits.',
  belowRecommended:
    'JWT secret has an estimated strength below 256 bits. Prefer 32 or more random bytes, e.g. openssl rand -base64 48.',
});

/**
 * Defaults and placeholders that tutorials, libraries and AI code generators hardcode.
 * Compared after normalisation (ASCII lower case, separators removed), by containment.
 */
export const DEFAULT_SECRET_WORDS: ReadonlyArray<string> = byLengthDescending([
  'secret', 'password', 'passwd', 'passphrase', 'qwerty', 'admin', 'root',
  'jwtsecret', 'jwtkey', 'tokensecret', 'authsecret', 'mysecret', 'mysecretkey', 'secretkey', 'supersecret',
  'topsecret', 'notasecret', 'changeme', 'changeit', 'changethis', 'test', 'testing', 'default', 'example',
  'placeholder', 'yoursecrethere', 'yoursecretkey', 'your256bitsecret', 'replaceme', 'replacethis', 'todo',
  'fixme', 'apikey', 'keyboardcat', 'letmein', 'welcome', 'sample', 'demo', 'dummy', 'insecure', 'temp',
  'foobar', 'hunter2', 'iloveyou', 'lorem', 'ipsum', 'donotuse', 'shhh', 'whatever', 'donttell',
]);

/** Glue words that add nothing once a default word is present. Only removed in that case. */
export const FILLER_WORDS: ReadonlyArray<string> = byLengthDescending([
  'jwt', 'json', 'web', 'token', 'tokens', 'key', 'keys', 'my', 'your', 'our', 'the', 'this', 'that', 'is',
  'it', 'for', 'and', 'of', 'to', 'in', 'on', 'very', 'long', 'strong', 'secure', 'security', 'random',
  'string', 'should', 'must', 'be', 'at', 'least', 'bits', 'bit', 'bytes', 'byte', 'chars', 'characters',
  'char', 'app', 'application', 'api', 'prod', 'production', 'dev', 'development', 'staging', 'local', 'env',
  'hs256', 'hs384', 'hs512', 'hmac', 'sha256', 'signing', 'sign', 'signature', 'auth', 'authentication',
  'please', 'here', 'value', 'private', 'public', 'super', 'ultra', 'mega', 'top', 'new', 'old', 'use',
  'used', 'not', 'do', 'dont', 'change', 'me', 'replace', 'with', 'real', 'one', 'generate', 'generated',
  'ever', 'never', 'guess', 'nobody', 'will', 'can', 'you', 'project', 'company', 'server', 'backend', 'node',
  'express', 'django', 'flask', 'fastapi', 'nextjs', 'service', 'user', 'users', 'session', 'access',
  'refresh', 'encryption', 'encrypt', 'hash', 'salt', 'pepper', 'code', 'pass', 'phrase', 'word', 'safe',
  'unique', 'enough', 'hard', 'impossible', 'complex', 'before', 'deploy', 'deployment', 'later', 'now',
]);

const COMMON_WORD_LOOKUP = buildWordLookup(COMMON_PASSWORDS);

const ASCII_WHITESPACE: ReadonlySet<number> = new Set([0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20]);
const WORD_REMOVED = ' ';

function byLengthDescending(words: string[]): string[] {
  // Uzun kelimeler önce silinir; aksi halde "secret", "supersecret"i parçalar.
  return [...words].sort((a, b) => b.length - a.length || (a < b ? -1 : a > b ? 1 : 0));
}

function removeWords(text: string, words: ReadonlyArray<string>): string {
  let out = text;
  for (const word of words) {
    if (out.includes(word)) out = out.split(word).join(WORD_REMOVED);
  }
  return out;
}

/** True when what is left after removing default words, glue words, digits and separators is too short. */
function isBuiltFromDefaultValue(lowerCodePoints: ReadonlyArray<number>): boolean {
  // Ayırıcılar (ASCII noktalama, boşluk, kontrol) atılır; harf, rakam ve ASCII dışı kalır.
  const compact = fromCodePoints(
    lowerCodePoints.filter((cp) => cp > 0x7f || (cp >= 0x61 && cp <= 0x7a) || (cp >= 0x30 && cp <= 0x39)),
  );
  const withoutDefaults = removeWords(compact, DEFAULT_SECRET_WORDS);
  if (withoutDefaults === compact) return false;
  const withoutFillers = removeWords(withoutDefaults, FILLER_WORDS);
  let residue = 0;
  for (const ch of withoutFillers) {
    const cp = ch.codePointAt(0) as number;
    if (ch !== WORD_REMOVED && !(cp >= 0x30 && cp <= 0x39)) residue++;
  }
  return residue < MIN_RESIDUE_AFTER_DEFAULT_WORDS;
}

function failure(message: string): JwtValidationResult {
  return { valid: false, errors: [message], warnings: [], estimatedBits: 0 };
}

interface SecretSymbols {
  codePoints: number[];
  byteLength: number;
  /** Raw bytes outside printable ASCII: every byte can take all 256 values. */
  binary: boolean;
}

function readSecret(secret: unknown): SecretSymbols | JwtValidationResult {
  if (typeof secret === 'string') {
    // O(1) ön kontrol: bir kod noktası en çok iki UTF-16 birimi tutar.
    if (secret.length > JWT_MAX_SECRET_LENGTH * 2) return failure(JWT_SECRET_MESSAGES.tooLong);
    const codePoints = toCodePoints(secret);
    if (codePoints.length > JWT_MAX_SECRET_LENGTH) return failure(JWT_SECRET_MESSAGES.tooLong);
    return { codePoints, byteLength: new TextEncoder().encode(secret).length, binary: false };
  }
  if (secret instanceof Uint8Array) {
    if (secret.length > JWT_MAX_SECRET_LENGTH) return failure(JWT_SECRET_MESSAGES.tooLong);
    const codePoints = Array.from(secret);
    return { codePoints, byteLength: secret.length, binary: codePoints.some((byte) => byte < 0x20 || byte > 0x7e) };
  }
  return failure(JWT_SECRET_MESSAGES.unsupportedType);
}

/**
 * Validates a JWT HMAC secret.
 *
 * Rules (identical in the Python implementation, pinned by `test-vectors/jwt-secret.json`):
 * - `string` or bytes (`Uint8Array` / `Buffer`); any other type is a validation error, never a throw
 * - at most 4096 characters; at least 32 bytes (UTF-8) of key material
 * - not built from a known default or placeholder value, not mostly made of common passwords
 * - at least 10 distinct symbols, no symbol making up more than half, no repeated unit
 * - no keyboard walk or ascending/descending run of 8 or more
 * - estimated strength of at least 128 bits (a warning below 256)
 *
 * @param secret - The secret to validate.
 * @returns A {@link JwtValidationResult}; messages never contain the secret.
 */
export function validateJwtSecret(secret: unknown): JwtValidationResult {
  if (secret === undefined || secret === null) return failure(JWT_SECRET_MESSAGES.undefined);

  const read = readSecret(secret);
  if ('valid' in read) return read;
  const { codePoints, byteLength, binary } = read;

  if (codePoints.every((cp) => ASCII_WHITESPACE.has(cp))) return failure(JWT_SECRET_MESSAGES.empty);

  const errors: string[] = [];
  const warnings: string[] = [];
  const estimatedBits = binary ? byteLength * 8 : estimateStrengthBits(codePoints);
  const lower = asciiLower(codePoints);

  if (byteLength < JWT_MIN_SECRET_BYTES) errors.push(JWT_SECRET_MESSAGES.tooShort);
  if (isBuiltFromDefaultValue(lower)) errors.push(JWT_SECRET_MESSAGES.defaultValue);
  // Sık kullanılan parolaların art arda dizilmesi ("dragonmonkeyfootball...") uzun ama tahmin edilebilirdir.
  const lowerChars = lower.map((cp) => String.fromCodePoint(cp));
  if (wordCoverage(lowerChars, COMMON_WORD_LOOKUP) * 2 >= lowerChars.length) errors.push(JWT_SECRET_MESSAGES.commonWords);

  const { distinct, maxCount } = symbolStatistics(codePoints);
  if (distinct < MIN_DISTINCT_SYMBOLS || maxCount * 2 > codePoints.length) {
    errors.push(JWT_SECRET_MESSAGES.lowDiversity);
  }
  if (repeatsShortUnit(codePoints)) errors.push(JWT_SECRET_MESSAGES.repeatedUnit);

  const runs = findSequenceRuns(lower, { alphabet: MIN_RUN_LENGTH, digits: MIN_RUN_LENGTH, keyboard: MIN_RUN_LENGTH });
  if (runs.length > 0) errors.push(JWT_SECRET_MESSAGES.sequence);

  if (estimatedBits < MIN_ERROR_FREE_BITS) errors.push(JWT_SECRET_MESSAGES.lowStrength);
  else if (estimatedBits < RECOMMENDED_BITS) warnings.push(JWT_SECRET_MESSAGES.belowRecommended);

  return { valid: errors.length === 0, errors, warnings, estimatedBits };
}
