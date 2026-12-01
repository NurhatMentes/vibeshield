/**
 * VibeShield JWT Secret Key Validator
 *
 * Judges whether an HMAC signing secret is usable: long enough for HS256 and not
 * guessable. It accepts essentially every cryptographically random secret of adequate
 * length (base64, base64url, base32, base58, hex, UUIDs, raw bytes, also behind a prefix
 * such as `sk_test_`) and rejects published example values, defaults, placeholders,
 * sentences, keyboard walks, sequences and other regular patterns.
 *
 * It is a heuristic: it cannot prove that a secret is random. A long passphrase made of
 * words this module does not know passes. Generate secrets with a CSPRNG.
 *
 * The secret, or any part of it, is never placed in a message. This module performs
 * validation only; it does NOT encode or decode JWT tokens.
 *
 * Every check is linear in the input length, which is capped at 4096 characters.
 */

import { createHash } from 'node:crypto';
import { COMMON_PASSWORDS } from './common-passwords.js';
import { KNOWN_SECRET_DIGESTS, MATH_CONSTANT_DIGITS } from './known-secret-digests.js';
import { compactSkeletonOf, PUBLISHED_PHRASE_LOOKUP } from './published-phrase-lookup.js';
import {
  buildWordLookup,
  collapseUniformRepeats,
  coverWithWords,
  deinterleave,
  estimateStrengthBits,
  findConstantStepRuns,
  findSameSymbolRuns,
  findSequenceRuns,
  keyboardWalkStatistics,
  repeatsShortUnit,
  symbolStatistics,
  SymbolRun,
  toCodePoints,
  unshiftKeys,
} from './secret-heuristics.js';
import { isSkeletonAlphanumeric, lowerCodePoint, skeletonOf } from './text-folding.js';
import { DICTIONARY_WORDS } from './word-dictionary.js';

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

const MIN_ERROR_FREE_BITS = 128;
const RECOMMENDED_BITS = 256;
/** length x log2(distinct symbols) below this is too little variety for any encoding. */
const MIN_VARIETY_BITS = 90;
const MIN_PLAIN_WORD_LENGTH = 4;
const MIN_LEET_WORD_LENGTH = 5;
const MIN_STRUCTURE_LENGTH = 8;
const MIN_DECODED_TEXT_LENGTH = 6;
const MIN_WALK_SHARE_LENGTH = 16;
const MIN_ADJACENT_SHARE_LENGTH = 24;
const FREE_CASE_WORD_LENGTH = 8;
const MIN_WORDS_FOR_SHORT_TOKENS = 2;
const MIN_CONSTANT_DIGITS = 16;
const MAX_UUID_CANDIDATES = 8;
const UUID_LENGTH = 36;

export const JWT_SECRET_MESSAGES = Object.freeze({
  undefined: 'JWT secret is undefined. Provide a secret via environment variable.',
  unsupportedType: 'JWT secret must be a string or a byte array.',
  keyObject: 'JWT secret is a key object. Validate the raw secret before creating the key from it.',
  empty: 'JWT secret is empty or contains only whitespace.',
  tooLong: 'JWT secret exceeds the maximum supported length of 4096 characters.',
  tooShort: 'JWT secret is too short. HS256 requires at least 32 bytes (256 bits) of key material.',
  publicValue: 'JWT secret is a published example value, a published phrase or a digest of a common password.',
  encodedGuessable: 'JWT secret is an encoding of a guessable value.',
  defaultValue:
    'JWT secret is built from a well-known default or placeholder value. Use a cryptographically random secret.',
  commonWords: 'JWT secret is mostly made of dictionary words or common passwords.',
  lowDiversity: 'JWT secret has too little character diversity.',
  repeatedUnit: 'JWT secret repeats a short unit.',
  sequence: 'JWT secret contains a keyboard walk, a sequence or another regular pattern.',
  lowStrength: 'JWT secret has an estimated strength below 128 bits.',
  belowRecommended:
    'JWT secret has an estimated strength below 256 bits. Prefer 32 or more random bytes, e.g. openssl rand -base64 48.',
});

/**
 * Defaults and placeholders that tutorials, libraries and AI code generators hardcode.
 * A secret in which one of them occurs is reported as built from a default value when what
 * remains outside the recognised words is worth less than 128 bits.
 */
export const DEFAULT_SECRET_WORDS: ReadonlyArray<string> = [
  'secret', 'password', 'passwd', 'passphrase', 'qwerty', 'admin', 'root',
  'jwtsecret', 'jwtkey', 'tokensecret', 'authsecret', 'mysecret', 'mysecretkey', 'secretkey', 'supersecret',
  'topsecret', 'notasecret', 'changeme', 'changeit', 'changethis', 'test', 'testing', 'default', 'example',
  'placeholder', 'yoursecrethere', 'yoursecretkey', 'your256bitsecret', 'replaceme', 'replacethis', 'todo',
  'fixme', 'apikey', 'keyboardcat', 'letmein', 'welcome', 'sample', 'demo', 'dummy', 'insecure', 'temp',
  'foobar', 'hunter2', 'iloveyou', 'lorem', 'ipsum', 'donotuse', 'shhh', 'whatever', 'donttell', 'openssl',
  'localhost', 'gizli', 'anahtar', 'sifre', 'parola', 'degistir',
];

/** Glue words of hand-written secrets. They count as recognised words, like the dictionary. */
export const FILLER_WORDS: ReadonlyArray<string> = [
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
];

// ── Word lists ──────────────────────────────────────────────────────────

const HEX_ONLY = /^[0-9a-f]+$/;
const DEFAULT_WORD_SET: ReadonlySet<string> = new Set(DEFAULT_SECRET_WORDS);

/**
 * Words made only of hexadecimal digits ("dead", "123456", "abc") are left out: they occur in
 * random hex secrets by chance and would count against them.
 */
const RECOGNISED_WORDS: ReadonlyArray<string> = [
  ...new Set([...DEFAULT_SECRET_WORDS, ...FILLER_WORDS, ...COMMON_PASSWORDS, ...DICTIONARY_WORDS]),
].filter((word) => !HEX_ONLY.test(word));

const PLAIN_LOOKUP = buildWordLookup(RECOGNISED_WORDS.filter((word) => word.length >= MIN_PLAIN_WORD_LENGTH));
const LEET_LOOKUP = buildWordLookup(RECOGNISED_WORDS.filter((word) => word.length >= MIN_LEET_WORD_LENGTH));
/** Short words only count as a whole separator-delimited token. */
const TOKEN_WORDS: ReadonlySet<string> = new Set(RECOGNISED_WORDS.filter((word) => word.length < MIN_PLAIN_WORD_LENGTH));

/** A leetspeak match must contain a letter that cannot occur in a hex string. */
function hasNonHexLetter(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code >= 0x67 && code <= 0x7a) return true;
  }
  return false;
}

interface WordFinding {
  /** A word was recognised and what is left is worth less than 128 bits. */
  guessable: boolean;
  usesDefaultWord: boolean;
}

/** all lower, ALL UPPER or Capitalised: how a person writes a word; random text rarely does. */
function hasSimpleCase(codePoints: ReadonlyArray<number>, start: number, end: number): boolean {
  let upper = 0;
  let lower = 0;
  let firstLetterUpper = false;
  for (let i = start; i < end; i++) {
    const isUpper = isAsciiUpper(codePoints[i]);
    if (!isUpper && !isAsciiLower(codePoints[i])) continue;
    if (upper + lower === 0) firstLetterUpper = isUpper;
    if (isUpper) upper++;
    else lower++;
  }
  return upper === 0 || lower === 0 || (upper === 1 && firstLetterUpper);
}

function findWordWeakness(codePoints: ReadonlyArray<number>): WordFinding {
  const chars = skeletonOf(codePoints);
  const n = chars.length;
  // Katlama uzunluğu değiştirmediyse (olağan durum) özgün yazım konum konum bilinir.
  const sameLength = n === codePoints.length;
  const { covered, words } = coverWithWords(chars, {
    plain: PLAIN_LOOKUP,
    leet: LEET_LOOKUP,
    allowed: (start, end, original, leet) =>
      (!leet || hasNonHexLetter(original)) &&
      (end - start >= FREE_CASE_WORD_LENGTH || !sameLength || hasSimpleCase(codePoints, start, end)),
  });
  if (words.length === 0) return { guessable: false, usesDefaultWord: false };

  // Kısa kelimeler ("to", "be", "the") yalnızca ayırıcılarla çevrili tam bir parça olduklarında sayılır.
  // Büyük harfle başlayan parçalar ("IsAGoodBoy") da ayrı parça sayılır; bunun için özgün yazım gerekir.
  // Rastgele metinde de kısa parçalar çıkar; bu yüzden yalnızca en az iki kelime tanındıysa bakılır.
  const shortTokens = words.length >= MIN_WORDS_FOR_SHORT_TOKENS;
  const startsCamelWord = (i: number): boolean =>
    sameLength &&
    i > 0 &&
    isAsciiUpper(codePoints[i]) &&
    (!isAsciiUpper(codePoints[i - 1]) || (i + 1 < n && isAsciiLower(codePoints[i + 1])));
  let tokenStart = -1;
  for (let i = 0; i <= n; i++) {
    const alphanumeric = i < n && isSkeletonAlphanumeric(chars[i]);
    if (tokenStart >= 0 && (!alphanumeric || startsCamelWord(i))) {
      if (shortTokens && i - tokenStart < MIN_PLAIN_WORD_LENGTH && TOKEN_WORDS.has(chars.slice(tokenStart, i).join(''))) {
        for (let j = tokenStart; j < i; j++) covered[j] = true;
      }
      tokenStart = -1;
    }
    if (alphanumeric && tokenStart < 0) tokenStart = i;
  }
  // Kalan kısım özgün yazımıyla ölçülür (büyük/küçük harf ayrımı korunur).
  const symbolAt = (index: number): number => (sameLength ? codePoints[index] : (chars[index].codePointAt(0) as number));

  // Tanınan bir kelimeye (veya metnin ucuna) değen ayırıcılar da tanınmış sayılır.
  const residue: number[] = [];
  let i = 0;
  while (i < n) {
    if (isSkeletonAlphanumeric(chars[i])) {
      if (!covered[i]) residue.push(symbolAt(i));
      i++;
      continue;
    }
    let end = i;
    while (end < n && !isSkeletonAlphanumeric(chars[end])) end++;
    const touchesWord = i === 0 || end === n || covered[i - 1] || covered[end];
    if (!touchesWord) for (let j = i; j < end; j++) residue.push(symbolAt(j));
    i = end;
  }
  return {
    guessable: estimateStrengthBits(residue) < MIN_ERROR_FREE_BITS,
    usesDefaultWord: words.some((word) => DEFAULT_WORD_SET.has(word)),
  };
}

// ── Regular structure ───────────────────────────────────────────────────

interface StructureFinding {
  repeated: boolean;
  patterned: boolean;
}

function mapHalfRuns(runs: ReadonlyArray<SymbolRun>, offset: number, covered: boolean[]): void {
  for (const run of runs) for (let i = 0; i < run.length; i++) covered[(run.start + i) * 2 + offset] = true;
}

/**
 * Looks for regularity in one view of the secret (its text, its text without separators, or
 * the bytes it encodes). The run lengths that count scale with the number of distinct symbols,
 * so a long all-digit or all-hex random string is not penalised for its small alphabet.
 */
function analyseStructure(view: ReadonlyArray<number>, isText: boolean): StructureFinding {
  const n = view.length;
  if (n < MIN_STRUCTURE_LENGTH) return { repeated: false, patterned: false };
  const { distinct } = symbolStatistics(view);
  const longRun = distinct >= 33 ? 8 : distinct >= 11 ? 10 : 12;
  const coverRun = distinct > 16 ? 4 : 5;
  const minimum = { alphabet: coverRun, digits: coverRun, keyboard: coverRun };

  const covered = new Array<boolean>(n).fill(false);
  let longest = 0;
  const runsOf = (symbols: ReadonlyArray<number>): SymbolRun[] => [
    ...(isText ? findSequenceRuns(symbols, minimum) : []),
    ...findConstantStepRuns(symbols, coverRun),
    ...findSameSymbolRuns(symbols, coverRun),
  ];
  for (const run of runsOf(view)) {
    if (run.length > longest) longest = run.length;
    for (let i = run.start; i < run.start + run.length; i++) covered[i] = true;
  }
  // "a1b2c3d4": çift ve tek konumlar ayrı ayrı birer dizidir.
  deinterleave(view).forEach((half, offset) => {
    const runs = runsOf(half);
    for (const run of runs) if (run.length > longest) longest = run.length;
    mapHalfRuns(runs, offset, covered);
  });
  let coveredCount = 0;
  for (const flag of covered) if (flag) coveredCount++;

  let patterned = longest >= longRun || coveredCount * 2 >= n;
  if (!patterned && isText) {
    const walk = keyboardWalkStatistics(view);
    // Uzun bir tuş yürüyüşü, geçişlerin üçte ikisinin komşu tuşlara gitmesi ya da tek bir harf sırasına sıkışma (klavye ezmesi).
    patterned =
      walk.longestWalk >= (distinct <= 10 ? 16 : 12) ||
      (n >= MIN_ADJACENT_SHARE_LENGTH && walk.adjacentTransitions * 3 >= (n - 1) * 2) ||
      (n >= MIN_WALK_SHARE_LENGTH && walk.sameRowSymbols * 10 >= n * 9);
  }
  let repeated = repeatsShortUnit(view);
  if (!patterned && !repeated) {
    // "aabbccdd": her simge k kez yazılmış; tek katı incelenir.
    const collapsed = collapseUniformRepeats(view);
    if (collapsed) {
      const inner = analyseStructure(collapsed, isText);
      patterned = inner.patterned;
      repeated = inner.repeated;
    }
  }
  return { repeated, patterned };
}

// ── Encoded content ─────────────────────────────────────────────────────

function isAsciiUpper(cp: number): boolean {
  return cp >= 0x41 && cp <= 0x5a;
}

function isAsciiLower(cp: number): boolean {
  return cp >= 0x61 && cp <= 0x7a;
}

function isAsciiDigit(cp: number): boolean {
  return cp >= 0x30 && cp <= 0x39;
}

function isAsciiAlphanumeric(cp: number): boolean {
  return (cp >= 0x30 && cp <= 0x39) || (cp >= 0x61 && cp <= 0x7a) || (cp >= 0x41 && cp <= 0x5a);
}

function hexValue(cp: number): number {
  if (cp >= 0x30 && cp <= 0x39) return cp - 0x30;
  if (cp >= 0x61 && cp <= 0x66) return cp - 0x57;
  if (cp >= 0x41 && cp <= 0x46) return cp - 0x37;
  return -1;
}

/** Bytes of a text that is entirely hexadecimal (even length), else `undefined`. */
function decodeHex(codePoints: ReadonlyArray<number>): number[] | undefined {
  if (codePoints.length < 16 || codePoints.length % 2 !== 0) return undefined;
  const out: number[] = [];
  for (let i = 0; i < codePoints.length; i += 2) {
    const high = hexValue(codePoints[i]);
    const low = hexValue(codePoints[i + 1]);
    if (high < 0 || low < 0) return undefined;
    out.push(high * 16 + low);
  }
  return out;
}

function base64Value(cp: number): number {
  if (cp >= 0x41 && cp <= 0x5a) return cp - 0x41;
  if (cp >= 0x61 && cp <= 0x7a) return cp - 0x61 + 26;
  if (cp >= 0x30 && cp <= 0x39) return cp - 0x30 + 52;
  if (cp === 0x2b || cp === 0x2d) return 62;
  if (cp === 0x2f || cp === 0x5f) return 63;
  return -1;
}

/** Bytes of a text that is entirely base64 or base64url (padding optional), else `undefined`. */
function decodeBase64(codePoints: ReadonlyArray<number>): number[] | undefined {
  let end = codePoints.length;
  while (end > 0 && codePoints[end - 1] === 0x3d && codePoints.length - end < 2) end--;
  if (end < 16 || end % 4 === 1) return undefined;
  const out: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < end; i++) {
    const value = base64Value(codePoints[i]);
    if (value < 0) return undefined;
    buffer = ((buffer << 6) | value) & 0xffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
    }
  }
  return out;
}

function isPrintableText(bytes: ReadonlyArray<number>): boolean {
  return bytes.length >= MIN_DECODED_TEXT_LENGTH && bytes.every((byte) => byte >= 0x20 && byte <= 0x7e);
}

// ── Published values and digests ────────────────────────────────────────

const DIGEST_ALGORITHMS: ReadonlyArray<string> = ['md5', 'sha1', 'sha256', 'sha512'];
const DIGEST_HEX_LENGTHS: ReadonlySet<number> = new Set([32, 40, 64, 128]);
const DIGEST_BASE64_LENGTHS: ReadonlySet<number> = new Set([22, 24, 27, 28, 43, 44, 86, 88]);
const SINGLE_CHARACTERS = Array.from('abcdefghijklmnopqrstuvwxyz0123456789');

let commonDigests: Set<string> | undefined;

/**
 * Digests (hex, and base64 without padding) of the empty string, of single characters and of every
 * recognised word. Computed on first use and only for secrets that have the shape of a digest.
 */
function digestsOfCommonValues(): Set<string> {
  if (commonDigests) return commonDigests;
  const digests = new Set<string>();
  const inputs = new Set<string>(['', ...SINGLE_CHARACTERS, ...COMMON_PASSWORDS, ...DEFAULT_SECRET_WORDS, ...DICTIONARY_WORDS]);
  for (const algorithm of DIGEST_ALGORITHMS) {
    try {
      for (const input of inputs) {
        const digest = createHash(algorithm).update(input, 'utf8').digest();
        digests.add(digest.toString('hex'));
        digests.add(digest.toString('base64').replace(/=+$/, ''));
      }
    } catch {
      // Bu çalışma zamanında algoritma yok (ör. FIPS kipinde md5); diğerleri yine denetlenir.
    }
  }
  commonDigests = digests;
  return digests;
}

function asciiLowerText(codePoints: ReadonlyArray<number>): string {
  let out = '';
  for (const cp of codePoints) out += String.fromCodePoint(cp >= 0x41 && cp <= 0x5a ? cp + 0x20 : cp);
  return out;
}

/** Fragments that only occur in well-known public material (JWT header, SSH and PEM framing). */
const PUBLIC_FRAGMENTS: ReadonlyArray<string> = ['eyjhbgcioi', 'aaaab3nzac1yc2e', '-----begin'];

function isKnownDigest(lowered: string): boolean {
  return KNOWN_SECRET_DIGESTS.has(createHash('sha256').update(lowered, 'utf8').digest('hex'));
}

function isUuidAt(codePoints: ReadonlyArray<number>, start: number): boolean {
  for (let i = 0; i < UUID_LENGTH; i++) {
    const cp = codePoints[start + i];
    const dash = i === 8 || i === 13 || i === 18 || i === 23;
    if (dash ? cp !== 0x2d : hexValue(cp) < 0) return false;
  }
  return true;
}

/** A published example UUID is still published when something is written around it. */
function containsPublishedUuid(codePoints: ReadonlyArray<number>, lowered: string): boolean {
  let candidates = 0;
  for (let i = 0; i + UUID_LENGTH <= codePoints.length && candidates < MAX_UUID_CANDIDATES; i++) {
    if (codePoints[i + 8] !== 0x2d || !isUuidAt(codePoints, i)) continue;
    candidates++;
    if (isKnownDigest(lowered.substring(i, i + UUID_LENGTH))) return true;
  }
  return false;
}

/** Digits of pi, e and other constants, with or without punctuation between them. */
function isMathConstant(codePoints: ReadonlyArray<number>): boolean {
  let digits = '';
  for (const cp of codePoints) {
    if (isAsciiDigit(cp)) digits += String.fromCharCode(cp);
    else if (cp > 0x7f || isAsciiAlphanumeric(cp)) return false;
  }
  return digits.length >= MIN_CONSTANT_DIGITS && MATH_CONSTANT_DIGITS.some((constant) => constant.includes(digits));
}

/**
 * A published passphrase or sentence (matched on the folded text without separators, also in
 * leetspeak) with less than 128 bits of other material around it.
 */
function isPublishedPhrase(codePoints: ReadonlyArray<number>): boolean {
  const chars = compactSkeletonOf(codePoints);
  const { covered, words } = coverWithWords(chars, { plain: PUBLISHED_PHRASE_LOOKUP, leet: PUBLISHED_PHRASE_LOOKUP });
  if (words.length === 0) return false;
  const residue: number[] = [];
  chars.forEach((ch, index) => {
    if (!covered[index]) residue.push(ch.codePointAt(0) as number);
  });
  return estimateStrengthBits(residue) < MIN_ERROR_FREE_BITS;
}

function isPublishedValue(codePoints: ReadonlyArray<number>): boolean {
  const lowered = asciiLowerText(codePoints);
  if (isKnownDigest(lowered)) return true;
  if (isPublishedPhrase(codePoints)) return true;
  if (PUBLIC_FRAGMENTS.some((fragment) => lowered.includes(fragment))) return true;
  if (codePoints.every((cp) => cp <= 0xffff) && containsPublishedUuid(codePoints, lowered)) return true;
  if (isMathConstant(codePoints)) return true;
  const n = codePoints.length;
  if (DIGEST_HEX_LENGTHS.has(n) && decodeHex(codePoints) && digestsOfCommonValues().has(lowered)) return true;
  if (DIGEST_BASE64_LENGTHS.has(n) && codePoints.every((cp) => cp === 0x3d || base64Value(cp) >= 0)) {
    let text = '';
    for (const cp of codePoints) {
      if (cp !== 0x3d) text += cp === 0x2d ? '+' : cp === 0x5f ? '/' : String.fromCodePoint(cp);
    }
    return digestsOfCommonValues().has(text);
  }
  return false;
}

// ── Reading the input ───────────────────────────────────────────────────

const ASCII_WHITESPACE: ReadonlySet<number> = new Set([0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20]);

function failure(message: string): JwtValidationResult {
  return { valid: false, errors: [message], warnings: [], estimatedBits: 0 };
}

interface SecretSymbols {
  codePoints: number[];
  byteLength: number;
  /** Raw bytes outside printable ASCII: every byte can take all 256 values. */
  binary: boolean;
}

function isKeyObject(secret: unknown): boolean {
  if (secret === null || typeof secret !== 'object') return false;
  const tag = Object.prototype.toString.call(secret);
  return tag === '[object KeyObject]' || tag === '[object CryptoKey]';
}

function bytesOf(secret: unknown): Uint8Array | undefined {
  if (secret instanceof Uint8Array) return secret;
  if (ArrayBuffer.isView(secret)) return new Uint8Array(secret.buffer, secret.byteOffset, secret.byteLength);
  if (secret instanceof ArrayBuffer) return new Uint8Array(secret);
  if (typeof SharedArrayBuffer !== 'undefined' && secret instanceof SharedArrayBuffer) return new Uint8Array(secret);
  return undefined;
}

function readSecret(secret: unknown): SecretSymbols | JwtValidationResult {
  if (typeof secret === 'string') {
    // O(1) ön kontrol: bir kod noktası en çok iki UTF-16 birimi tutar.
    if (secret.length > JWT_MAX_SECRET_LENGTH * 2) return failure(JWT_SECRET_MESSAGES.tooLong);
    const codePoints = toCodePoints(secret);
    if (codePoints.length > JWT_MAX_SECRET_LENGTH) return failure(JWT_SECRET_MESSAGES.tooLong);
    return { codePoints, byteLength: new TextEncoder().encode(secret).length, binary: false };
  }
  const bytes = bytesOf(secret);
  if (bytes) {
    if (bytes.length > JWT_MAX_SECRET_LENGTH) return failure(JWT_SECRET_MESSAGES.tooLong);
    const codePoints = Array.from(bytes);
    return { codePoints, byteLength: bytes.length, binary: codePoints.some((byte) => byte < 0x20 || byte > 0x7e) };
  }
  return failure(isKeyObject(secret) ? JWT_SECRET_MESSAGES.keyObject : JWT_SECRET_MESSAGES.unsupportedType);
}

// ── Analysis ────────────────────────────────────────────────────────────

interface Findings {
  published: boolean;
  defaultValue: boolean;
  commonWords: boolean;
  lowDiversity: boolean;
  repeated: boolean;
  patterned: boolean;
  encodedGuessable: boolean;
}

function isGuessable(findings: Findings): boolean {
  return (
    findings.published ||
    findings.defaultValue ||
    findings.commonWords ||
    findings.lowDiversity ||
    findings.repeated ||
    findings.patterned ||
    findings.encodedGuessable
  );
}

function analyse(codePoints: ReadonlyArray<number>, binary: boolean, mayDecode: boolean): Findings {
  const findings: Findings = {
    published: false,
    defaultValue: false,
    commonWords: false,
    lowDiversity: false,
    repeated: false,
    patterned: false,
    encodedGuessable: false,
  };
  const n = codePoints.length;

  if (!binary) {
    findings.published = isPublishedValue(codePoints);
    const words = findWordWeakness(codePoints);
    if (words.guessable) {
      if (words.usesDefaultWord) findings.defaultValue = true;
      else findings.commonWords = true;
    }
  }

  const { distinct, maxCount } = symbolStatistics(codePoints);
  findings.lowDiversity = n * Math.log2(Math.max(distinct, 1)) < MIN_VARIETY_BITS || maxCount * 2 > n;

  const views: Array<readonly [ReadonlyArray<number>, boolean]> = [];
  if (binary) {
    views.push([codePoints, false]);
  } else {
    const lower = codePoints.map(lowerCodePoint);
    views.push([lower, true]);
    const compact = lower.filter((cp) => cp > 0x7f || isAsciiAlphanumeric(cp));
    if (compact.length !== lower.length) views.push([compact, true]);
    // "!QAZ2wsx": üst karakterli tuşlar, bastıkları tuş olarak okunur.
    const unshifted = unshiftKeys(lower);
    if (unshifted.some((cp, index) => cp !== lower[index])) {
      views.push([unshifted, true]);
      const unshiftedCompact = unshifted.filter((cp) => cp > 0x7f || isAsciiAlphanumeric(cp));
      if (unshiftedCompact.length !== unshifted.length) views.push([unshiftedCompact, true]);
    }
    if (mayDecode) {
      // Hex/base64 ile yazılmış içerik: bayt dizileri ve okunabilir metin ayrıca incelenir.
      const alphanumeric = codePoints.filter((cp) => cp !== 0x2d && cp !== 0x3a && cp !== 0x20);
      for (const bytes of [decodeHex(alphanumeric), decodeBase64(codePoints)]) {
        if (!bytes) continue;
        if (isPrintableText(bytes)) {
          if (isGuessable(analyse(bytes, false, false))) findings.encodedGuessable = true;
        } else {
          views.push([bytes, false]);
        }
      }
    }
  }
  for (const [view, isText] of views) {
    const structure = analyseStructure(view, isText);
    if (structure.repeated) findings.repeated = true;
    if (structure.patterned) findings.patterned = true;
  }
  return findings;
}

/**
 * Strength estimate of a text secret. Digits with punctuation between them (dates, phone numbers,
 * `3.14159...`) are worth their digits only: the punctuation is not a second character class.
 */
function estimateTextStrengthBits(codePoints: ReadonlyArray<number>): number {
  const estimate = estimateStrengthBits(codePoints);
  const kept = codePoints.filter((cp) => cp > 0x7f || isAsciiAlphanumeric(cp));
  if (kept.length === 0 || kept.length === codePoints.length || !kept.every(isAsciiDigit)) return estimate;
  return Math.min(estimate, estimateStrengthBits(kept));
}

/**
 * Validates a JWT HMAC secret.
 *
 * Rules (identical in the Python implementation, pinned by `test-vectors/jwt-secret.json`):
 * - `string` or bytes (`Buffer`, typed arrays, `DataView`, `ArrayBuffer`); any other type is a
 *   validation error, never a throw
 * - at most 4096 characters; at least 32 bytes (UTF-8) of key material
 * - not a published example value, not a published passphrase or sentence, not a digest of a common password
 * - recognised words (defaults, placeholders, common passwords, everyday words, also in leetspeak)
 *   are set aside; what remains must still be worth 128 bits on its own
 * - enough variety, no symbol making up more than half, no repeated unit
 * - no keyboard walk, sequence, constant-step run, interleaved or doubled pattern, in the text,
 *   in the text without separators or in the bytes it encodes (hex, base64)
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
  const estimatedBits = binary ? byteLength * 8 : estimateTextStrengthBits(codePoints);
  const findings = analyse(codePoints, binary, true);

  if (byteLength < JWT_MIN_SECRET_BYTES) errors.push(JWT_SECRET_MESSAGES.tooShort);
  if (findings.published) errors.push(JWT_SECRET_MESSAGES.publicValue);
  if (findings.encodedGuessable) errors.push(JWT_SECRET_MESSAGES.encodedGuessable);
  if (findings.defaultValue) errors.push(JWT_SECRET_MESSAGES.defaultValue);
  if (findings.commonWords) errors.push(JWT_SECRET_MESSAGES.commonWords);
  if (findings.lowDiversity) errors.push(JWT_SECRET_MESSAGES.lowDiversity);
  if (findings.repeated) errors.push(JWT_SECRET_MESSAGES.repeatedUnit);
  if (findings.patterned) errors.push(JWT_SECRET_MESSAGES.sequence);

  if (estimatedBits < MIN_ERROR_FREE_BITS) errors.push(JWT_SECRET_MESSAGES.lowStrength);
  else if (estimatedBits < RECOMMENDED_BITS) warnings.push(JWT_SECRET_MESSAGES.belowRecommended);

  return { valid: errors.length === 0, errors, warnings, estimatedBits };
}
