/**
 * VibeShield Password Policy
 *
 * Rejects passwords that are short, commonly used (also in decorated or leetspeak form),
 * dominated by repetition, sequences or keyboard walks, or built from the user's own
 * data. The rules are identical in the Python implementation and pinned by
 * `test-vectors/password.json`.
 *
 * Submitted passwords are never echoed in results or reports. All checks are linear in
 * the password length, which is bounded by `maxLength`.
 */

import { COMMON_PASSWORDS } from './common-passwords.js';
import {
  coveredPositions,
  estimateStrengthBits,
  findSameSymbolRuns,
  findSequenceRuns,
  longestRun,
  repeatsShortUnit,
  shannonEntropyPerSymbol,
  symbolStatistics,
  toCodePoints,
} from './secret-heuristics.js';

export { COMMON_PASSWORDS };

/**
 * Data the password must not be built from. Every entry is compared (username, e-mail
 * local part, name tokens, the year of a birth date, ...); keys are free-form and are
 * reported back as the field name. Values are strings or integers; other values are ignored.
 */
export interface PasswordContext {
  username?: unknown;
  email?: unknown;
  name?: unknown;
  firstName?: unknown;
  lastName?: unknown;
  birthDate?: unknown;
  [field: string]: unknown;
}

export type PasswordStrength = 'very_weak' | 'weak' | 'medium' | 'strong' | 'very_strong';

export interface PasswordValidationResult {
  valid: boolean;
  /** 0-100, derived from `estimatedBits`; capped when the password is rejected. */
  score: number;
  /** Shannon entropy in bits per character (alphabet spread, not strength). */
  entropy: number;
  /** Upper bound of the brute-force strength: length x log2(character pool). */
  estimatedBits: number;
  errors: string[];
  warnings: string[];
  strength: PasswordStrength;
}

export interface PasswordPolicyOptions {
  /** Minimum length in characters (code points). Integer 8-128, default 12. */
  minLength?: number;
  /** Maximum length in characters (code points). Integer from `minLength` to 1024, default 128. */
  maxLength?: number;
  /** Require 3 of the 4 groups upper case, lower case, digits, other. Default true. */
  requireComplexity?: boolean;
}

export interface ResolvedPasswordPolicy {
  minLength: number;
  maxLength: number;
  requireComplexity: boolean;
}

export const PASSWORD_MIN_LENGTH_FLOOR = 8;
export const PASSWORD_MIN_LENGTH_CEILING = 128;
export const PASSWORD_MAX_LENGTH_CEILING = 1024;

const DEFAULT_MIN_LENGTH = 12;
const DEFAULT_MAX_LENGTH = 128;
const MIN_CONTEXT_TOKEN_LENGTH = 4;
const MIN_DISTINCT_CHARACTERS = 5;
const MAX_STRAY_LETTERS = 2;
const LONG_RUN_LENGTH = 6;
const REJECTED_SCORE_CAP = 35;
const COMMON_SCORE_CAP = 10;
const LENGTH_SCORE_CAP = 5;
const WARNING_PENALTY = 15;
const FULL_SCORE_BITS = 128;

export const PASSWORD_MESSAGES = Object.freeze({
  notString: 'Password must be a string',
  empty: 'Password cannot be empty',
  common: 'Password is a commonly used password or a simple variation of one',
  complexity:
    'Password must contain characters from at least 3 complexity groups (uppercase, lowercase, digits, special characters)',
  fewDistinct: 'Password has too few distinct characters',
  dominant: 'Password is dominated by a single repeated character',
  repeatedUnit: 'Password repeats a short unit',
  patterns: 'Password relies on sequences, keyboard walks or repeated characters',
  repetitiveWarning: 'Password contains repetitive characters',
  sequentialWarning: 'Password contains sequential characters',
});

function tooLongMessage(maxLength: number): string {
  return `Password length exceeds maximum limit of ${maxLength} characters`;
}

function tooShortMessage(minLength: number): string {
  return `Password is too short (minimum ${minLength} characters required)`;
}

function contextMessage(field: string): string {
  return `Password contains predictable user context information: ${field}`;
}

// ── Policy options ──────────────────────────────────────────────────────

const POLICY_OPTION_NAMES: ReadonlySet<string> = new Set(['minLength', 'maxLength', 'requireComplexity']);

/**
 * Validates policy options. Invalid configuration throws instead of silently
 * weakening the policy (`minLength: NaN` used to disable the minimum).
 */
export function resolvePasswordPolicy(options?: PasswordPolicyOptions): ResolvedPasswordPolicy {
  if (options !== undefined && (options === null || typeof options !== 'object' || Array.isArray(options))) {
    throw new TypeError('[VibeShield] password policy options must be an object');
  }
  const given = (options ?? {}) as Record<string, unknown>;
  for (const key of Object.keys(given)) {
    if (!POLICY_OPTION_NAMES.has(key)) throw new TypeError(`[VibeShield] password policy: unknown option "${key}"`);
  }
  const minLength = given.minLength === undefined ? DEFAULT_MIN_LENGTH : given.minLength;
  if (typeof minLength !== 'number' || !Number.isInteger(minLength)) {
    throw new TypeError('[VibeShield] password policy: minLength must be an integer');
  }
  if (minLength < PASSWORD_MIN_LENGTH_FLOOR || minLength > PASSWORD_MIN_LENGTH_CEILING) {
    throw new RangeError('[VibeShield] password policy: minLength must be between 8 and 128');
  }
  const maxLength = given.maxLength === undefined ? DEFAULT_MAX_LENGTH : given.maxLength;
  if (typeof maxLength !== 'number' || !Number.isInteger(maxLength)) {
    throw new TypeError('[VibeShield] password policy: maxLength must be an integer');
  }
  if (maxLength < minLength || maxLength > PASSWORD_MAX_LENGTH_CEILING) {
    throw new RangeError('[VibeShield] password policy: maxLength must be between minLength and 1024');
  }
  const requireComplexity = given.requireComplexity === undefined ? true : given.requireComplexity;
  if (typeof requireComplexity !== 'boolean') {
    throw new TypeError('[VibeShield] password policy: requireComplexity must be a boolean');
  }
  return { minLength, maxLength, requireComplexity };
}

// ── Character classes (Unicode general categories, same definition as Python) ──

const UPPERCASE = /^[\p{Lu}\p{Lt}]$/u;
const LOWERCASE = /^\p{Ll}$/u;
const DECIMAL_DIGIT = /^\p{Nd}$/u;
const LETTER = /^\p{L}$/u;

function isLetter(ch: string): boolean {
  return LETTER.test(ch);
}

function isAlphanumeric(ch: string): boolean {
  return LETTER.test(ch) || DECIMAL_DIGIT.test(ch);
}

function countComplexityGroups(chars: ReadonlyArray<string>): number {
  let upper = false;
  let lower = false;
  let digit = false;
  let other = false;
  for (const ch of chars) {
    if (UPPERCASE.test(ch)) upper = true;
    else if (LOWERCASE.test(ch)) lower = true;
    else if (DECIMAL_DIGIT.test(ch)) digit = true;
    else other = true;
  }
  return Number(upper) + Number(lower) + Number(digit) + Number(other);
}

// ── Leetspeak folding ───────────────────────────────────────────────────

const LEET_COMMON: ReadonlyArray<readonly [string, string]> = [
  ['@', 'a'], ['0', 'o'], ['3', 'e'], ['4', 'a'], ['5', 's'], ['7', 't'], ['$', 's'], ['!', 'i'],
];
// "1" hem "l" hem "i" yerine yazılır; iki olasılık ayrı ayrı denenir.
const LEET_ONE_AS_I: ReadonlyMap<string, string> = new Map([...LEET_COMMON, ['1', 'i']]);
const LEET_ONE_AS_L: ReadonlyMap<string, string> = new Map([...LEET_COMMON, ['1', 'l']]);
const LEET_MAPS: ReadonlyArray<ReadonlyMap<string, string>> = [LEET_ONE_AS_I, LEET_ONE_AS_L];

function foldLeet(chars: ReadonlyArray<string>, map: ReadonlyMap<string, string>): string[] {
  return chars.map((ch) => map.get(ch) ?? ch);
}

// ── Common passwords ────────────────────────────────────────────────────

interface CommonLookup {
  words: ReadonlySet<string>;
  lengths: ReadonlyArray<number>;
}

function buildCommonLookup(): CommonLookup {
  const words = new Set<string>();
  const lengths = new Set<number>();
  for (const entry of COMMON_PASSWORDS) {
    const chars = Array.from(entry);
    // Listedeki rakamlı girdiler ("trustno1") katlanmış biçimleriyle de bulunabilsin.
    for (const form of [entry, ...LEET_MAPS.map((map) => foldLeet(chars, map).join(''))]) words.add(form);
    lengths.add(chars.length);
  }
  return { words, lengths: [...lengths].sort((a, b) => a - b) };
}

const COMMON_LOOKUP = buildCommonLookup();

/**
 * True when the password is made of common passwords / base words (as written or in
 * leetspeak) plus decoration: digits and symbols anywhere, at most two stray letters,
 * and the words make up at least half of it.
 * Covers `Password123!`, `P@ssw0rd1234`, `Welcome2025!`, `passwordpassword`, `iloveyou2024!A`.
 */
function isCommonPassword(lowerChars: ReadonlyArray<string>): boolean {
  const n = lowerChars.length;
  const variants = [lowerChars, ...LEET_MAPS.map((map) => foldLeet(lowerChars, map))];
  const states = MAX_STRAY_LETTERS + 1;
  // best[i * states + k]: ilk i karakter, k başıboş harfle kaplandığında kelimelere düşen en çok karakter (-1: yok).
  const best = new Array<number>((n + 1) * states).fill(-1);
  best[0] = 0;
  for (let i = 0; i < n; i++) {
    const letter = isLetter(lowerChars[i]);
    let matchedLengths: number[] | undefined;
    for (let k = 0; k < states; k++) {
      const current = best[i * states + k];
      if (current < 0) continue;
      const skipTo = (i + 1) * states + (letter ? k + 1 : k);
      if ((!letter || k < MAX_STRAY_LETTERS) && current > best[skipTo]) best[skipTo] = current;
      matchedLengths ??= COMMON_LOOKUP.lengths.filter(
        (length) => i + length <= n && variants.some((variant) => COMMON_LOOKUP.words.has(variant.slice(i, i + length).join(''))),
      );
      for (const length of matchedLengths) {
        const target = (i + length) * states + k;
        if (current + length > best[target]) best[target] = current + length;
      }
    }
  }
  let covered = -1;
  for (let k = 0; k < states; k++) covered = Math.max(covered, best[n * states + k]);
  return covered > 0 && covered * 2 >= n;
}

// ── Context ─────────────────────────────────────────────────────────────

function contextValueToString(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isSafeInteger(value)) return String(value);
  return undefined;
}

/** Tokens of a context value worth comparing: the whole value, its alphanumeric tokens and their concatenation. */
function contextTokens(value: string): string[] {
  let lowered = value.toLowerCase();
  // E-postanın yalnızca yerel kısmı kullanıcıya özgüdür; alan adı ve TLD ("com") değildir.
  const at = lowered.lastIndexOf('@');
  if (at >= 0) lowered = lowered.slice(0, at);
  const tokens: string[] = [];
  let current = '';
  for (const ch of lowered) {
    if (isAlphanumeric(ch)) {
      current += ch;
    } else if (current) {
      tokens.push(current);
      current = '';
    }
  }
  if (current) tokens.push(current);
  const candidates = [lowered, tokens.join(''), ...tokens];
  const out: string[] = [];
  for (const candidate of candidates) {
    const chars = Array.from(candidate);
    for (const form of [candidate, ...LEET_MAPS.map((map) => foldLeet(chars, map).join(''))]) {
      if (chars.length >= MIN_CONTEXT_TOKEN_LENGTH && !out.includes(form)) out.push(form);
    }
  }
  return out;
}

function passwordHaystacks(lowerChars: ReadonlyArray<string>): string[] {
  const out: string[] = [];
  for (const variant of [lowerChars, ...LEET_MAPS.map((map) => foldLeet(lowerChars, map))]) {
    const compact = variant.filter(isAlphanumeric);
    out.push(variant.join(''), compact.join(''), [...variant].reverse().join(''), [...compact].reverse().join(''));
  }
  return out;
}

function findContextLeaks(lowerChars: ReadonlyArray<string>, context: PasswordContext): string[] {
  const haystacks = passwordHaystacks(lowerChars);
  const fields: string[] = [];
  for (const field of Object.keys(context)) {
    const value = contextValueToString(context[field]);
    if (value === undefined) continue;
    const tokens = contextTokens(value);
    if (tokens.some((token) => haystacks.some((haystack) => haystack.includes(token)))) fields.push(field);
  }
  return fields;
}

// ── Scoring ─────────────────────────────────────────────────────────────

function classifyStrength(score: number): PasswordStrength {
  if (score < 20) return 'very_weak';
  if (score < 40) return 'weak';
  if (score < 60) return 'medium';
  if (score < 80) return 'strong';
  return 'very_strong';
}

function rejected(message: string): PasswordValidationResult {
  return { valid: false, score: 0, entropy: 0, estimatedBits: 0, errors: [message], warnings: [], strength: 'very_weak' };
}

/** Shannon entropy in bits per character, counted in code points. */
export function calculateShannonEntropy(text: string): number {
  if (typeof text !== 'string') return 0;
  return shannonEntropyPerSymbol(toCodePoints(text));
}

/**
 * Validates a password against the policy.
 *
 * @param password - The submitted password. A non-string is rejected, never thrown on.
 * @param context - Data the password must not contain (see {@link PasswordContext}).
 * @param options - Policy options; invalid options throw `TypeError` / `RangeError`.
 */
export function validatePassword(
  password: unknown,
  context?: PasswordContext | null,
  options?: PasswordPolicyOptions,
): PasswordValidationResult {
  const policy = resolvePasswordPolicy(options);
  if (context !== undefined && context !== null && (typeof context !== 'object' || Array.isArray(context))) {
    throw new TypeError('[VibeShield] password context must be an object');
  }

  if (typeof password !== 'string') return rejected(PASSWORD_MESSAGES.notString);
  if (password.length === 0) return rejected(PASSWORD_MESSAGES.empty);
  // Çok uzun girdi hiç incelenmez: iş miktarı maxLength ile sınırlı kalır.
  if (password.length > policy.maxLength * 2) return rejected(tooLongMessage(policy.maxLength));
  const codePoints = toCodePoints(password);
  if (codePoints.length > policy.maxLength) return rejected(tooLongMessage(policy.maxLength));

  const errors: string[] = [];
  const warnings: string[] = [];
  const chars = Array.from(password);
  const lowerChars = Array.from(password.toLowerCase());
  const lowerCodePoints = lowerChars.map((ch) => ch.codePointAt(0) as number);
  const lowerLength = lowerCodePoints.length;

  const tooShort = codePoints.length < policy.minLength;
  if (tooShort) errors.push(tooShortMessage(policy.minLength));

  const common = isCommonPassword(lowerChars);
  if (common) errors.push(PASSWORD_MESSAGES.common);

  if (policy.requireComplexity && countComplexityGroups(chars) < 3) errors.push(PASSWORD_MESSAGES.complexity);

  if (context) {
    for (const field of findContextLeaks(lowerChars, context)) errors.push(contextMessage(field));
  }

  const { distinct, maxCount } = symbolStatistics(lowerCodePoints);
  if (distinct < MIN_DISTINCT_CHARACTERS) errors.push(PASSWORD_MESSAGES.fewDistinct);
  if (maxCount * 2 > lowerLength) errors.push(PASSWORD_MESSAGES.dominant);
  if (repeatsShortUnit(lowerCodePoints)) errors.push(PASSWORD_MESSAGES.repeatedUnit);

  const sameRuns = findSameSymbolRuns(lowerCodePoints, 3);
  const sequenceRuns = findSequenceRuns(lowerCodePoints, { alphabet: 3, digits: 3, keyboard: 5 });
  const allRuns = [...sameRuns, ...sequenceRuns];
  if (longestRun(allRuns) >= LONG_RUN_LENGTH || coveredPositions(allRuns, lowerLength) * 2 >= lowerLength) {
    errors.push(PASSWORD_MESSAGES.patterns);
  }
  if (sameRuns.length > 0) warnings.push(PASSWORD_MESSAGES.repetitiveWarning);
  if (sequenceRuns.length > 0) warnings.push(PASSWORD_MESSAGES.sequentialWarning);

  const entropy = shannonEntropyPerSymbol(codePoints);
  const estimatedBits = estimateStrengthBits(codePoints);

  let score = Math.min(100, Math.floor((estimatedBits * 100) / FULL_SCORE_BITS));
  score = Math.max(0, score - WARNING_PENALTY * warnings.length);
  // Reddedilen bir parola asla "strong" görünmemeli.
  if (errors.length > 0) score = Math.min(score, REJECTED_SCORE_CAP);
  if (common) score = Math.min(score, COMMON_SCORE_CAP);
  if (tooShort) score = Math.min(score, LENGTH_SCORE_CAP);

  return {
    valid: errors.length === 0,
    score,
    entropy,
    estimatedBits,
    errors,
    warnings,
    strength: classifyStrength(score),
  };
}

function reportList(title: string, items: ReadonlyArray<string>): string {
  return items.length > 0 ? `${title}:\n${items.map((item) => `  - ${item}`).join('\n')}` : `${title}: None`;
}

/** Human-readable assessment. The password itself is not part of the report. */
export function generatePasswordPolicyReport(
  password: unknown,
  context?: PasswordContext | null,
  options?: PasswordPolicyOptions,
): string {
  const result = validatePassword(password, context, options);
  return [
    `Password Assessment Report: ${result.valid ? '✅ ACCEPTED' : '❌ REJECTED'}`,
    `----------------------------------------`,
    `Strength Score: ${result.score}/100 (${result.strength.toUpperCase().replace('_', ' ')})`,
    `Estimated Strength: ${result.estimatedBits} bits (upper bound for a random password of this shape)`,
    `Shannon Entropy: ${result.entropy.toFixed(4)} bits per character`,
    `Validation Status: ${result.valid ? 'Pass' : 'Fail'}`,
    reportList('Errors', result.errors),
    reportList('Warnings', result.warnings),
    `----------------------------------------`,
  ].join('\n');
}
