/**
 * VibeShield Password Policy
 *
 * Rejects passwords that are short, built on a commonly used password (however it is
 * decorated, padded or disguised), a single word or a date with digits and symbols around
 * it, dominated by repetition, sequences or keyboard walks, or built from the user's own
 * data. Long passphrases are welcome: from `passphraseMinLength` characters on, the
 * character-class rule no longer applies.
 *
 * The rules are identical in the Python implementation and pinned by
 * `test-vectors/password.json`. Characters are classified and folded with frozen tables
 * (`text-folding`), not with the regular-expression engine of the runtime.
 *
 * Submitted passwords are never echoed in results or reports. All checks are linear in
 * the password length, which is bounded by `maxLength`; context values are cut to 256
 * characters.
 */

import { COMMON_PASSWORDS } from './common-passwords.js';
import { PUBLISHED_PHRASE_LOOKUP } from './published-phrase-lookup.js';
import {
  buildWordLookup,
  collapseUniformRepeats,
  coverWithWords,
  deinterleave,
  estimateStrengthBits,
  findConstantStepRuns,
  findSameSymbolRuns,
  findSequenceRuns,
  foldLeet,
  keyboardWalkStatistics,
  keyPosition,
  keysAreAdjacent,
  LEET_MAPS,
  repeatsShortUnit,
  shannonEntropyPerSymbol,
  symbolStatistics,
  SymbolRun,
  toCodePoints,
  unshiftKeys,
  WordLookup,
} from './secret-heuristics.js';
import {
  classifyCodePoint,
  isIgnorable,
  isSkeletonAlphanumeric,
  isSkeletonDigit,
  isSkeletonLetter,
  joinSpelledOut,
  lowerCodePoint,
  skeletonOf,
} from './text-folding.js';

export { COMMON_PASSWORDS };

/**
 * Data the password must not be built from. Every entry is compared (username, e-mail
 * local part, name tokens, the year of a birth date, ...); keys are free-form and are
 * reported back as the field name. Values are strings or integers; `null` / `undefined`
 * entries are skipped; any other value is a `TypeError`.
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
  /** 0-100, derived from `estimatedBits`; at most 35 when rejected, at least 40 when accepted. */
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
  /** Minimum length in characters (code points; invisible characters do not count). Integer 8-128, default 12. */
  minLength?: number;
  /** Maximum length in characters (code points). Integer from `minLength` to 1024, default 128. */
  maxLength?: number;
  /** Require 3 of the 4 groups upper case, lower case, digits, other. Default true. */
  requireComplexity?: boolean;
  /**
   * From this length on the character-group rule is waived: length beats composition.
   * Integer from `minLength` to 1024, default 20 (or `minLength` when that is larger).
   */
  passphraseMinLength?: number;
}

export interface ResolvedPasswordPolicy {
  minLength: number;
  maxLength: number;
  requireComplexity: boolean;
  passphraseMinLength: number;
}

export const PASSWORD_MIN_LENGTH_FLOOR = 8;
export const PASSWORD_MIN_LENGTH_CEILING = 128;
export const PASSWORD_MAX_LENGTH_CEILING = 1024;
/** Longer context values are cut to this many characters before they are compared. */
export const PASSWORD_CONTEXT_VALUE_LIMIT = 256;

const DEFAULT_MIN_LENGTH = 12;
const DEFAULT_MAX_LENGTH = 128;
const DEFAULT_PASSPHRASE_MIN_LENGTH = 20;
const MIN_CONTEXT_TOKEN_LENGTH = 4;
const MAX_CONTEXT_TOKENS = 16;
const MIN_DISTINCT_CHARACTERS = 5;
const LONG_RUN_LENGTH = 6;
const LONG_WALK_LENGTH = 10;
const MIN_WALK_SHARE_LENGTH = 8;
const WORD_RULE_MAX_LENGTH = 16;
const MAX_COMMON_WORDS = 3;
const MAX_OTHER_LETTERS = 6;
const MIN_DIGIT_WORD_LENGTH = 6;
const MAX_LETTERS_BESIDE_DIGIT_WORD = 5;
const MIN_EMBEDDED_WORD_LETTERS = 5;
const MAX_PADDING = 3;
const MIN_PATTERN_CORE = 10;
const MIN_REPEAT_CORE = 9;
const DATE_RULE_MAX_REMAINDER = 8;
const REJECTED_SCORE_CAP = 35;
const COMMON_SCORE_CAP = 10;
const LENGTH_SCORE_CAP = 5;
const ACCEPTED_SCORE_FLOOR = 40;
const WARNING_PENALTY = 15;
const FULL_SCORE_BITS = 128;
const MAX_SAFE_INTEGER = 9007199254740991;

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
  wordWithDecoration: 'Password is a single word or name with digits and symbols around it',
  dateBased: 'Password is built around a date',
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

const POLICY_OPTION_NAMES: ReadonlySet<string> = new Set(['minLength', 'maxLength', 'requireComplexity', 'passphraseMinLength']);

function integerOption(name: string, value: unknown): number {
  if (typeof value !== 'number' || !Number.isInteger(value)) {
    throw new TypeError(`[VibeShield] password policy: ${name} must be an integer`);
  }
  return value;
}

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
  const minLength = integerOption('minLength', given.minLength === undefined ? DEFAULT_MIN_LENGTH : given.minLength);
  if (minLength < PASSWORD_MIN_LENGTH_FLOOR || minLength > PASSWORD_MIN_LENGTH_CEILING) {
    throw new RangeError('[VibeShield] password policy: minLength must be between 8 and 128');
  }
  const maxLength = integerOption('maxLength', given.maxLength === undefined ? DEFAULT_MAX_LENGTH : given.maxLength);
  if (maxLength < minLength || maxLength > PASSWORD_MAX_LENGTH_CEILING) {
    throw new RangeError('[VibeShield] password policy: maxLength must be between minLength and 1024');
  }
  const requireComplexity = given.requireComplexity === undefined ? true : given.requireComplexity;
  if (typeof requireComplexity !== 'boolean') {
    throw new TypeError('[VibeShield] password policy: requireComplexity must be a boolean');
  }
  const passphraseMinLength = integerOption(
    'passphraseMinLength',
    given.passphraseMinLength === undefined ? Math.max(DEFAULT_PASSPHRASE_MIN_LENGTH, minLength) : given.passphraseMinLength,
  );
  if (passphraseMinLength < minLength || passphraseMinLength > PASSWORD_MAX_LENGTH_CEILING) {
    throw new RangeError('[VibeShield] password policy: passphraseMinLength must be between minLength and 1024');
  }
  return { minLength, maxLength, requireComplexity, passphraseMinLength };
}

// ── Character groups ────────────────────────────────────────────────────

function countComplexityGroups(codePoints: ReadonlyArray<number>): number {
  let upper = false;
  let lower = false;
  let digit = false;
  let other = false;
  for (const cp of codePoints) {
    const kind = classifyCodePoint(cp);
    if (kind === 'upper') upper = true;
    else if (kind === 'lower') lower = true;
    else if (kind === 'digit') digit = true;
    else if (kind === 'other') other = true;
  }
  return Number(upper) + Number(lower) + Number(digit) + Number(other);
}

// ── Common passwords ────────────────────────────────────────────────────

const HAS_LETTER = /[a-z]/;
const COMMON_LIST = [...COMMON_PASSWORDS];
/** Words recognised anywhere in the password; a single four-letter word is not enough (see below). */
const EMBEDDED_WORDS = buildWordLookup(COMMON_LIST.filter((word) => word.length >= 4));
/** Leetspeak is only undone for longer words that contain a letter (`!!!` is not `111`). */
const EMBEDDED_LEET_WORDS = buildWordLookup(COMMON_LIST.filter((word) => word.length >= 6 && HAS_LETTER.test(word)));
/** Short words only count when they are all the letters the password has. */
const ALL_WORDS = buildWordLookup(COMMON_LIST);

/** Letters around a common word that add nothing ("ThePassword", "Password4ever", "MyAdmin"). */
const FILLER_WORDS: ReadonlySet<string> = new Set([
  'the', 'my', 'big', 'not', 'new', 'old', 'is', 'a', 'i', 'for', 'ever', 'and', 'you', 'me', 'its', 'this', 'your',
  'our', 'mr', 'mrs', 'dr', 'bir', 'ben', 'benim', 'cok', 'en', 'hey', 'hi', 'yes', 'no', 'so', 'to', 'of', 'in', 'on',
  'at', 'it', 'we', 'us', 'am', 'be', 'do', 'go', 'up', 'or', 'if', 'as', 'an', 'by', 'he', 'she',
]);

function countLetters(text: string): number {
  let count = 0;
  for (const ch of text) if (isSkeletonLetter(ch)) count++;
  return count;
}

interface WordMaterial {
  /** Distinct recognised words that contain a letter. */
  distinctWords: number;
  /** Letters that belong to recognised words. */
  wordLetters: number;
  /** Letters outside recognised words, filler words not counted. */
  otherLetters: number;
  /** Stretches of three or more such letters: each is one more word of a passphrase. */
  otherWords: number;
  /** Characters covered by recognised words made of digits only. */
  digitWordCharacters: number;
}

function measureWordMaterial(chars: ReadonlyArray<string>, plain: WordLookup, leet?: WordLookup): WordMaterial {
  const { covered, words } = coverWithWords(chars, { plain, leet });
  const letterWords = words.filter((word) => HAS_LETTER.test(word));
  let wordLetters = 0;
  for (const word of letterWords) wordLetters += countLetters(word);
  let digitWordCharacters = 0;
  for (const word of words) if (!HAS_LETTER.test(word)) digitWordCharacters += word.length;
  let otherLetters = 0;
  let otherWords = 0;
  let run = '';
  for (let i = 0; i <= chars.length; i++) {
    if (i < chars.length && !covered[i] && isSkeletonLetter(chars[i])) {
      run += chars[i];
      continue;
    }
    if (run && !FILLER_WORDS.has(run)) {
      const letters = countLetters(run);
      otherLetters += letters;
      if (letters >= 3) otherWords++;
    }
    run = '';
  }
  return { distinctWords: new Set(letterWords).size, wordLetters, otherLetters, otherWords, digitWordCharacters };
}

/**
 * True when the password is a common password or base word (as written, in leetspeak or
 * reversed) with decoration: digits and symbols in any amount, filler words, and only a few
 * other letters. Padding a common word never rescues it: `Summer2025!!x`, `ThePassword123!`
 * and `Password4ever!!` are as common as `Summer2025!!`.
 * Four or more different words are a passphrase, not a common password, unless the passphrase
 * is a published one (`correct horse battery staple`): that is matched without its separators
 * and counts as one word, with the same tolerance for decoration.
 */
function isCommonPassword(chars: ReadonlyArray<string>): boolean {
  const published = measureWordMaterial(chars.filter(isSkeletonAlphanumeric), PUBLISHED_PHRASE_LOOKUP, PUBLISHED_PHRASE_LOOKUP);
  if (published.distinctWords >= 1 && published.otherLetters <= Math.min(published.wordLetters - 1, MAX_OTHER_LETTERS)) {
    return true;
  }
  for (const candidate of [chars, [...chars].reverse()]) {
    const embedded = measureWordMaterial(candidate, EMBEDDED_WORDS, EMBEDDED_LEET_WORDS);
    if (
      embedded.wordLetters >= MIN_EMBEDDED_WORD_LETTERS &&
      embedded.distinctWords + embedded.otherWords <= MAX_COMMON_WORDS &&
      embedded.otherLetters <= Math.min(embedded.wordLetters - 1, MAX_OTHER_LETTERS)
    ) {
      return true;
    }
  }
  const whole = measureWordMaterial(chars, ALL_WORDS);
  if (whole.distinctWords >= 1) return whole.distinctWords <= MAX_COMMON_WORDS && whole.otherLetters === 0;
  // "147258369Aa!": listedeki bir rakam dizisi ve yanında bir iki harf.
  return whole.digitWordCharacters >= MIN_DIGIT_WORD_LENGTH && whole.otherLetters <= MAX_LETTERS_BESIDE_DIGIT_WORD;
}

// ── Word or date with decoration ────────────────────────────────────────

const VOWELS: ReadonlySet<string> = new Set(['a', 'e', 'i', 'o', 'u']);
const MAX_CONSONANT_RUN = 4;
const MIN_WORD_LETTERS = 3;
const MAX_JOINED_WORDS = 3;

function isLetterClass(cp: number): boolean {
  const kind = classifyCodePoint(cp);
  return kind === 'upper' || kind === 'lower' || (kind === 'other' && cp > 0x7f);
}

/** all lower, ALL UPPER, Capitalised or CamelCased words of at least three letters each. */
function hasWordCasing(letters: ReadonlyArray<number>): boolean {
  const kinds = letters.map((cp) => (classifyCodePoint(cp) === 'upper' ? 'U' : 'l'));
  if (kinds.every((kind) => kind === 'U')) return true;
  let lowerRun = 0;
  for (let i = 0; i < kinds.length; i++) {
    if (kinds[i] === 'l') {
      lowerRun++;
      continue;
    }
    // Büyük harf: bir kelime başlatır; önceki kelime (varsa) en az üç harf olmalıdır.
    if (i > 0 && lowerRun < MIN_WORD_LETTERS - 1) return false;
    if (i > 0 && kinds[i - 1] === 'U') return false;
    lowerRun = 0;
  }
  return lowerRun >= MIN_WORD_LETTERS - 1 || kinds.every((kind) => kind === 'l');
}

/** At least a quarter vowels and no long consonant cluster; letters without an ASCII fold count as vowels. */
function isPronounceable(letters: ReadonlyArray<number>): boolean {
  let vowels = 0;
  let consonantRun = 0;
  const folded = skeletonOf(letters);
  for (const ch of folded) {
    if (VOWELS.has(ch) || ch.charCodeAt(0) > 0x7f) {
      vowels++;
      consonantRun = 0;
    } else if (++consonantRun > MAX_CONSONANT_RUN) {
      return false;
    }
  }
  return vowels * 4 >= folded.length;
}

/**
 * A short password that is one word or name (or up to three, joined by single separators)
 * with only digits and symbols before and after it: `Elizabeth123!`, `John.Smith1!`,
 * `HelloWorld123!`. Whether the word is in any list does not matter.
 */
function isWordWithDecoration(visible: ReadonlyArray<number>): boolean {
  const n = visible.length;
  if (n >= WORD_RULE_MAX_LENGTH) return false;
  const runs: Array<readonly [number, number]> = [];
  let start = -1;
  for (let i = 0; i <= n; i++) {
    const letter = i < n && isLetterClass(visible[i]);
    if (letter && start < 0) start = i;
    if (!letter && start >= 0) {
      runs.push([start, i]);
      start = -1;
    }
  }
  if (runs.length === 0 || runs.length > MAX_JOINED_WORDS) return false;
  for (let i = 0; i < runs.length; i++) {
    const [from, to] = runs[i];
    if (i > 0 && from - runs[i - 1][1] !== 1) return false;
    const letters = visible.slice(from, to);
    if (letters.length < MIN_WORD_LETTERS || !hasWordCasing(letters) || !isPronounceable(letters)) return false;
  }
  // Tek başına üç harf çok kısa bir işarettir; listede olan kısa kelimeleri ortak parola kuralı yakalar.
  return runs.length > 1 || runs[0][1] - runs[0][0] > MIN_WORD_LETTERS;
}

function digitsAt(chars: ReadonlyArray<string>, start: number, count: number): number {
  if (start + count > chars.length) return -1;
  let value = 0;
  for (let i = start; i < start + count; i++) {
    if (!isSkeletonDigit(chars[i])) return -1;
    value = value * 10 + (chars[i].charCodeAt(0) - 0x30);
  }
  return value;
}

function isYear(value: number): boolean {
  return value >= 1900 && value <= 2099;
}

function isDayMonth(day: number, month: number): boolean {
  return day >= 1 && day <= 31 && month >= 1 && month <= 12;
}

function isDateSeparator(ch: string | undefined): boolean {
  return ch === '.' || ch === '/' || ch === '-';
}

/** Length of the date written at `start` (ddmmyyyy, mmddyyyy, yyyymmdd, with or without . / -, or a year), else 0. */
function dateLengthAt(chars: ReadonlyArray<string>, start: number): number {
  const a2 = digitsAt(chars, start, 2);
  const a4 = digitsAt(chars, start, 4);
  if (a2 >= 0) {
    // dd mm yyyy / mm dd yyyy
    const b2 = digitsAt(chars, start + 2, 2);
    if (b2 >= 0 && (isDayMonth(a2, b2) || isDayMonth(b2, a2)) && isYear(digitsAt(chars, start + 4, 4))) return 8;
    if (isDateSeparator(chars[start + 2]) && isDateSeparator(chars[start + 5])) {
      const c2 = digitsAt(chars, start + 3, 2);
      if (c2 >= 0 && (isDayMonth(a2, c2) || isDayMonth(c2, a2)) && isYear(digitsAt(chars, start + 6, 4))) return 10;
    }
  }
  if (a4 >= 0 && isYear(a4)) {
    // yyyy mm dd
    const month = digitsAt(chars, start + 4, 2);
    if (month >= 0 && isDayMonth(digitsAt(chars, start + 6, 2), month)) return 8;
    if (isDateSeparator(chars[start + 4]) && isDateSeparator(chars[start + 7])) {
      const separated = digitsAt(chars, start + 5, 2);
      if (separated >= 0 && isDayMonth(digitsAt(chars, start + 8, 2), separated)) return 10;
    }
    return 4;
  }
  return 0;
}

/** A full date or two years, with at most eight other characters: `01011990Aa!!`, `1990-01-01Aa!`, `June19901990!`. */
function isDateBased(chars: ReadonlyArray<string>): boolean {
  let dateCharacters = 0;
  let i = 0;
  while (i < chars.length) {
    const length = isSkeletonDigit(chars[i]) ? dateLengthAt(chars, i) : 0;
    dateCharacters += length;
    i += length > 0 ? length : 1;
  }
  return dateCharacters >= 8 && chars.length - dateCharacters <= DATE_RULE_MAX_REMAINDER;
}

// ── Repetition, sequences, keyboard walks ───────────────────────────────

interface PatternFinding {
  rejected: boolean;
  /** The password without up to three characters at either end repeats a short unit. */
  repeatedCore: boolean;
  repetitive: boolean;
  sequential: boolean;
}

function mark(covered: boolean[], runs: ReadonlyArray<SymbolRun>, stride: number, offset: number): void {
  for (const run of runs) for (let i = 0; i < run.length; i++) covered[(run.start + i) * stride + offset] = true;
}

function longest(runs: ReadonlyArray<SymbolRun>): number {
  let out = 0;
  for (const run of runs) if (run.length > out) out = run.length;
  return out;
}

function isAsciiDigit(cp: number): boolean {
  return cp >= 0x30 && cp <= 0x39;
}

/** True when the digits split into runs of at least four with a constant step modulo ten (`24680`, `13579`, `7890123`). */
function isSteppedDigitGroup(group: ReadonlyArray<number>): boolean {
  let runLength = 1;
  let step = -1;
  for (let i = 1; i <= group.length; i++) {
    const current = i < group.length ? (group[i] - group[i - 1] + 10) % 10 : -1;
    if (i < group.length && current !== 0 && (current === step || runLength === 1)) {
      step = current;
      runLength++;
      continue;
    }
    if (runLength < 4) return false;
    runLength = 1;
    step = -1;
  }
  return true;
}

/**
 * Digit groups that are a pattern as a whole: every digit doubled or tripled (`112233`,
 * `000111222`) or, from eight digits on, stepped runs (`2468013579`).
 */
function findPatternedDigitGroups(lower: ReadonlyArray<number>): SymbolRun[] {
  const runs: SymbolRun[] = [];
  let start = -1;
  for (let i = 0; i <= lower.length; i++) {
    const digit = i < lower.length && isAsciiDigit(lower[i]);
    if (digit && start < 0) start = i;
    if (!digit && start >= 0) {
      const group = lower.slice(start, i);
      const collapsed = group.length >= 6 ? collapseUniformRepeats(group) : undefined;
      if (
        (collapsed && (collapsed.length < 3 || longest(findConstantStepRuns(collapsed, 3)) === collapsed.length)) ||
        (group.length >= 8 && isSteppedDigitGroup(group))
      ) {
        runs.push({ start, length: group.length });
      }
      start = -1;
    }
  }
  return runs;
}

/** Stretches of at least `minLength` symbols in which every step goes to a touching key. */
function findKeyboardWalks(lower: ReadonlyArray<number>, minLength: number): SymbolRun[] {
  const runs: SymbolRun[] = [];
  let start = 0;
  for (let i = 1; i <= lower.length; i++) {
    if (i < lower.length && keysAreAdjacent(keyPosition(lower[i - 1]), keyPosition(lower[i]))) continue;
    if (i - start >= minLength) runs.push({ start, length: i - start });
    start = i;
  }
  return runs;
}

function analysePatterns(lower: ReadonlyArray<number>): PatternFinding {
  const n = lower.length;
  const unshifted = unshiftKeys(lower);
  const sameRuns = findSameSymbolRuns(lower, 3);
  const sequenceMinimum = { alphabet: 3, digits: 3, keyboard: 5 };
  const sequenceRuns = [...findSequenceRuns(lower, sequenceMinimum), ...findSequenceRuns(unshifted, sequenceMinimum)];
  const stepRuns = [...findConstantStepRuns(lower, 4), ...findPatternedDigitGroups(lower)];

  const covered = new Array<boolean>(n).fill(false);
  mark(covered, sameRuns, 1, 0);
  mark(covered, sequenceRuns, 1, 0);
  mark(covered, stepRuns, 1, 0);
  // "A1s2d3f4": çift ve tek konumlar ayrı ayrı birer dizidir.
  const halfMinimum = { alphabet: 4, digits: 4, keyboard: 4 };
  let longestInterleaved = 0;
  deinterleave(unshifted).forEach((half, offset) => {
    const halfRuns = [...findSequenceRuns(half, halfMinimum), ...findConstantStepRuns(half, 4)];
    longestInterleaved = Math.max(longestInterleaved, longest(halfRuns));
    mark(covered, halfRuns, 2, offset);
  });
  let coveredCount = 0;
  for (const flag of covered) if (flag) coveredCount++;

  const walk = keyboardWalkStatistics(lower);
  let rejected =
    Math.max(longest(sameRuns), longest(sequenceRuns), longest(stepRuns), longestInterleaved) >= LONG_RUN_LENGTH ||
    coveredCount * 5 >= n * 3 ||
    walk.longestWalk >= LONG_WALK_LENGTH ||
    (n >= MIN_WALK_SHARE_LENGTH && walk.adjacentTransitions * 10 >= (n - 1) * 7);

  // Dolgu dayanıklılığı: iki uçtan en çok üçer karakter atıldığında kalan çekirdek baştan sona
  // desenlerden oluşuyorsa ya da kısa bir birimi yineliyorsa, eklenen karakterler parolayı kurtarmaz.
  const core = [...covered];
  mark(core, findKeyboardWalks(lower, 4), 1, 0);
  deinterleave(lower).forEach((half, offset) => mark(core, findSameSymbolRuns(half, 3), 2, offset));
  const prefix = new Array<number>(n + 1).fill(0);
  for (let i = 0; i < n; i++) prefix[i + 1] = prefix[i] + (core[i] ? 1 : 0);
  let repeatedCore = false;
  for (let left = 0; left <= MAX_PADDING; left++) {
    for (let right = 0; right <= MAX_PADDING; right++) {
      const size = n - left - right;
      if (size >= MIN_PATTERN_CORE && (prefix[n - right] - prefix[left]) * 10 >= size * 9) rejected = true;
      if (size >= MIN_REPEAT_CORE && !repeatedCore && repeatsShortUnit(lower.slice(left, n - right))) repeatedCore = true;
    }
  }
  return { rejected, repeatedCore, repetitive: sameRuns.length > 0, sequential: sequenceRuns.length > 0 };
}

// ── Context ─────────────────────────────────────────────────────────────

/** True for the values a context entry may have: string, integer, `null` / `undefined`. */
export function isSupportedContextValue(value: unknown): boolean {
  return (
    value === undefined ||
    value === null ||
    typeof value === 'string' ||
    (typeof value === 'number' && Number.isInteger(value) && Math.abs(value) <= MAX_SAFE_INTEGER)
  );
}

function compareCodePoints(a: string, b: string): number {
  const left = toCodePoints(a);
  const right = toCodePoints(b);
  for (let i = 0; i < left.length && i < right.length; i++) {
    if (left[i] !== right[i]) return left[i] - right[i];
  }
  return left.length - right.length;
}

/** Context entries with a value, as text, in a fixed order (by field name). */
function readContext(context: PasswordContext | null | undefined): Array<readonly [string, string]> {
  if (context === undefined || context === null) return [];
  if (typeof context !== 'object' || Array.isArray(context)) {
    throw new TypeError('[VibeShield] password context must be an object');
  }
  const entries: Array<readonly [string, string]> = [];
  for (const field of Object.keys(context)) {
    const value = context[field];
    if (!isSupportedContextValue(value)) {
      throw new TypeError('[VibeShield] password context values must be strings or integers');
    }
    if (value === undefined || value === null) continue;
    entries.push([field, typeof value === 'string' ? value : String(value)]);
  }
  return entries.sort((a, b) => compareCodePoints(a[0], b[0]));
}

function addForms(target: Set<string>, chars: ReadonlyArray<string>): void {
  if (chars.length < MIN_CONTEXT_TOKEN_LENGTH) return;
  target.add(chars.join(''));
  for (const map of LEET_MAPS) target.add(foldLeet(chars, map).join(''));
}

/** What is worth comparing of a context value: the whole value, its tokens and their concatenation. */
function contextTokens(value: string): Set<string> {
  // Değer en çok 256 karaktere kesilir: iş miktarı istemcinin gönderdiği uzunluğa bağlı kalmaz.
  const codePoints = toCodePoints(value.slice(0, PASSWORD_CONTEXT_VALUE_LIMIT * 2)).slice(0, PASSWORD_CONTEXT_VALUE_LIMIT);
  let chars = skeletonOf(codePoints);
  let first = 0;
  while (first < chars.length && chars[first] === '@') first++;
  chars = chars.slice(first);
  // E-postanın yalnızca yerel kısmı kullanıcıya özgüdür; alan adı ve TLD ("com") değildir.
  const at = chars.lastIndexOf('@');
  if (at >= 0) chars = chars.slice(0, at);

  const tokens: string[][] = [];
  let current: string[] = [];
  for (const ch of chars) {
    if (isSkeletonAlphanumeric(ch)) {
      current.push(ch);
    } else if (current.length > 0) {
      tokens.push(current);
      current = [];
    }
  }
  if (current.length > 0) tokens.push(current);

  const forms = new Set<string>();
  addForms(forms, chars);
  addForms(forms, tokens.flat());
  for (const token of tokens.slice(0, MAX_CONTEXT_TOKENS)) addForms(forms, token);
  return forms;
}

function passwordHaystacks(chars: ReadonlyArray<string>): string[] {
  const out = new Set<string>();
  for (const variant of [chars, ...LEET_MAPS.map((map) => foldLeet(chars, map))]) {
    const compact = variant.filter(isSkeletonAlphanumeric);
    out.add(variant.join(''));
    out.add(compact.join(''));
    out.add([...variant].reverse().join(''));
    out.add([...compact].reverse().join(''));
  }
  return [...out];
}

function findContextLeaks(chars: ReadonlyArray<string>, entries: ReadonlyArray<readonly [string, string]>): string[] {
  if (entries.length === 0) return [];
  const haystacks = passwordHaystacks(chars);
  const fields: string[] = [];
  for (const [field, value] of entries) {
    let leaked = false;
    for (const token of contextTokens(value)) {
      if (haystacks.some((haystack) => haystack.includes(token))) {
        leaked = true;
        break;
      }
    }
    if (leaked) fields.push(field);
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
  const contextEntries = readContext(context);

  if (typeof password !== 'string') return rejected(PASSWORD_MESSAGES.notString);
  if (password.length === 0) return rejected(PASSWORD_MESSAGES.empty);
  // Çok uzun girdi hiç incelenmez: iş miktarı maxLength ile sınırlı kalır.
  if (password.length > policy.maxLength * 2) return rejected(tooLongMessage(policy.maxLength));
  const codePoints = toCodePoints(password);
  if (codePoints.length > policy.maxLength) return rejected(tooLongMessage(policy.maxLength));

  const errors: string[] = [];
  const warnings: string[] = [];
  // Görünmez karakterler (sıfır genişlikli boşluk, birleşen işaretler) uzunluğa sayılmaz.
  const visible = codePoints.filter((cp) => !isIgnorable(cp));
  const length = visible.length;
  const lower = visible.map(lowerCodePoint);
  const skeleton = joinSpelledOut(skeletonOf(codePoints));

  const tooShort = length < policy.minLength;
  if (tooShort) errors.push(tooShortMessage(policy.minLength));

  const common = isCommonPassword(skeleton);
  if (common) errors.push(PASSWORD_MESSAGES.common);

  // Uzunluk bileşimden önemlidir: parola cümleleri için karakter grubu şartı aranmaz.
  if (policy.requireComplexity && length < policy.passphraseMinLength && countComplexityGroups(visible) < 3) {
    errors.push(PASSWORD_MESSAGES.complexity);
  }

  for (const field of findContextLeaks(skeleton, contextEntries)) errors.push(contextMessage(field));

  const { distinct, maxCount } = symbolStatistics(lower);
  if (distinct < MIN_DISTINCT_CHARACTERS) errors.push(PASSWORD_MESSAGES.fewDistinct);
  if (maxCount * 2 > length) errors.push(PASSWORD_MESSAGES.dominant);
  const patterns = analysePatterns(lower);
  if (patterns.repeatedCore) errors.push(PASSWORD_MESSAGES.repeatedUnit);
  if (patterns.rejected) errors.push(PASSWORD_MESSAGES.patterns);
  if (!common && isWordWithDecoration(visible)) errors.push(PASSWORD_MESSAGES.wordWithDecoration);
  if (isDateBased(skeleton)) errors.push(PASSWORD_MESSAGES.dateBased);
  if (patterns.repetitive) warnings.push(PASSWORD_MESSAGES.repetitiveWarning);
  if (patterns.sequential) warnings.push(PASSWORD_MESSAGES.sequentialWarning);

  const entropy = shannonEntropyPerSymbol(codePoints);
  const estimatedBits = estimateStrengthBits(visible);

  let score = Math.min(100, Math.floor((estimatedBits * 100) / FULL_SCORE_BITS));
  score = Math.max(0, score - WARNING_PENALTY * warnings.length);
  if (errors.length > 0) {
    // Reddedilen bir parola asla "medium" veya üstü görünmemeli.
    score = Math.min(score, REJECTED_SCORE_CAP);
    if (common) score = Math.min(score, COMMON_SCORE_CAP);
    if (tooShort) score = Math.min(score, LENGTH_SCORE_CAP);
  } else {
    // Kabul edilen bir parola "weak" olarak etiketlenmez; uyarılar ayrıca bildirilir.
    score = Math.max(score, ACCEPTED_SCORE_FLOOR);
  }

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
