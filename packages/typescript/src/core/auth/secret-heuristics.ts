/**
 * Shared, linear-time heuristics for judging secrets and passwords.
 *
 * Everything here works on arrays of Unicode code points and on explicit code point
 * ranges, never on engine-specific regular expression classes, so the TypeScript and
 * Python implementations classify every input identically.
 */

export type SequenceKind = 'alphabet' | 'digits' | 'keyboard';

export interface SymbolRun {
  start: number;
  length: number;
}

interface SequenceDefinition {
  kind: SequenceKind;
  index: Map<number, number>;
}

/** Each character appears at most once per sequence, so a position lookup is unambiguous. */
const SEQUENCE_SOURCES: ReadonlyArray<readonly [SequenceKind, string]> = [
  ['alphabet', 'abcdefghijklmnopqrstuvwxyz'],
  ['alphabet', 'abcçdefgğhıijklmnoöprsştuüvyz'],
  ['digits', '0123456789'],
  ['keyboard', 'qwertyuiop'],
  ['keyboard', 'asdfghjkl'],
  ['keyboard', 'zxcvbnm'],
  ['keyboard', 'qwertyuıopğü'],
  ['keyboard', 'asdfghjklşi'],
  ['keyboard', 'zxcvbnmöç'],
  ['keyboard', '1234567890'],
  ['keyboard', '1q2w3e4r5t6y7u8i9o0p'],
  ['keyboard', '1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p'],
  ['keyboard', 'qazwsxedcrfvtgbyhnujmikolp'],
];

const SEQUENCES: ReadonlyArray<SequenceDefinition> = SEQUENCE_SOURCES.map(([kind, text]) => {
  const index = new Map<number, number>();
  // Tablolar BMP içindedir; her karakter tek UTF-16 birimidir.
  for (let i = 0; i < text.length; i++) index.set(text.charCodeAt(i), i);
  return { kind, index };
});

export function toCodePoints(text: string): number[] {
  const out: number[] = [];
  for (const ch of text) out.push(ch.codePointAt(0) as number);
  return out;
}

export function fromCodePoints(codePoints: ReadonlyArray<number>): string {
  let out = '';
  for (const cp of codePoints) out += String.fromCodePoint(cp);
  return out;
}

/** Lower-cases A-Z only; every other code point is returned unchanged. */
export function asciiLower(codePoints: ReadonlyArray<number>): number[] {
  return codePoints.map((cp) => (cp >= 0x41 && cp <= 0x5a ? cp + 0x20 : cp));
}

/**
 * Upper bound of the brute-force strength in bits: length x log2(pool), where the pool
 * is the sum of the character classes that occur (a-z 26, A-Z 26, 0-9 10, other printable
 * ASCII 33, ASCII control 33, anything above 0x7F 128; 256 in total, i.e. 8 bits per byte).
 * It measures the search space of a random secret of this shape, not guessability.
 */
export function estimateStrengthBits(codePoints: ReadonlyArray<number>): number {
  let lower = false;
  let upper = false;
  let digit = false;
  let symbol = false;
  let control = false;
  let high = false;
  for (const cp of codePoints) {
    if (cp >= 0x61 && cp <= 0x7a) lower = true;
    else if (cp >= 0x41 && cp <= 0x5a) upper = true;
    else if (cp >= 0x30 && cp <= 0x39) digit = true;
    else if (cp > 0x7f) high = true;
    else if (cp < 0x20 || cp === 0x7f) control = true;
    else symbol = true;
  }
  const pool =
    (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (symbol ? 33 : 0) + (control ? 33 : 0) + (high ? 128 : 0);
  if (pool === 0) return 0;
  // 1e-9: log2'nin son bit farkı iki dilde farklı tabana yuvarlanmasın.
  return Math.floor(codePoints.length * Math.log2(pool) + 1e-9);
}

/** Shannon entropy in bits per symbol (alphabet spread, not strength), rounded to 4 decimals. */
export function shannonEntropyPerSymbol(codePoints: ReadonlyArray<number>): number {
  const total = codePoints.length;
  if (total === 0) return 0;
  const counts = new Map<number, number>();
  for (const cp of codePoints) counts.set(cp, (counts.get(cp) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / total;
    entropy -= p * Math.log2(p);
  }
  // Yarım değerler iki dilde aynı yöne yuvarlansın diye toFixed/round yerine açık formül.
  return Math.floor(entropy * 10000 + 0.5) / 10000;
}

export interface SymbolStatistics {
  distinct: number;
  maxCount: number;
}

export function symbolStatistics(codePoints: ReadonlyArray<number>): SymbolStatistics {
  const counts = new Map<number, number>();
  let maxCount = 0;
  for (const cp of codePoints) {
    const next = (counts.get(cp) ?? 0) + 1;
    counts.set(cp, next);
    if (next > maxCount) maxCount = next;
  }
  return { distinct: counts.size, maxCount };
}

/**
 * Smallest period of the sequence (Knuth-Morris-Pratt prefix function, linear time).
 * `abcabcab` has period 3; a sequence without repetition has period = its length.
 */
export function smallestPeriod(codePoints: ReadonlyArray<number>): number {
  const n = codePoints.length;
  if (n === 0) return 0;
  const prefix = new Array<number>(n).fill(0);
  for (let i = 1; i < n; i++) {
    let k = prefix[i - 1];
    while (k > 0 && codePoints[i] !== codePoints[k]) k = prefix[k - 1];
    if (codePoints[i] === codePoints[k]) k++;
    prefix[i] = k;
  }
  return n - prefix[n - 1];
}

/** True when the sequence is a unit repeated at least twice (a trailing partial unit is allowed). */
export function repeatsShortUnit(codePoints: ReadonlyArray<number>): boolean {
  const n = codePoints.length;
  return n >= 2 && smallestPeriod(codePoints) * 2 <= n;
}

/** Maximal runs of one identical symbol with at least `minLength` symbols. */
export function findSameSymbolRuns(codePoints: ReadonlyArray<number>, minLength: number): SymbolRun[] {
  const runs: SymbolRun[] = [];
  let start = 0;
  for (let i = 1; i <= codePoints.length; i++) {
    if (i === codePoints.length || codePoints[i] !== codePoints[start]) {
      if (i - start >= minLength) runs.push({ start, length: i - start });
      start = i;
    }
  }
  return runs;
}

/**
 * Maximal ascending/descending runs along the alphabet, the digits and keyboard walks.
 * Expects lower-cased input. `minLength` is given per kind. Linear in the input length.
 */
export function findSequenceRuns(
  lowerCodePoints: ReadonlyArray<number>,
  minLength: Readonly<Record<SequenceKind, number>>,
): SymbolRun[] {
  const runs: SymbolRun[] = [];
  const n = lowerCodePoints.length;
  for (const sequence of SEQUENCES) {
    const needed = minLength[sequence.kind];
    let runStart = 0;
    let direction = 0;
    for (let i = 1; i <= n; i++) {
      let step = 0;
      if (i < n) {
        const a = sequence.index.get(lowerCodePoints[i - 1]);
        const b = sequence.index.get(lowerCodePoints[i]);
        if (a !== undefined && b !== undefined && (b - a === 1 || b - a === -1)) step = b - a;
      }
      if (step !== 0 && step === direction) continue;
      if (direction !== 0 && i - runStart >= needed) runs.push({ start: runStart, length: i - runStart });
      runStart = i - 1;
      direction = step;
    }
  }
  return runs;
}

export function longestRun(runs: ReadonlyArray<SymbolRun>): number {
  let longest = 0;
  for (const run of runs) if (run.length > longest) longest = run.length;
  return longest;
}

/** Number of positions covered by at least one run. */
export function coveredPositions(runs: ReadonlyArray<SymbolRun>, total: number): number {
  const covered = new Array<boolean>(total).fill(false);
  for (const run of runs) for (let i = run.start; i < run.start + run.length; i++) covered[i] = true;
  let count = 0;
  for (const flag of covered) if (flag) count++;
  return count;
}

// ── Leetspeak and word coverage ────────────────────────────────────────

const LEET_COMMON: ReadonlyArray<readonly [string, string]> = [
  ['@', 'a'], ['0', 'o'], ['3', 'e'], ['4', 'a'], ['5', 's'], ['7', 't'], ['$', 's'], ['!', 'i'],
];
/** "1" is written for both "i" and "l"; each reading is tried on its own. */
export const LEET_MAPS: ReadonlyArray<ReadonlyMap<string, string>> = [
  new Map([...LEET_COMMON, ['1', 'i']]),
  new Map([...LEET_COMMON, ['1', 'l']]),
];

export function foldLeet(chars: ReadonlyArray<string>, map: ReadonlyMap<string, string>): string[] {
  return chars.map((ch) => map.get(ch) ?? ch);
}

export interface WordLookup {
  words: ReadonlySet<string>;
  /** Distinct word lengths, ascending. */
  lengths: ReadonlyArray<number>;
  /** The first three characters of every word: a cheap test before any lookup. */
  prefixes: ReadonlySet<string>;
}

const WORD_PREFIX_LENGTH = 3;

/** Words must be at least three characters long. */
export function buildWordLookup(words: Iterable<string>): WordLookup {
  const set = new Set(words);
  const lengths = new Set<number>();
  const prefixes = new Set<string>();
  for (const word of set) {
    lengths.add(word.length);
    prefixes.add(word.substring(0, WORD_PREFIX_LENGTH));
  }
  return { words: set, lengths: [...lengths].sort((a, b) => a - b), prefixes };
}

const COVER_WEIGHT = 1024;

function countAsciiLetters(word: string): number {
  let count = 0;
  for (let i = 0; i < word.length; i++) {
    const code = word.charCodeAt(i);
    if (code >= 0x61 && code <= 0x7a) count++;
  }
  return count;
}

export interface WordCover {
  /** One flag per input character: part of a matched word. */
  covered: boolean[];
  /** The matched words, in order of appearance (in their list spelling). */
  words: string[];
}

export interface WordCoverOptions {
  /** Words matched as written. */
  plain: WordLookup;
  /** Words also matched in leetspeak. */
  leet?: WordLookup;
  /** Extra condition on a match: its position, its original spelling and whether leetspeak was undone. */
  allowed?: (start: number, end: number, original: string, leet: boolean) => boolean;
}

/**
 * Chooses non-overlapping words that cover as many characters as possible; among equal
 * covers the one with more letters wins (`sysadmin` + `1234` rather than `sys` + `admin123`).
 * `chars` holds one BMP or astral character per element. Linear in the input for fixed word lists.
 */
export function coverWithWords(chars: ReadonlyArray<string>, options: WordCoverOptions): WordCover {
  const n = chars.length;
  const original = chars.map((ch) => (ch.length === 1 ? ch : '\uffff')).join('');
  const variants = options.leet
    ? LEET_MAPS.map((map) => foldLeet(chars, map).map((ch) => (ch.length === 1 ? ch : '\uffff')).join(''))
    : [];
  const lengths = options.leet
    ? [...new Set([...options.plain.lengths, ...options.leet.lengths])].sort((a, b) => a - b)
    : options.plain.lengths;
  const best = new Array<number>(n + 1).fill(0);
  const taken = new Array<string | undefined>(n + 1).fill(undefined);
  const from = new Array<number>(n + 1).fill(0);
  for (let i = 0; i < n; i++) {
    // Atlama yalnızca kesin olarak daha iyiyse yazılır; eşitlikte kelime tercih edilir.
    if (best[i] > best[i + 1]) {
      best[i + 1] = best[i];
      taken[i + 1] = undefined;
      from[i + 1] = i;
    }
    const prefixEnd = i + WORD_PREFIX_LENGTH;
    if (prefixEnd > n) continue;
    const plainPossible = options.plain.prefixes.has(original.substring(i, prefixEnd));
    const leetVariants = options.leet
      ? variants.filter((variant) => (options.leet as WordLookup).prefixes.has(variant.substring(i, prefixEnd)))
      : [];
    if (!plainPossible && leetVariants.length === 0) continue;
    for (const length of lengths) {
      const end = i + length;
      if (end > n) break;
      const piece = original.substring(i, end);
      let word: string | undefined;
      if (plainPossible && options.plain.words.has(piece)) {
        if (!options.allowed || options.allowed(i, end, piece, false)) word = piece;
      } else if (options.leet) {
        for (const variant of leetVariants) {
          const folded = variant.substring(i, end);
          if (folded !== piece && options.leet.words.has(folded) && (!options.allowed || options.allowed(i, end, piece, true))) {
            word = folded;
            break;
          }
        }
      }
      if (word !== undefined) {
        const weight = best[i] + length * COVER_WEIGHT + countAsciiLetters(word);
        if (weight > best[end]) {
          best[end] = weight;
          taken[end] = word;
          from[end] = i;
        }
      }
    }
  }
  const covered = new Array<boolean>(n).fill(false);
  const words: string[] = [];
  let position = n;
  while (position > 0) {
    const word = taken[position];
    const start = word === undefined ? position - 1 : from[position];
    if (word !== undefined) {
      for (let i = start; i < position; i++) covered[i] = true;
      words.push(word);
    }
    position = start;
  }
  words.reverse();
  return { covered, words };
}

// ── Constant-step runs, interleaving, repetition factor ────────────────

/**
 * Maximal runs in which consecutive symbols differ by one constant non-zero step
 * (`aceg`, `9630`, bytes 0,1,2,...). Linear in the input length.
 */
export function findConstantStepRuns(codePoints: ReadonlyArray<number>, minLength: number): SymbolRun[] {
  const runs: SymbolRun[] = [];
  const n = codePoints.length;
  let runStart = 0;
  let step = 0;
  for (let i = 1; i <= n; i++) {
    const current = i < n ? codePoints[i] - codePoints[i - 1] : 0;
    if (i < n && current !== 0 && current === step) continue;
    if (step !== 0 && i - runStart >= minLength) runs.push({ start: runStart, length: i - runStart });
    runStart = i - 1;
    step = current;
  }
  return runs;
}

/** The symbols at even positions and the symbols at odd positions. */
export function deinterleave(codePoints: ReadonlyArray<number>): [number[], number[]] {
  const even: number[] = [];
  const odd: number[] = [];
  for (let i = 0; i < codePoints.length; i++) (i % 2 === 0 ? even : odd).push(codePoints[i]);
  return [even, odd];
}

/**
 * When every symbol is written k >= 2 times in a row (`aabbcc`, `000111222`), returns the
 * text with each group reduced to one symbol; otherwise `undefined`.
 */
export function collapseUniformRepeats(codePoints: ReadonlyArray<number>): number[] | undefined {
  const n = codePoints.length;
  if (n < 4) return undefined;
  let k = 1;
  while (k < n && codePoints[k] === codePoints[0]) k++;
  if (k < 2 || n % k !== 0) return undefined;
  const out: number[] = [];
  for (let i = 0; i < n; i += k) {
    for (let j = 1; j < k; j++) if (codePoints[i + j] !== codePoints[i]) return undefined;
    out.push(codePoints[i]);
  }
  return out;
}

// ── Keyboard geometry (QWERTY and Turkish Q) ───────────────────────────

const KEYBOARD_ROWS: ReadonlyArray<string> = ['1234567890-=', 'qwertyuiop[]', "asdfghjkl;'", 'zxcvbnm,./'];
/** Shifted characters and Turkish-Q letters, written as the key that produces them. */
const KEY_ALIASES: ReadonlyArray<readonly [string, string]> = [
  ['!', '1'], ['@', '2'], ['#', '3'], ['$', '4'], ['%', '5'], ['^', '6'], ['&', '7'], ['*', '8'], ['(', '9'],
  [')', '0'], ['_', '-'], ['+', '='], ['{', '['], ['}', ']'], [':', ';'], ['"', "'"], ['<', ','], ['>', '.'],
  ['?', '/'], ['ı', 'i'], ['ğ', '['], ['ü', ']'], ['ş', ';'], ['ö', ','], ['ç', '.'],
];
const KEY_COLUMNS = 16;

const KEY_POSITIONS = new Map<number, number>();
KEYBOARD_ROWS.forEach((row, rowIndex) => {
  for (let column = 0; column < row.length; column++) KEY_POSITIONS.set(row.charCodeAt(column), rowIndex * KEY_COLUMNS + column);
});
for (const [alias, key] of KEY_ALIASES) KEY_POSITIONS.set(alias.charCodeAt(0), KEY_POSITIONS.get(key.charCodeAt(0)) as number);

/** Key position of a lower-cased symbol, or -1 when it is not on the modelled keyboard. */
export function keyPosition(lowerCodePoint: number): number {
  return KEY_POSITIONS.get(lowerCodePoint) ?? -1;
}

/** Shifted symbols as their unshifted key (`!` -> `1`, `@` -> `2`); other symbols unchanged. */
export function unshiftKeys(lowerCodePoints: ReadonlyArray<number>): number[] {
  return lowerCodePoints.map((cp) => {
    const position = KEY_POSITIONS.get(cp);
    if (position === undefined) return cp;
    return KEYBOARD_ROWS[Math.floor(position / KEY_COLUMNS)].charCodeAt(position % KEY_COLUMNS);
  });
}

/** True for two different keys that touch: neighbours in a row, or on adjacent rows (staggered). */
export function keysAreAdjacent(a: number, b: number): boolean {
  if (a < 0 || b < 0 || a === b) return false;
  const rowA = Math.floor(a / KEY_COLUMNS);
  const rowB = Math.floor(b / KEY_COLUMNS);
  const columnA = a % KEY_COLUMNS;
  const columnB = b % KEY_COLUMNS;
  if (rowA === rowB) return Math.abs(columnA - columnB) === 1;
  // Alt sıradaki tuş yarım tuş sağa kayıktır: (r, c) ile (r + 1, c - 1) ve (r + 1, c) komşudur.
  if (rowB === rowA + 1) return columnB === columnA || columnB === columnA - 1;
  if (rowA === rowB + 1) return columnA === columnB || columnA === columnB - 1;
  return false;
}

export interface KeyboardWalkStatistics {
  /** Transitions between touching keys. */
  adjacentTransitions: number;
  /** Longest stretch of symbols in which every step goes to a touching key. */
  longestWalk: number;
  /** Largest number of symbols that lie on one letter row (the digit row does not count). */
  sameRowSymbols: number;
}

export function keyboardWalkStatistics(lowerCodePoints: ReadonlyArray<number>): KeyboardWalkStatistics {
  let adjacentTransitions = 0;
  let longestWalk = lowerCodePoints.length > 0 ? 1 : 0;
  let current = 1;
  const perRow = new Array<number>(KEYBOARD_ROWS.length).fill(0);
  for (let i = 0; i < lowerCodePoints.length; i++) {
    const position = keyPosition(lowerCodePoints[i]);
    if (position >= KEY_COLUMNS) perRow[Math.floor(position / KEY_COLUMNS)]++;
    if (i === 0) continue;
    if (keysAreAdjacent(keyPosition(lowerCodePoints[i - 1]), position)) {
      adjacentTransitions++;
      current++;
      if (current > longestWalk) longestWalk = current;
    } else {
      current = 1;
    }
  }
  return { adjacentTransitions, longestWalk, sameRowSymbols: Math.max(...perRow) };
}
