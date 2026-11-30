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
  ['digits', '0123456789'],
  ['keyboard', 'qwertyuiop'],
  ['keyboard', 'asdfghjkl'],
  ['keyboard', 'zxcvbnm'],
  ['keyboard', '1234567890'],
  ['keyboard', '1q2w3e4r5t6y7u8i9o0p'],
  ['keyboard', '1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p'],
  ['keyboard', 'qazwsxedcrfvtgbyhnujmikolp'],
];

const SEQUENCES: ReadonlyArray<SequenceDefinition> = SEQUENCE_SOURCES.map(([kind, text]) => {
  const index = new Map<number, number>();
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
  return Number(entropy.toFixed(4));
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

export interface WordLookup {
  words: ReadonlySet<string>;
  /** Distinct word lengths, ascending. */
  lengths: ReadonlyArray<number>;
}

export function buildWordLookup(words: Iterable<string>): WordLookup {
  const set = new Set(words);
  const lengths = new Set<number>();
  for (const word of set) lengths.add(toCodePoints(word).length);
  return { words: set, lengths: [...lengths].sort((a, b) => a - b) };
}

/**
 * Largest number of positions that non-overlapping words of the lookup can cover.
 * `chars` holds one character per element. Linear in the input for a fixed word list.
 */
export function wordCoverage(chars: ReadonlyArray<string>, lookup: WordLookup): number {
  const n = chars.length;
  const text = chars.join('');
  // BMP dışı karakter yoksa dizin = kod noktası konumu; ucuz substring yolu kullanılır.
  const piece =
    text.length === n
      ? (start: number, length: number) => text.substring(start, start + length)
      : (start: number, length: number) => chars.slice(start, start + length).join('');
  const best = new Array<number>(n + 1).fill(0);
  for (let i = 0; i < n; i++) {
    if (best[i] > best[i + 1]) best[i + 1] = best[i];
    for (const length of lookup.lengths) {
      if (i + length > n) break;
      if (best[i] + length > best[i + length] && lookup.words.has(piece(i, length))) {
        best[i + length] = best[i] + length;
      }
    }
  }
  return best[n];
}
