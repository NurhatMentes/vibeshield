/**
 * Character classification and folding from frozen Unicode tables.
 *
 * Nothing here asks the JavaScript engine what a character is: the tables in
 * `unicode-tables.ts` are identical to the ones the Python package ships, so both
 * implementations agree on every code point whatever Unicode version their runtime has.
 * A character outside the tables is an "other" character in both.
 */

import { DIGIT_ZEROS, FOLD_PAIRS, LOWER_PAIRS, LOWER_RANGES, STRIP_RANGES, UPPER_RANGES } from './unicode-tables.js';

export type CharacterClass = 'upper' | 'lower' | 'digit' | 'mark' | 'other';

function tokens(table: string): string[] {
  return table.split(/\s+/).filter((token) => token.length > 0);
}

/** Flat sorted array [start0, end0, start1, end1, ...]. */
function parseRanges(table: string): number[] {
  const out: number[] = [];
  for (const token of tokens(table)) {
    const [start, end] = token.split('-');
    out.push(parseInt(start, 16), parseInt(end ?? start, 16));
  }
  return out;
}

function inRanges(ranges: ReadonlyArray<number>, cp: number): boolean {
  let low = 0;
  let high = ranges.length / 2 - 1;
  while (low <= high) {
    const mid = (low + high) >> 1;
    if (cp < ranges[mid * 2]) high = mid - 1;
    else if (cp > ranges[mid * 2 + 1]) low = mid + 1;
    else return true;
  }
  return false;
}

const STRIP = parseRanges(STRIP_RANGES);
const UPPER = parseRanges(UPPER_RANGES);
const LOWER = parseRanges(LOWER_RANGES);
// Her onluk rakam bloğu [sıfır, sıfır + 9] aralığıdır.
const DIGITS = tokens(DIGIT_ZEROS).flatMap((token) => [parseInt(token, 16), parseInt(token, 16) + 9]);
const DIGIT_ZERO_LIST = tokens(DIGIT_ZEROS).map((token) => parseInt(token, 16));

const FOLDS = new Map<number, string>();
for (const token of tokens(FOLD_PAIRS)) {
  const [cp, replacement] = token.split(':');
  FOLDS.set(parseInt(cp, 16), replacement);
}
const LOWER_MAP = new Map<number, number>();
for (const token of tokens(LOWER_PAIRS)) {
  const [cp, lower] = token.split(':');
  LOWER_MAP.set(parseInt(cp, 16), parseInt(lower, 16));
}

/** ASCII value ('0'..'9' as 0..9) of a decimal digit of any script, or -1. */
export function decimalDigitValue(cp: number): number {
  if (cp >= 0x30 && cp <= 0x39) return cp - 0x30;
  if (cp < 0x80 || !inRanges(DIGITS, cp)) return -1;
  for (const zero of DIGIT_ZERO_LIST) if (cp >= zero && cp <= zero + 9) return cp - zero;
  return -1;
}

export function classifyCodePoint(cp: number): CharacterClass {
  if (cp < 0x80) {
    if (cp >= 0x61 && cp <= 0x7a) return 'lower';
    if (cp >= 0x41 && cp <= 0x5a) return 'upper';
    if (cp >= 0x30 && cp <= 0x39) return 'digit';
    return 'other';
  }
  if (inRanges(STRIP, cp)) return 'mark';
  if (inRanges(DIGITS, cp)) return 'digit';
  if (inRanges(UPPER, cp)) return 'upper';
  if (inRanges(LOWER, cp)) return 'lower';
  return 'other';
}

/** True for combining marks and invisible format characters (zero-width space, joiners, ...). */
export function isIgnorable(cp: number): boolean {
  return cp >= 0x80 && inRanges(STRIP, cp);
}

/** Lower case of one code point: ASCII and the frozen table; everything else unchanged. */
export function lowerCodePoint(cp: number): number {
  if (cp >= 0x41 && cp <= 0x5a) return cp + 0x20;
  if (cp < 0x80) return cp;
  return LOWER_MAP.get(cp) ?? cp;
}

function asciiLowerString(text: string): string {
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    out += code >= 0x41 && code <= 0x5a ? String.fromCharCode(code + 0x20) : text[i];
  }
  return out;
}

/**
 * The comparison form of a text, one character per element:
 * marks and format characters removed, digits of every script as 0-9, accented, wide and
 * compatibility letters as their ASCII letters, everything lower-cased (Turkish I/İ/ı all
 * become "i"). `Pássword`, `Ｐａｓｓｗｏｒｄ` and `pa<zero width space>ssword` all give `password`.
 */
export function skeletonOf(codePoints: ReadonlyArray<number>): string[] {
  const out: string[] = [];
  for (const cp of codePoints) {
    if (cp < 0x80) {
      out.push(String.fromCharCode(cp >= 0x41 && cp <= 0x5a ? cp + 0x20 : cp));
      continue;
    }
    if (inRanges(STRIP, cp)) continue;
    if (cp >= 0xd800 && cp <= 0xdfff) {
      // Eşleşmemiş vekil: JS alt dizgi araması kod birimiyle, Python kod noktasıyla çalışır; ikisi de U+FFFD görür.
      out.push('\ufffd');
      continue;
    }
    const digit = decimalDigitValue(cp);
    if (digit >= 0) {
      out.push(String.fromCharCode(0x30 + digit));
      continue;
    }
    const folded = FOLDS.get(cp);
    if (folded !== undefined) {
      for (const ch of asciiLowerString(folded)) out.push(ch);
      continue;
    }
    out.push(String.fromCodePoint(LOWER_MAP.get(cp) ?? cp));
  }
  return out;
}

export function isSkeletonLetter(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (code >= 0x61 && code <= 0x7a) || code > 0x7f;
}

export function isSkeletonDigit(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return code >= 0x30 && code <= 0x39;
}

export function isSkeletonAlphanumeric(ch: string): boolean {
  return isSkeletonLetter(ch) || isSkeletonDigit(ch);
}

/**
 * Joins spelled-out text: `p.a.s.s.w.o.r.d.1` becomes `password1`. A separator is dropped when
 * it stands alone between two letters or digits and the same separator follows two
 * positions later; at least two separators in a row are needed (`a-b` stays as it is).
 */
export function joinSpelledOut(chars: ReadonlyArray<string>): string[] {
  const n = chars.length;
  const drop = new Array<boolean>(n).fill(false);
  const joinable = (i: number): boolean =>
    i > 0 && i + 1 < n && !isSkeletonAlphanumeric(chars[i]) && isSkeletonAlphanumeric(chars[i - 1]) && isSkeletonAlphanumeric(chars[i + 1]);
  let i = 1;
  while (i < n) {
    if (!joinable(i)) {
      i++;
      continue;
    }
    let last = i;
    // Aynı ayırıcı yinelenmelidir; "p@s$w" gibi leet yazımı harf harf yazım değildir.
    while (joinable(last + 2) && chars[last + 2] === chars[i]) last += 2;
    if (last > i) for (let j = i; j <= last; j += 2) drop[j] = true;
    i = last + 1;
  }
  return chars.filter((_, index) => !drop[index]);
}
