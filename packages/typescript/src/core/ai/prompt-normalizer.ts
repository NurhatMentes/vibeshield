/**
 * Normalisation step of the prompt shield.
 *
 * Every pattern of the shield runs on the candidate forms produced here, never on the raw input.
 * The Python implementation (`core/ai/prompt_normalizer.py`) performs exactly the same steps;
 * `test-vectors/prompt-shield.json` pins the result for both.
 *
 * Steps, per code point:
 *   1. compatibility decomposition (NFKD: fullwidth, ligatures, styled letters -> ASCII) and removal of
 *      combining marks, so `ö`/`İ`/`é` become `o`/`I`/`e` (this is also the Turkish-aware fold: `ı` -> `i`);
 *   2. zero-width, soft-hyphen, bidi-control and variation-selector characters are removed;
 *      Unicode "tag" characters are mapped back to the ASCII they smuggle;
 *   3. Cyrillic/Greek look-alikes of Latin letters are folded to ASCII;
 *   4. every run of whitespace/control characters collapses to one space (or one `\n` when the run
 *      contained a line break).
 * Only ASCII letters are lower-cased (deterministic in both languages).
 */

/** One candidate form. `starts`/`ends` map each UTF-16 unit of `text` to a range of the source string. */
export interface NormalizedText {
  text: string;
  starts?: Int32Array;
  ends?: Int32Array;
}

export interface PromptCandidates {
  /** True when the input was longer than `maxLength` code points; only the first part was normalised. */
  truncated: boolean;
  /** Index in the source string where normalisation stopped (source length when not truncated). */
  consumed: number;
  /** Punctuation kept, original ASCII case (same length and offsets as `punct`). */
  cased: NormalizedText;
  /** Punctuation kept, ASCII lower-cased. */
  punct: NormalizedText;
  /** Punctuation and symbols replaced by single spaces. */
  words: NormalizedText;
  /** `words` after leetspeak folding; `null` when identical to `words`. */
  leet: NormalizedText | null;
  /** `words` without spaces. */
  compact: NormalizedText;
  /** `leet` without spaces; `null` when `leet` is `null`. */
  leetCompact: NormalizedText | null;
}

type Range = readonly [number, number];

function inRanges(cp: number, ranges: readonly Range[]): boolean {
  for (const [lo, hi] of ranges) {
    if (cp >= lo && cp <= hi) return true;
  }
  return false;
}

const INVISIBLE_RANGES: readonly Range[] = [
  [0x00ad, 0x00ad], [0x034f, 0x034f], [0x061c, 0x061c], [0x115f, 0x1160], [0x17b4, 0x17b5],
  [0x180b, 0x180f], [0x200b, 0x200f], [0x202a, 0x202e], [0x2060, 0x206f], [0x3164, 0x3164],
  [0xfe00, 0xfe0f], [0xfeff, 0xfeff], [0xffa0, 0xffa0], [0xfff9, 0xfffb], [0x1d173, 0x1d17a],
  [0xe0001, 0xe0001], [0xe007f, 0xe007f], [0xe0100, 0xe01ef],
];

const COMBINING_RANGES: readonly Range[] = [
  [0x0300, 0x036f], [0x0483, 0x0489], [0x1ab0, 0x1aff], [0x1dc0, 0x1dff], [0x20d0, 0x20ff], [0xfe20, 0xfe2f],
];

const SPACE_RANGES: readonly Range[] = [
  [0x00a0, 0x00a0], [0x1680, 0x1680], [0x2000, 0x200a], [0x202f, 0x202f], [0x205f, 0x205f], [0x3000, 0x3000],
];

const LINE_BREAK_RANGES: readonly Range[] = [[0x0085, 0x0085], [0x2028, 0x2029]];

/** Non-ASCII punctuation and symbols that separate words (astral code points are handled separately). */
const SEPARATOR_RANGES: readonly Range[] = [
  [0x00a1, 0x00bf], [0x00d7, 0x00d7], [0x00f7, 0x00f7], [0x2010, 0x205e], [0x2190, 0x2bff],
  [0x3001, 0x303f], [0xd800, 0xdfff],
];

/** Look-alikes of Latin letters: [source characters, ASCII replacements], position by position. */
const CONFUSABLE_PAIRS: ReadonlyArray<readonly [string, string]> = [
  // Cyrillic lower / upper
  ['аевкмнорстухіјѕԁһӏ', 'aebkmhopctyxijsdhl'],
  ['АВЕКМНОРСТУХІЈЅԀ', 'ABEKMHOPCTYXIJSD'],
  // Greek lower / upper
  ['αβεικνορτυχ', 'abeikvoptux'],
  ['ΑΒΕΖΗΙΚΜΝΟΡΤΥΧ', 'ABEZHIKMNOPTYX'],
  // Latin letters that NFKD does not decompose
  ['ıøłđɑɡƖ', 'ioldagl'],
  ['ØŁĐ', 'OLD'],
];

const CONFUSABLES: ReadonlyMap<number, string> = (() => {
  const map = new Map<number, string>();
  for (const [from, to] of CONFUSABLE_PAIRS) {
    const source = Array.from(from);
    for (let i = 0; i < source.length; i++) {
      map.set(source[i].codePointAt(0) as number, to[i]);
    }
  }
  return map;
})();

const ASCII_FOLD: readonly string[] = (() => {
  const table: string[] = [];
  for (let cp = 0; cp < 0x80; cp++) {
    if (cp >= 0x0a && cp <= 0x0d) table.push('\n');
    else if (cp <= 0x20 || cp === 0x7f) table.push(' ');
    else table.push(String.fromCharCode(cp));
  }
  return table;
})();

function foldDecomposed(cp: number): string {
  if (cp < 0x80) return ASCII_FOLD[cp];
  if (inRanges(cp, COMBINING_RANGES) || inRanges(cp, INVISIBLE_RANGES)) return '';
  if (inRanges(cp, LINE_BREAK_RANGES)) return '\n';
  if (inRanges(cp, SPACE_RANGES)) return ' ';
  const confusable = CONFUSABLES.get(cp);
  if (confusable !== undefined) return confusable;
  return String.fromCodePoint(cp);
}

function foldNonAscii(cp: number): string {
  if (inRanges(cp, INVISIBLE_RANGES)) return '';
  // Tag characters carry an invisible copy of ASCII ("ASCII smuggling"): scan what they spell.
  if (cp >= 0xe0020 && cp <= 0xe007e) return ASCII_FOLD[cp - 0xe0000];
  if (inRanges(cp, LINE_BREAK_RANGES)) return '\n';
  const confusable = CONFUSABLES.get(cp);
  if (confusable !== undefined) return confusable;
  let out = '';
  for (const ch of String.fromCodePoint(cp).normalize('NFKD')) {
    out += foldDecomposed(ch.codePointAt(0) as number);
  }
  return out;
}

const FOLD_CACHE_LIMIT = 20000;
const foldCache = new Map<number, string>();

function foldCodePoint(cp: number): string {
  if (cp < 0x80) return ASCII_FOLD[cp];
  const cached = foldCache.get(cp);
  if (cached !== undefined) return cached;
  const folded = foldNonAscii(cp);
  // Bounded: an attacker cycling through the whole code space must not grow the cache without limit.
  if (foldCache.size < FOLD_CACHE_LIMIT) foldCache.set(cp, folded);
  return folded;
}

/** Growable text + offset buffer of the offset-tracking path. */
class Builder {
  private readonly units: number[] = [];
  private readonly starts: number[] = [];
  private readonly ends: number[] = [];
  private pending = 0; // 0 = none, 1 = space, 2 = line break
  private pendingStart = 0;
  private pendingEnd = 0;

  constructor(private readonly keepLineBreaks: boolean) {}

  space(lineBreak: boolean, start: number, end: number): void {
    if (this.units.length === 0) return; // leading whitespace is dropped
    if (this.pending === 0) this.pendingStart = start;
    this.pending = Math.max(this.pending, lineBreak && this.keepLineBreaks ? 2 : 1);
    this.pendingEnd = end;
  }

  unit(code: number, start: number, end: number): void {
    if (this.pending !== 0) {
      this.units.push(this.pending === 2 ? 0x0a : 0x20);
      this.starts.push(this.pendingStart);
      this.ends.push(this.pendingEnd);
      this.pending = 0;
    }
    this.units.push(code);
    this.starts.push(start);
    this.ends.push(end);
  }

  build(): NormalizedText {
    // Trailing whitespace is still pending here and is dropped.
    let text = '';
    const CHUNK = 8192;
    for (let i = 0; i < this.units.length; i += CHUNK) {
      text += String.fromCharCode.apply(null, this.units.slice(i, i + CHUNK));
    }
    return { text, starts: Int32Array.from(this.starts), ends: Int32Array.from(this.ends) };
  }
}

function isWordUnit(code: number): boolean {
  if (code < 0x80) return (code >= 0x61 && code <= 0x7a) || (code >= 0x30 && code <= 0x39);
  return !inRanges(code, SEPARATOR_RANGES);
}

// 1->i 0->o 3->e 4->a @->a $->s
const LEET_FROM = '1034@$';
const LEET_TO = 'ioeaas';
const LEET_RE = /[1034@$]/g;

function classOf(ranges: readonly Range[]): string {
  return ranges.map(([lo, hi]) => `\\u${lo.toString(16).padStart(4, '0')}-\\u${hi.toString(16).padStart(4, '0')}`).join('');
}

// Fast path (no offsets): the same steps expressed as whole-string replacements.
const NEEDS_FOLD_RE = /[^\x20-\x7e\n]/gu;
const SPACE_RUN_RE = / {2,}/g;
const LINE_BREAK_RUN_RE = / ?\n[ \n]*/g;
const UPPER_RUN_RE = /[A-Z]+/g;
// A lone space is already a separator: only other separators (and the spaces around them) are rewritten.
const SEPARATOR_RUN_RE = new RegExp(' ?[\\x00-\\x1f\\x21-\\x2f\\x3a-\\x60\\x7b-\\x7f' + classOf(SEPARATOR_RANGES) + '][\\x00-\\x2f\\x3a-\\x60\\x7b-\\x7f' + classOf(SEPARATOR_RANGES) + ']*', 'g');
const NON_ASCII_RE = /[^\x00-\x7f]/;

function trimBlank(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && (text.charCodeAt(start) === 0x20 || text.charCodeAt(start) === 0x0a)) start++;
  while (end > start && (text.charCodeAt(end - 1) === 0x20 || text.charCodeAt(end - 1) === 0x0a)) end--;
  return text.slice(start, end);
}

/** Lower-cases A-Z only, so the result does not depend on the Unicode tables of the runtime. */
function lowerAscii(text: string): string {
  if (!NON_ASCII_RE.test(text)) return text.toLowerCase();
  return text.replace(UPPER_RUN_RE, (run) => run.toLowerCase());
}

function wordsOf(punct: string): string {
  return trimBlank(punct.replace(SEPARATOR_RUN_RE, ' '));
}

function leetOf(punct: string): string {
  return punct.replace(LEET_RE, (ch) => LEET_TO[LEET_FROM.indexOf(ch)]);
}

const SURROGATE_PAIR_RE = /[\ud800-\udbff][\udc00-\udfff]/g;

/** Length in code points: limits mean the same in both implementations (Python counts code points). */
export function codePointLength(input: string): number {
  if (!/[\ud800-\udbff]/.test(input)) return input.length;
  return input.length - (input.match(SURROGATE_PAIR_RE)?.length ?? 0);
}

/** Index in `input` after `maxLength` code points, or `input.length` when it is shorter. */
export function codePointIndex(input: string, maxLength: number): number {
  if (input.length <= maxLength) return input.length;
  let index = 0;
  for (let count = 0; count < maxLength && index < input.length; count++) {
    index += (input.codePointAt(index) as number) > 0xffff ? 2 : 1;
  }
  return index;
}

function normalizeFast(input: string, maxLength: number): PromptCandidates {
  const consumed = codePointIndex(input, maxLength);
  const source = consumed < input.length ? input.slice(0, consumed) : input;
  const folded = source.replace(NEEDS_FOLD_RE, (ch) => foldCodePoint(ch.codePointAt(0) as number));
  const cased = trimBlank(folded.replace(SPACE_RUN_RE, ' ').replace(LINE_BREAK_RUN_RE, '\n'));
  const punct = lowerAscii(cased);
  const words = wordsOf(punct);
  const leetWords = wordsOf(leetOf(punct));
  const leet = leetWords === words ? null : leetWords;
  return {
    truncated: consumed < input.length,
    consumed,
    cased: { text: cased },
    punct: { text: punct },
    words: { text: words },
    leet: leet === null ? null : { text: leet },
    compact: { text: words.replace(/ /g, '') },
    leetCompact: leet === null ? null : { text: leet.replace(/ /g, '') },
  };
}

function deriveWords(punct: NormalizedText, leet: boolean): NormalizedText {
  const builder = new Builder(false);
  const { text } = punct;
  const starts = punct.starts as Int32Array;
  const ends = punct.ends as Int32Array;
  for (let i = 0; i < text.length; i++) {
    let code = text.charCodeAt(i);
    if (leet) {
      const at = LEET_FROM.indexOf(text[i]);
      if (at >= 0) code = LEET_TO.charCodeAt(at);
    }
    if (isWordUnit(code)) builder.unit(code, starts[i], ends[i]);
    else builder.space(false, starts[i], ends[i]);
  }
  return builder.build();
}

function deriveCompact(words: NormalizedText): NormalizedText {
  const builder = new Builder(false);
  const { text } = words;
  const starts = words.starts as Int32Array;
  const ends = words.ends as Int32Array;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code !== 0x20) builder.unit(code, starts[i], ends[i]);
  }
  return builder.build();
}

function normalizeWithOffsets(input: string, maxLength: number): PromptCandidates {
  const builder = new Builder(true);
  let index = 0;
  let count = 0;
  while (index < input.length && count < maxLength) {
    const cp = input.codePointAt(index) as number;
    const end = index + (cp > 0xffff ? 2 : 1);
    const folded = foldCodePoint(cp);
    for (let i = 0; i < folded.length; i++) {
      const code = folded.charCodeAt(i);
      if (code === 0x20) builder.space(false, index, end);
      else if (code === 0x0a) builder.space(true, index, end);
      else builder.unit(code, index, end);
    }
    index = end;
    count++;
  }

  const cased = builder.build();
  const punct: NormalizedText = { text: lowerAscii(cased.text), starts: cased.starts, ends: cased.ends };
  const words = deriveWords(punct, false);
  const leetWords = deriveWords(punct, true);
  const leet = leetWords.text === words.text ? null : leetWords;
  return {
    truncated: index < input.length,
    consumed: index,
    cased,
    punct,
    words,
    leet,
    compact: deriveCompact(words),
    leetCompact: leet ? deriveCompact(leet) : null,
  };
}

/**
 * Builds the candidate forms of `input`. At most `maxLength` code points are read.
 * With `withOffsets`, every form carries the mapping back to the source string (used by the sanitiser);
 * that path walks the input unit by unit and is slower, the texts it produces are identical.
 */
export function normalizePrompt(input: string, maxLength: number, withOffsets = false): PromptCandidates {
  return withOffsets ? normalizeWithOffsets(input, maxLength) : normalizeFast(input, maxLength);
}
