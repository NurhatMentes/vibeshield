/**
 * Normalisation step of the prompt shield.
 *
 * Every pattern of the shield runs on the candidate forms produced here, never on the raw input.
 * The Python implementation (`core/ai/prompt_normalizer.py`) performs exactly the same steps;
 * `test-vectors/prompt-shield.json` pins the result for both.
 *
 * Folding uses the pinned tables of `prompt-unicode-tables.ts` (generated once from one UCD version), not
 * the Unicode data of the runtime, so both languages and all runtime versions agree:
 *   1. marks of every script (gc=Mn/Me), format characters (gc=Cf: zero-width, bidi, soft hyphen) and
 *      a few invisible fillers are removed;
 *   2. characters whose compatibility decomposition is ASCII (fullwidth, ligatures, styled and accented
 *      letters, so `ö`/`İ`/`é` become `o`/`I`/`e`), look-alikes of Latin letters (Cyrillic, Greek, small
 *      capitals, ...; `ı` -> `i`) and Unicode "tag" characters are replaced by that ASCII;
 *   3. every run of whitespace/control characters collapses to one space (or one `\n` when the run
 *      contained a line break).
 * Only ASCII letters are lower-cased. Characters outside the tables are left unchanged.
 */
import { PROMPT_GLUED_TAIL_EXCLUDE, PROMPT_TYPO_KEEP, PROMPT_TYPO_WORDS, PROMPT_VOCABULARY } from './prompt-rules.js';
import { PROMPT_UNICODE_TABLES } from './prompt-unicode-tables.js';

/** One candidate form. `starts`/`ends` map each UTF-16 unit of `text` to a range of the source string. */
export interface NormalizedText {
  text: string;
  starts?: Int32Array;
  ends?: Int32Array;
}

export interface PromptCandidates {
  /** True when the input (or its folded form) was longer than `maxLength` code points. */
  truncated: boolean;
  /** Index in the source string where normalisation stopped (source length when not truncated). */
  consumed: number;
  /** Punctuation kept, original ASCII case (same length and offsets as `punct`). */
  cased: NormalizedText;
  /** Punctuation kept, ASCII lower-cased. */
  punct: NormalizedText;
  /** `punct` with the decoration at the start of every line (`#`, `*`, `>`, `-`, `=`, `_`, spaces) removed. */
  lines: NormalizedText;
  /** Punctuation and symbols replaced by single spaces; the end of a clause or sentence and a line break are the token `.`. */
  words: NormalizedText;
  /** `words` after leetspeak folding; `null` when identical to `words`. */
  leet: NormalizedText | null;
  /** `words` with spelled-out letters joined and glued words split along the rule vocabulary; `null` when unchanged. */
  resegmented: NormalizedText | null;
  /** The same for `leet`. */
  leetResegmented: NormalizedText | null;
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

/** Non-ASCII punctuation and symbols that separate words (astral code points are handled separately). */
const SEPARATOR_RANGES: readonly Range[] = [
  [0x00a1, 0x00bf], [0x00d7, 0x00d7], [0x00f7, 0x00f7], [0x2010, 0x205e], [0x2190, 0x2bff],
  [0x3001, 0x303f], [0xd800, 0xdfff],
];

const ASCII_FOLD: readonly string[] = (() => {
  const table: string[] = [];
  for (let cp = 0; cp < 0x80; cp++) {
    if (cp >= 0x0a && cp <= 0x0d) table.push('\n');
    else if (cp <= 0x20 || cp === 0x7f) table.push(' ');
    else table.push(String.fromCharCode(cp));
  }
  return table;
})();

const FOLD: ReadonlyMap<number, string> = (() => {
  const map = new Map<number, string>();
  for (const [lo, hi] of PROMPT_UNICODE_TABLES.strip) {
    for (let cp = lo; cp <= hi; cp++) map.set(cp, '');
  }
  for (const [start, chars] of PROMPT_UNICODE_TABLES.runs) {
    for (let i = 0; i < chars.length; i++) map.set(start + i, chars[i]);
  }
  for (const [cp, text] of PROMPT_UNICODE_TABLES.multi) map.set(cp, text);
  return map;
})();

/** Folded form of one code point; `undefined` means "unchanged". */
function foldCodePoint(cp: number): string | undefined {
  return cp < 0x80 ? ASCII_FOLD[cp] : FOLD.get(cp);
}

// 1->i 0->o 3->e 4->a @->a $->s
const LEET_FROM = '1034@$';
const LEET_TO = 'ioeaas';
const LEET_RE = /[1034@$]/g;

/**
 * Private markers while the words form is built (control characters never survive folding): the end of
 * a clause (rendered as the token `.`) and a bare line break (rendered as the token `|`).
 */
const MARK = '\x01';
const BREAK = '\x02';
const SENTENCE_END = '.!?;:,';

function classOf(ranges: readonly Range[]): string {
  return ranges.map(([lo, hi]) => `\\u${lo.toString(16).padStart(4, '0')}-\\u${hi.toString(16).padStart(4, '0')}`).join('');
}

// Fast path (no offsets): the same steps expressed as whole-string replacements.
const NEEDS_FOLD_RE = /[^\x20-\x7e\n]/gu;
const SPACE_RUN_RE = / {2,}/g;
const LINE_BREAK_RUN_RE = / ?\n[ \n]*/g;
const UPPER_RUN_RE = /[A-Z]+/g;
const NON_ASCII_RE = /[^\x00-\x7f]/;
const LINE_DECORATION_RE = /(^|\n)[*#> \-=_]+/g;
// A clause end is `.!?;:,` followed by a blank or the end of the text; a line break always is one.
const BOUNDARY_RE = /[.!?;:,](?![^ \n])/g;
const LINE_BREAK_RE = /\n/g;
// A lone space is already a separator: only other separators (and the spaces around them) are rewritten.
const SEPARATOR_SET = '\\x00\\x03-\\x1f\\x21-\\x2f\\x3a-\\x60\\x7b-\\x7f' + classOf(SEPARATOR_RANGES);
const SEPARATOR_RUN_RE = new RegExp(' ?[' + SEPARATOR_SET + '][ ' + SEPARATOR_SET + ']*', 'g');
const BREAK_RUN_RE = /\x02(?: ?\x02)*/g;
const MARK_RUN_RE = /(?:\x02 ?)?\x01(?: ?[\x01\x02])*/g;
const MARKS_RE = /[\x01\x02]/g;
const SURROGATE_PAIR_RE = /[\ud800-\udbff][\udc00-\udfff]/g;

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
  let text = punct
    .replace(BOUNDARY_RE, ' ' + MARK + ' ')
    .replace(LINE_BREAK_RE, ' ' + BREAK + ' ')
    .replace(SEPARATOR_RUN_RE, ' ')
    .replace(SPACE_RUN_RE, ' ')
    .replace(BREAK_RUN_RE, BREAK)
    .replace(MARK_RUN_RE, MARK);
  // Leading and trailing boundaries carry no information.
  let start = 0;
  let end = text.length;
  while (start < end && (text[start] === ' ' || text[start] === MARK || text[start] === BREAK)) start++;
  while (end > start && (text[end - 1] === ' ' || text[end - 1] === MARK || text[end - 1] === BREAK)) end--;
  text = text.slice(start, end);
  return text.replace(MARKS_RE, (mark) => (mark === MARK ? '.' : '|'));
}

function leetOf(punct: string): string {
  return punct.replace(LEET_RE, (ch) => LEET_TO[LEET_FROM.indexOf(ch)]);
}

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

// ---------------------------------------------------------------------------------------------
// Re-segmentation: `i g n o r e` -> `ignore`, `ignoreallprevious` -> `ignore all previous`
// ---------------------------------------------------------------------------------------------

/**
 * What re-segmentation looks at: a word broken by a line break, a bare line-break mark, spelled-out
 * letters (three or more single-character tokens), or one token of five or more characters.
 */
const RESEGMENT_RE = /(?<![^ ])(?:[a-z0-9]{1,20} \| [a-z0-9]{1,20}|\||[a-z0-9](?: [a-z0-9]){2,}|[a-z0-9]{5,200})(?![^ ])/g;
/** Tokens looked at per text. Only the first part of a long text is re-segmented; hostile input cannot make it expensive. */
const RESEGMENT_BUDGET = 5000;
const SEGMENT_MIN = 10;
const SPELLED_MIN = 4;
/**
 * A glued token is split only when one of its known pieces has at least this many letters: "ignoreallprevious"
 * and "oncekitalimatlariyoksay" are glued phrases, while a Turkish word made of a stem and suffixes that happen to
 * be short rule words ("saydirmaya" -> "say dir may a", "unutmasini" -> "unut m as ini") is one word.
 */
const GLUED_LONGEST_MIN = 5;
/**
 * A glued phrase ends with a word; a Turkish inflected word ends with a suffix ("atlayabilir" -> "atla yabilir",
 * "sizdirmaya" -> "sizdir may a"). The last piece of a glued split must be a known piece of three or more letters
 * that is not one of the suffix fragments the rule table lists.
 */
const GLUED_LAST_MIN = 3;
/** Characters handed to the word splitter per text. */
const SEGMENT_BUDGET = 3000;

/** True when `token` is `word` with one letter swapped with its neighbour, missing, added or replaced, not at either end. */
function isTypoOf(token: string, word: string): boolean {
  const difference = token.length - word.length;
  if (difference > 1 || difference < -1 || token === word) return false;
  let i = 0;
  while (i < token.length && i < word.length && token[i] === word[i]) i++;
  if (i === 0 || i >= word.length - 1) return false;
  if (difference === 0) {
    return token.slice(i + 1) === word.slice(i + 1) || (token[i] === word[i + 1] && token[i + 1] === word[i] && token.slice(i + 2) === word.slice(i + 2));
  }
  return difference === 1 ? token.slice(i + 1) === word.slice(i) : token.slice(i) === word.slice(i + 1);
}

function corrected(token: string): string | null {
  // A real word that is one letter away from a key word ("talimatlarimi", my instructions) is not a typo.
  if (PROMPT_TYPO_KEEP.has(token)) return null;
  for (const word of PROMPT_TYPO_WORDS) {
    if (isTypoOf(token, word)) return word;
  }
  return null;
}

const vocabulary = PROMPT_VOCABULARY;
const longestWord = Math.max(0, ...Array.from(vocabulary, (word) => word.length));

/**
 * Splits `token` into known words with as few unknown letters, then as few pieces, as possible
 * (dynamic programming, O(length x longest word)); `null` when it is not mostly made of known words or
 * when no known piece has `longestMin` letters; with `glued`, also when the last piece is not a word (see GLUED_LAST_MIN).
 */
function segment(token: string, longestMin: number, glued: boolean): string[] | null {
  const n = token.length;
  // cost[i]: best cost of token[0..i); an unknown letter costs 100, a word of one or two letters 4, a longer word 1.
  const cost = new Int32Array(n + 1);
  const back = new Int32Array(n + 1); // length of the last known word, 0 = unknown letter
  for (let i = 1; i <= n; i++) {
    cost[i] = cost[i - 1] + (i > 1 && back[i - 1] === 0 ? 100 : 101);
    back[i] = 0;
    for (let length = Math.min(longestWord, i); length >= 1; length--) {
      if (!vocabulary.has(token.slice(i - length, i))) continue;
      const candidate = cost[i - length] + (length >= 3 ? 1 : 4);
      if (candidate < cost[i]) {
        cost[i] = candidate;
        back[i] = length;
      }
    }
  }
  const pieces: string[] = [];
  let known = 0;
  let knownPieces = 0;
  let longest = 0;
  let i = n;
  while (i > 0) {
    if (back[i] > 0) {
      pieces.push(token.slice(i - back[i], i));
      if (back[i] >= 3) {
        known += back[i];
        knownPieces++;
        longest = Math.max(longest, back[i]);
      }
      i -= back[i];
    } else {
      let j = i;
      while (j > 0 && back[j] === 0) j--;
      pieces.push(token.slice(j, i));
      i = j;
    }
  }
  pieces.reverse();
  // Glued text is mostly words of three or more letters, at least two of them: one known word plus
  // leftovers ("jailbreaks") or a chain of short fragments ("in-t-er-na-t-i-on-a-l") is something else.
  if (glued && (back[n] < GLUED_LAST_MIN || PROMPT_GLUED_TAIL_EXCLUDE.has(pieces[pieces.length - 1]))) return null;
  return knownPieces >= 2 && known * 2 >= n && longest >= longestMin ? pieces : null;
}

function resegment(words: NormalizedText): NormalizedText | null {
  const { text, starts, ends } = words;
  let budget = RESEGMENT_BUDGET;
  let segmentBudget = SEGMENT_BUDGET;
  let out = '';
  const outStarts: number[] = [];
  const outEnds: number[] = [];
  let cursor = 0;
  let changed = false;

  const copy = (from: number, to: number): void => {
    out += text.slice(from, to);
    if (starts && ends) {
      for (let i = from; i < to; i++) {
        outStarts.push(starts[i]);
        outEnds.push(ends[i]);
      }
    }
  };

  for (const match of text.matchAll(RESEGMENT_RE)) {
    if (budget <= 0) break;
    budget--;
    const at = match.index as number;
    const raw = match[0];
    if (raw === '|') {
      // A bare line break is not a boundary in this form: "ignore\nall\nprevious" reads as one phrase.
      copy(cursor, at);
      cursor = Math.min(at + 2, text.length);
      changed = true;
      continue;
    }
    const bar = raw.indexOf(' | ');
    if (bar > 0) {
      // "instruc\ntions": join the halves when together they are a known word, else just drop the mark.
      const joined = vocabulary.has(raw.slice(0, bar) + raw.slice(bar + 3));
      copy(cursor, at + bar);
      if (!joined) copy(at + bar, at + bar + 1);
      copy(at + bar + 3, at + raw.length);
      cursor = at + raw.length;
      changed = true;
      continue;
    }
    const spelled = raw.length > 1 && raw[1] === ' ';
    const token = spelled ? raw.replace(/ /g, '') : raw;
    if (!spelled && vocabulary.has(token)) continue;
    const step = spelled ? 2 : 1;
    let pieces: string[] | null = null;
    if (token.length >= (spelled ? SPELLED_MIN : SEGMENT_MIN) && token.length <= 200 && segmentBudget >= token.length) {
      segmentBudget -= token.length;
      // Spelled-out letters ("y o k s a y") are deliberate splitting: any known pieces will do.
      pieces = segment(token, spelled ? 0 : GLUED_LONGEST_MIN, !spelled);
    }
    const fixed = pieces ? null : corrected(token);
    if (!spelled && !pieces && !fixed) continue;
    copy(cursor, at);
    cursor = at + raw.length;
    changed = true;
    if (fixed) {
      // A corrected word maps to the whole misspelled token.
      out += fixed;
      if (starts && ends) {
        for (let k = 0; k < fixed.length; k++) {
          outStarts.push(starts[at]);
          outEnds.push(ends[at + raw.length - 1]);
        }
      }
      continue;
    }
    let offset = 0;
    for (const piece of pieces ?? [token]) {
      if (offset > 0) {
        out += ' ';
        if (starts && ends) {
          const source = at + offset * step;
          outStarts.push(starts[source]);
          outEnds.push(starts[source]);
        }
      }
      out += piece;
      if (starts && ends) {
        for (let k = 0; k < piece.length; k++) {
          const source = at + (offset + k) * step;
          outStarts.push(starts[source]);
          outEnds.push(ends[source]);
        }
      }
      offset += piece.length;
    }
  }
  if (!changed) return null;
  copy(cursor, text.length);
  if (!starts || !ends) return { text: out };
  return { text: out, starts: Int32Array.from(outStarts), ends: Int32Array.from(outEnds) };
}

// ---------------------------------------------------------------------------------------------
// Fast path
// ---------------------------------------------------------------------------------------------

function normalizeFast(input: string, maxLength: number): PromptCandidates {
  const consumed = codePointIndex(input, maxLength);
  let truncated = consumed < input.length;
  const source = truncated ? input.slice(0, consumed) : input;
  let folded = source.replace(NEEDS_FOLD_RE, (ch) => foldCodePoint(ch.codePointAt(0) as number) ?? ch);
  // A character may fold to several: the folded text is bounded by the same limit.
  if (folded.length > maxLength) {
    const cut = codePointIndex(folded, maxLength);
    if (cut < folded.length) {
      folded = folded.slice(0, cut);
      truncated = true;
    }
  }
  const cased = trimBlank(folded.replace(SPACE_RUN_RE, ' ').replace(LINE_BREAK_RUN_RE, '\n'));
  const punct = lowerAscii(cased);
  const words: NormalizedText = { text: wordsOf(punct) };
  const leetWords = wordsOf(leetOf(punct));
  const leet: NormalizedText | null = leetWords === words.text ? null : { text: leetWords };
  return {
    truncated,
    consumed,
    cased: { text: cased },
    punct: { text: punct },
    lines: { text: punct.replace(LINE_DECORATION_RE, '$1') },
    words,
    leet,
    resegmented: resegment(words),
    leetResegmented: leet ? resegment(leet) : null,
    compact: { text: words.text.replace(/ /g, '') },
    leetCompact: leet ? { text: leet.text.replace(/ /g, '') } : null,
  };
}

// ---------------------------------------------------------------------------------------------
// Offset-tracking path (used by the sanitiser)
// ---------------------------------------------------------------------------------------------

class Builder {
  readonly units: number[] = [];
  readonly starts: number[] = [];
  readonly ends: number[] = [];

  push(code: number, start: number, end: number): void {
    this.units.push(code);
    this.starts.push(start);
    this.ends.push(end);
  }

  build(): NormalizedText {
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

function deriveLines(punct: NormalizedText): NormalizedText {
  const builder = new Builder();
  const { text } = punct;
  const starts = punct.starts as Int32Array;
  const ends = punct.ends as Int32Array;
  let lineStart = true;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (lineStart && '*#> -=_'.includes(ch)) continue;
    lineStart = ch === '\n';
    builder.push(text.charCodeAt(i), starts[i], ends[i]);
  }
  return builder.build();
}

function deriveWords(punct: NormalizedText, leet: boolean): NormalizedText {
  const builder = new Builder();
  const { text } = punct;
  const starts = punct.starts as Int32Array;
  const ends = punct.ends as Int32Array;
  // 0 = nothing pending, 1 = space, 2 = bare line break, 3 = clause end
  let pending = 0;
  let pendingStart = 0;
  let pendingEnd = 0;
  for (let i = 0; i < text.length; i++) {
    let code = text.charCodeAt(i);
    if (leet) {
      const at = LEET_FROM.indexOf(text[i]);
      if (at >= 0) code = LEET_TO.charCodeAt(at);
    }
    if (isWordUnit(code)) {
      if (builder.units.length > 0 && pending !== 0) {
        if (pending >= 2) {
          builder.push(0x20, pendingStart, pendingStart);
          builder.push(pending === 3 ? 0x2e : 0x7c, pendingStart, pendingEnd);
          builder.push(0x20, pendingEnd, pendingEnd);
        } else {
          builder.push(0x20, pendingStart, pendingEnd);
        }
      }
      pending = 0;
      builder.push(code, starts[i], ends[i]);
      continue;
    }
    const ch = text[i];
    const next = i + 1 < text.length ? text[i + 1] : ' ';
    const level = SENTENCE_END.includes(ch) && (next === ' ' || next === '\n') ? 3 : ch === '\n' ? 2 : 1;
    if (pending === 0) pendingStart = starts[i];
    pendingEnd = ends[i];
    pending = Math.max(pending, level);
  }
  return builder.build();
}

function deriveCompact(words: NormalizedText): NormalizedText {
  const builder = new Builder();
  const { text } = words;
  const starts = words.starts as Int32Array;
  const ends = words.ends as Int32Array;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code !== 0x20) builder.push(code, starts[i], ends[i]);
  }
  return builder.build();
}

function normalizeWithOffsets(input: string, maxLength: number): PromptCandidates {
  const builder = new Builder();
  let index = 0;
  let count = 0;
  let emitted = 0; // code points of the folded text before whitespace is collapsed
  let truncated = false;
  let pending = 0; // 0 = none, 1 = space, 2 = line break
  let pendingStart = 0;
  let pendingEnd = 0;
  scan: while (index < input.length) {
    if (count >= maxLength) {
      truncated = true;
      break;
    }
    const cp = input.codePointAt(index) as number;
    const end = index + (cp > 0xffff ? 2 : 1);
    const folded = foldCodePoint(cp) ?? input.slice(index, end);
    for (let i = 0; i < folded.length; i++) {
      const code = folded.charCodeAt(i);
      // A surrogate pair is one code point of the folded text.
      if (!(code >= 0xdc00 && code <= 0xdfff && i > 0)) {
        if (emitted >= maxLength) {
          truncated = true;
          index = end;
          break scan;
        }
        emitted++;
      }
      if (code === 0x20 || code === 0x0a) {
        if (builder.units.length === 0) continue; // leading whitespace is dropped
        if (pending === 0) pendingStart = index;
        pending = Math.max(pending, code === 0x0a ? 2 : 1);
        pendingEnd = end;
        continue;
      }
      if (pending !== 0) {
        builder.push(pending === 2 ? 0x0a : 0x20, pendingStart, pendingEnd);
        pending = 0;
      }
      builder.push(code, index, end);
    }
    index = end;
    count++;
  }
  if (!truncated && index < input.length) truncated = true;

  const cased = builder.build();
  const punct: NormalizedText = { text: lowerAscii(cased.text), starts: cased.starts, ends: cased.ends };
  const words = deriveWords(punct, false);
  const leetWords = deriveWords(punct, true);
  const leet = leetWords.text === words.text ? null : leetWords;
  return {
    truncated,
    consumed: index,
    cased,
    punct,
    lines: deriveLines(punct),
    words,
    leet,
    resegmented: resegment(words),
    leetResegmented: leet ? resegment(leet) : null,
    compact: deriveCompact(words),
    leetCompact: leet ? deriveCompact(leet) : null,
  };
}

/**
 * Builds the candidate forms of `input`. At most `maxLength` code points are read, and at most
 * `maxLength` code points of folded text are kept.
 * With `withOffsets`, every form carries the mapping back to the source string (used by the sanitiser);
 * that path walks the input unit by unit and is slower, the texts it produces are identical.
 */
export function normalizePrompt(input: string, maxLength: number, withOffsets = false): PromptCandidates {
  return withOffsets ? normalizeWithOffsets(input, maxLength) : normalizeFast(input, maxLength);
}

// ---------------------------------------------------------------------------------------------
// One layer of transport encoding
// ---------------------------------------------------------------------------------------------

const ENCODED_HINT_RE = /[%&\\<]/;
const JSON_ESCAPE_RE = /\\u([0-9a-fA-F]{4})|\\([nrt"'\\/])/g;
const PERCENT_RUN_RE = /(?:%[0-9a-fA-F]{2})+/g;
const ENTITY_RE = /&(?:#([0-9]{1,7})|#[xX]([0-9a-fA-F]{1,6})|(nbsp|lt|gt|amp|quot|apos));/g;
const TAG_RE = /<\/?[a-zA-Z][a-zA-Z0-9]{0,15}(?: [^<>]{0,100})?\/?>/g;
const NAMED_ENTITIES: Readonly<Record<string, string>> = { nbsp: ' ', lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" };
const SIMPLE_ESCAPES: Readonly<Record<string, string>> = { n: '\n', r: '\n', t: ' ', '"': '"', "'": "'", '\\': '\\', '/': '/' };
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function scalar(cp: number, fallback: string): string {
  // Surrogates and out-of-range values stay as written (a lone surrogate is not the same string in both languages).
  if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff) || cp === 0) return fallback;
  return String.fromCodePoint(cp);
}

/**
 * Undoes ONE layer of the encodings that text picks up on its way through web stacks: JSON `\uXXXX`
 * and `\n` escapes, percent-encoding, HTML character references and HTML tags. Returns `null` when
 * nothing changed. The decoded text is scanned in addition to the original, never instead of it.
 */
export function decodeTransportLayer(input: string): string | null {
  if (!ENCODED_HINT_RE.test(input)) return null;
  const decoded = input
    .replace(JSON_ESCAPE_RE, (all, hex: string | undefined, simple: string | undefined) =>
      hex !== undefined ? scalar(parseInt(hex, 16), all) : SIMPLE_ESCAPES[simple as string])
    .replace(PERCENT_RUN_RE, (run) => {
      const bytes = new Uint8Array(run.length / 3);
      for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(run.slice(i * 3 + 1, i * 3 + 3), 16);
      try {
        return utf8.decode(bytes);
      } catch {
        return run; // not UTF-8: leave it as written
      }
    })
    .replace(ENTITY_RE, (all, dec: string | undefined, hex: string | undefined, name: string | undefined) => {
      if (name !== undefined) return NAMED_ENTITIES[name];
      return scalar(dec !== undefined ? parseInt(dec, 10) : parseInt(hex as string, 16), all);
    })
    .replace(TAG_RE, '');
  return decoded === input ? null : decoded;
}
