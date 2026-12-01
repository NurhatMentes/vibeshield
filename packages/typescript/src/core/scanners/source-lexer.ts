/**
 * Lexer-level pre-pass shared by every static detector.
 *
 * `lexSource` classifies comments and string literals of JavaScript/TypeScript or Python source in
 * left-to-right passes and returns a view of the code in which comments and literal contents are blank.
 * `tokenize` turns that view into identifier / number / punctuation / string tokens with line numbers,
 * columns and matched brackets. Both run in time linear in the input.
 *
 * The lexer never calls a file clean because it lost its place. When a multi-line construct (template
 * literal, block comment, JSX text, triple-quoted string) is still open at the end of the input, its
 * opening offset is recorded in `unterminated` and lexing starts again, as code, on the line after
 * that opening. At most `MAX_RECOVERIES` restarts are made; what is left after the last one is blank.
 * The detectors turn every recorded offset into a `scan-incomplete` finding.
 *
 * Known limits (kept on purpose; this is not a parser):
 * - JavaScript regex literals are told apart from division by the previous token. A slash after `)`
 *   starts a regex only when the parenthesis closes an `if` / `while` / `for` / `with` head; after any
 *   other `)` and after `]` it is division. A slash without a closing slash on its line is division,
 *   and so is every later slash on that line.
 * - JSX is recognised by shape, not parsed: `<Name` in expression position whose `</Name>` occurs later
 *   in the file (or `<>` with a later `</>`). Its text is blank, `{...}` inside it is code. A tag that
 *   is never closed is not treated as JSX; more than 64 distinct tag names are not tracked.
 * - A quote that is not closed on its line ends at the line break.
 * - Unicode escapes in identifiers (`\u0065val`) are not decoded.
 * - Only `\n`, `\r\n` and `\r` count as line breaks for line numbers (U+2028 / U+2029 end a `//`
 *   comment but do not start a new line number).
 * - A construct that is closed by an unrelated later delimiter (a stray backtick in code that is not
 *   JSX, closed by the next template literal) cannot be noticed; the text in between is blank. For a
 *   template literal whose text spans lines, `templateTextView` builds a second view in which that text
 *   is lexed as code, so the detectors can report what it would hide (`scan-template-text`); two stray
 *   backticks on the same line still hide the code between them.
 *
 * Python tarafı (`source_lexer.py`) bu dosyanın satır satır karşılığıdır; birini değiştiren diğerini de değiştirmeli.
 */
import { countCodePoints } from './code-points.js';

export type LexLanguage = 'javascript' | 'python';

interface StringSpan {
  /** Offset of the first content character. */
  start: number;
  /** Offset just after the last content character. */
  end: number;
  /** Offset just after the closing delimiter. */
  after: number;
}

/** Text of a template literal that spans lines: the runs of text outside `${...}` and escapes. */
export interface TemplateText {
  /** Offset of the opening backtick. */
  open: number;
  /** Offset of the closing backtick. */
  close: number;
  /** Flat `[start, end)` pairs of the text runs, in source order. */
  segments: number[];
}

export interface LexedSource {
  readonly source: string;
  readonly language: LexLanguage;
  /** Same length as `source`; comments, literal contents and string prefixes are spaces, line breaks are kept. */
  readonly code: string;
  /** Complete string literals without interpolation, keyed by the offset of their opening delimiter. */
  readonly strings: Map<number, StringSpan>;
  /** Offsets at which a multi-line construct opened that was still open at the end of the input. */
  readonly unterminated: number[];
  /** Closed JavaScript template literals whose text contains a line break, in the order they closed. */
  readonly templates: TemplateText[];
}

/** How often lexing restarts after a construct that ran to the end of the input. */
export const MAX_RECOVERIES = 4;
const MAX_JSX_TAG_NAMES = 64;

const FRAME_CODE = 0; // code inside `${...}`, a JSX `{...}` or an f-string field
const FRAME_TEMPLATE = 1; // template literal text
const FRAME_JSX_TAG = 2; // `<Name ...` up to its `>`: code
const FRAME_JSX_TEXT = 3; // text between JSX tags
const FRAME_FSTRING = 4; // f-string text
const FRAME_FORMAT_SPEC = 5; // f-string format spec after `:`

interface Frame {
  kind: number;
  depth: number;
  open: number;
  plain: boolean;
  quote: string;
  triple: boolean;
  raw: boolean;
  name: string;
  /** Template literal: `[start, end)` pairs of its text runs, and whether the text holds a line break. */
  segments: number[];
  multiline: boolean;
}

function frame(kind: number, open: number): Frame {
  return { kind, depth: 0, open, plain: true, quote: '', triple: false, raw: false, name: '', segments: [], multiline: false };
}

const HAS_LINE_BREAK = /[\r\n]/;

/** Adds the text run `[start, end)` to a template frame, joined to the previous run when they touch. */
function addTemplateText(top: Frame, text: string, start: number, end: number): void {
  if (end <= start) return;
  const segments = top.segments;
  if (segments.length > 0 && segments[segments.length - 1] === start) segments[segments.length - 1] = end;
  else segments.push(start, end);
  if (!top.multiline && HAS_LINE_BREAK.test(text)) top.multiline = true;
}

const NOT_LINE_BREAK = /[^\r\n]/g;
const LINE_BREAK = /[\r\n]/g;
const JS_COMMENT_END = /[\r\n\u2028\u2029]/g;
const JS_CODE_NEXT = /["'`/{}()<>]/g;
const JS_TEMPLATE_NEXT = /[`\\$]/g;
const JSX_TEXT_NEXT = /[<{]/g;
const JSX_NAME = /[A-Za-z_$][A-Za-z0-9_$.:-]*/y;
const PY_CODE_NEXT = /["'#{}]/g;
const PY_FIELD_NEXT = /["'#{}()[\]:]/g;
const PY_SPEC_NEXT = /[{}\r\n]/g;
const DQ_NEXT = /["\\\r\n]/g;
const SQ_NEXT = /['\\\r\n]/g;
const DQ_TRIPLE_NEXT = /["\\]/g;
const SQ_TRIPLE_NEXT = /['\\]/g;
const DQ_FSTRING_NEXT = /["\\{}\r\n]/g;
const SQ_FSTRING_NEXT = /['\\{}\r\n]/g;
const REGEX_NEXT = /[/\\[\r\n]/g;
const REGEX_CLASS_NEXT = /[\]\\\r\n]/g;

/** Keywords after which a slash starts a regex literal and `<` can start a JSX element. */
const EXPRESSION_KEYWORDS = new Set([
  'return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await', 'default'
]);
/** Keywords whose parenthesised head is followed by a statement, so a slash after it starts a regex literal. */
const HEAD_KEYWORDS = new Set(['if', 'while', 'for', 'with']);

function blank(text: string): string {
  return text.replace(NOT_LINE_BREAK, ' ');
}

function nextIndex(pattern: RegExp, text: string, from: number): number {
  pattern.lastIndex = from;
  const match = pattern.exec(text);
  return match === null ? -1 : match.index;
}

function lineEnd(text: string, from: number): number {
  const index = nextIndex(LINE_BREAK, text, from);
  return index < 0 ? text.length : index;
}

function isSpaceCode(code: number): boolean {
  return code === 32 || (code >= 9 && code <= 13);
}

function isWordCode(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95 || code === 36 || code >= 128
  );
}

function isNameStartCode(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95 || code === 36;
}

/** Index of the last non-blank character in `[from, to)`, or `previous` when the range is blank. */
function lastSignificant(text: string, from: number, to: number, previous: number): number {
  let k = to - 1;
  while (k >= from && isSpaceCode(text.charCodeAt(k))) k--;
  return k >= from ? k : previous;
}

/** The identifier that ends at `last` (at most 12 characters of it). */
function wordEndingAt(text: string, last: number): string {
  let start = last;
  while (start > 0 && last - start < 12 && isWordCode(text.charCodeAt(start - 1))) start--;
  return text.slice(start, last + 1);
}

/** Scans a one-line quoted string body. Returns the offset of the closing quote, or `-(end + 1)` when it is not closed. */
function scanQuoted(text: string, from: number, quote: string): number {
  const pattern = quote === '"' ? DQ_NEXT : SQ_NEXT;
  const n = text.length;
  let p = from;
  for (;;) {
    const k = nextIndex(pattern, text, p);
    if (k < 0) return -(n + 1);
    const ch = text[k];
    if (ch === quote) return k;
    if (ch !== '\\') return -(k + 1);
    // Ters bölü sonraki karakteri (ya da \r\n çiftini) kapsar; satır devamı da böyle geçilir.
    p = k + 2;
    if (text[k + 1] === '\r' && text[k + 2] === '\n') p = k + 3;
    if (p > n) return -(n + 1);
  }
}

/** Scans a triple-quoted body. Returns the offset of the closing delimiter or -1. */
function scanTriple(text: string, from: number, quote: string): number {
  const pattern = quote === '"' ? DQ_TRIPLE_NEXT : SQ_TRIPLE_NEXT;
  const closing = quote + quote + quote;
  let p = from;
  for (;;) {
    const k = nextIndex(pattern, text, p);
    if (k < 0) return -1;
    if (text[k] === '\\') p = k + 2;
    else if (text.startsWith(closing, k)) return k;
    else p = k + 1;
  }
}

/** Scans a regex literal body that starts after the opening slash. Returns the offset of the closing slash or -1. */
function scanRegex(text: string, from: number): number {
  let p = from;
  let inClass = false;
  for (;;) {
    const k = nextIndex(inClass ? REGEX_CLASS_NEXT : REGEX_NEXT, text, p);
    if (k < 0) return -1;
    const ch = text[k];
    if (ch === '\\') {
      const next = text[k + 1];
      if (next === undefined || next === '\r' || next === '\n') return -1;
      p = k + 2;
    } else if (ch === '[') {
      inClass = true;
      p = k + 1;
    } else if (ch === ']') {
      inClass = false;
      p = k + 1;
    } else if (ch === '/') {
      return k;
    } else {
      return -1;
    }
  }
}

/** Offset of the earliest multi-line text frame, or -1. */
function openTextFrame(frames: Frame[]): number {
  for (const item of frames) {
    if (item.kind === FRAME_TEMPLATE || item.kind === FRAME_JSX_TEXT || (item.kind === FRAME_FSTRING && item.triple)) return item.open;
  }
  return -1;
}

function earliest(a: number, b: number): number {
  if (a < 0) return b;
  if (b < 0) return a;
  return Math.min(a, b);
}

type LexPass = (
  source: string,
  start: number,
  out: string[],
  strings: Map<number, StringSpan>,
  templates: TemplateText[]
) => number;

/**
 * One JavaScript pass over `source.slice(start)`. Returns the offset of the construct that was still
 * open at the end of the input, or -1.
 */
function lexJavaScriptFrom(
  source: string,
  start: number,
  out: string[],
  strings: Map<number, StringSpan>,
  templates: TemplateText[]
): number {
  const n = source.length;
  const frames: Frame[] = [];
  // Açık her parantez için: bir if/while/for/with başlığı mı?
  const parens: boolean[] = [];
  const closingTags = new Map<string, number>();
  let i = start;
  let lastSig = -1;
  let lastRegexEnd = -2;
  let headClose = -2;
  let noRegexBefore = 0;
  let pendingOpen = -1;

  /** `true` when an expression can start after the last significant character. */
  const expressionStart = (): boolean => {
    if (lastSig < 0) return true;
    if (lastSig === lastRegexEnd) return false;
    const code = source.charCodeAt(lastSig);
    // ) ve ] ile tırnaklardan sonra gelen eğik çizgi bölmedir; if (...) gibi bir başlığı kapatan ) hariç.
    if (code === 41) return lastSig === headClose;
    if (code === 93 || code === 34 || code === 39 || code === 96) return false;
    if (!isWordCode(code)) return true;
    return EXPRESSION_KEYWORDS.has(wordEndingAt(source, lastSig));
  };

  /** `true` when `</name>` occurs after `from`. Each name is searched over disjoint ranges, so this stays linear. */
  const closingTagAfter = (name: string, from: number): boolean => {
    const cached = closingTags.get(name);
    if (cached !== undefined && (cached < 0 || cached >= from)) return cached >= 0;
    if (cached === undefined && closingTags.size >= MAX_JSX_TAG_NAMES) return false;
    const found = source.indexOf('</' + name + '>', from);
    closingTags.set(name, found);
    return found >= 0;
  };

  if (start === 0) {
    const first = source.charCodeAt(0) === 0xfeff ? 1 : 0;
    if (source.startsWith('#!', first)) {
      i = lineEnd(source, 0);
      out.push(blank(source.slice(0, i)));
    }
  }

  while (i < n) {
    const top = frames.length > 0 ? frames[frames.length - 1] : undefined;

    if (top !== undefined && top.kind === FRAME_TEMPLATE) {
      const j = nextIndex(JS_TEMPLATE_NEXT, source, i);
      if (j < 0) {
        out.push(blank(source.slice(i)));
        i = n;
        continue;
      }
      const run = source.slice(i, j);
      out.push(blank(run));
      addTemplateText(top, run, i, j);
      const ch = source[j];
      if (ch === '\\') {
        const e = Math.min(n, j + 2);
        const escaped = source.slice(j, e);
        out.push(blank(escaped));
        // Ters bölüyle sürdürülen satır da şablonu çok satırlı yapar.
        if (!top.multiline && HAS_LINE_BREAK.test(escaped)) top.multiline = true;
        i = e;
      } else if (ch === '`') {
        out.push('`');
        if (top.plain) strings.set(top.open, { start: top.open + 1, end: j, after: j + 1 });
        if (top.multiline) templates.push({ open: top.open, close: j, segments: top.segments });
        frames.pop();
        lastSig = j;
        i = j + 1;
      } else if (source[j + 1] === '{') {
        out.push('${');
        top.plain = false;
        frames.push(frame(FRAME_CODE, j));
        lastSig = j + 1;
        i = j + 2;
      } else {
        out.push(' ');
        addTemplateText(top, '$', j, j + 1);
        i = j + 1;
      }
      continue;
    }

    if (top !== undefined && top.kind === FRAME_JSX_TEXT) {
      const j = nextIndex(JSX_TEXT_NEXT, source, i);
      if (j < 0) {
        out.push(blank(source.slice(i)));
        i = n;
        continue;
      }
      out.push(blank(source.slice(i, j)));
      if (source[j] === '{') {
        out.push('{');
        frames.push(frame(FRAME_CODE, j));
        lastSig = j;
        i = j + 1;
        continue;
      }
      const next = source.charCodeAt(j + 1);
      if (next === 47) {
        // Kapanış etiketi: `</Name>`
        const close = source.indexOf('>', j);
        const e = close < 0 ? n : close + 1;
        out.push(source.slice(j, e));
        frames.pop();
        lastSig = e - 1;
        i = e;
      } else if (isNameStartCode(next) || next === 62) {
        JSX_NAME.lastIndex = j + 1;
        const match = JSX_NAME.exec(source);
        const name = match === null ? '' : match[0];
        const tag = frame(FRAME_JSX_TAG, j);
        tag.name = name;
        frames.push(tag);
        out.push('<', name);
        i = j + 1 + name.length;
        lastSig = i - 1;
      } else {
        out.push(' ');
        i = j + 1;
      }
      continue;
    }

    const found = nextIndex(JS_CODE_NEXT, source, i);
    const j = found < 0 ? n : found;
    if (j > i) {
      out.push(source.slice(i, j));
      lastSig = lastSignificant(source, i, j, lastSig);
    }
    if (found < 0) {
      i = n;
      continue;
    }
    const ch = source[j];
    if (ch === '{') {
      if (top !== undefined) top.depth++;
      out.push('{');
      lastSig = j;
      i = j + 1;
    } else if (ch === '}') {
      if (top !== undefined) {
        if (top.depth > 0) top.depth--;
        else if (top.kind === FRAME_CODE) frames.pop();
      }
      out.push('}');
      lastSig = j;
      i = j + 1;
    } else if (ch === '(') {
      parens.push(lastSig >= 0 && isWordCode(source.charCodeAt(lastSig)) && HEAD_KEYWORDS.has(wordEndingAt(source, lastSig)));
      out.push('(');
      lastSig = j;
      i = j + 1;
    } else if (ch === ')') {
      if (parens.pop() === true) headClose = j;
      out.push(')');
      lastSig = j;
      i = j + 1;
    } else if (ch === '<') {
      const next = source.charCodeAt(j + 1);
      if ((isNameStartCode(next) || next === 62) && expressionStart()) {
        JSX_NAME.lastIndex = j + 1;
        const match = JSX_NAME.exec(source);
        const name = match === null ? '' : match[0];
        const tag = frame(FRAME_JSX_TAG, j);
        tag.name = name;
        frames.push(tag);
        out.push('<', name);
        i = j + 1 + name.length;
        lastSig = i - 1;
      } else {
        out.push('<');
        lastSig = j;
        i = j + 1;
      }
    } else if (ch === '>') {
      if (top !== undefined && top.kind === FRAME_JSX_TAG && top.depth === 0) {
        frames.pop();
        // Kendini kapatan etiketin (`<A />`) metni yoktur; kapanışı hiç görünmeyen bir ad JSX sayılmaz.
        if (source[j - 1] !== '/' && closingTagAfter(top.name, j + 1)) frames.push(frame(FRAME_JSX_TEXT, top.open));
      }
      out.push('>');
      lastSig = j;
      i = j + 1;
    } else if (ch === '`') {
      frames.push(frame(FRAME_TEMPLATE, j));
      out.push('`');
      i = j + 1;
    } else if (ch === '/') {
      const next = source[j + 1];
      if (next === '/') {
        const found2 = nextIndex(JS_COMMENT_END, source, j);
        const e = found2 < 0 ? n : found2;
        out.push(blank(source.slice(j, e)));
        i = e;
      } else if (next === '*') {
        const k = source.indexOf('*/', j + 2);
        const e = k < 0 ? n : k + 2;
        if (k < 0) pendingOpen = earliest(pendingOpen, j);
        out.push(blank(source.slice(j, e)));
        i = e;
      } else if (next === '>' && top !== undefined && top.kind === FRAME_JSX_TAG && top.depth === 0) {
        out.push('/');
        lastSig = j;
        i = j + 1;
      } else {
        let e = -1;
        if (j >= noRegexBefore && source[j - 1] !== '<' && expressionStart()) {
          e = scanRegex(source, j + 1);
          // Kapanmayan aday satır sonuna kadar tarandı; aynı satırdaki sonraki adaylar yeniden taranmaz.
          if (e < 0) noRegexBefore = lineEnd(source, j);
        }
        if (e >= 0) {
          out.push('/', blank(source.slice(j + 1, e)), '/');
          lastSig = e;
          lastRegexEnd = e;
          i = e + 1;
        } else {
          out.push('/');
          lastSig = j;
          i = j + 1;
        }
      }
    } else {
      const e = scanQuoted(source, j + 1, ch);
      if (e >= 0) {
        out.push(ch, blank(source.slice(j + 1, e)), ch);
        strings.set(j, { start: j + 1, end: e, after: e + 1 });
        lastSig = e;
        i = e + 1;
      } else {
        const end = -e - 1;
        out.push(ch, blank(source.slice(j + 1, end)));
        lastSig = j;
        i = end;
      }
    }
  }
  return earliest(openTextFrame(frames), pendingOpen);
}

function isPrefixLetter(ch: string): boolean {
  return 'rRbBuUfFtT'.includes(ch);
}

/** One Python pass over `source.slice(start)`; see `lexJavaScriptFrom`. */
function lexPythonFrom(source: string, start: number, out: string[], strings: Map<number, StringSpan>): number {
  const n = source.length;
  const frames: Frame[] = [];
  let i = start;
  let pendingOpen = -1;

  while (i < n) {
    const top = frames.length > 0 ? frames[frames.length - 1] : undefined;

    if (top !== undefined && top.kind === FRAME_FSTRING) {
      const quote = top.quote;
      const j = nextIndex(quote === '"' ? DQ_FSTRING_NEXT : SQ_FSTRING_NEXT, source, i);
      if (j < 0) {
        out.push(blank(source.slice(i)));
        i = n;
        continue;
      }
      out.push(blank(source.slice(i, j)));
      const ch = source[j];
      if (ch === '\\') {
        let e = j + 2;
        if (top.raw) {
          // Ham dizede ters bölü sonraki karakterle (tırnak ya da ters bölü) birlikte okunur: rf"\\" iki ters
          // bölüdür ve orada biter. Yalnızca ardından gelen `{` / `}` yine bir alanı açar ya da kapatır.
          if (source[j + 1] === '{' || source[j + 1] === '}') e = j + 1;
        } else if (source[j + 1] === 'N' && source[j + 2] === '{') {
          // \N{KARAKTER ADI} bir alan değildir.
          const close = source.indexOf('}', j + 3);
          const stop = lineEnd(source, j);
          e = close < 0 || (!top.triple && close > stop) ? j + 2 : close + 1;
        }
        e = Math.min(n, e);
        out.push(blank(source.slice(j, e)));
        i = e;
      } else if (ch === '{') {
        if (source[j + 1] === '{') {
          out.push('  ');
          i = j + 2;
        } else {
          out.push('{');
          top.plain = false;
          frames.push(frame(FRAME_CODE, j));
          i = j + 1;
        }
      } else if (ch === '}') {
        out.push(' ');
        i = j + 1;
      } else if (ch === quote) {
        if (!top.triple) {
          out.push(quote);
          if (top.plain) strings.set(top.open, { start: top.open + 1, end: j, after: j + 1 });
          frames.pop();
          i = j + 1;
        } else if (source.startsWith(quote + quote + quote, j)) {
          out.push(quote + quote + quote);
          if (top.plain) strings.set(top.open, { start: top.open + 3, end: j, after: j + 3 });
          frames.pop();
          i = j + 3;
        } else {
          out.push(' ');
          i = j + 1;
        }
      } else if (top.triple) {
        out.push(ch);
        i = j + 1;
      } else {
        // Tek satırlık f-string satır sonunda kapanmadan bitti.
        frames.pop();
        i = j;
      }
      continue;
    }

    if (top !== undefined && top.kind === FRAME_FORMAT_SPEC) {
      const j = nextIndex(PY_SPEC_NEXT, source, i);
      if (j < 0) {
        out.push(blank(source.slice(i)));
        i = n;
        continue;
      }
      out.push(blank(source.slice(i, j)));
      const ch = source[j];
      if (ch === '{') {
        out.push('{');
        frames.push(frame(FRAME_CODE, j));
        i = j + 1;
      } else if (ch === '}') {
        out.push('}');
        frames.pop();
        i = j + 1;
      } else if (frames.length >= 2 && frames[frames.length - 2].triple) {
        out.push(ch);
        i = j + 1;
      } else {
        frames.pop();
        i = j;
      }
      continue;
    }

    // Alan içinde (f"{...}") ayraç derinliği ve biçim belirtimini başlatan `:` de izlenir.
    const found = nextIndex(top === undefined ? PY_CODE_NEXT : PY_FIELD_NEXT, source, i);
    if (found < 0) {
      out.push(source.slice(i));
      i = n;
      continue;
    }
    const j = found;
    const ch = source[j];
    if (ch !== '"' && ch !== "'") {
      out.push(source.slice(i, j));
      if (ch === '#') {
        const e = lineEnd(source, j);
        out.push(blank(source.slice(j, e)));
        i = e;
        continue;
      }
      if (top !== undefined) {
        if (ch === '{' || ch === '(' || ch === '[') {
          top.depth++;
        } else if (ch === ':') {
          if (top.depth === 0) {
            frames.pop();
            const spec = frame(FRAME_FORMAT_SPEC, j);
            frames.push(spec);
          }
        } else if (top.depth > 0) {
          top.depth--;
        } else if (ch === '}') {
          frames.pop();
        }
      }
      out.push(ch);
      i = j + 1;
      continue;
    }

    // Dize öneki (r, b, f, rb, ...) kod görünümünde boşluğa çevrilir; yoksa tanımlayıcı gibi okunur.
    let k = j;
    while (k > i && j - k < 2 && isPrefixLetter(source[k - 1])) k--;
    if (k < j && k > 0 && isWordCode(source.charCodeAt(k - 1))) k = j;
    out.push(source.slice(i, k), blank(source.slice(k, j)));
    const prefix = source.slice(k, j);
    const interpolated = /[fFtT]/.test(prefix);
    const triple = source.startsWith(ch + ch + ch, j);
    const delimiter = triple ? ch + ch + ch : ch;

    if (interpolated) {
      const text = frame(FRAME_FSTRING, j);
      text.quote = ch;
      text.triple = triple;
      text.raw = /[rR]/.test(prefix);
      frames.push(text);
      out.push(delimiter);
      i = j + delimiter.length;
    } else if (triple) {
      const e = scanTriple(source, j + 3, ch);
      if (e >= 0) {
        out.push(delimiter, blank(source.slice(j + 3, e)), delimiter);
        strings.set(j, { start: j + 3, end: e, after: e + 3 });
        i = e + 3;
      } else {
        pendingOpen = earliest(pendingOpen, j);
        out.push(delimiter, blank(source.slice(j + 3)));
        i = n;
      }
    } else {
      const e = scanQuoted(source, j + 1, ch);
      if (e >= 0) {
        out.push(ch, blank(source.slice(j + 1, e)), ch);
        strings.set(j, { start: j + 1, end: e, after: e + 1 });
        i = e + 1;
      } else {
        const end = -e - 1;
        out.push(ch, blank(source.slice(j + 1, end)));
        i = end;
      }
    }
  }
  return earliest(openTextFrame(frames), pendingOpen);
}

/** Classifies comments and string literals of `source`. Linear time. */
export function lexSource(source: string, language: LexLanguage): LexedSource {
  const pass: LexPass = language === 'python' ? lexPythonFrom : lexJavaScriptFrom;
  const n = source.length;
  const strings = new Map<number, StringSpan>();
  const pieces: string[] = [];
  const unterminated: number[] = [];
  const templates: TemplateText[] = [];
  let start = 0;
  for (;;) {
    const out: string[] = [];
    const opener = pass(source, start, out, strings, templates);
    const text = out.join('');
    if (opener < 0) {
      pieces.push(text);
      break;
    }
    unterminated.push(opener);
    // Açılışın bulunduğu satır olduğu gibi kalır; taramaya bir sonraki satırdan, kod olarak devam edilir.
    const resume = lineEnd(source, opener);
    pieces.push(text.slice(0, resume - start));
    for (const key of Array.from(strings.keys())) {
      if (key >= resume) strings.delete(key);
    }
    // Yeniden kod olarak taranacak bölgeye uzanan şablon metinleri bırakılır.
    let kept = 0;
    for (const item of templates) if (item.close < resume) templates[kept++] = item;
    templates.length = kept;
    if (unterminated.length > MAX_RECOVERIES || resume >= n) {
      pieces.push(blank(source.slice(resume)));
      break;
    }
    start = resume;
  }
  return { source, language, code: pieces.join(''), strings, unterminated, templates };
}

export interface TemplateTextView {
  /** The code view of the source in which the text of every multi-line template literal is lexed as code. */
  readonly lexed: LexedSource;
  /** `1` at every offset that belongs to such template text. */
  readonly inText: Uint8Array;
}

/** Index of the first value in `sorted` that is not below `value`. */
function lowerBound(sorted: number[], value: number): number {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (sorted[mid] < value) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/**
 * Second view of `lexed` for the template-text pass: the text of every JavaScript template literal that
 * spans lines is lexed on its own, as code, and put in place of its blank text in the code view. The
 * backticks of such a template become `;`, so text never joins the code around it into one call; the
 * code inside `${...}` stays as it is. Returns `null` when there is no such template. Linear time:
 * every text run is lexed once, and an interpolation counts as one character of the text it interrupts.
 */
export function templateTextView(lexed: LexedSource): TemplateTextView | null {
  if (lexed.templates.length === 0) return null;
  const { source } = lexed;
  const chars = lexed.code.split('');
  const strings = new Map(lexed.strings);
  const inText = new Uint8Array(source.length);
  const breaks: number[] = [];
  LINE_BREAK.lastIndex = 0;
  for (let match = LINE_BREAK.exec(source); match !== null; match = LINE_BREAK.exec(source)) breaks.push(match.index);

  for (const template of lexed.templates) {
    const { segments } = template;
    const parts: string[] = [];
    // Parçadaki her karakterin kaynaktaki yeri; aradaki `${...}` ya da kaçış için -1.
    const offsets: number[] = [];
    for (let s = 0; s < segments.length; s += 2) {
      if (s > 0) {
        const index = lowerBound(breaks, segments[s - 1]);
        parts.push(index < breaks.length && breaks[index] < segments[s] ? '\n' : ' ');
        offsets.push(-1);
      }
      parts.push(source.slice(segments[s], segments[s + 1]));
      for (let k = segments[s]; k < segments[s + 1]; k++) {
        offsets.push(k);
        inText[k] = 1;
      }
    }
    const piece = lexSource(parts.join(''), 'javascript');
    for (let k = 0; k < offsets.length; k++) {
      if (offsets[k] >= 0) chars[offsets[k]] = piece.code[k];
    }
    for (const [key, span] of piece.strings) {
      const open = offsets[key];
      const close = offsets[span.end];
      if (open < 0 || close < 0) continue;
      strings.set(open, { start: open + (span.start - key), end: close, after: close + (span.after - span.end) });
    }
    strings.delete(template.open);
    chars[template.open] = ';';
    chars[template.close] = ';';
  }
  return {
    lexed: { source, language: lexed.language, code: chars.join(''), strings, unterminated: [], templates: [] },
    inText
  };
}

export const TOKEN_IDENTIFIER = 0;
export const TOKEN_NUMBER = 1;
export const TOKEN_PUNCTUATION = 2;
export const TOKEN_STRING = 3;

/** Longest string literal (in code points) whose content is kept on its token. */
export const MAX_STRING_TOKEN_LENGTH = 256;

// ASCII olmayan karakterler tanımlayıcı sayılır; Unicode boşlukları hariç (JS bunları boşluk kabul eder).
const NON_ASCII_WORD =
  '\\u0080-\\u009F\\u00A1-\\u167F\\u1681-\\u1FFF\\u200B-\\u2027\\u202A-\\u202E\\u2030-\\u205E\\u2060-\\u2FFF\\u3001-\\uFEFE\\uFF00-\\u{10FFFF}';
const TOKEN_PATTERN = new RegExp(
  `[A-Za-z_$${NON_ASCII_WORD}][A-Za-z0-9_$${NON_ASCII_WORD}]*|[0-9][A-Za-z0-9_.]*|[!-#%-\\/:-@\\[-\\^\`{-~]`,
  'gu'
);

export interface TokenStream {
  readonly count: number;
  readonly kind: number[];
  /** Identifier / number / punctuation text, or the content of a string literal ('' when longer than the limit). */
  readonly text: string[];
  readonly pos: number[];
  /** Offset just after each token (after the closing delimiter for a string literal). */
  readonly end: number[];
  /** 1-based line of each token. */
  readonly line: number[];
  /** Number of code points between the start of the line and the token. */
  readonly column: number[];
  /**
   * `true` for the first token of its line, unless the line continues the previous one with a backslash
   * (Python) or starts inside a string literal that began on an earlier line.
   */
  readonly first: boolean[];
  /** Index of the matching closing bracket for `(`, `[`, `{`, or -1. */
  readonly close: number[];
  /** Index of the matching opening bracket for `)`, `]`, `}`, or -1. */
  readonly open: number[];
  /** Number of brackets open before each token. */
  readonly depth: number[];
}

const OPENERS: Record<string, string> = { '(': ')', '[': ']', '{': '}' };
const CLOSERS = new Set([')', ']', '}']);

/** Splits the code view into tokens. Linear time. */
export function tokenize(lexed: LexedSource): TokenStream {
  const { code, source, strings } = lexed;
  const python = lexed.language === 'python';
  const kind: number[] = [];
  const text: string[] = [];
  const pos: number[] = [];
  const end: number[] = [];
  const joined: boolean[] = [];
  let joinNext = false;

  TOKEN_PATTERN.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = TOKEN_PATTERN.exec(code)) !== null) {
    const value = match[0];
    const at = match.index;
    const first = value.charCodeAt(0);
    if (first === 34 || first === 39 || first === 96) {
      const span = strings.get(at);
      if (span !== undefined) {
        kind.push(TOKEN_STRING);
        const short = countCodePoints(source, span.start, span.end, MAX_STRING_TOKEN_LENGTH) <= MAX_STRING_TOKEN_LENGTH;
        text.push(short ? source.slice(span.start, span.end) : '');
        pos.push(at);
        end.push(span.after);
        joined.push(joinNext);
        joinNext = false;
        TOKEN_PATTERN.lastIndex = span.after;
        continue;
      }
      kind.push(TOKEN_PUNCTUATION);
    } else if (first >= 48 && first <= 57) {
      kind.push(TOKEN_NUMBER);
    } else if (value.length === 1 && first < 128 && !isWordCode(first)) {
      if (python && first === 92) {
        // Satır sonundaki ters bölü satırı sürdürür: belirteç üretmez, sonraki satır yeni ifade sayılmaz.
        const after = code.charCodeAt(at + 1);
        if (after === 10 || after === 13) {
          joinNext = true;
          continue;
        }
      }
      kind.push(TOKEN_PUNCTUATION);
    } else {
      kind.push(TOKEN_IDENTIFIER);
    }
    text.push(value);
    pos.push(at);
    end.push(at + value.length);
    joined.push(joinNext);
    joinNext = false;
  }

  const count = kind.length;
  const line: number[] = new Array(count);
  const column: number[] = new Array(count);
  const first: boolean[] = new Array(count);
  const breaks = /\r\n|\r|\n/g;
  let current = 1;
  let scanned = 0;
  let columnAtScanned = 0;
  let nextBreak = breaks.exec(source);
  // Önceki belirtecin bittiği satır: birden çok satıra yayılan bir dizeden sonra gelen belirteç satır başı değildir.
  let previousEndLine = 0;
  for (let t = 0; t < count; t++) {
    const previousEnd = t === 0 ? 0 : end[t - 1];
    while (nextBreak !== null && nextBreak.index < pos[t]) {
      if (nextBreak.index < previousEnd) previousEndLine++;
      current++;
      scanned = nextBreak.index + nextBreak[0].length;
      columnAtScanned = 0;
      nextBreak = breaks.exec(source);
    }
    line[t] = current;
    // Sütun kod noktası olarak sayılır (Python ile aynı); satır boyunca kaldığı yerden devam eder.
    columnAtScanned += countCodePoints(source, scanned, pos[t], Infinity);
    scanned = pos[t];
    column[t] = columnAtScanned;
    first[t] = (t === 0 || current > previousEndLine) && !joined[t];
    previousEndLine = current;
  }

  const close: number[] = new Array(count).fill(-1);
  const open: number[] = new Array(count).fill(-1);
  const depth: number[] = new Array(count);
  const stack: number[] = [];
  for (let t = 0; t < count; t++) {
    depth[t] = stack.length;
    if (kind[t] !== TOKEN_PUNCTUATION) continue;
    const value = text[t];
    if (OPENERS[value] !== undefined) {
      stack.push(t);
    } else if (CLOSERS.has(value) && stack.length > 0 && OPENERS[text[stack[stack.length - 1]]] === value) {
      const opener = stack.pop() as number;
      close[opener] = t;
      open[t] = opener;
      depth[t] = stack.length;
    }
  }
  return { count, kind, text, pos, end, line, column, first, close, open, depth };
}
