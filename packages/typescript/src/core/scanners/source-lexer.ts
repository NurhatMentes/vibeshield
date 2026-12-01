/**
 * Lexer-level pre-pass shared by every static detector.
 *
 * `lexSource` classifies comments and string literals of JavaScript/TypeScript or Python source in one
 * left-to-right pass and returns a view of the code in which comments and string contents are blank.
 * `tokenize` turns that view into identifier / number / punctuation / string tokens with line numbers
 * and matched brackets. Both run in time linear in the input.
 *
 * Known limits (kept on purpose; this is not a parser):
 * - JavaScript regex literals are told apart from division by the previous token. After `)` or `]` a
 *   slash is read as division, so the body of `if (x) /'/.test(y)` is lexed as code and its quote blanks
 *   the rest of that line. A slash that has no closing slash on the same line is division, and so is
 *   every later slash on that line.
 * - JSX is not understood. Text between tags is code to the lexer: an apostrophe in it blanks the rest
 *   of that line, and the slash of a self-closing tag after `}` (`<A x={1} /> ... <B />`) can be read
 *   as the start of a regex literal that ends at the next slash on the line. `</` never starts one.
 * - A quote that is not closed on its line ends at the line break (a file is never blanked past it).
 *   An unterminated template literal or triple-quoted string blanks the rest of the file, as it would
 *   for the language itself.
 * - Unicode escapes in identifiers (`\u0065val`) are not decoded.
 * - Only `\n`, `\r\n` and `\r` count as line breaks (not U+2028 / U+2029).
 * - Python f-string replacement fields are code; nested quotes of the same kind inside a field
 *   (allowed since Python 3.12) end the string early.
 *
 * Python tarafı (`source_lexer.py`) bu dosyanın satır satır karşılığıdır; birini değiştiren diğerini de değiştirmeli.
 */

export type LexLanguage = 'javascript' | 'python';

interface StringSpan {
  /** Offset of the first content character. */
  start: number;
  /** Offset just after the last content character. */
  end: number;
  /** Offset just after the closing delimiter. */
  after: number;
}

export interface LexedSource {
  readonly source: string;
  /** Same length as `source`; comments, string contents and string prefixes are spaces, line breaks are kept. */
  readonly code: string;
  /** Complete string literals without interpolation, keyed by the offset of their opening delimiter. */
  readonly strings: Map<number, StringSpan>;
}

interface Frame {
  /** `true`: template literal / f-string text. `false`: code inside `${...}` / `{...}`. */
  text: boolean;
  depth: number;
  open: number;
  plain: boolean;
  quote: string;
  triple: boolean;
}

const NOT_LINE_BREAK = /[^\r\n]/g;
const LINE_BREAK = /[\r\n]/g;
const JS_CODE_NEXT = /["'`/{}]/g;
const JS_TEMPLATE_NEXT = /[`\\$]/g;
const PY_CODE_NEXT = /["'#{}]/g;
const DQ_NEXT = /["\\\r\n]/g;
const SQ_NEXT = /['\\\r\n]/g;
const DQ_TRIPLE_NEXT = /["\\]/g;
const SQ_TRIPLE_NEXT = /['\\]/g;
const DQ_FSTRING_NEXT = /["\\{}\r\n]/g;
const SQ_FSTRING_NEXT = /['\\{}\r\n]/g;
const REGEX_NEXT = /[/\\[\r\n]/g;
const REGEX_CLASS_NEXT = /[\]\\\r\n]/g;

/** Keywords after which a slash starts a regex literal. */
const REGEX_KEYWORDS = new Set([
  'return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await'
]);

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

/** Index of the last non-blank character in `[from, to)`, or `previous` when the range is blank. */
function lastSignificant(text: string, from: number, to: number, previous: number): number {
  let k = to - 1;
  while (k >= from && isSpaceCode(text.charCodeAt(k))) k--;
  return k >= from ? k : previous;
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

function regexAllowed(text: string, lastSig: number, lastRegexEnd: number): boolean {
  if (lastSig < 0) return true;
  if (lastSig === lastRegexEnd) return false;
  const code = text.charCodeAt(lastSig);
  // ) ] ve tırnaklardan sonra gelen eğik çizgi bölmedir.
  if (code === 41 || code === 93 || code === 34 || code === 39 || code === 96) return false;
  if (!isWordCode(code)) return true;
  let start = lastSig;
  while (start > 0 && lastSig - start < 12 && isWordCode(text.charCodeAt(start - 1))) start--;
  return REGEX_KEYWORDS.has(text.slice(start, lastSig + 1));
}

function lexJavaScript(source: string): LexedSource {
  const n = source.length;
  const out: string[] = [];
  const strings = new Map<number, StringSpan>();
  const frames: Frame[] = [];
  let i = 0;
  let lastSig = -1;
  let lastRegexEnd = -2;
  let noRegexBefore = 0;

  if (source.startsWith('#!')) {
    i = lineEnd(source, 0);
    out.push(blank(source.slice(0, i)));
  }

  while (i < n) {
    const top = frames.length > 0 ? frames[frames.length - 1] : undefined;

    if (top !== undefined && top.text) {
      const j = nextIndex(JS_TEMPLATE_NEXT, source, i);
      if (j < 0) {
        out.push(blank(source.slice(i)));
        i = n;
        continue;
      }
      out.push(blank(source.slice(i, j)));
      const ch = source[j];
      if (ch === '\\') {
        const e = Math.min(n, j + 2);
        out.push(blank(source.slice(j, e)));
        i = e;
      } else if (ch === '`') {
        out.push('`');
        if (top.plain) strings.set(top.open, { start: top.open + 1, end: j, after: j + 1 });
        frames.pop();
        lastSig = j;
        i = j + 1;
      } else if (source[j + 1] === '{') {
        out.push('${');
        top.plain = false;
        frames.push({ text: false, depth: 0, open: j, plain: false, quote: '', triple: false });
        lastSig = j + 1;
        i = j + 2;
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
        if (top.depth === 0) frames.pop();
        else top.depth--;
      }
      out.push('}');
      lastSig = j;
      i = j + 1;
    } else if (ch === '`') {
      frames.push({ text: true, depth: 0, open: j, plain: true, quote: '`', triple: false });
      out.push('`');
      i = j + 1;
    } else if (ch === '/') {
      const next = source[j + 1];
      if (next === '/') {
        const e = lineEnd(source, j);
        out.push(blank(source.slice(j, e)));
        i = e;
      } else if (next === '*') {
        const k = source.indexOf('*/', j + 2);
        const e = k < 0 ? n : k + 2;
        out.push(blank(source.slice(j, e)));
        i = e;
      } else {
        let e = -1;
        if (j >= noRegexBefore && source[j - 1] !== '<' && regexAllowed(source, lastSig, lastRegexEnd)) {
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
  return { source, code: out.join(''), strings };
}

function isPrefixLetter(ch: string): boolean {
  return 'rRbBuUfFtT'.includes(ch);
}

function lexPython(source: string): LexedSource {
  const n = source.length;
  const out: string[] = [];
  const strings = new Map<number, StringSpan>();
  const frames: Frame[] = [];
  let i = 0;

  while (i < n) {
    const top = frames.length > 0 ? frames[frames.length - 1] : undefined;

    if (top !== undefined && top.text) {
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
        const e = Math.min(n, j + 2);
        out.push(blank(source.slice(j, e)));
        i = e;
      } else if (ch === '{') {
        if (source[j + 1] === '{') {
          out.push('  ');
          i = j + 2;
        } else {
          out.push('{');
          top.plain = false;
          frames.push({ text: false, depth: 0, open: j, plain: false, quote: '', triple: false });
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

    const found = nextIndex(PY_CODE_NEXT, source, i);
    const j = found < 0 ? n : found;
    if (found < 0) {
      out.push(source.slice(i));
      i = n;
      continue;
    }
    const ch = source[j];
    if (ch !== '"' && ch !== "'") {
      out.push(source.slice(i, j));
      if (ch === '#') {
        const e = lineEnd(source, j);
        out.push(blank(source.slice(j, e)));
        i = e;
      } else {
        if (top !== undefined) {
          if (ch === '{') top.depth++;
          else if (top.depth === 0) frames.pop();
          else top.depth--;
        }
        out.push(ch);
        i = j + 1;
      }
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
      frames.push({ text: true, depth: 0, open: j, plain: true, quote: ch, triple });
      out.push(delimiter);
      i = j + delimiter.length;
    } else if (triple) {
      const e = scanTriple(source, j + 3, ch);
      if (e >= 0) {
        out.push(delimiter, blank(source.slice(j + 3, e)), delimiter);
        strings.set(j, { start: j + 3, end: e, after: e + 3 });
        i = e + 3;
      } else {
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
  return { source, code: out.join(''), strings };
}

/** Classifies comments and string literals of `source`. Linear time. */
export function lexSource(source: string, language: LexLanguage): LexedSource {
  return language === 'python' ? lexPython(source) : lexJavaScript(source);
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
  /** Offset of each token from the start of its line. */
  readonly column: number[];
  /** Index of the matching closing bracket for `(`, `[`, `{`, or -1. */
  readonly close: number[];
  /** Index of the matching opening bracket for `)`, `]`, `}`, or -1. */
  readonly open: number[];
  /** Number of brackets open before each token. */
  readonly depth: number[];
}

/** `true` when `text.slice(start, end)` has at most `max` code points. */
function withinCodePoints(text: string, start: number, end: number, max: number): boolean {
  const units = end - start;
  if (units <= max) return true;
  if (units > max * 2) return false;
  let count = 0;
  for (let i = start; i < end; i++) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < end) {
      const low = text.charCodeAt(i + 1);
      if (low >= 0xdc00 && low <= 0xdfff) i++;
    }
    count++;
  }
  return count <= max;
}

const OPENERS: Record<string, string> = { '(': ')', '[': ']', '{': '}' };
const CLOSERS = new Set([')', ']', '}']);

/** Splits the code view into tokens. Linear time. */
export function tokenize(lexed: LexedSource): TokenStream {
  const { code, source, strings } = lexed;
  const kind: number[] = [];
  const text: string[] = [];
  const pos: number[] = [];
  const end: number[] = [];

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
        text.push(withinCodePoints(source, span.start, span.end, MAX_STRING_TOKEN_LENGTH) ? source.slice(span.start, span.end) : '');
        pos.push(at);
        end.push(span.after);
        TOKEN_PATTERN.lastIndex = span.after;
        continue;
      }
      kind.push(TOKEN_PUNCTUATION);
    } else if (first >= 48 && first <= 57) {
      kind.push(TOKEN_NUMBER);
    } else if (value.length === 1 && first < 128 && !isWordCode(first)) {
      kind.push(TOKEN_PUNCTUATION);
    } else {
      kind.push(TOKEN_IDENTIFIER);
    }
    text.push(value);
    pos.push(at);
    end.push(at + value.length);
  }

  const count = kind.length;
  const line: number[] = new Array(count);
  const column: number[] = new Array(count);
  const breaks = /\r\n|\r|\n/g;
  let current = 1;
  let lineStart = 0;
  let nextBreak = breaks.exec(source);
  for (let t = 0; t < count; t++) {
    while (nextBreak !== null && nextBreak.index < pos[t]) {
      current++;
      lineStart = nextBreak.index + nextBreak[0].length;
      nextBreak = breaks.exec(source);
    }
    line[t] = current;
    column[t] = pos[t] - lineStart;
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
  return { count, kind, text, pos, end, line, column, close, open, depth };
}
