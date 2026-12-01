import { countCodePoints, truncateCodePoints } from './code-points.js';
import {
  TOKEN_IDENTIFIER,
  TOKEN_NUMBER,
  TOKEN_PUNCTUATION,
  TOKEN_STRING,
  lexSource,
  templateTextView,
  tokenize,
  type LexLanguage,
  type LexedSource,
  type TokenStream
} from './source-lexer.js';
import type { DetectionResult, Finding, FindingSeverity, StaticScanOptions } from './types.js';

/** Default input limit in code points. */
export const DEFAULT_SCAN_MAX_LENGTH = 1_048_576;
/** A result never carries more findings than this; `complete` is `false` when the list was cut. */
export const MAX_SCAN_FINDINGS = 500;
/** Longest excerpt in code points. */
export const MAX_EXCERPT_LENGTH = 120;
/** How far (in tokens) a statement-level construct is followed before the scanner gives up on it. */
export const TOKEN_WINDOW = 256;

const EXCERPT_TOKENS_BEFORE = 12;
const EXCERPT_TOKENS_AFTER = 24;
const EXCERPT_TOKEN_LENGTH = 40;
const STRING_PLACEHOLDER = "'…'";
const LINE_BREAKS = /\r\n|\r|\n/g;

/** What a finding needs from a rule; the two pseudo-rules below have no row in the rule table. */
export interface ReportedRule {
  id: string;
  severity: FindingSeverity;
  description: string;
  suggestion: string;
}

const SCAN_LIMIT_RULE: ReportedRule = {
  id: 'scan-limit',
  severity: 'high',
  description: 'Input larger than the scan limit',
  suggestion: 'The source was not scanned. Split it, or raise the limit if the input is trusted.'
};
const SCAN_INCOMPLETE_RULE: ReportedRule = {
  id: 'scan-incomplete',
  severity: 'high',
  description: 'Template literal, block comment, JSX text or multi-line string that is never closed',
  suggestion:
    'The construct that opens on this line is still open at the end of the input, so the code after it could not be classified reliably. The scan restarted on the next line; review the rest of the file by hand.'
};

const SCAN_TEMPLATE_TEXT_RULE: ReportedRule = {
  id: 'scan-template-text',
  severity: 'high',
  description: 'Call the detector reports, inside the text of a template literal that spans lines',
  suggestion:
    'Read as code, this template text contains a call the detector reports. If a backtick before it is stray (in JSX text, a regex, a comment or a string the scanner misread), this is code that was not scanned; if the template is real, check whether the generated code is ever run.'
};

export interface ResolvedOptions {
  language: LexLanguage;
  maxLength: number;
}

/** Validates the arguments of a detector call. Throws `TypeError` for anything that is not understood. */
export function resolveScanOptions(code: unknown, options: StaticScanOptions | undefined): ResolvedOptions {
  if (typeof code !== 'string') throw new TypeError('code must be a string');
  let language: LexLanguage = 'javascript';
  let maxLength = DEFAULT_SCAN_MAX_LENGTH;
  if (options === undefined) return { language, maxLength };
  // Yalnızca düz nesneler: Map, Date ya da prototipinden `language` devralan bir nesne seçenek değildir.
  const prototype = options === null || typeof options !== 'object' ? undefined : Object.getPrototypeOf(options);
  if (prototype !== Object.prototype && prototype !== null) throw new TypeError('options must be a plain object');
  const own = options as Record<string, unknown>;
  for (const key of Object.keys(own)) {
    if (key !== 'language' && key !== 'maxLength') throw new TypeError('unknown option; supported options: language, maxLength');
  }
  if (Object.hasOwn(own, 'language') && own.language !== undefined) {
    const value = own.language;
    if (value === 'python') language = 'python';
    else if (value === 'javascript' || value === 'typescript') language = 'javascript';
    else throw new TypeError("language must be 'javascript', 'typescript' or 'python'");
  }
  if (Object.hasOwn(own, 'maxLength') && own.maxLength !== undefined) {
    const value = own.maxLength;
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1) {
      throw new TypeError('maxLength must be a positive integer');
    }
    maxLength = value;
  }
  return { language, maxLength };
}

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

/** 1-based line of `offset`. */
function lineAt(source: string, offset: number): number {
  let line = 1;
  LINE_BREAKS.lastIndex = 0;
  for (let match = LINE_BREAKS.exec(source); match !== null && match.index < offset; match = LINE_BREAKS.exec(source)) line++;
  return line;
}

interface Hit {
  rule: ReportedRule;
  /** Source offset the finding is sorted by. */
  offset: number;
  /** Token the excerpt is built around, or -1 for a finding without an excerpt. */
  token: number;
  line: number;
}

/** Tokens of one source text plus the helpers every rule kind needs. */
export class ScanContext {
  readonly language: LexLanguage;
  readonly tokens: TokenStream;
  private readonly hits: Hit[] = [];
  private readonly seen = new Set<string>();
  private readonly sequenceCache = new Map<string, number[]>();
  private incomplete = false;
  private readonly lexed: LexedSource;
  /** `true` for the context of the template-text pass (see `scanTemplateText`). */
  readonly templateText: boolean;

  /** `lexed` is given for the template-text pass; otherwise `code` is lexed here. */
  constructor(code: string, language: LexLanguage, lexed?: LexedSource) {
    this.language = language;
    this.templateText = lexed !== undefined;
    this.lexed = lexed ?? lexSource(code, language);
    this.tokens = tokenize(this.lexed);
    for (const offset of this.lexed.unterminated) {
      this.incomplete = true;
      this.hits.push({ rule: SCAN_INCOMPLETE_RULE, offset, token: -1, line: lineAt(code, offset) });
    }
  }

  isId(i: number, value?: string): boolean {
    const t = this.tokens;
    return i >= 0 && i < t.count && t.kind[i] === TOKEN_IDENTIFIER && (value === undefined || t.text[i] === value);
  }

  isPunct(i: number, value: string): boolean {
    const t = this.tokens;
    return i >= 0 && i < t.count && t.kind[i] === TOKEN_PUNCTUATION && t.text[i] === value;
  }

  isString(i: number): boolean {
    const t = this.tokens;
    return i >= 0 && i < t.count && t.kind[i] === TOKEN_STRING;
  }

  isNumber(i: number): boolean {
    const t = this.tokens;
    return i >= 0 && i < t.count && t.kind[i] === TOKEN_NUMBER;
  }

  /** `true` when token `i` is the first token of its line (a line joined by a Python backslash does not count). */
  startsLine(i: number): boolean {
    return i >= 0 && i < this.tokens.count && this.tokens.first[i];
  }

  /** Sorted token indices at which `sequence` occurs. `<str>` matches any string literal. */
  occurrences(sequence: string[]): number[] {
    const key = sequence.join('\u0000');
    const cached = this.sequenceCache.get(key);
    if (cached !== undefined) return cached;
    const { text, kind, count } = this.tokens;
    const found: number[] = [];
    const first = sequence[0];
    let from = 0;
    for (;;) {
      const at = text.indexOf(first, from);
      if (at < 0) break;
      from = at + 1;
      if (at + sequence.length > count) break;
      let ok = true;
      for (let k = 0; k < sequence.length; k++) {
        const want = sequence[k];
        const isStringToken = kind[at + k] === TOKEN_STRING;
        if (want === '<str>' ? !isStringToken : isStringToken || text[at + k] !== want) {
          ok = false;
          break;
        }
      }
      if (ok) found.push(at);
    }
    this.sequenceCache.set(key, found);
    return found;
  }

  /** `true` when one of `sequences` lies completely inside the token range `[from, to)`. */
  anySequenceIn(sequences: string[][], from: number, to: number): boolean {
    for (const sequence of sequences) {
      const positions = this.occurrences(sequence);
      const index = lowerBound(positions, from);
      if (index < positions.length && positions[index] + sequence.length <= to) return true;
    }
    return false;
  }

  report(rule: ReportedRule, token: number): void {
    const key = `${rule.id}\u0000${token}`;
    if (this.seen.has(key)) return;
    this.seen.add(key);
    this.hits.push({ rule, offset: this.tokens.pos[token], token, line: this.tokens.line[token] });
  }

  /**
   * Template-text pass: runs `scan` again over a view in which the text of every template literal that spans
   * lines is read as code (`templateTextView`), and reports each line of such text on which `scan` found
   * something as one `scan-template-text` finding. Two stray backticks pair with each other and turn the
   * code between them into template text; this pass makes that visible. The result is then incomplete.
   */
  scanTemplateText(scan: (context: ScanContext) => void): void {
    const view = templateTextView(this.lexed);
    if (view === null) return;
    const inner = new ScanContext(this.lexed.source, this.language, view.lexed);
    scan(inner);
    for (const hit of inner.hits) {
      if (hit.token < 0 || view.inText[hit.offset] !== 1) continue;
      this.incomplete = true;
      // Şablon metni alıntılanmaz (içinde gizli bir değer olabilir); bulgunun alıntısı boştur.
      this.hits.push({ rule: SCAN_TEMPLATE_TEXT_RULE, offset: hit.offset, token: -1, line: hit.line });
    }
  }

  private excerpt(token: number): string {
    if (token < 0) return '';
    const t = this.tokens;
    const line = t.line[token];
    let first = token;
    while (first > 0 && token - first < EXCERPT_TOKENS_BEFORE && t.line[first - 1] === line) first--;
    let last = token;
    while (last + 1 < t.count && last - token < EXCERPT_TOKENS_AFTER && t.line[last + 1] === line) last++;
    const parts: string[] = [];
    if (first > 0 && t.line[first - 1] === line) parts.push('… ');
    for (let i = first; i <= last; i++) {
      // Kaynakta bitişik olan belirteçler bitişik, aralarında boşluk ya da yorum olanlar tek boşlukla yazılır.
      if (i > first && t.end[i - 1] < t.pos[i]) parts.push(' ');
      parts.push(t.kind[i] === TOKEN_STRING ? STRING_PLACEHOLDER : truncateCodePoints(t.text[i], EXCERPT_TOKEN_LENGTH));
    }
    if (last + 1 < t.count && t.line[last + 1] === line) parts.push(' …');
    return truncateCodePoints(parts.join(''), MAX_EXCERPT_LENGTH);
  }

  result(): DetectionResult {
    const hits = this.hits.slice().sort((a, b) => a.offset - b.offset);
    // Aynı kural aynı satırda bir kez bildirilir.
    const distinct: Hit[] = [];
    const reported = new Set<string>();
    for (const hit of hits) {
      const key = `${hit.rule.id}\u0000${hit.line}`;
      if (reported.has(key)) continue;
      reported.add(key);
      distinct.push(hit);
    }
    const findings: Finding[] = distinct.slice(0, MAX_SCAN_FINDINGS).map((hit) => ({
      rule: hit.rule.id,
      line: hit.line,
      severity: hit.rule.severity,
      pattern: hit.rule.description,
      suggestion: hit.rule.suggestion,
      excerpt: this.excerpt(hit.token)
    }));
    return {
      safe: findings.length === 0,
      heuristic: true,
      complete: distinct.length <= MAX_SCAN_FINDINGS && !this.incomplete,
      findings
    };
  }
}

/**
 * Shared entry point of the detectors: validates the input, applies the size limit and hands a
 * `ScanContext` to `scan`. Input above the limit is reported as one `scan-limit` finding and not scanned.
 */
export function runScan(code: unknown, options: StaticScanOptions | undefined, scan: (context: ScanContext) => void): DetectionResult {
  const resolved = resolveScanOptions(code, options);
  const source = code as string;
  if (countCodePoints(source, 0, source.length, resolved.maxLength) > resolved.maxLength) {
    return {
      safe: false,
      heuristic: true,
      complete: false,
      findings: [{
        rule: SCAN_LIMIT_RULE.id,
        line: 1,
        severity: SCAN_LIMIT_RULE.severity,
        pattern: SCAN_LIMIT_RULE.description,
        suggestion: SCAN_LIMIT_RULE.suggestion,
        excerpt: ''
      }]
    };
  }
  const context = new ScanContext(source, resolved.language);
  scan(context);
  return context.result();
}
