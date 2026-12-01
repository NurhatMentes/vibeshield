import {
  TOKEN_IDENTIFIER,
  TOKEN_NUMBER,
  TOKEN_PUNCTUATION,
  TOKEN_STRING,
  lexSource,
  tokenize,
  type LexLanguage,
  type TokenStream
} from './source-lexer.js';
import type { DetectionResult, Finding, StaticDetectorRule, StaticScanOptions } from './types.js';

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
const SCAN_LIMIT_FINDING: Finding = {
  rule: 'scan-limit',
  line: 1,
  severity: 'high',
  pattern: 'Input larger than the scan limit',
  suggestion: 'The source was not scanned. Split it, or raise the limit if the input is trusted.',
  excerpt: ''
};

export interface ResolvedOptions {
  language: LexLanguage;
  maxLength: number;
}

/** Validates the arguments of a detector call. Throws `TypeError` for anything that is not understood. */
export function resolveScanOptions(code: unknown, options: StaticScanOptions | undefined): ResolvedOptions {
  if (typeof code !== 'string') throw new TypeError('code must be a string');
  if (options !== undefined && (options === null || typeof options !== 'object' || Array.isArray(options))) {
    throw new TypeError('options must be an object');
  }
  let language: LexLanguage = 'javascript';
  let maxLength = DEFAULT_SCAN_MAX_LENGTH;
  for (const key of Object.keys(options ?? {})) {
    if (key !== 'language' && key !== 'maxLength') throw new TypeError('unknown option; supported options: language, maxLength');
  }
  if (options?.language !== undefined) {
    const value = options.language;
    if (value === 'python') language = 'python';
    else if (value === 'javascript' || value === 'typescript') language = 'javascript';
    else throw new TypeError("language must be 'javascript', 'typescript' or 'python'");
  }
  if (options?.maxLength !== undefined) {
    const value = options.maxLength;
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1) {
      throw new TypeError('maxLength must be a positive integer');
    }
    maxLength = value;
  }
  return { language, maxLength };
}

/** `true` when `text` has more than `max` code points. */
function exceedsCodePoints(text: string, max: number): boolean {
  if (text.length <= max) return false;
  if (text.length > max * 2) return true;
  let count = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      const low = text.charCodeAt(i + 1);
      if (low >= 0xdc00 && low <= 0xdfff) i++;
    }
    count++;
    if (count > max) return true;
  }
  return false;
}

function truncateCodePoints(text: string, max: number): string {
  if (text.length <= max) return text;
  let count = 0;
  let cut = 0;
  for (let i = 0; i < text.length; i++) {
    if (count === max - 1) cut = i;
    if (count === max) return text.slice(0, cut) + '…';
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      const low = text.charCodeAt(i + 1);
      if (low >= 0xdc00 && low <= 0xdfff) i++;
    }
    count++;
  }
  return text;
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

/** Tokens of one source text plus the helpers every rule kind needs. */
export class ScanContext {
  readonly language: LexLanguage;
  readonly tokens: TokenStream;
  private readonly hits: Array<{ rule: StaticDetectorRule; token: number }> = [];
  private readonly seen = new Set<string>();
  private readonly sequenceCache = new Map<string, number[]>();

  constructor(code: string, language: LexLanguage) {
    this.language = language;
    this.tokens = tokenize(lexSource(code, language));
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

  /** `true` when token `i` is the first token of its line. */
  startsLine(i: number): boolean {
    return i === 0 || this.tokens.line[i - 1] < this.tokens.line[i];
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

  report(rule: StaticDetectorRule, token: number): void {
    const key = `${rule.id}\u0000${token}`;
    if (this.seen.has(key)) return;
    this.seen.add(key);
    this.hits.push({ rule, token });
  }

  private excerpt(token: number): string {
    const t = this.tokens;
    const line = t.line[token];
    let first = token;
    while (first > 0 && token - first < EXCERPT_TOKENS_BEFORE && t.line[first - 1] === line) first--;
    let last = token;
    while (last + 1 < t.count && last - token < EXCERPT_TOKENS_AFTER && t.line[last + 1] === line) last++;
    const parts: string[] = [];
    if (first > 0 && t.line[first - 1] === line) parts.push('… ');
    for (let i = first; i <= last; i++) {
      const isStringToken = t.kind[i] === TOKEN_STRING;
      // Kaynakta bitişik olan belirteçler bitişik, aralarında boşluk ya da yorum olanlar tek boşlukla yazılır.
      if (i > first && t.end[i - 1] < t.pos[i]) parts.push(' ');
      parts.push(isStringToken ? STRING_PLACEHOLDER : truncateCodePoints(t.text[i], EXCERPT_TOKEN_LENGTH));
    }
    if (last + 1 < t.count && t.line[last + 1] === line) parts.push(' …');
    return truncateCodePoints(parts.join(''), MAX_EXCERPT_LENGTH);
  }

  result(): DetectionResult {
    const hits = this.hits.slice().sort((a, b) => a.token - b.token);
    // Aynı kural aynı satırda bir kez bildirilir.
    const distinct: typeof hits = [];
    const reported = new Set<string>();
    for (const hit of hits) {
      const key = `${hit.rule.id}\u0000${this.tokens.line[hit.token]}`;
      if (reported.has(key)) continue;
      reported.add(key);
      distinct.push(hit);
    }
    const complete = distinct.length <= MAX_SCAN_FINDINGS;
    const findings: Finding[] = distinct.slice(0, MAX_SCAN_FINDINGS).map(({ rule, token }) => ({
      rule: rule.id,
      line: this.tokens.line[token],
      severity: rule.severity,
      pattern: rule.description,
      suggestion: rule.suggestion,
      excerpt: this.excerpt(token)
    }));
    return { safe: findings.length === 0, heuristic: true, complete, findings };
  }
}

/**
 * Shared entry point of the detectors: validates the input, applies the size limit and hands a
 * `ScanContext` to `scan`. Input above the limit is reported as one `scan-limit` finding and not scanned.
 */
export function runScan(code: unknown, options: StaticScanOptions | undefined, scan: (context: ScanContext) => void): DetectionResult {
  const resolved = resolveScanOptions(code, options);
  const source = code as string;
  if (exceedsCodePoints(source, resolved.maxLength)) {
    return { safe: false, heuristic: true, complete: false, findings: [{ ...SCAN_LIMIT_FINDING }] };
  }
  const context = new ScanContext(source, resolved.language);
  scan(context);
  return context.result();
}
