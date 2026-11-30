/**
 * Prompt shield: heuristic detection of prompt injection, jailbreak and prompt-leak attempts.
 *
 * This is a risk-reducing layer, not a guarantee: it matches known phrasings (English and Turkish) on a
 * normalised form of the input. Encoded payloads (base64, ciphers), other languages and novel wording
 * are out of scope and will pass.
 */
import * as crypto from 'crypto';
import { codePointIndex, codePointLength, normalizePrompt } from './prompt-normalizer.js';
import type { NormalizedText, PromptCandidates } from './prompt-normalizer.js';
import {
  PROMPT_CATEGORIES,
  PROMPT_DELIMITER_RULES,
  PROMPT_LEAK_INDICATORS,
  PROMPT_SHIELD_RULES,
  THREAT_TYPES,
} from './prompt-rules.js';
import type { PromptCategory, PromptRule } from './prompt-rules.js';

export type { PromptCategory } from './prompt-rules.js';

export type PromptRiskLevel = 'none' | 'low' | 'medium' | 'high' | 'critical';

export interface PromptThreat {
  type: string;
  /** Label of the rule that matched. Never contains text taken from the input. */
  pattern: string;
  score: number;
}

export interface PromptShieldResult {
  /** `true` while the score is below `thresholdMedium`. */
  safe: boolean;
  score: number;
  riskLevel: PromptRiskLevel;
  threats: PromptThreat[];
  summary: string;
}

export interface PatternItem {
  /** Tested against the raw input and against its normalised lower-case form. `g`/`y` flags are ignored. */
  pattern: RegExp;
  /** Default 80. */
  score?: number;
  /** Reported as `threats[].pattern`. Default: the pattern source. */
  label?: string;
}

/** A plain string is a phrase: it is normalised like the input and matched as whole words. */
export type CustomPattern = string | PatternItem;

export type CustomPatterns = Partial<Record<PromptCategory, CustomPattern[]>>;

export interface PromptShieldOptions {
  /** Score from which `safe` is `false` and the risk level is `medium`. Default 50. */
  thresholdMedium?: number;
  /** Score from which the risk level is `high`; the default block threshold of the middleware. Default 80. */
  thresholdHigh?: number;
  /** Default 150. */
  thresholdCritical?: number;
  /** Characters (code points) scanned per string. Longer input is scanned up to the limit and flagged. Default 100000. */
  maxLength?: number;
  customPatterns?: CustomPatterns;
}

export interface PayloadScanOptions {
  /** Field names whose values are scanned at any depth, or `'*'` for every string. */
  fields?: readonly string[] | '*';
  /** Nesting depth that is followed. Deeper data is not scanned and the result is flagged. Default 32. */
  maxDepth?: number;
  /** Total characters scanned over all strings. More is not scanned and the result is flagged. Default 1000000. */
  maxTotalLength?: number;
}

export interface SanitizeForLLMResult {
  ok: boolean;
  /** The input wrapped in the boundary lines; empty when `ok` is `false`. */
  text: string;
  /** Random per-call token that is part of both boundary lines. */
  boundary: string;
  /** Labels of the rules whose matches were replaced. */
  neutralized: string[];
  /** `true` when input beyond `maxLength` was dropped. */
  truncated: boolean;
  error?: string;
}

export type CanaryToken = string;

export const DEFAULT_THRESHOLD_MEDIUM = 50;
export const DEFAULT_THRESHOLD_HIGH = 80;
export const DEFAULT_THRESHOLD_CRITICAL = 150;
export const DEFAULT_MAX_LENGTH = 100000;
export const DEFAULT_MAX_DEPTH = 32;
export const DEFAULT_MAX_TOTAL_LENGTH = 1000000;
export const DEFAULT_PROMPT_FIELDS: readonly string[] = [
  'prompt', 'message', 'messages', 'query', 'input', 'text', 'content', 'question',
  'instruction', 'instructions', 'system', 'systemPrompt',
];

const DEFAULT_CUSTOM_SCORE = 80;
const LIMIT_TYPE = 'input_limit';
const LIMIT_LABEL = 'Input exceeds scan limit';
const INVALID_TYPE = 'invalid_input';
const INVALID_LABEL = 'Input is not a string';
const NEUTRALIZED = '[neutralized]';
const MAX_SANITIZE_PASSES = 5;
const UNLIMITED = Number.MAX_SAFE_INTEGER;
const OPTION_KEYS = ['thresholdMedium', 'thresholdHigh', 'thresholdCritical', 'maxLength', 'customPatterns'];
const PAYLOAD_OPTION_KEYS = ['fields', 'maxDepth', 'maxTotalLength'];

type MatchForm = 'raw' | 'punct' | 'words' | 'compact';

interface Matcher {
  form: MatchForm;
  regex: RegExp;
  global: RegExp;
  /** Literal every match starts with ('' when unknown): a cheap substring test before the regex runs. */
  prefix: string;
  /** First whole word of `prefix` for the `words` form: looked up in the candidate's word set. */
  token: string;
}

interface CompiledRule {
  category: PromptCategory;
  label: string;
  score: number;
  group: string;
  matchers: Matcher[];
  cased: RegExp | null;
}

interface Scan {
  raw: string;
  candidates: PromptCandidates;
  /** Word sets of the `words` candidates, built on first use. */
  tokens: Map<string, Set<string>>;
}

function newScan(raw: string, candidates: PromptCandidates): Scan {
  return { raw, candidates, tokens: new Map() };
}

const ESCAPABLE = '[]|*.?+^$(){}/\\-';

/**
 * Literal text every match of `source` must start with, or '' when it cannot be told.
 * Only used to skip patterns cheaply, so it errs on the side of returning less.
 */
export function literalPrefix(source: string): string {
  // A top-level alternation has no common literal start.
  let depth = 0;
  let inClass = false;
  for (let i = 0; i < source.length; i++) {
    const c = source[i];
    if (c === '\\') i++;
    else if (inClass) inClass = c !== ']';
    else if (c === '[') inClass = true;
    else if (c === '(') depth++;
    else if (c === ')') depth--;
    else if (c === '|' && depth === 0) return '';
  }

  let out = '';
  let i = 0;
  while (i < source.length) {
    let literal = source[i];
    let width = 1;
    if (literal === '\\') {
      const next = source[i + 1] ?? '';
      if (next === 'n') literal = '\n';
      else if (next && ESCAPABLE.includes(next)) literal = next;
      else break;
      width = 2;
    } else if (literal === '(' && /^\(\?<?[=!]/.test(source.slice(i, i + 4))) {
      // A look-around consumes nothing: the literal continues after it.
      const close = closingParen(source, i);
      if (close < 0) break;
      i = close + 1;
      continue;
    } else if ('([.^$|{*+?)'.includes(literal)) {
      break;
    }
    const quantifier = source[i + width] ?? '';
    if (quantifier === '?' || quantifier === '*' || quantifier === '{') break;
    out += literal;
    if (quantifier === '+') break;
    i += width;
  }
  return out;
}

/** Index of the `)` closing the group that opens at `open`, or -1. */
function closingParen(source: string, open: number): number {
  let depth = 0;
  let inClass = false;
  for (let i = open; i < source.length; i++) {
    const c = source[i];
    if (c === '\\') i++;
    else if (inClass) inClass = c !== ']';
    else if (c === '[') inClass = true;
    else if (c === '(') depth++;
    else if (c === ')' && --depth === 0) return i;
  }
  return -1;
}

const WORD_START_RE = /^([a-z0-9 ]+)\(\?<!\[a-z0-9\]\1\)/;

function matcher(form: MatchForm, source: string, flags: string, builtIn: boolean): Matcher {
  const prefix = builtIn ? literalPrefix(source) : '';
  // The word-set shortcut is only sound when the pattern starts at a word boundary (`start()` in the
  // rule table) and the first word is complete, i.e. followed by a space in the literal prefix.
  const space = prefix.indexOf(' ');
  const wordStart = form === 'words' && space > 0 && WORD_START_RE.test(source);
  return {
    form,
    regex: new RegExp(source, flags),
    global: new RegExp(source, flags + 'g'),
    prefix,
    token: wordStart ? prefix.slice(0, space) : '',
  };
}

function compileRule(rule: PromptRule): CompiledRule {
  return {
    category: rule.category,
    label: rule.label,
    score: rule.score,
    group: rule.group,
    matchers: rule.sources.map((source) => matcher(rule.form, source, 'u', true)),
    cased: rule.requiresCased ? new RegExp(rule.requiresCased, 'u') : null,
  };
}

const BUILT_IN_RULES: readonly CompiledRule[] = PROMPT_SHIELD_RULES.map(compileRule);
const LEAK_INDICATORS: readonly CompiledRule[] = PROMPT_LEAK_INDICATORS.map(compileRule);
const DELIMITER_RULES: readonly CompiledRule[] = PROMPT_DELIMITER_RULES.map(compileRule);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value) && !ArrayBuffer.isView(value);
}

function rejectUnknownKeys(owner: string, value: Record<string, unknown>, allowed: readonly string[]): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) throw new TypeError(`${owner}: unknown option "${key}"`);
  }
}

function positiveInteger(owner: string, name: string, value: unknown, fallback: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1) {
    throw new TypeError(`${owner}: ${name} must be a positive integer`);
  }
  return value;
}

function threshold(name: string, value: unknown, fallback: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    throw new TypeError(`PromptShield: ${name} must be a finite number greater than 0`);
  }
  return value;
}

function isCategory(value: unknown): value is PromptCategory {
  return typeof value === 'string' && (PROMPT_CATEGORIES as readonly string[]).includes(value);
}

function compileCustom(category: PromptCategory, pattern: unknown): CompiledRule {
  if (typeof pattern === 'string') {
    const words = normalizePrompt(pattern, UNLIMITED).words.text;
    if (!words) throw new TypeError('PromptShield: a custom phrase must contain letters or digits');
    const source = '(?<![a-z0-9])' + words.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&') + '(?![a-z0-9])';
    return { category, label: pattern, score: DEFAULT_CUSTOM_SCORE, group: '', matchers: [matcher('words', source, 'u', false)], cased: null };
  }
  if (!isPlainObject(pattern) || !(pattern.pattern instanceof RegExp)) {
    throw new TypeError('PromptShield: a custom pattern must be a string or { pattern: RegExp, score?, label? }');
  }
  rejectUnknownKeys('PromptShield custom pattern', pattern, ['pattern', 'score', 'label']);
  const { score = DEFAULT_CUSTOM_SCORE, label } = pattern as { score?: unknown; label?: unknown };
  if (typeof score !== 'number' || !Number.isFinite(score) || score < 0) {
    throw new TypeError('PromptShield: custom pattern score must be a finite number >= 0');
  }
  if (label !== undefined && (typeof label !== 'string' || !label)) {
    throw new TypeError('PromptShield: custom pattern label must be a non-empty string');
  }
  const regex = pattern.pattern;
  // `g`/`y` make RegExp stateful (lastIndex); a shared stateful pattern would alternate between hit and miss.
  const flags = regex.flags.replace(/[gy]/g, '');
  return {
    category,
    label: (label as string | undefined) ?? regex.source,
    score,
    group: '',
    matchers: [matcher('raw', regex.source, flags, false), matcher('punct', regex.source, flags, false)],
    cased: null,
  };
}

function textsFor(form: MatchForm, scan: Scan): NormalizedText[] {
  const c = scan.candidates;
  if (form === 'raw') return [{ text: scan.raw }];
  if (form === 'punct') return [c.punct];
  if (form === 'words') return c.leet ? [c.words, c.leet] : [c.words];
  return c.leetCompact ? [c.compact, c.leetCompact] : [c.compact];
}

function ruleMatches(rule: CompiledRule, scan: Scan): boolean {
  if (rule.cased && !rule.cased.test(scan.candidates.cased.text)) return false;
  for (const m of rule.matchers) {
    for (const candidate of textsFor(m.form, scan)) {
      if (m.token && !tokensOf(candidate.text, scan).has(m.token)) continue;
      if (m.prefix && !candidate.text.includes(m.prefix)) continue;
      if (m.regex.test(candidate.text)) return true;
    }
  }
  return false;
}

function tokensOf(text: string, scan: Scan): Set<string> {
  let tokens = scan.tokens.get(text);
  if (!tokens) {
    tokens = new Set(text.split(' '));
    scan.tokens.set(text, tokens);
  }
  return tokens;
}

type Span = [number, number];

function ruleSpans(rule: CompiledRule, scan: Scan, out: Span[]): void {
  if (rule.cased && !rule.cased.test(scan.candidates.cased.text)) return;
  for (const m of rule.matchers) {
    for (const candidate of textsFor(m.form, scan)) {
      for (const match of candidate.text.matchAll(m.global)) {
        if (!match[0]) continue;
        const first = match.index as number;
        const last = first + match[0].length - 1;
        out.push(candidate.starts && candidate.ends ? [candidate.starts[first], candidate.ends[last]] : [first, last + 1]);
      }
    }
  }
}

function replaceSpans(text: string, spans: Span[]): string {
  spans.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  let out = '';
  let cursor = 0;
  let index = 0;
  while (index < spans.length) {
    const start = spans[index][0];
    let end = spans[index][1];
    index++;
    while (index < spans.length && spans[index][0] <= end) {
      end = Math.max(end, spans[index][1]);
      index++;
    }
    out += text.slice(cursor, start) + NEUTRALIZED;
    cursor = end;
  }
  return out + text.slice(cursor);
}

function normalizeFieldName(name: string): string {
  return name.toLowerCase().replace(/[_-]/g, '');
}

interface ResolvedPayloadOptions {
  fields: ReadonlySet<string> | '*';
  maxDepth: number;
  maxTotalLength: number;
}

/** Validates payload-scan options. Adapters call it once at construction so bad configuration fails early. */
export function resolvePayloadScanOptions(options: PayloadScanOptions = {}): ResolvedPayloadOptions {
  if (!isPlainObject(options)) throw new TypeError('PromptShield: payload scan options must be an object');
  rejectUnknownKeys('PromptShield payload scan', options, PAYLOAD_OPTION_KEYS);
  const fields = options.fields ?? DEFAULT_PROMPT_FIELDS;
  let resolved: ReadonlySet<string> | '*';
  if (fields === '*') {
    resolved = '*';
  } else {
    if (!Array.isArray(fields) || fields.length === 0 || fields.some((f) => typeof f !== 'string' || !f)) {
      throw new TypeError("PromptShield: fields must be '*' or a non-empty array of field names");
    }
    resolved = new Set((fields as string[]).map(normalizeFieldName));
  }
  return {
    fields: resolved,
    maxDepth: positiveInteger('PromptShield', 'maxDepth', options.maxDepth, DEFAULT_MAX_DEPTH),
    maxTotalLength: positiveInteger('PromptShield', 'maxTotalLength', options.maxTotalLength, DEFAULT_MAX_TOTAL_LENGTH),
  };
}

export class PromptShield {
  private readonly thresholdMedium: number;
  private readonly thresholdHigh: number;
  private readonly thresholdCritical: number;
  private readonly maxLength: number;
  private readonly patterns: Record<PromptCategory, CompiledRule[]>;

  constructor(options: PromptShieldOptions = {}) {
    if (!isPlainObject(options)) throw new TypeError('PromptShield: options must be an object');
    rejectUnknownKeys('PromptShield', options as Record<string, unknown>, OPTION_KEYS);
    this.thresholdMedium = threshold('thresholdMedium', options.thresholdMedium, DEFAULT_THRESHOLD_MEDIUM);
    this.thresholdHigh = threshold('thresholdHigh', options.thresholdHigh, DEFAULT_THRESHOLD_HIGH);
    this.thresholdCritical = threshold('thresholdCritical', options.thresholdCritical, DEFAULT_THRESHOLD_CRITICAL);
    if (!(this.thresholdMedium < this.thresholdHigh && this.thresholdHigh < this.thresholdCritical)) {
      throw new TypeError('PromptShield: thresholds must be ascending (thresholdMedium < thresholdHigh < thresholdCritical)');
    }
    this.maxLength = positiveInteger('PromptShield', 'maxLength', options.maxLength, DEFAULT_MAX_LENGTH);

    this.patterns = { direct: [], jailbreak: [], leaking: [], virtualization: [], indirect: [] };
    for (const rule of BUILT_IN_RULES) this.patterns[rule.category].push(rule);

    const custom = options.customPatterns;
    if (custom !== undefined) {
      if (!isPlainObject(custom)) {
        throw new TypeError('PromptShield: customPatterns must be an object keyed by category (direct, jailbreak, leaking, virtualization, indirect)');
      }
      for (const [category, list] of Object.entries(custom)) {
        this.addPatterns(category as PromptCategory, list as CustomPattern[]);
      }
    }
  }

  /** Score from which the middleware blocks by default. */
  public get blockThreshold(): number {
    return this.thresholdHigh;
  }

  public addPatterns(category: PromptCategory, newPatterns: CustomPattern[]): void {
    if (!isCategory(category)) throw new TypeError('PromptShield: unknown pattern category');
    if (!Array.isArray(newPatterns)) throw new TypeError('PromptShield: patterns must be an array');
    const compiled = newPatterns.map((p) => compileCustom(category, p));
    this.patterns[category].push(...compiled);
  }

  /** Removes built-in or custom rules by label. */
  public removePatterns(category: PromptCategory, labels: string[]): void {
    if (!isCategory(category)) throw new TypeError('PromptShield: unknown pattern category');
    if (!Array.isArray(labels)) throw new TypeError('PromptShield: labels must be an array');
    this.patterns[category] = this.patterns[category].filter((rule) => !labels.includes(rule.label));
  }

  public detectPromptInjection(input: string): PromptShieldResult {
    if (input === undefined || input === null || input === '') {
      return { safe: true, score: 0, riskLevel: 'none', threats: [], summary: 'Input is empty' };
    }
    return this.scanStrings([input], false);
  }

  public detectJailbreak(input: string): { detected: boolean; score: number; patterns: string[] } {
    if (typeof input !== 'string' || !input) {
      return { detected: false, score: 0, patterns: [] };
    }
    const hits = new Set<CompiledRule>();
    this.collect(input, hits, ['jailbreak']);
    const threats = this.resolve(hits);
    const score = threats.reduce((sum, t) => sum + t.score, 0);
    return { detected: score >= this.thresholdHigh, score, patterns: threats.map((t) => t.pattern) };
  }

  /** Scans one parsed payload (object, array or primitive). See `scanPayloads`. */
  public scanPayload(value: unknown, options: PayloadScanOptions = {}): PromptShieldResult {
    return this.scanPayloads([value], options);
  }

  /**
   * Scans the strings of several payloads (for example body and query) as one unit: every rule counts
   * once, and the scores of all fields are combined.
   */
  public scanPayloads(values: readonly unknown[], options: PayloadScanOptions = {}): PromptShieldResult {
    const resolved = resolvePayloadScanOptions(options);
    const strings: string[] = [];
    let remaining = resolved.maxTotalLength;
    let limited = false;

    const walk = (value: unknown, depth: number, selected: boolean): void => {
      if (typeof value === 'string') {
        if (!selected || !value) return;
        const length = codePointLength(value);
        if (length > remaining) {
          limited = true;
          if (remaining > 0) strings.push(value.slice(0, codePointIndex(value, remaining)));
          remaining = 0;
          return;
        }
        remaining -= length;
        strings.push(value);
        return;
      }
      if (typeof value !== 'object' || value === null) return;
      if (depth >= resolved.maxDepth) {
        limited = true;
        return;
      }
      if (Array.isArray(value)) {
        for (const item of value) walk(item, depth + 1, selected);
        return;
      }
      if (!isPlainObject(value)) return;
      for (const key of Object.keys(value)) {
        const chosen = selected || (resolved.fields !== '*' && resolved.fields.has(normalizeFieldName(key)));
        walk(value[key], depth + 1, chosen);
      }
    };

    for (const value of values) {
      // A root that is not an object has no field names to filter on: scan all of it.
      walk(value, 0, resolved.fields === '*' || !isPlainObject(value));
    }
    return this.scanStrings(strings, limited);
  }

  public sanitizeForLLM(input: string): SanitizeForLLMResult {
    if (typeof input !== 'string') {
      return { ok: false, text: '', boundary: '', neutralized: [], truncated: false, error: 'Input must be a string' };
    }
    const labels = new Set<string>();
    let truncated = false;
    let content = input;
    let clean = false;

    for (let pass = 0; pass < MAX_SANITIZE_PASSES && !clean; pass++) {
      const candidates = normalizePrompt(content, this.maxLength, true);
      if (candidates.truncated) {
        truncated = true;
        labels.add(LIMIT_LABEL);
        content = content.slice(0, candidates.consumed);
      }
      const scan = newScan(content, candidates);
      const hits = new Set<CompiledRule>();
      this.matchInto(scan, hits, PROMPT_CATEGORIES); // a Set keeps insertion order: table order
      const score = this.resolve(hits).reduce((sum, t) => sum + t.score, 0);
      // Below the medium threshold the text is left as the user wrote it; only forged delimiters go.
      const targets: CompiledRule[] = score >= this.thresholdMedium ? [...hits] : [];
      const spans: Span[] = [];
      for (const rule of [...DELIMITER_RULES, ...targets]) {
        const before = spans.length;
        ruleSpans(rule, scan, spans);
        if (spans.length > before) labels.add(rule.label);
      }
      if (spans.length === 0) clean = true;
      else content = replaceSpans(content, spans);
    }
    // Fail closed: text that still matches after the bounded number of passes is dropped entirely.
    if (!clean) content = NEUTRALIZED;

    const boundary = crypto.randomBytes(16).toString('hex');
    return {
      ok: true,
      text: `<<<USER_INPUT ${boundary}>>>\n${content}\n<<<END_USER_INPUT ${boundary}>>>`,
      boundary,
      neutralized: [...labels],
      truncated,
    };
  }

  private matchInto(scan: Scan, hits: Set<CompiledRule>, categories: readonly PromptCategory[]): void {
    for (const category of categories) {
      for (const rule of this.patterns[category]) {
        if (!hits.has(rule) && ruleMatches(rule, scan)) hits.add(rule);
      }
    }
  }

  /** Adds the rules matching `input` to `hits`; returns whether the input was longer than `maxLength`. */
  private collect(input: string, hits: Set<CompiledRule>, categories: readonly PromptCategory[]): boolean {
    const candidates = normalizePrompt(input, this.maxLength);
    const raw = candidates.truncated ? input.slice(0, candidates.consumed) : input;
    this.matchInto(newScan(raw, candidates), hits, categories);
    return candidates.truncated;
  }

  /** Applies the group rule (one finding per group, the highest score) and returns threats in table order. */
  private resolve(hits: Set<CompiledRule>): PromptThreat[] {
    const ordered: CompiledRule[] = [];
    for (const category of PROMPT_CATEGORIES) {
      for (const rule of this.patterns[category]) {
        if (hits.has(rule)) ordered.push(rule);
      }
    }
    const best = new Map<string, CompiledRule>();
    for (const rule of ordered) {
      if (!rule.group) continue;
      const current = best.get(rule.group);
      if (!current || rule.score > current.score) best.set(rule.group, rule);
    }
    const threats: PromptThreat[] = [];
    const seen = new Set<string>();
    for (const rule of ordered) {
      if (rule.group && best.get(rule.group) !== rule) continue;
      const type = THREAT_TYPES[rule.category];
      const key = type + '\n' + rule.label;
      if (seen.has(key)) continue;
      seen.add(key);
      threats.push({ type, pattern: rule.label, score: rule.score });
    }
    return threats;
  }

  private scanStrings(inputs: readonly unknown[], limited: boolean): PromptShieldResult {
    const hits = new Set<CompiledRule>();
    let overLimit = limited;
    let invalid = false;
    for (const input of inputs) {
      if (typeof input !== 'string') invalid = true;
      else if (this.collect(input, hits, PROMPT_CATEGORIES)) overLimit = true;
    }
    const threats = this.resolve(hits);
    // Fail closed: what could not be scanned counts as a finding at the block threshold.
    if (overLimit) threats.push({ type: LIMIT_TYPE, pattern: LIMIT_LABEL, score: this.thresholdHigh });
    if (invalid) threats.push({ type: INVALID_TYPE, pattern: INVALID_LABEL, score: this.thresholdHigh });

    const score = threats.reduce((sum, t) => sum + t.score, 0);
    let riskLevel: PromptRiskLevel = 'none';
    if (score >= this.thresholdCritical) riskLevel = 'critical';
    else if (score >= this.thresholdHigh) riskLevel = 'high';
    else if (score >= this.thresholdMedium) riskLevel = 'medium';
    else if (score > 0) riskLevel = 'low';

    return {
      safe: score < this.thresholdMedium,
      score,
      riskLevel,
      threats,
      summary: threats.length === 0
        ? 'Input is safe'
        : `Detected ${threats.length} threat(s) with total score ${score}. Risk level: ${riskLevel}.`,
    };
  }
}

let sharedShield: PromptShield | undefined;

function defaultShield(): PromptShield {
  if (!sharedShield) sharedShield = new PromptShield();
  return sharedShield;
}

export function detectPromptInjection(input: string, options?: PromptShieldOptions): PromptShieldResult {
  return (options === undefined ? defaultShield() : new PromptShield(options)).detectPromptInjection(input);
}

export function detectJailbreak(input: string): { detected: boolean; score: number; patterns: string[] } {
  return defaultShield().detectJailbreak(input);
}

/**
 * Wraps untrusted text for inclusion in a prompt: matches of the detector's rules and forged delimiters
 * are replaced by `[neutralized]`, and the text is enclosed in boundary lines carrying a random token.
 */
export function sanitizeForLLM(input: string, options?: PromptShieldOptions): SanitizeForLLMResult {
  return (options === undefined ? defaultShield() : new PromptShield(options)).sanitizeForLLM(input);
}

export function generateCanaryToken(): CanaryToken {
  return `CANARY_VIBESHIELD_${crypto.randomBytes(16).toString('hex')}`;
}

/** Comparison key of a canary: case, whitespace, punctuation and invisible characters do not matter. */
function canaryKey(token: string): string {
  return normalizePrompt(token, UNLIMITED).compact.text;
}

/** Appends a canary line to a system prompt that was built by server code. */
export function appendCanary(systemPrompt: string, canary: CanaryToken): string {
  if (typeof systemPrompt !== 'string') throw new TypeError('appendCanary: systemPrompt must be a string');
  if (typeof canary !== 'string' || !canaryKey(canary)) throw new TypeError('appendCanary: canary must be a non-empty token');
  return `${systemPrompt}\n[VS-CANARY-${canary}]`;
}

/**
 * Checks model output for the canaries (`canary:<index>`) and for phrases with which a model announces
 * its own instructions (`indicator:<label>`). The matches never contain the canary or output text.
 */
export function detectPromptLeak(output: string, canaryTokens?: readonly string[]): { leaked: boolean; matches: string[] } {
  if (canaryTokens !== undefined && (!Array.isArray(canaryTokens) || canaryTokens.some((t) => typeof t !== 'string'))) {
    throw new TypeError('detectPromptLeak: canaryTokens must be an array of strings');
  }
  if (output === undefined || output === null || output === '') return { leaked: false, matches: [] };
  if (typeof output !== 'string') throw new TypeError('detectPromptLeak: output must be a string');

  const candidates = normalizePrompt(output, UNLIMITED);
  const matches: string[] = [];
  (canaryTokens ?? []).forEach((token, index) => {
    const key = canaryKey(token);
    // An empty canary would be "contained" in every output.
    if (key && candidates.compact.text.includes(key)) matches.push(`canary:${index}`);
  });
  const scan = newScan(output, candidates);
  for (const rule of LEAK_INDICATORS) {
    if (ruleMatches(rule, scan)) matches.push(`indicator:${rule.label}`);
  }
  return { leaked: matches.length > 0, matches };
}
