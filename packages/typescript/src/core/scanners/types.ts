/** Source languages the static detectors can read. `typescript` is scanned with the JavaScript lexer. */
export type ScanLanguage = 'javascript' | 'typescript' | 'python';

export type FindingSeverity = 'critical' | 'high' | 'warning';

/** One place in the scanned source that matched a rule. */
export interface Finding {
  /** Rule id from `STATIC_DETECTOR_RULES` (or `scan-limit` when the input was not scanned). */
  rule: string;
  /** 1-based line of the first token of the match (`\n`, `\r\n` and `\r` end a line). */
  line: number;
  severity: FindingSeverity;
  /** Short description of what the rule reports. */
  pattern: string;
  suggestion: string;
  /**
   * At most one line of the source around the match, rebuilt from its tokens: comments are dropped,
   * every string literal is shown as `'…'`, and the text is cut to 120 characters.
   */
  excerpt: string;
}

/** Result of a static detector. */
export interface DetectionResult {
  /** `true` when nothing was reported. It does not mean the code is free of the problem. */
  safe: boolean;
  /** Always `true`: the detectors are pattern heuristics over source text, not a program analysis. */
  heuristic: true;
  /** `false` when the input exceeded `maxLength` (nothing was scanned) or the finding list was cut at the cap. */
  complete: boolean;
  findings: Finding[];
}

export interface StaticScanOptions {
  /** Language of `code`. Default: `javascript`. */
  language?: ScanLanguage;
  /** Maximum input length in Unicode code points (default 1 048 576). Longer input is reported, not scanned. */
  maxLength?: number;
}

export type DetectorName = 'rce' | 'deserialization' | 'auth';

export interface CallPattern {
  kind: 'call';
  /** Dotted names after import and alias resolution, for example `child_process.exec`. */
  targets: string[];
  /**
   * `any`: every call. `dynamic`: the first argument is not a literal. `dynamic-any`: some argument is
   * not a literal. `string`: the first argument starts with a string literal.
   */
  args: 'any' | 'dynamic' | 'dynamic-any' | 'string';
  /** At least one of these token sequences must occur between the parentheses. `<str>` stands for a string literal. */
  argTokens?: string[][];
  /** None of these token sequences may occur between the parentheses. */
  notArgTokens?: string[][];
  /** The first argument must be a string literal whose content matches this expression. */
  firstArgString?: string;
}

export interface AccessPattern {
  kind: 'access';
  targets: string[];
}

export interface ImportPattern {
  kind: 'import';
  modules: string[];
}

export interface TokenPattern {
  kind: 'tokens';
  sequences: string[][];
}

export interface RoutePattern {
  kind: 'route';
  check: 'admin' | 'state-changing' | 'object-reference';
}

export interface StaticDetectorRule {
  id: string;
  language: 'javascript' | 'python' | 'any';
  detectors: DetectorName[];
  severity: FindingSeverity;
  description: string;
  suggestion: string;
  pattern: CallPattern | AccessPattern | ImportPattern | TokenPattern | RoutePattern;
}

/** Word lists of the missing-auth heuristic. */
export interface AuthHeuristics {
  guardIdentifier: string;
  guardSequences: string[][];
  /** String literals that count as a guard when they appear as a whole literal (header names). */
  guardStrings: string[];
  adminSegments: string[];
  publicSegments: string[];
  sensitiveSegments: string[];
  stateChangingMethods: string[];
  jsRouteMethods: string[];
  pythonRouteMethods: string[];
  nextMethods: string[];
}

export interface StaticDetectorData {
  rules: StaticDetectorRule[];
  /**
   * Names that are matched without a visible import because they are unlikely to mean anything else
   * (`execSync`, `Popen`). A local definition or an import from another module still overrides them.
   */
  defaultBindings: Record<'javascript' | 'python', Record<string, string>>;
  auth: AuthHeuristics;
}
