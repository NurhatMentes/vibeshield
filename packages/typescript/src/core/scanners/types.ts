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
  /**
   * `false` when the input exceeded `maxLength` (nothing was scanned), the finding list was cut at the cap, or part
   * of the input could not be classified reliably (a `scan-incomplete` or `scan-template-text` finding).
   */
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
   * `any`: every call. `dynamic`: the argument at `argIndex` (default: the first) is not a literal.
   * `static`: the opposite of `dynamic` (no argument, or a literal one). `dynamic-any`: some argument is
   * not a literal. `static-all`: the opposite of `dynamic-any`. `identifier`: the first argument is a
   * single identifier that is not a function defined in the scanned file.
   */
  args: 'any' | 'dynamic' | 'static' | 'dynamic-any' | 'static-all' | 'identifier';
  /** Position of the argument `dynamic` looks at. */
  argIndex?: number;
  /** `string`: the first argument must start with a string literal. */
  firstArg?: 'string';
  /**
   * Name of an option that must be present with a value other than the literal `false` / `0` / `null` /
   * `undefined` (Python: `False` / `0` / `None`): a property of an object literal passed as an argument
   * (JavaScript) or a keyword argument (Python). Nested objects and calls do not count.
   */
  option?: string;
  /** At least one of these token sequences must occur between the parentheses. `<str>` stands for a string literal. */
  argTokens?: string[][];
  /** None of these token sequences may occur between the parentheses ... */
  notArgTokens?: string[][];
  /** ... unless one of these occurs as well (a conditional expression can still pick the unsafe value). */
  notArgTokensUnless?: string[][];
  /** The first argument must be a string literal whose content matches this expression. */
  firstArgString?: string;
}

/** The name is used as a value (passed as an argument) instead of being called. */
export interface ReferencePattern {
  kind: 'reference';
  targets: string[];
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
  check: 'admin' | 'state-changing' | 'object-reference' | 'unguarded';
}

export interface StaticDetectorRule {
  id: string;
  language: 'javascript' | 'python' | 'any';
  detectors: DetectorName[];
  severity: FindingSeverity;
  description: string;
  suggestion: string;
  pattern: CallPattern | ReferencePattern | AccessPattern | ImportPattern | TokenPattern | RoutePattern;
}

/** Word lists of the missing-auth heuristic. */
export interface AuthHeuristics {
  /** Expression matched against an identifier (ASCII lower-cased, underscores removed) to decide whether it looks like a guard. */
  guardIdentifier: string;
  /** Additional guard expressions that only apply to one language. */
  guardIdentifierByLanguage: Record<'javascript' | 'python', string>;
  /** Names that say the opposite (`noAuth`, `skipAuth`, `publicRoute`) are not guards. */
  guardNegation: string;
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
  /** A name assigned from a call to one of these (`express()`, `Router()`, `Flask(...)`) is a router. */
  frameworkConstructors: string[];
  /** Receiver names that are routers by convention, and name endings that are. */
  conventionalReceivers: string[];
  conventionalReceiverSuffixes: string[];
  /**
   * Token sequences that install a guard for every route of the file (`app.useGlobalGuards(`, an `APP_GUARD`
   * provider, Hapi's `server.auth.default(`). They apply to NestJS controllers and route objects only.
   */
  globalGuardSequences: string[][];
  /** Names that mark a route as public on purpose (`@Public()`, DRF `AllowAny`, Django `login_not_required`). */
  explicitPublicNames: string[];
  /** Token sequences inside a route object that mark it public on purpose (Hapi `auth: false`). */
  explicitPublicSequences: string[][];
  /** NestJS method decorators that register a route; the method is the lower-cased name. */
  nestRouteDecorators: string[];
  /** NestJS decorators that count as a guard by their name alone. */
  nestGuardDecorators: string[];
  /** A name assigned from a call to one of these (`Hapi.server(...)`) may register route objects (`server.route({...})`). */
  routeObjectConstructors: string[];
  /** Django URL pattern functions read inside `urlpatterns`. */
  djangoRouteFunctions: string[];
  /** Method names that make a class-based view (Django, DRF, Flask `MethodView`) change state. */
  viewStateChangingMethods: string[];
  /** Names (decorators, generic views, mixins) that make a Django view change state. */
  djangoStateChangingNames: string[];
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
