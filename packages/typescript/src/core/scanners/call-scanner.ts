/**
 * Rule engine for the `call`, `reference`, `access`, `import` and `tokens` rule kinds (RCE and
 * deserialization detectors).
 *
 * It walks the token stream once. Along the way it keeps a table of names bound by imports, `require`,
 * destructuring and plain aliases (`const run = cp.exec`), so that a call is matched by what the name
 * refers to and not by how it is spelled. A binding made inside a block (JavaScript `{...}`) or a
 * function body (Python `def`) ends with it; nothing else about scopes is modelled.
 *
 * Next to the bindings it keeps the constants of the current scope: a name declared once with a literal
 * value (`const m = 'exec'`, `kw = {'shell': True}`, `use_shell = True`). Such a value is followed only
 * when the name has no other assignment anywhere in that scope (an index of all assignments is built once,
 * on the first candidate), the definition is not inside a branch, and it is read from the same scope after
 * the definition. Nothing else is followed: not into nested blocks or functions, not across calls or files.
 * A constant may only add a finding or raise its severity: a value that would switch an option off, a
 * member name that is not a sink, or a pattern the scanner did not read before never removes or lowers
 * what the same code gives without constant tracking.
 *
 * Python tarafı (`call_scanner.py`) bu dosyanın karşılığıdır; ikisi aynı kararları vermek zorundadır.
 */
import { STATIC_DETECTOR_DATA } from './rules.js';
import { TOKEN_IDENTIFIER, TOKEN_NUMBER, TOKEN_PUNCTUATION, TOKEN_STRING, type LexLanguage } from './source-lexer.js';
import { TOKEN_WINDOW, type ScanContext } from './scan-context.js';
import type { CallPattern, DetectorName, FindingSeverity, StaticDetectorRule } from './types.js';

const SEVERITY_RANK: Record<FindingSeverity, number> = { warning: 1, high: 2, critical: 3 };
const MAX_CHAIN_SEGMENTS = 8;
const MAX_LITERAL_TOKENS = 64;
const MAX_STAR_MODULES = 8;
const MAX_DECLARATORS = 16;
const MAX_GROUP_TOKENS = 16;
const UNCLOSED_CALL_WINDOW = 32;
const JS_GLOBAL_OBJECTS = new Set(['globalThis', 'window', 'global', 'self']);
const PY_GLOBAL_OBJECTS = new Set(['builtins', '__builtins__']);
const JS_INDIRECT_CALLS = new Set(['call', 'apply']);
const STATEMENT_ENDS = new Set([';', ',', ')', '}', ']']);
const LITERAL_PUNCTUATION = new Set([',', '+', '[', ']', '(', ')']);
const JS_FALSE_VALUES = new Set(['false', 'null', 'undefined', '0']);
const PY_FALSE_VALUES = new Set(['False', 'None', '0']);
const NOT_A_FUNCTION_VALUE = new Set(['undefined', 'null', 'true', 'false']);
/** Python built-ins that reach a member by a name: `getattr(os, 'system')`, `vars(os)['system']`. */
const PY_MEMBER_LOOKUPS = new Set(['getattr', 'vars']);
/** A member name written as a string literal; anything else (escapes, dots, spaces) is not followed. */
const MEMBER_NAME = /^[A-Za-z_$][A-Za-z0-9_$]*$/u;
/** Keywords after which `(` starts a parenthesised expression, not a call. */
const JS_KEYWORDS_BEFORE_GROUP = new Set(['await', 'return', 'new', 'typeof', 'void', 'delete', 'throw', 'yield', 'case', 'in', 'of', 'else', 'do']);
const PY_KEYWORDS_BEFORE_GROUP = new Set(['return', 'await', 'yield', 'in', 'not', 'and', 'or', 'if', 'else', 'elif', 'while', 'assert', 'del', 'raise', 'lambda']);
/** Bound to a name that was redefined locally, so it no longer refers to a watched function. */
const LOCAL_BINDING: string[] = ['<local>'];
/** At most this many constants are remembered per scope; later ones are unknown. */
const MAX_SCOPE_CONSTANTS = 512;
/** Longest chain of constant aliases (`const b = a`) and nested spreads (`{ ...a }`) that is followed. */
const MAX_VALUE_DEPTH = 4;
const JS_VALUE_KEYWORDS = new Set(['true', 'false', 'null', 'undefined']);
const PY_VALUE_KEYWORDS = new Set(['True', 'False', 'None']);
/** `if (c) const ...` cannot occur, but `if (c) var m = ...` can: a declaration right after these is conditional. */
const JS_BRANCH_HEADS = new Set(['if', 'while', 'for', 'with']);
/** Keywords whose next name is declared (and so assigned). */
const JS_DECLARING = new Set(['const', 'let', 'var', 'function', 'class', 'as']);
const PY_DECLARING = new Set(['def', 'class', 'as']);
/** Python statements whose names are all assigned (or removed): `import a, b`, `global a`, `del a`. */
const PY_NAME_STATEMENTS = new Set(['import', 'global', 'nonlocal', 'del']);
/** Python names that can rebind any module-level name (`globals()['x'] = 1`, `setattr(module, 'x', 1)`): no constants then. */
const PY_NAMESPACE_WRITERS = new Set(['globals', 'setattr', 'exec', '__setattr__']);
/** JavaScript calls that change the object given as their first argument (`Object.assign(opts, ...)`). */
const JS_OBJECT_WRITERS = new Set(['assign', 'defineProperty', 'defineProperties', 'merge', 'extend', 'mixin']);
/** Operator characters of compound assignments (`+=`, `>>=`, `//=`, `**=`, `??=`, Python `:=`). */
const JS_ASSIGNMENT_OPERATORS = new Set(['+', '-', '*', '/', '%', '&', '|', '^', '?', '<', '>']);
const PY_ASSIGNMENT_OPERATORS = new Set(['+', '-', '*', '/', '%', '&', '|', '^', '@', '<', '>', ':']);

interface CallRule {
  rule: StaticDetectorRule;
  pattern: CallPattern;
  firstArgString: RegExp | null;
}

interface CompiledRules {
  calls: Map<string, CallRule[]>;
  references: Map<string, StaticDetectorRule>;
  access: Map<string, StaticDetectorRule>;
  imports: Map<string, StaticDetectorRule>;
  tokens: Array<{ rule: StaticDetectorRule; sequences: string[][] }>;
  /** Every target and every dotted prefix of a target: the paths worth remembering as a binding. */
  interesting: Set<string>;
  /** First segments of all targets. */
  roots: Set<string>;
  /** `true` when a rule needs to know which names are functions defined in the file. */
  needsFunctions: boolean;
}

const compiledCache = new Map<string, CompiledRules>();

function compileRules(detector: DetectorName, language: LexLanguage): CompiledRules {
  const key = `${detector}:${language}`;
  const cached = compiledCache.get(key);
  if (cached !== undefined) return cached;
  const compiled: CompiledRules = {
    calls: new Map(),
    references: new Map(),
    access: new Map(),
    imports: new Map(),
    tokens: [],
    interesting: new Set(language === 'python' ? PY_GLOBAL_OBJECTS : JS_GLOBAL_OBJECTS),
    roots: new Set(),
    needsFunctions: false
  };
  const addTarget = (target: string): void => {
    const segments = target.split('.');
    compiled.roots.add(segments[0]);
    for (let length = 1; length <= segments.length; length++) compiled.interesting.add(segments.slice(0, length).join('.'));
  };
  for (const rule of STATIC_DETECTOR_DATA.rules) {
    if (rule.language !== language || !rule.detectors.includes(detector)) continue;
    const pattern = rule.pattern;
    if (pattern.kind === 'call') {
      const entry: CallRule = {
        rule,
        pattern,
        firstArgString: pattern.firstArgString === undefined ? null : new RegExp(pattern.firstArgString, 'u')
      };
      if (pattern.args === 'identifier') compiled.needsFunctions = true;
      for (const target of pattern.targets) {
        addTarget(target);
        const list = compiled.calls.get(target);
        if (list === undefined) compiled.calls.set(target, [entry]);
        else list.push(entry);
      }
    } else if (pattern.kind === 'reference') {
      for (const target of pattern.targets) {
        addTarget(target);
        compiled.references.set(target, rule);
      }
    } else if (pattern.kind === 'access') {
      for (const target of pattern.targets) {
        addTarget(target);
        compiled.access.set(target, rule);
      }
    } else if (pattern.kind === 'import') {
      for (const name of pattern.modules) compiled.imports.set(name, rule);
    } else if (pattern.kind === 'tokens') {
      compiled.tokens.push({ rule, sequences: pattern.sequences });
    }
  }
  compiledCache.set(key, compiled);
  return compiled;
}

interface Chain {
  path: string[];
  /** Token index just after the chain. */
  end: number;
  /** `true` when `path` is already resolved (it started with `require('x')`, `__import__('x')` or a parenthesised expression). */
  resolved: boolean;
  /** Number of segments as written; 1 for a bare name. */
  written: number;
}

/** A value held by a name of the current scope (see `defineConstant`). */
interface Constant {
  /** Number of open scopes when it was defined: it is only read at the same level. */
  level: number;
  /** The literal token (string, number, `true`, `None`, ...), or -1. */
  token: number;
  /** The value as a member name (`'exec'`, `'sys' + 'tem'`), or null. */
  name: string | null;
  /** `{` of an object or dict literal, or `(` of Python `dict(...)`; -1 otherwise. */
  object: number;
  /** Number of `const b = a` steps that led to this value. */
  hops: number;
}

interface Scope {
  /** JavaScript: index of the closing brace. Python: column of the `def` statement. */
  limit: number;
  /** First token: JavaScript `{`, Python `def`; 0 for the module. */
  start: number;
  saved: Map<string, string[] | undefined>;
  savedConstants: Map<string, Constant | undefined>;
  /** Constants defined in this scope so far. */
  constants: number;
  /** Python: column of the first statement of the body, -1 until it is seen. */
  bodyColumn: number;
}

/** Every place where a name is assigned, declared or possibly changed; built on demand, once per scan. */
interface WriteIndex {
  isWrite: Uint8Array;
  /** Previous and next write of the same name, or -1. */
  previous: Int32Array;
  next: Int32Array;
  /** Python: token at which the body of the `def` at each key ends. */
  defEnd: Map<number, number>;
  /** Python: the file writes names dynamically (`globals()`, `setattr`, `exec`), so no name is a constant. */
  dynamic: boolean;
}

function newScope(limit: number, start: number): Scope {
  return { limit, start, saved: new Map(), savedConstants: new Map(), constants: 0, bodyColumn: -1 };
}

type BindingNames = Array<[string, string | null]>;

class CallScanner {
  private readonly bindings = new Map<string, string[]>();
  private readonly scopes: Scope[] = [];
  /** The module (or script) scope; never left. */
  private readonly root: Scope = newScope(-1, 0);
  private readonly constants = new Map<string, Constant>();
  private readonly objectCache = new Map<string, boolean>();
  private writes: WriteIndex | null = null;
  /** Set by `literalName` when a part of the name came from a constant. */
  private nameFromConstant = false;
  /** Set by `destructuredNames` for a pattern that is only read because of this feature (see `declaration`). */
  private weakPattern = false;
  private readonly starModules: string[][] = [];
  private readonly optionCache = new Map<string, boolean>();
  private readonly functions = new Set<string>();
  private readonly js: boolean;
  private readonly globals: Set<string>;

  constructor(
    private readonly ctx: ScanContext,
    private readonly rules: CompiledRules
  ) {
    this.js = ctx.language === 'javascript';
    this.globals = this.js ? JS_GLOBAL_OBJECTS : PY_GLOBAL_OBJECTS;
    for (const [name, target] of Object.entries(STATIC_DETECTOR_DATA.defaultBindings[ctx.language])) {
      if (rules.interesting.has(target)) this.bindings.set(name, target.split('.'));
    }
    if (this.js && rules.needsFunctions) this.collectFunctions();
  }

  run(): void {
    const ctx = this.ctx;
    const { count, kind, text, close, column, depth } = ctx.tokens;
    let statementColumn = 0;
    for (let i = 0; i < count; i++) {
      if (this.js) {
        while (this.scopes.length > 0 && i > this.scopes[this.scopes.length - 1].limit) this.leaveScope();
      } else if (ctx.startsLine(i) && depth[i] === 0) {
        statementColumn = column[i];
        while (this.scopes.length > 0 && statementColumn <= this.scopes[this.scopes.length - 1].limit) this.leaveScope();
        const scope = this.currentScope();
        if (scope.bodyColumn < 0 && (scope === this.root || statementColumn > scope.limit)) scope.bodyColumn = statementColumn;
      }
      if (kind[i] !== TOKEN_IDENTIFIER) {
        if (kind[i] !== TOKEN_PUNCTUATION) continue;
        if (text[i] === '{' && this.js && close[i] >= 0) this.scopes.push(newScope(close[i], i));
        else if (text[i] === '(' && this.isGrouping(i)) this.reference(i);
        continue;
      }
      // `a.b` üye erişimidir; `...b` (yayma) değildir.
      if (ctx.isPunct(i - 1, '.') && !ctx.isPunct(i - 2, '.')) continue;
      const word = text[i];
      if (this.js) {
        if (word === 'import' && !ctx.isPunct(i + 1, '(') && !ctx.isPunct(i + 1, '.')) {
          this.esImport(i);
          continue;
        }
        if (word === 'const' || word === 'let' || word === 'var') {
          this.declaration(i + 1);
          continue;
        }
        if ((word === 'function' || word === 'class') && ctx.isId(i + 1)) {
          this.shadow(text[i + 1]);
          continue;
        }
        if (ctx.isId(i - 1, 'function') || ctx.isId(i - 1, 'class')) continue;
        if (this.startsStatement(i) && ctx.isPunct(i + 1, '=') && !ctx.isPunct(i + 2, '=') && !ctx.isPunct(i + 2, '>')) {
          this.bindFrom([[word, null]], i + 2);
          continue;
        }
      } else {
        if (word === 'import' && this.startsStatement(i)) {
          this.pyImport(i);
          continue;
        }
        if (word === 'from' && this.startsStatement(i)) {
          this.pyFromImport(i);
          continue;
        }
        if ((word === 'def' || word === 'class') && ctx.isId(i + 1)) {
          this.shadow(text[i + 1]);
          // İşlev gövdesindeki atamalar yalnızca o gövdede geçerlidir.
          if (word === 'def') this.scopes.push(newScope(statementColumn, i));
          continue;
        }
        if (ctx.isId(i - 1, 'def') || ctx.isId(i - 1, 'class')) continue;
        if (this.startsStatement(i) && depth[i] === 0 && ctx.isPunct(i + 1, '=') && !ctx.isPunct(i + 2, '=')) {
          // Yalnızca gövdenin kendi satırındaki atama sabittir; `if x:` altındaki ya da aynı satırdaki atama dal içindedir.
          if (ctx.startsLine(i) && statementColumn === this.currentScope().bodyColumn) this.defineConstant(i, i + 2);
          this.bindFrom([[word, null]], i + 2);
          continue;
        }
      }
      this.reference(i);
    }
    for (const { rule, sequences } of this.rules.tokens) {
      for (const sequence of sequences) {
        for (const at of ctx.occurrences(sequence)) ctx.report(rule, at);
      }
    }
  }

  // ---- scopes and bindings ---------------------------------------------------------------------

  private leaveScope(): void {
    const scope = this.scopes.pop() as Scope;
    for (const [name, previous] of scope.saved) {
      if (previous === undefined) this.bindings.delete(name);
      else this.bindings.set(name, previous);
    }
    for (const [name, previous] of scope.savedConstants) {
      if (previous === undefined) this.constants.delete(name);
      else this.constants.set(name, previous);
    }
  }

  private currentScope(): Scope {
    return this.scopes.length > 0 ? this.scopes[this.scopes.length - 1] : this.root;
  }

  private setBinding(name: string, path: string[] | undefined): void {
    if (this.scopes.length > 0) {
      const saved = this.scopes[this.scopes.length - 1].saved;
      if (!saved.has(name)) saved.set(name, this.bindings.get(name));
    }
    if (path === undefined) this.bindings.delete(name);
    else this.bindings.set(name, path);
  }

  private startsStatement(i: number): boolean {
    const ctx = this.ctx;
    if (ctx.startsLine(i)) return true;
    return ctx.isPunct(i - 1, ';') || ctx.isPunct(i - 1, '{') || ctx.isPunct(i - 1, '}') || (!this.js && ctx.isPunct(i - 1, ':'));
  }

  private endsStatement(i: number): boolean {
    const ctx = this.ctx;
    const { count, kind, text } = ctx.tokens;
    if (i >= count || ctx.startsLine(i)) return true;
    if (kind[i] === TOKEN_PUNCTUATION) return STATEMENT_ENDS.has(text[i]);
    // TypeScript: `require('x') as typeof import('x')`
    return this.js && kind[i] === TOKEN_IDENTIFIER && text[i] === 'as';
  }

  /** Marks `name` as locally redefined when it would otherwise resolve to a watched function. */
  private shadow(name: string): void {
    if (this.bindings.has(name) || this.rules.roots.has(name)) this.setBinding(name, LOCAL_BINDING);
  }

  /** Drops leading global objects: `globalThis.eval` and `builtins.eval` are `eval`. */
  private normalize(path: string[]): string[] {
    let start = 0;
    while (start < path.length - 1 && this.globals.has(path[start])) start++;
    return start === 0 ? path : path.slice(start);
  }

  private bind(name: string, path: string[], at: number, weak = false): void {
    const normal = this.normalize(path);
    const joined = normal.join('.');
    if (!this.rules.interesting.has(joined)) {
      if (!weak) this.shadow(name);
      return;
    }
    this.setBinding(name, normal);
    const accessRule = this.rules.access.get(joined);
    if (accessRule !== undefined) this.ctx.report(accessRule, at);
  }

  private importHit(moduleName: string, at: number): void {
    const rule = this.rules.imports.get(moduleName);
    if (rule !== undefined) this.ctx.report(rule, at);
  }

  private moduleName(literal: string): string {
    return literal.startsWith('node:') ? literal.slice(5) : literal;
  }

  // ---- constants -------------------------------------------------------------------------------

  /** The constant `name` holds, when it was defined in the current scope. */
  private constant(name: string): Constant | null {
    const value = this.constants.get(name);
    return value !== undefined && value.level === this.scopes.length ? value : null;
  }

  /**
   * Remembers the value of the name at token `at` when the expression at `from` is a constant and `at`
   * is the only assignment of that name in the current scope (nested blocks and functions included).
   */
  private defineConstant(at: number, from: number): void {
    const scope = this.currentScope();
    if (scope.constants >= MAX_SCOPE_CONSTANTS) return;
    const value = this.constantValue(from);
    if (value === null) return;
    const writes = this.writeIndex();
    if (writes.dynamic) return;
    const count = this.ctx.tokens.count;
    let end = count;
    if (scope !== this.root) end = this.js ? scope.limit : (writes.defEnd.get(scope.start) ?? count);
    const next = writes.next[at];
    if (writes.isWrite[at] !== 1 || writes.previous[at] >= scope.start || (next >= 0 && next < end)) return;
    const name = this.ctx.tokens.text[at];
    if (!scope.savedConstants.has(name)) scope.savedConstants.set(name, this.constants.get(name));
    scope.constants++;
    value.level = this.scopes.length;
    this.constants.set(name, value);
  }

  /**
   * The constant that starts at token `from` and ends the statement: string literals (joined with `+`),
   * a number, `true` / `False` / `None`..., an object or dict literal, Python `dict(...)` or a constant
   * of the same scope. Null for anything else.
   */
  private constantValue(from: number): Constant | null {
    const ctx = this.ctx;
    const { kind, text, close } = ctx.tokens;
    const value: Constant = { level: 0, token: -1, name: null, object: -1, hops: 0 };
    let end = from + 1;
    if (kind[from] === TOKEN_STRING) {
      while (end - from < MAX_GROUP_TOKENS) {
        if (ctx.isPunct(end, '+') && ctx.isString(end + 1)) end += 2;
        else if (!this.js && ctx.isString(end)) end++;
        else break;
      }
      if (end === from + 1) value.token = from;
      value.name = this.literalName(from, end);
      if (value.token < 0 && value.name === null) return null;
    } else if (kind[from] === TOKEN_NUMBER) {
      value.token = from;
    } else if (kind[from] === TOKEN_IDENTIFIER) {
      const word = text[from];
      if ((this.js ? JS_VALUE_KEYWORDS : PY_VALUE_KEYWORDS).has(word)) {
        value.token = from;
      } else if (!this.js && word === 'dict' && ctx.isPunct(from + 1, '(') && close[from + 1] > from) {
        value.object = from + 1;
        end = close[from + 1] + 1;
      } else {
        // `const b = a`: aynı kapsamdaki bir sabitin değeri kopyalanır.
        const source = this.constant(word);
        if (source === null || source.hops >= MAX_VALUE_DEPTH) return null;
        value.token = source.token;
        value.name = source.name;
        value.object = source.object;
        value.hops = source.hops + 1;
      }
    } else if (ctx.isPunct(from, '{') && close[from] > from) {
      value.object = from;
      end = close[from] + 1;
    } else {
      return null;
    }
    return this.endsStatement(end) ? value : null;
  }

  private writeIndex(): WriteIndex {
    if (this.writes === null) this.writes = this.collectWrites();
    return this.writes;
  }

  /** `true` when token `i` is a name after a member dot (`a.b`), not after a spread (`...b`). */
  private isMember(i: number): boolean {
    return this.ctx.isPunct(i - 1, '.') && !this.ctx.isPunct(i - 2, '.');
  }

  /** `true` when a compound assignment operator (`+=`, `>>=`, `??=`, `:=` ...) starts at token `j`. */
  private compoundAssignment(j: number): boolean {
    const ctx = this.ctx;
    const { count, kind, text } = ctx.tokens;
    const operators = this.js ? JS_ASSIGNMENT_OPERATORS : PY_ASSIGNMENT_OPERATORS;
    let k = j;
    while (k - j < 3 && k < count && kind[k] === TOKEN_PUNCTUATION && operators.has(text[k])) k++;
    if (k === j || !ctx.isPunct(k, '=')) return false;
    // `<=` ve `>=` karşılaştırmadır.
    return !(k === j + 1 && (text[j] === '<' || text[j] === '>'));
  }

  /**
   * One pass over the tokens that marks every name that may be assigned there: plain and compound
   * assignments, declarations, parameters of arrow functions and lambdas, loop and `catch` targets,
   * destructuring, imports, `global` / `del`, and any `name.member` or `name[...]` (which may change the
   * value). A mark too many only makes a constant unknown.
   */
  private collectWrites(): WriteIndex {
    const ctx = this.ctx;
    const { count, kind, text, close, depth, column } = ctx.tokens;
    const js = this.js;
    const isWrite = new Uint8Array(count);
    const defEnd = new Map<number, number>();
    const defs: Array<[number, number]> = [];
    // Ayraçlı bir hedef (`([a, b]) =>`) bir kez işaretlenir; içindeki hedefler yeniden taranmaz.
    let markedTo = 0;
    const markRange = (from: number, to: number): void => {
      for (let k = Math.max(from, markedTo); k < to; k++) if (kind[k] === TOKEN_IDENTIFIER) isWrite[k] = 1;
      if (to > markedTo) markedTo = to;
    };
    // Python: 1 = names up to the end of the statement, 2 = `for` targets up to `in`, 3 = lambda parameters up to `:`.
    let mode = 0;
    let modeDepth = 0;
    let statementColumn = 0;
    let dynamic = false;
    for (let i = 0; i < count; i++) {
      if (!js && ctx.startsLine(i) && depth[i] === 0) {
        statementColumn = column[i];
        while (defs.length > 0 && statementColumn <= defs[defs.length - 1][0]) defEnd.set((defs.pop() as [number, number])[1], i);
        mode = 0;
      }
      if (mode !== 0 && depth[i] < modeDepth) mode = 0;
      if (kind[i] === TOKEN_PUNCTUATION) {
        const t = text[i];
        if ((t === '(' || t === '[' || t === '{') && close[i] > i) {
          const after = close[i] + 1;
          const assigned = ctx.isPunct(after, '=') && !ctx.isPunct(after + 1, '=') && !ctx.isPunct(after + 1, '>');
          if (js) {
            const arrow = t === '(' && ctx.isPunct(after, '=') && ctx.isPunct(after + 1, '>');
            const declared = t !== '(' && (ctx.isId(i - 1, 'const') || ctx.isId(i - 1, 'let') || ctx.isId(i - 1, 'var'));
            if (arrow || (assigned && t !== '(') || declared || (t === '(' && ctx.isId(i - 1, 'catch'))) markRange(i + 1, close[i]);
          } else if (assigned && t !== '{' && depth[i] === 0) {
            markRange(i + 1, close[i]);
          }
        } else if (!js && mode === 1 && t === ';' && depth[i] === 0) {
          mode = 0;
        } else if (!js && mode === 3 && t === ':' && depth[i] === modeDepth) {
          mode = 0;
        }
        continue;
      }
      if (kind[i] !== TOKEN_IDENTIFIER || this.isMember(i)) continue;
      const word = text[i];
      let write = mode !== 0;
      if (!js && PY_NAMESPACE_WRITERS.has(word)) dynamic = true;
      if (!js) {
        if (mode === 2 && word === 'in' && depth[i] === modeDepth) {
          mode = 0;
          write = false;
        } else if (mode === 0 && (word === 'for' || word === 'lambda')) {
          mode = word === 'for' ? 2 : 3;
          modeDepth = depth[i];
        } else if (mode === 0 && PY_NAME_STATEMENTS.has(word) && this.startsStatement(i)) {
          mode = 1;
          modeDepth = 0;
        }
        if (word === 'def' && ctx.isId(i + 1)) defs.push([statementColumn, i]);
      }
      if (!write) {
        if (ctx.isPunct(i + 1, '=')) {
          // JavaScript `m => ...` da bir parametre bildirir; Python'da ayraç içindeki `ad=` bir anahtar sözcüklü bağımsız değişkendir.
          write = !ctx.isPunct(i + 2, '=') && (js || depth[i] === 0);
        } else if (this.compoundAssignment(i + 1)) {
          write = true;
        } else if ((ctx.isPunct(i + 1, '.') && ctx.isId(i + 2)) || ctx.isPunct(i + 1, '[')) {
          write = true;
        } else if (js) {
          write =
            (ctx.isPunct(i + 1, '+') && ctx.isPunct(i + 2, '+')) || (ctx.isPunct(i + 1, '-') && ctx.isPunct(i + 2, '-')) ||
            (ctx.isPunct(i - 1, '+') && ctx.isPunct(i - 2, '+')) || (ctx.isPunct(i - 1, '-') && ctx.isPunct(i - 2, '-')) ||
            (ctx.isPunct(i - 1, '(') && ctx.isId(i - 2, 'for') && (ctx.isId(i + 1, 'of') || ctx.isId(i + 1, 'in'))) ||
            (ctx.isPunct(i - 1, '(') && ctx.isId(i - 2) && JS_OBJECT_WRITERS.has(text[i - 2]));
        } else if (depth[i] === 0) {
          // `a, b = ...` ve `x: int = 1`
          write = ctx.isPunct(i + 1, ',') || (ctx.startsLine(i) && ctx.isPunct(i + 1, ':'));
        }
        if (!write && ctx.isId(i - 1) && (js ? JS_DECLARING : PY_DECLARING).has(text[i - 1])) write = true;
      }
      if (write) isWrite[i] = 1;
    }
    for (const [, def] of defs) defEnd.set(def, count);
    const previous = new Int32Array(count).fill(-1);
    const next = new Int32Array(count).fill(-1);
    const last = new Map<string, number>();
    for (let i = 0; i < count; i++) {
      if (isWrite[i] !== 1) continue;
      if (this.isMember(i)) {
        isWrite[i] = 0;
        continue;
      }
      const before = last.get(text[i]);
      if (before !== undefined) {
        previous[i] = before;
        next[before] = i;
      }
      last.set(text[i], i);
    }
    return { isWrite, previous, next, defEnd, dynamic };
  }

  // ---- expressions -----------------------------------------------------------------------------

  /** `true` when the `(` at `i` groups an expression instead of opening a call. */
  private isGrouping(i: number): boolean {
    const ctx = this.ctx;
    const { kind, text, close } = ctx.tokens;
    if (close[i] < 0 || close[i] - i > MAX_GROUP_TOKENS) return false;
    // Python'da satır başındaki `(` her zaman bir ifadedir; JavaScript'te önceki satırın çağrısı olabilir.
    if (i === 0 || (!this.js && ctx.startsLine(i))) return true;
    const before = kind[i - 1];
    if (before === TOKEN_STRING || before === TOKEN_NUMBER) return false;
    if (before === TOKEN_IDENTIFIER) return (this.js ? JS_KEYWORDS_BEFORE_GROUP : PY_KEYWORDS_BEFORE_GROUP).has(text[i - 1]);
    return text[i - 1] !== ')' && text[i - 1] !== ']';
  }

  /**
   * Reads a chain that starts at token `i`: a name, `require('x')`, `__import__('x')`, Python
   * `getattr(x, 'name')` / `vars(x)['name']` or a parenthesised expression whose last comma element is a
   * chain (`(eval)`, `(0, eval)`, `(await import('x'))`), followed by member accesses (also `['name']` in
   * JavaScript and `.__dict__['name']` in Python). Returns null when `i` does not start one.
   */
  private parseChain(i: number): Chain | null {
    const ctx = this.ctx;
    const { text, close } = ctx.tokens;
    let path: string[];
    let j: number;
    let resolved = false;
    if (ctx.isPunct(i, '(')) {
      const closing = close[i];
      if (closing < 0 || closing - i > MAX_GROUP_TOKENS) return null;
      let start = i + 1;
      for (let k = i + 1; k < closing; k++) {
        if (ctx.isPunct(k, ',') && ctx.tokens.depth[k] === ctx.tokens.depth[i] + 1) start = k + 1;
      }
      if (this.js && ctx.isId(start, 'await')) start++;
      if (!ctx.isId(start)) return null;
      const inner = this.parseChain(start);
      if (inner === null || inner.end !== closing) return null;
      path = this.resolve(inner);
      j = closing + 1;
      resolved = true;
    } else if (ctx.isId(i)) {
      const word = text[i];
      path = [word];
      j = i + 1;
      if (this.js) {
        if ((word === 'require' || word === 'import') && ctx.isPunct(i + 1, '(') && ctx.isString(i + 2) && ctx.isPunct(i + 3, ')')) {
          const name = this.moduleName(text[i + 2]);
          this.importHit(name, i);
          path = [name];
          j = i + 4;
          resolved = true;
        }
      } else if (PY_MEMBER_LOOKUPS.has(word) && ctx.isPunct(i + 1, '(') && !this.bindings.has(word)) {
        const member = this.memberLookup(i);
        if (member !== null) {
          // `getattr` çağrısının kendi kuralı (değişken adlı `getattr`) da değerlendirilir; ad bir sabitten gelse de
          // (sabit bir bulguyu yalnızca ekleyebilir, kaldıramaz).
          this.call([word], i, i + 1, false);
          path = member.path;
          j = member.end;
          resolved = true;
        }
      } else {
        let nameAt = -1;
        if (word === '__import__' && ctx.isPunct(i + 1, '(') && ctx.isString(i + 2) && ctx.isPunct(i + 3, ')')) nameAt = i + 2;
        else if (
          word === 'importlib' && ctx.isPunct(i + 1, '.') && ctx.isId(i + 2, 'import_module') &&
          ctx.isPunct(i + 3, '(') && ctx.isString(i + 4) && ctx.isPunct(i + 5, ')')
        ) nameAt = i + 4;
        if (nameAt >= 0) {
          const segments = text[nameAt].split('.');
          path = segments.length <= MAX_CHAIN_SEGMENTS ? segments : [text[nameAt]];
          this.importHit(text[nameAt], i);
          // Sabit adla yapılan `__import__('os')` çağrısı da (düşük önem derecesiyle) bildirilir.
          if (word === '__import__') this.call(['__import__'], i, i + 1, false);
          j = nameAt + 2;
          resolved = true;
        }
      }
    } else {
      return null;
    }
    const written = path.length;
    let extra = 0;
    while (path.length < MAX_CHAIN_SEGMENTS) {
      // TypeScript'in `!` (non-null) işareti zinciri bölmez.
      if (this.js && ctx.isPunct(j, '!') && !ctx.isPunct(j + 1, '=')) j++;
      if (ctx.isPunct(j, '.') && ctx.isId(j + 1)) {
        path = path.concat([text[j + 1]]);
        j += 2;
      } else if (this.js && ctx.isPunct(j, '?') && ctx.isPunct(j + 1, '.') && ctx.isId(j + 2)) {
        path = path.concat([text[j + 2]]);
        j += 3;
      } else if (this.js && ctx.isPunct(j, '[') && ctx.isString(j + 1) && ctx.isPunct(j + 2, ']')) {
        path = path.concat([text[j + 1]]);
        j += 3;
      } else if (this.js && ctx.isPunct(j, '?') && ctx.isPunct(j + 1, '.') && ctx.isPunct(j + 2, '[') && ctx.isString(j + 3) && ctx.isPunct(j + 4, ']')) {
        path = path.concat([text[j + 3]]);
        j += 5;
      } else if (ctx.isPunct(j, '[') && (this.js || (path.length >= 2 && path[path.length - 1] === '__dict__'))) {
        // `x['ev' + 'al']`; Python: `os.__dict__['system']` is `os.system`.
        const name = this.subscriptName(j);
        if (name === null) break;
        path = (this.js ? path : path.slice(0, -1)).concat([name]);
        j = close[j] + 1;
      } else {
        break;
      }
      extra++;
    }
    return { path, end: j, resolved, written: resolved ? 2 : written + extra };
  }

  /**
   * Joins a member name written as string literals in `[from, to)`: `'system'`, `'sys' + 'tem'` and, in
   * Python, `'sys' 'tem'`; a name that holds such a constant counts as its value. Returns null for anything
   * else or when the result is not a plain name.
   */
  private literalName(from: number, to: number): string | null {
    const ctx = this.ctx;
    const { kind, text } = ctx.tokens;
    if (from >= to || to - from > MAX_GROUP_TOKENS) return null;
    let name = '';
    let k = from;
    for (;;) {
      if (kind[k] === TOKEN_STRING) {
        name += text[k];
      } else {
        // Aynı kapsamda bir kez atanmış sabit: `const m = 'exec'; cp[m]`
        const value = kind[k] === TOKEN_IDENTIFIER ? this.constant(text[k]) : null;
        if (value === null || value.name === null) return null;
        name += value.name;
        this.nameFromConstant = true;
      }
      k++;
      if (k >= to) break;
      if (ctx.isPunct(k, '+')) k++;
      else if (this.js) return null;
      if (k >= to) return null;
    }
    return MEMBER_NAME.test(name) ? name : null;
  }

  /** Name inside the brackets that open at `open` (`['exec']`, `['ex' + 'ec']`), or null. */
  private subscriptName(open: number): string | null {
    const closing = this.ctx.tokens.close[open];
    if (closing < 0) return null;
    return this.literalName(open + 1, closing);
  }

  /**
   * Python `getattr(x, 'name')` (with or without a default) and `vars(x)['name']` starting at token `i`:
   * the path of `x.name` and the token after the expression, or null when the name is not a literal.
   */
  private memberLookup(i: number): { path: string[]; end: number } | null {
    const ctx = this.ctx;
    const { text, close } = ctx.tokens;
    const open = i + 1;
    const closing = close[open];
    if (closing < 0 || closing - open > MAX_GROUP_TOKENS || !(ctx.isId(open + 1) || ctx.isPunct(open + 1, '('))) return null;
    const inner = this.parseChain(open + 1);
    if (inner === null) return null;
    let name: string | null;
    let end: number;
    if (text[i] === 'getattr') {
      if (!ctx.isPunct(inner.end, ',')) return null;
      name = this.literalName(inner.end + 1, this.nextComma(inner.end + 1, closing));
      end = closing + 1;
    } else {
      if (inner.end !== closing || !ctx.isPunct(closing + 1, '[')) return null;
      name = this.subscriptName(closing + 1);
      end = close[closing + 1] + 1;
    }
    if (name === null) return null;
    return { path: this.resolve(inner).concat([name]), end };
  }

  private resolve(chain: Chain): string[] {
    const path = chain.path;
    if (chain.resolved) return this.normalize(path);
    let start = 0;
    while (start < path.length - 1 && this.globals.has(path[start]) && !this.bindings.has(path[start])) start++;
    const bound = this.bindings.get(path[start]);
    if (bound !== undefined) return this.normalize(bound.concat(path.slice(start + 1)));
    if (path.length - start === 1) {
      for (const moduleSegments of this.starModules) {
        const candidate = moduleSegments.concat([path[start]]);
        if (this.rules.calls.has(candidate.join('.'))) return candidate;
      }
    }
    return start === 0 ? path : path.slice(start);
  }

  /** A name (or parenthesised expression) used in an expression: reports access, call and reference rules. */
  private reference(i: number): void {
    const ctx = this.ctx;
    const chain = this.parseChain(i);
    if (chain === null) return;
    let path = this.resolve(chain);
    const end = chain.end;
    let indirect = false;
    if (this.js && path.length >= 2 && JS_INDIRECT_CALLS.has(path[path.length - 1]) && ctx.isPunct(end, '(')) {
      path = path.slice(0, -1);
      indirect = true;
    }
    const at = ctx.isPunct(i, '(') ? i + 1 : i;
    this.access(path, at);
    let open = -1;
    if (ctx.isPunct(end, '(')) open = end;
    else if (this.js && ctx.isPunct(end, '?') && ctx.isPunct(end + 1, '.') && ctx.isPunct(end + 2, '(')) open = end + 2;
    if (open < 0) {
      this.valueReference(path, i, end);
      return;
    }
    if (this.js && chain.written === 1) {
      // `exec(args) {` bir yöntem tanımıdır, çağrı değil; ayraç aynı satırda açılır.
      const closing = ctx.tokens.close[open];
      if (closing >= 0 && ctx.isPunct(closing + 1, '{') && ctx.tokens.line[closing + 1] === ctx.tokens.line[closing]) return;
    }
    this.call(path, at, open, indirect);
  }

  private access(path: string[], at: number): void {
    if (this.rules.access.size === 0) return;
    let joined = path[0];
    for (let length = 2; length <= path.length; length++) {
      joined += '.' + path[length - 1];
      const rule = this.rules.access.get(joined);
      if (rule !== undefined) {
        this.ctx.report(rule, at);
        return;
      }
    }
  }

  /** `xs.map(eval)`, `map(os.system, cmds)`, `Thread(target=os.system)`: the function itself is handed over. */
  private valueReference(path: string[], i: number, end: number): void {
    // Şablon metninde `(test, exec, publish)` gibi düzyazı listeleri olağandır; değer aktarımı orada aranmaz.
    if (this.rules.references.size === 0 || this.ctx.templateText) return;
    const rule = this.rules.references.get(path.join('.'));
    if (rule === undefined) return;
    const ctx = this.ctx;
    const { text, close, open: openOf } = ctx.tokens;
    if (!ctx.isPunct(end, ',') && !ctx.isPunct(end, ')') && !ctx.isPunct(end, ']')) return;
    let before = i - 1;
    if (!this.js && ctx.isPunct(before, '=') && ctx.isId(before - 1) && ctx.tokens.depth[i] > 0) before -= 2;
    if (!ctx.isPunct(before, '(') && !ctx.isPunct(before, ',') && !ctx.isPunct(before, '[')) return;
    // Çevreleyen ayracı bul: parametre listesi (işlev tanımı) ve promisify(...) değer aktarımı sayılmaz.
    let opener = before;
    for (let steps = 0; steps < MAX_LITERAL_TOKENS && opener >= 0 && !ctx.isPunct(opener, '(') && !ctx.isPunct(opener, '[') && !ctx.isPunct(opener, '{'); steps++) {
      opener = openOf[opener] >= 0 ? openOf[opener] - 1 : opener - 1;
    }
    // Yalnızca çağrı bağımsız değişkenleri ve dizi öğeleri: `{ exec, spawn }` bir yapı çözme ya da içe aktarma listesidir.
    if (opener < 0 || ctx.isPunct(opener, '{')) return;
    if (ctx.isPunct(opener, '(')) {
      if (ctx.isId(opener - 1, 'promisify') || ctx.isId(opener - 1, 'function') || ctx.isId(opener - 2, 'function') || ctx.isId(opener - 2, 'def')) return;
      if (ctx.isId(opener - 1, 'import')) return;
      const closing = close[opener];
      if (this.js && closing >= 0 && (ctx.isPunct(closing + 1, '{') || (ctx.isPunct(closing + 1, '=') && ctx.isPunct(closing + 2, '>')))) return;
      // `(0, eval)(x)`: çağrı, parantezli ifadenin kendisi üzerinden bildirilir.
      if (closing >= 0 && ctx.isPunct(closing + 1, '(') && this.isGrouping(opener)) return;
    }
    this.ctx.report(rule, text[i] === '(' ? i + 1 : i);
  }

  private call(path: string[], at: number, open: number, indirect: boolean): void {
    const candidates = this.rules.calls.get(path.join('.'));
    if (candidates === undefined) return;
    // Şablon metninde bağımsız değişkensiz bir çağrı (`eval()`) düzyazıdaki bir addır ve hiçbir şey çalıştırmaz.
    if (this.ctx.templateText && this.ctx.tokens.close[open] === open + 1) return;
    let best: CallRule | null = null;
    for (const candidate of candidates) {
      if (!this.argumentsMatch(candidate, open, indirect)) continue;
      if (best === null || SEVERITY_RANK[candidate.rule.severity] > SEVERITY_RANK[best.rule.severity]) best = candidate;
    }
    if (best !== null) this.ctx.report(best.rule, at);
  }

  // ---- arguments -------------------------------------------------------------------------------

  /** End (exclusive) of the argument list that opens at token `open`. */
  private argumentsEnd(open: number): number {
    const closing = this.ctx.tokens.close[open];
    // Kapanmayan bir çağrının yalnızca ilk birkaç belirtecine bakılır; yoksa her açık ayraç uzun bir tarama başlatır.
    return closing >= 0 ? closing : Math.min(this.ctx.tokens.count, open + 1 + UNCLOSED_CALL_WINDOW);
  }

  /** Index of the next `,` at the nesting level of `from`, or `limit`. Brackets are skipped as a whole. */
  private nextComma(from: number, limit: number): number {
    const ctx = this.ctx;
    const { close } = ctx.tokens;
    let k = from;
    while (k < limit) {
      if (ctx.isPunct(k, ',')) return k;
      k = close[k] > k ? close[k] + 1 : k + 1;
    }
    return limit;
  }

  /** First token of the argument at position `index`, or -1. */
  private argumentStart(open: number, index: number, limit: number): number {
    let start = open + 1;
    for (let n = 0; n < index; n++) {
      const comma = this.nextComma(start, limit);
      if (comma >= limit) return -1;
      start = comma + 1;
    }
    return start < limit ? start : -1;
  }

  private argumentsMatch(candidate: CallRule, open: number, indirect: boolean): boolean {
    const ctx = this.ctx;
    const { kind, text } = ctx.tokens;
    const first = open + 1;
    const limit = this.argumentsEnd(open);
    const pattern = candidate.pattern;
    const mode = pattern.args;
    if (mode === 'dynamic' || mode === 'static') {
      const start = pattern.argIndex === undefined ? (first < limit ? first : -1) : this.argumentStart(open, pattern.argIndex, limit);
      const dynamic = start >= 0 && (indirect || !this.argumentIsLiteral(start, limit));
      if (dynamic !== (mode === 'dynamic')) return false;
    } else if (mode === 'dynamic-any' || mode === 'static-all') {
      const dynamic = first < limit && (indirect || !this.allArgumentsAreLiteral(first, limit));
      if (dynamic !== (mode === 'dynamic-any')) return false;
    } else if (mode === 'identifier') {
      if (!ctx.isId(first) || !(first + 1 >= limit || ctx.isPunct(first + 1, ','))) return false;
      if (NOT_A_FUNCTION_VALUE.has(text[first]) || this.functions.has(text[first])) return false;
    }
    if (pattern.firstArg === 'string') {
      if (!(ctx.isString(first) || ctx.isPunct(first, '`') || ctx.isPunct(first, '"') || ctx.isPunct(first, "'"))) return false;
    }
    if (candidate.firstArgString !== null) {
      // Satır sonu içeren dize hiçbir zaman eşleşmez: `$` iki dilde satır sonunda farklı davranır.
      if (first >= limit || kind[first] !== TOKEN_STRING || text[first].includes('\n')) return false;
      if (!candidate.firstArgString.test(text[first])) return false;
    }
    if (pattern.option !== undefined && !this.optionEnabled(pattern.option, open, limit)) return false;
    if (pattern.argTokens !== undefined && !ctx.anySequenceIn(pattern.argTokens, first, limit)) return false;
    if (pattern.notArgTokens !== undefined && ctx.anySequenceIn(pattern.notArgTokens, first, limit)) {
      if (pattern.notArgTokensUnless === undefined || !ctx.anySequenceIn(pattern.notArgTokensUnless, first, limit)) return false;
    }
    return true;
  }

  /** `true` when the argument list holds nothing but string and number literals, `,`, `+` and list brackets. */
  private allArgumentsAreLiteral(first: number, limit: number): boolean {
    const { kind, text } = this.ctx.tokens;
    if (limit - first > MAX_LITERAL_TOKENS) return false;
    for (let k = first; k < limit; k++) {
      if (kind[k] !== TOKEN_STRING && kind[k] !== TOKEN_NUMBER && (kind[k] !== TOKEN_PUNCTUATION || !LITERAL_PUNCTUATION.has(text[k]))) return false;
    }
    return true;
  }

  /**
   * `true` when the argument that starts at `first` consists of literals only: strings and numbers,
   * joined by `+`, or a bracketed list of them (`['git', 'status']`).
   */
  private argumentIsLiteral(first: number, limit: number): boolean {
    const ctx = this.ctx;
    const { kind, close } = ctx.tokens;
    let j = first;
    for (let steps = 0; steps < MAX_LITERAL_TOKENS; steps++) {
      if (j < limit && kind[j] === TOKEN_STRING) {
        while (j < limit && kind[j] === TOKEN_STRING) j++;
      } else if (j < limit && kind[j] === TOKEN_NUMBER) {
        j++;
      } else if (ctx.isPunct(j, '[') || ctx.isPunct(j, '(')) {
        const end = close[j];
        if (end < 0 || end > limit || end - j > MAX_LITERAL_TOKENS) return false;
        for (let k = j + 1; k < end; k++) {
          if (kind[k] !== TOKEN_STRING && kind[k] !== TOKEN_NUMBER && !ctx.isPunct(k, ',')) return false;
        }
        j = end + 1;
      } else {
        return false;
      }
      if (j >= limit || ctx.isPunct(j, ',')) return true;
      if (!ctx.isPunct(j, '+')) return false;
      j++;
    }
    return false;
  }

  /**
   * `true` when the value in `[from, to)` is one of the literals that switch an option off. With `constants`
   * (only inside an object reached through a constant, which is never read without this feature) a constant
   * holding such a literal counts too; in the call itself a constant never switches an option off.
   */
  private isFalseValue(from: number, to: number, constants = false): boolean {
    const { kind, text } = this.ctx.tokens;
    const falseValues = this.js ? JS_FALSE_VALUES : PY_FALSE_VALUES;
    if (to - from !== 1) return false;
    let at = from;
    if (constants && kind[at] === TOKEN_IDENTIFIER && !falseValues.has(text[at])) {
      const value = this.constant(text[at]);
      if (value === null || value.token < 0) return false;
      at = value.token;
    }
    if (kind[at] !== TOKEN_IDENTIFIER && kind[at] !== TOKEN_NUMBER) return false;
    return falseValues.has(text[at]);
  }

  /**
   * `true` when the call passes option `name` with a value that is not a "false" literal: a property of
   * an object literal argument (JavaScript) or a keyword argument (Python). Only the top level counts. The
   * object may also be a constant of the current scope (`spawn(c, a, opts)`, `{ ...opts }`, `**kw`).
   */
  private optionEnabled(name: string, open: number, limit: number): boolean {
    const key = `${name}\u0000${open}`;
    const cached = this.optionCache.get(key);
    if (cached !== undefined) return cached;
    const ctx = this.ctx;
    const { text, close } = ctx.tokens;
    let enabled = false;
    if (!this.js) {
      enabled = this.keywordsEnable(name, open, limit, 0);
    } else {
      let start = open + 1;
      while (start < limit && !enabled) {
        const end = this.nextComma(start, limit);
        if (ctx.isPunct(start, '{')) {
          const closing = close[start];
          if (closing > start && closing < limit) enabled = this.objectEnables(name, start, 0);
        } else if (end === start + 1 && ctx.isId(start)) {
          const value = this.constant(text[start]);
          if (value !== null && value.object >= 0) enabled = this.objectEnables(name, value.object, 1);
        }
        start = end + 1;
      }
    }
    this.optionCache.set(key, enabled);
    return enabled;
  }

  /** Python: a keyword argument `name=...` in `(open, limit)` that is not false, or a `**` expansion that sets it. */
  private keywordsEnable(name: string, open: number, limit: number, level: number): boolean {
    const ctx = this.ctx;
    let start = open + 1;
    while (start < limit) {
      const end = this.nextComma(start, limit);
      if (ctx.isId(start, name) && ctx.isPunct(start + 1, '=') && !ctx.isPunct(start + 2, '=')) {
        if (!this.isFalseValue(start + 2, end, level > 0)) return true;
      } else if (ctx.isPunct(start, '*') && ctx.isPunct(start + 1, '*') && this.spreadEnables(name, start + 2, end, level)) {
        return true;
      }
      start = end + 1;
    }
    return false;
  }

  /**
   * `true` when the object literal (JavaScript), dict literal or `dict(...)` call (Python) that opens at
   * `openAt` sets option `name` to something that is not false. Each object is read once per option name.
   */
  private objectEnables(name: string, openAt: number, level: number): boolean {
    const key = `${name}\u0000${openAt}`;
    const cached = this.objectCache.get(key);
    if (cached !== undefined) return cached;
    // Kendini yayan bir nesne (döngü) okunurken `false` görülür.
    this.objectCache.set(key, false);
    const ctx = this.ctx;
    const { text, close } = ctx.tokens;
    const closing = close[openAt];
    let enabled = false;
    if (ctx.isPunct(openAt, '(')) {
      enabled = this.keywordsEnable(name, openAt, closing, level);
    } else {
      let entry = openAt + 1;
      while (entry < closing && !enabled) {
        const entryEnd = this.nextComma(entry, closing);
        const named = (this.js && ctx.isId(entry, name)) || (ctx.isString(entry) && text[entry] === name);
        if (named && ctx.isPunct(entry + 1, ':')) {
          enabled = !this.isFalseValue(entry + 2, entryEnd, level > 0);
        } else if (this.js && ctx.isId(entry, name) && entry + 1 === entryEnd) {
          // `{ shell }` kısaltması: değeri aynı adlı sabittir.
          enabled = !this.isFalseValue(entry, entryEnd, level > 0);
        } else if (this.js && ctx.isPunct(entry, '.') && ctx.isPunct(entry + 1, '.') && ctx.isPunct(entry + 2, '.')) {
          enabled = this.spreadEnables(name, entry + 3, entryEnd, level);
        } else if (!this.js && ctx.isPunct(entry, '*') && ctx.isPunct(entry + 1, '*')) {
          enabled = this.spreadEnables(name, entry + 2, entryEnd, level);
        }
        entry = entryEnd + 1;
      }
    }
    this.objectCache.set(key, enabled);
    return enabled;
  }

  /** The operand of `...` / `**` in `[from, to)`: a constant, an object or dict literal, or Python `dict(...)`. */
  private spreadEnables(name: string, from: number, to: number, level: number): boolean {
    const ctx = this.ctx;
    const { text, close } = ctx.tokens;
    if (level >= MAX_VALUE_DEPTH) return false;
    if (to === from + 1 && ctx.isId(from)) {
      const value = this.constant(text[from]);
      return value !== null && value.object >= 0 && this.objectEnables(name, value.object, level + 1);
    }
    if (ctx.isPunct(from, '{') && close[from] === to - 1) return this.objectEnables(name, from, level + 1);
    if (!this.js && ctx.isId(from, 'dict') && ctx.isPunct(from + 1, '(') && close[from + 1] === to - 1) {
      return this.objectEnables(name, from + 1, level + 1);
    }
    return false;
  }

  /** Names that are functions in this file: declarations, function-valued constants and Promise executor parameters. */
  private collectFunctions(): void {
    const ctx = this.ctx;
    const { count, text, close } = ctx.tokens;
    const isFunctionAt = (j: number): boolean => {
      let k = j;
      if (ctx.isId(k, 'async')) k++;
      if (ctx.isId(k, 'function')) return true;
      if (ctx.isId(k) && ctx.isPunct(k + 1, '=') && ctx.isPunct(k + 2, '>')) return true;
      return ctx.isPunct(k, '(') && close[k] >= 0 && ctx.isPunct(close[k] + 1, '=') && ctx.isPunct(close[k] + 2, '>');
    };
    for (let i = 0; i < count; i++) {
      if (!ctx.isId(i)) continue;
      const word = text[i];
      if (word === 'function' && ctx.isId(i + 1)) {
        this.functions.add(text[i + 1]);
      } else if ((word === 'const' || word === 'let' || word === 'var') && ctx.isId(i + 1) && ctx.isPunct(i + 2, '=') && isFunctionAt(i + 3)) {
        this.functions.add(text[i + 1]);
      } else if (word === 'Promise' && ctx.isPunct(i + 1, '(')) {
        // `new Promise((resolve, reject) => ...)`: yürütücünün parametreleri işlevdir.
        let k = i + 2;
        if (ctx.isId(k, 'async')) k++;
        if (ctx.isId(k, 'function')) k += ctx.isId(k + 1) ? 2 : 1;
        if (ctx.isId(k) && ctx.isPunct(k + 1, '=')) {
          this.functions.add(text[k]);
        } else if (ctx.isPunct(k, '(')) {
          if (ctx.isId(k + 1)) this.functions.add(text[k + 1]);
          if (ctx.isPunct(k + 2, ',') && ctx.isId(k + 3)) this.functions.add(text[k + 3]);
        }
      }
    }
  }

  // ---- binding statements ----------------------------------------------------------------------

  /**
   * Binds `names` (local name, member or null) to what the expression starting at token `r` refers to.
   * Returns the token index after that expression, or -1 when it is not a plain chain. A `weak` binding
   * only records watched paths and never marks a name as locally redefined.
   */
  private bindFrom(names: BindingNames, r: number, weak = false): number {
    const ctx = this.ctx;
    let start = r;
    if (this.js && ctx.isPunct(start, '<')) {
      // TypeScript tip dönüşümü: `<any>require('x')`
      for (let k = start + 1; k < start + 8; k++) {
        if (ctx.isPunct(k, '>')) {
          start = k + 1;
          break;
        }
      }
    }
    if (this.js && ctx.isId(start, 'await')) start++;
    let chain = ctx.isId(start) || ctx.isPunct(start, '(') ? this.parseChain(start) : null;
    if (chain === null) {
      if (!weak) for (const [name] of names) this.shadow(name);
      return -1;
    }
    let path = this.resolve(chain);
    let end = chain.end;
    if (this.js && path[path.length - 1] === 'promisify' && ctx.isPunct(end, '(') && ctx.isId(end + 1)) {
      // `const run = promisify(exec)` sarmalanan işlevle aynı şeyi çalıştırır.
      chain = this.parseChain(end + 1);
      if (chain !== null && ctx.isPunct(chain.end, ')')) {
        path = this.resolve(chain);
        end = chain.end + 1;
      }
    }
    if (!this.endsStatement(end)) {
      if (!weak) for (const [name] of names) this.shadow(name);
      return -1;
    }
    for (const [name, member] of names) this.bind(name, member === null ? path : path.concat([member]), start, weak);
    return end;
  }

  /** Reads the names of `{ a, b: c, d = 1, ...rest }` between `open` and its closing brace; null when it is not a pattern. */
  private destructuredNames(open: number, closing: number): BindingNames | null {
    const ctx = this.ctx;
    const { text } = ctx.tokens;
    const names: BindingNames = [];
    let k = open + 1;
    while (k < closing) {
      const entryEnd = this.nextComma(k, closing);
      if (ctx.isPunct(k, '.')) {
        // `...rest` hiçbir adı bağlamaz.
      } else if (ctx.isId(k)) {
        const member = text[k];
        let local: string | null = member;
        if (ctx.isPunct(k + 1, ':')) local = ctx.isId(k + 2) ? text[k + 2] : null;
        if (local !== null) names.push([local, member]);
      } else if (ctx.isString(k) && ctx.isPunct(k + 1, ':')) {
        // `{ 'exec': run }`: tırnaklı anahtar yalnızca düz bir adsa izlenir.
        if (!MEMBER_NAME.test(text[k]) || !ctx.isId(k + 2)) return null;
        names.push([text[k + 2], text[k]]);
        this.weakPattern = true;
      } else if (ctx.isPunct(k, '[')) {
        // `{ ['exec']: run }`: hesaplanan anahtar yalnızca sabit bir adsa izlenir.
        this.nameFromConstant = false;
        const member = this.subscriptName(k);
        if (this.nameFromConstant) this.weakPattern = true;
        const after = ctx.tokens.close[k] + 1;
        if (member === null || !ctx.isPunct(after, ':') || !ctx.isId(after + 1)) return null;
        names.push([text[after + 1], member]);
      } else {
        return null;
      }
      k = entryEnd + 1;
    }
    return names;
  }

  /** `const x = ..., { a, b: c } = ...`; `j` is the token after the keyword. */
  private declaration(j: number): void {
    const ctx = this.ctx;
    const { count, kind, text, close, open } = ctx.tokens;
    // `if (c) var m = ...` ve `else var m = ...` koşullu bir atamadır: sabit sayılmaz.
    const before = j - 2;
    const branch =
      ctx.isId(before, 'else') || ctx.isId(before, 'do') ||
      (ctx.isPunct(before, ')') && open[before] > 0 && ctx.isId(open[before] - 1) && JS_BRANCH_HEADS.has(text[open[before] - 1]));
    let at = j;
    for (let n = 0; n < MAX_DECLARATORS; n++) {
      let names: BindingNames | null = null;
      let after = at;
      if (ctx.isId(at)) {
        names = [[text[at], null]];
        after = at + 1;
      } else if (ctx.isPunct(at, '{') && close[at] >= 0 && close[at] - at <= MAX_LITERAL_TOKENS) {
        this.weakPattern = false;
        names = this.destructuredNames(at, close[at]);
        after = close[at] + 1;
        if (names !== null && this.weakPattern) {
          // Bu desen sabit izlemeden önce hiç okunmuyordu: yalnızca izlenen yolları bağlar, hiçbir adı gölgelemez.
          if (ctx.isPunct(after, '=') && !ctx.isPunct(after + 1, '=')) this.bindFrom(names, after + 1, true);
          return;
        }
      }
      if (names === null) return;
      if (ctx.isPunct(after, ':')) {
        // TypeScript tip bildirimi: atamadaki `=` işaretine kadar atlanır.
        const stop = Math.min(count, after + MAX_LITERAL_TOKENS);
        let k = after + 1;
        while (k < stop && !(ctx.isPunct(k, '=') && !ctx.isPunct(k + 1, '>')) && !ctx.isPunct(k, ';') && !ctx.isPunct(k, ',')) {
          k = close[k] > k ? close[k] + 1 : k + 1;
        }
        after = k;
      }
      if (!ctx.isPunct(after, '=') || ctx.isPunct(after + 1, '=')) {
        for (const [name] of names) this.shadow(name);
        if (!ctx.isPunct(after, ',')) return;
        at = after + 1;
        continue;
      }
      if (!branch && names.length === 1 && names[0][1] === null && ctx.isId(at)) this.defineConstant(at, after + 1);
      let end = this.bindFrom(names, after + 1);
      if (end < 0) {
        // Düz bir zincir değil: aynı bildirimin sonraki değişkenine kadar ifadeyi atla.
        end = after + 1;
        const stop = Math.min(count, end + MAX_LITERAL_TOKENS);
        while (end < stop && !ctx.isPunct(end, ',') && !ctx.isPunct(end, ';') && !ctx.isPunct(end, ')') && !ctx.isPunct(end, '}') && !ctx.isPunct(end, ']')) {
          // Yeni satırda bir işleçle sürmeyen ifade bitmiştir.
          if (end > after + 1 && ctx.startsLine(end) && kind[end] !== TOKEN_PUNCTUATION && kind[end - 1] !== TOKEN_PUNCTUATION) return;
          // Kapanmayan bir ayraçtan sonra ifadenin nerede bittiği bilinemez.
          if (close[end] < 0 && (ctx.isPunct(end, '(') || ctx.isPunct(end, '[') || ctx.isPunct(end, '{'))) return;
          end = close[end] > end ? close[end] + 1 : end + 1;
        }
      } else if (this.js && ctx.isId(end, 'as')) {
        // `= require('x') as T, next = ...`
        const stop = Math.min(count, end + MAX_LITERAL_TOKENS);
        while (end < stop && !ctx.isPunct(end, ',') && !ctx.isPunct(end, ';') && !ctx.startsLine(end)) end = close[end] > end ? close[end] + 1 : end + 1;
      }
      if (!ctx.isPunct(end, ',')) return;
      at = end + 1;
    }
  }

  private esImport(i: number): void {
    const ctx = this.ctx;
    const { text, close } = ctx.tokens;
    let j = i + 1;
    if (ctx.isString(j)) {
      this.importHit(this.moduleName(text[j]), i);
      return;
    }
    if (ctx.isId(j) && ctx.isPunct(j + 1, '=') && ctx.isId(j + 2, 'require')) {
      // TypeScript: `import cp = require('child_process')`
      this.bindFrom([[text[j], null]], j + 2);
      return;
    }
    if (ctx.isId(j, 'type') && !ctx.isId(j + 1, 'from') && !ctx.isPunct(j + 1, ',')) j++;
    const names: BindingNames = [];
    if (ctx.isId(j) && !ctx.isId(j, 'from')) {
      names.push([text[j], null]);
      j++;
      if (ctx.isPunct(j, ',')) j++;
    }
    if (ctx.isPunct(j, '*') && ctx.isId(j + 1, 'as') && ctx.isId(j + 2)) {
      names.push([text[j + 2], null]);
      j += 3;
    } else if (ctx.isPunct(j, '{')) {
      const closing = close[j];
      if (closing < 0 || closing - j > TOKEN_WINDOW) return;
      let k = j + 1;
      while (k < closing) {
        // `{ exec, type ExecOptions }`: tip içe aktarımı ad bağlamaz ama listeyi de bozmaz.
        const typeOnly = ctx.isId(k, 'type') && ctx.isId(k + 1) && !ctx.isId(k + 1, 'as');
        if (typeOnly) k++;
        if (!ctx.isId(k)) return;
        const member = text[k];
        let local = member;
        k++;
        if (ctx.isId(k, 'as') && ctx.isId(k + 1)) {
          local = text[k + 1];
          k += 2;
        }
        // `{ default as cp }` modülün kendisidir.
        if (!typeOnly) names.push([local, member === 'default' ? null : member]);
        if (ctx.isPunct(k, ',')) k++;
        else if (k < closing) return;
      }
      j = closing + 1;
    }
    if (!ctx.isId(j, 'from') || !ctx.isString(j + 1)) return;
    const name = this.moduleName(text[j + 1]);
    this.importHit(name, i);
    for (const [local, member] of names) this.bind(local, member === null ? [name] : [name, member], i);
  }

  /** Reads `a.b.c` starting at token `j`; returns the segments and the next token index, or null. */
  private dottedName(j: number): { segments: string[]; next: number } | null {
    const ctx = this.ctx;
    const { text } = ctx.tokens;
    if (!ctx.isId(j)) return null;
    const segments = [text[j]];
    let k = j + 1;
    while (segments.length < MAX_CHAIN_SEGMENTS && ctx.isPunct(k, '.') && ctx.isId(k + 1)) {
      segments.push(text[k + 1]);
      k += 2;
    }
    return { segments, next: k };
  }

  /** `import a.b as c, d` */
  private pyImport(i: number): void {
    const ctx = this.ctx;
    const { text } = ctx.tokens;
    let j = i + 1;
    for (let entries = 0; entries < MAX_LITERAL_TOKENS; entries++) {
      const name = this.dottedName(j);
      if (name === null) return;
      j = name.next;
      this.importHit(name.segments.join('.'), i);
      if (ctx.isId(j, 'as') && ctx.isId(j + 1)) {
        this.bind(text[j + 1], name.segments, i);
        j += 2;
      } else {
        // `import pickle` adı kendisine bağlar; önceki yerel tanım geçersiz kalır.
        this.setBinding(name.segments[0], undefined);
      }
      if (!ctx.isPunct(j, ',')) return;
      j++;
    }
  }

  /** `from a.b import x as y, z` (also parenthesised, and `import *`) */
  private pyFromImport(i: number): void {
    const ctx = this.ctx;
    const { text } = ctx.tokens;
    const moduleName = this.dottedName(i + 1);
    if (moduleName === null || !ctx.isId(moduleName.next, 'import')) return;
    let j = moduleName.next + 1;
    if (ctx.isPunct(j, '(')) j++;
    if (ctx.isPunct(j, '*')) {
      if (this.starModules.length < MAX_STAR_MODULES) this.starModules.push(moduleName.segments);
      return;
    }
    for (let entries = 0; entries < TOKEN_WINDOW; entries++) {
      if (!ctx.isId(j)) return;
      const member = text[j];
      let local = member;
      j++;
      if (ctx.isId(j, 'as') && ctx.isId(j + 1)) {
        local = text[j + 1];
        j += 2;
      }
      this.bind(local, moduleName.segments.concat([member]), i);
      if (!ctx.isPunct(j, ',')) return;
      j++;
    }
  }
}

/** Runs every `call` / `reference` / `access` / `import` / `tokens` rule of `detector` for the language of `ctx`. */
export function scanCalls(ctx: ScanContext, detector: DetectorName): void {
  new CallScanner(ctx, compileRules(detector, ctx.language)).run();
}
