/**
 * Rule engine for the `call`, `access`, `import` and `tokens` rule kinds (RCE and deserialization detectors).
 *
 * It walks the token stream once. Along the way it keeps a table of names bound by imports, `require`,
 * destructuring and plain aliases (`const run = cp.exec`), so that a call is matched by what the name
 * refers to and not by how it is spelled. Scopes are not modelled: a binding holds from where it is
 * written to the end of the file, or until the name is bound again.
 *
 * Python tarafı (`call_scanner.py`) bu dosyanın karşılığıdır; ikisi aynı kararları vermek zorundadır.
 */
import { STATIC_DETECTOR_DATA } from './rules.js';
import { TOKEN_IDENTIFIER, TOKEN_NUMBER, TOKEN_STRING, type LexLanguage } from './source-lexer.js';
import { TOKEN_WINDOW, type ScanContext } from './scan-context.js';
import type { CallPattern, DetectorName, FindingSeverity, StaticDetectorRule } from './types.js';

const SEVERITY_RANK: Record<FindingSeverity, number> = { warning: 1, high: 2, critical: 3 };
const MAX_CHAIN_SEGMENTS = 8;
const MAX_LITERAL_TOKENS = 64;
const MAX_STAR_MODULES = 8;
const JS_GLOBAL_OBJECTS = new Set(['globalThis', 'window', 'global', 'self']);
const PY_BUILTIN_MODULES = new Set(['builtins', '__builtins__']);
const JS_INDIRECT_CALLS = new Set(['call', 'apply']);
const STATEMENT_ENDS = new Set([';', ',', ')', '}']);
/** Bound to a name that was redefined locally, so it no longer refers to a watched function. */
const LOCAL_BINDING: string[] = ['<local>'];

interface CallRule {
  rule: StaticDetectorRule;
  pattern: CallPattern;
  firstArgString: RegExp | null;
}

interface CompiledRules {
  calls: Map<string, CallRule[]>;
  access: Map<string, StaticDetectorRule>;
  imports: Map<string, StaticDetectorRule>;
  tokens: Array<{ rule: StaticDetectorRule; sequences: string[][] }>;
  /** Every target and every dotted prefix of a target: the paths worth remembering as a binding. */
  interesting: Set<string>;
  /** First segments of all targets. */
  roots: Set<string>;
}

const compiledCache = new Map<string, CompiledRules>();

function compileRules(detector: DetectorName, language: LexLanguage): CompiledRules {
  const key = `${detector}:${language}`;
  const cached = compiledCache.get(key);
  if (cached !== undefined) return cached;
  const compiled: CompiledRules = {
    calls: new Map(),
    access: new Map(),
    imports: new Map(),
    tokens: [],
    interesting: new Set(),
    roots: new Set()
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
      for (const target of pattern.targets) {
        addTarget(target);
        const list = compiled.calls.get(target);
        if (list === undefined) compiled.calls.set(target, [entry]);
        else list.push(entry);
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
  /** `true` when the chain starts with `require('x')` / `__import__('x')`: the first segment is a module name, not a local name. */
  module: boolean;
}

class CallScanner {
  private readonly bindings = new Map<string, string[]>();
  private readonly starModules: string[][] = [];
  private readonly js: boolean;

  constructor(
    private readonly ctx: ScanContext,
    private readonly rules: CompiledRules
  ) {
    this.js = ctx.language === 'javascript';
    for (const [name, target] of Object.entries(STATIC_DETECTOR_DATA.defaultBindings[ctx.language])) {
      if (rules.interesting.has(target)) this.bindings.set(name, target.split('.'));
    }
  }

  run(): void {
    const ctx = this.ctx;
    const { count, kind, text } = ctx.tokens;
    for (let i = 0; i < count; i++) {
      if (kind[i] !== TOKEN_IDENTIFIER) {
        if (this.js && ctx.isPunct(i, '(') && ctx.isNumber(i + 1) && ctx.isPunct(i + 2, ',') && ctx.isId(i + 3)) this.commaCall(i + 3);
        continue;
      }
      if (ctx.isPunct(i - 1, '.')) continue;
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
          continue;
        }
        if (ctx.isId(i - 1, 'def') || ctx.isId(i - 1, 'class')) continue;
        if (this.startsStatement(i) && ctx.tokens.depth[i] === 0 && ctx.isPunct(i + 1, '=') && !ctx.isPunct(i + 2, '=')) {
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

  private startsStatement(i: number): boolean {
    const ctx = this.ctx;
    if (ctx.startsLine(i)) return true;
    return ctx.isPunct(i - 1, ';') || ctx.isPunct(i - 1, '{') || ctx.isPunct(i - 1, '}') || (!this.js && ctx.isPunct(i - 1, ':'));
  }

  private endsStatement(i: number): boolean {
    const { count, line, kind, text } = this.ctx.tokens;
    if (i >= count || line[i] > line[i - 1]) return true;
    return kind[i] !== TOKEN_IDENTIFIER && kind[i] !== TOKEN_STRING && STATEMENT_ENDS.has(text[i]);
  }

  /** Marks `name` as locally redefined when it would otherwise resolve to a watched function. */
  private shadow(name: string): void {
    if (this.bindings.has(name) || this.rules.roots.has(name)) this.bindings.set(name, LOCAL_BINDING);
  }

  private bind(name: string, path: string[], at: number): void {
    const joined = path.join('.');
    if (!this.rules.interesting.has(joined)) {
      this.shadow(name);
      return;
    }
    this.bindings.set(name, path);
    const accessRule = this.rules.access.get(joined);
    if (accessRule !== undefined) this.ctx.report(accessRule, at);
  }

  private importHit(moduleName: string, at: number): void {
    const rule = this.rules.imports.get(moduleName);
    if (rule !== undefined) this.ctx.report(rule, at);
  }

  private parseChain(i: number): Chain {
    const ctx = this.ctx;
    const { text } = ctx.tokens;
    const word = text[i];
    let path: string[] = [word];
    let j = i + 1;
    let module = false;
    if (this.js) {
      if ((word === 'require' || word === 'import') && ctx.isPunct(i + 1, '(') && ctx.isString(i + 2) && ctx.isPunct(i + 3, ')')) {
        const name = text[i + 2].startsWith('node:') ? text[i + 2].slice(5) : text[i + 2];
        this.importHit(name, i);
        path = [name];
        j = i + 4;
        module = true;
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
        j = nameAt + 2;
        module = true;
      }
    }
    while (path.length < MAX_CHAIN_SEGMENTS) {
      if (ctx.isPunct(j, '.') && ctx.isId(j + 1)) {
        path.push(text[j + 1]);
        j += 2;
      } else if (this.js && ctx.isPunct(j, '?') && ctx.isPunct(j + 1, '.') && ctx.isId(j + 2)) {
        path.push(text[j + 2]);
        j += 3;
      } else if (this.js && ctx.isPunct(j, '[') && ctx.isString(j + 1) && ctx.isPunct(j + 2, ']')) {
        path.push(text[j + 1]);
        j += 3;
      } else if (this.js && ctx.isPunct(j, '?') && ctx.isPunct(j + 1, '.') && ctx.isPunct(j + 2, '[') && ctx.isString(j + 3) && ctx.isPunct(j + 4, ']')) {
        path.push(text[j + 3]);
        j += 5;
      } else {
        break;
      }
    }
    return { path, end: j, module };
  }

  private resolve(chain: Chain): string[] {
    let path = chain.path;
    if (chain.module) return path;
    if (this.js) {
      while (path.length > 1 && JS_GLOBAL_OBJECTS.has(path[0])) path = path.slice(1);
    } else if (path.length > 1 && PY_BUILTIN_MODULES.has(path[0])) {
      path = path.slice(1);
    }
    const bound = this.bindings.get(path[0]);
    if (bound !== undefined) return bound.concat(path.slice(1));
    if (path.length === 1) {
      for (const moduleSegments of this.starModules) {
        const candidate = moduleSegments.concat(path);
        if (this.rules.calls.has(candidate.join('.'))) return candidate;
      }
    }
    return path;
  }

  /** `(0, eval)(x)` */
  private commaCall(i: number): void {
    const chain = this.parseChain(i);
    if (this.ctx.isPunct(chain.end, ')') && this.ctx.isPunct(chain.end + 1, '(')) {
      this.call(this.resolve(chain), i, chain.end + 1, false);
    }
  }

  /** A name used in an expression: reports access rules and, when it is called, call rules. */
  private reference(i: number): void {
    const ctx = this.ctx;
    const chain = this.parseChain(i);
    let path = this.resolve(chain);
    const end = chain.end;
    let indirect = false;
    if (this.js && path.length >= 2 && JS_INDIRECT_CALLS.has(path[path.length - 1]) && ctx.isPunct(end, '(')) {
      path = path.slice(0, -1);
      indirect = true;
    }
    this.access(path, i);
    let open = -1;
    if (ctx.isPunct(end, '(')) open = end;
    else if (this.js && ctx.isPunct(end, '?') && ctx.isPunct(end + 1, '.') && ctx.isPunct(end + 2, '(')) open = end + 2;
    if (open < 0) return;
    if (this.js && chain.path.length === 1 && !chain.module) {
      // `exec(args) { ... }` bir yöntem tanımıdır, çağrı değil.
      const close = ctx.tokens.close[open];
      if (close >= 0 && ctx.isPunct(close + 1, '{')) return;
    }
    this.call(path, i, open, indirect);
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

  private call(path: string[], at: number, open: number, indirect: boolean): void {
    const candidates = this.rules.calls.get(path.join('.'));
    if (candidates === undefined) return;
    let best: CallRule | null = null;
    for (const candidate of candidates) {
      if (!this.argumentsMatch(candidate, open, indirect)) continue;
      if (best === null || SEVERITY_RANK[candidate.rule.severity] > SEVERITY_RANK[best.rule.severity]) best = candidate;
    }
    if (best !== null) this.ctx.report(best.rule, at);
  }

  private argumentsMatch(candidate: CallRule, open: number, indirect: boolean): boolean {
    const ctx = this.ctx;
    const { count, close, kind, text } = ctx.tokens;
    const first = open + 1;
    const closing = close[open];
    const limit = closing >= 0 ? closing : Math.min(count, first + TOKEN_WINDOW);
    const pattern = candidate.pattern;
    if (pattern.args === 'dynamic') {
      if (first >= limit) return false;
      if (!indirect && this.firstArgumentIsLiteral(first, limit)) return false;
    } else if (pattern.args === 'dynamic-any') {
      if (first >= limit) return false;
      if (!indirect && this.allArgumentsAreLiteral(first, limit)) return false;
    } else if (pattern.args === 'string') {
      if (!(ctx.isString(first) || ctx.isPunct(first, '`') || ctx.isPunct(first, '"') || ctx.isPunct(first, "'"))) return false;
    }
    if (candidate.firstArgString !== null) {
      // Satır sonu içeren dize hiçbir zaman eşleşmez: `$` iki dilde satır sonunda farklı davranır.
      if (first >= limit || kind[first] !== TOKEN_STRING || text[first].includes('\n')) return false;
      if (!candidate.firstArgString.test(text[first])) return false;
    }
    if (pattern.argTokens !== undefined && !ctx.anySequenceIn(pattern.argTokens, first, limit)) return false;
    if (pattern.notArgTokens !== undefined && ctx.anySequenceIn(pattern.notArgTokens, first, limit)) return false;
    return true;
  }

  /** `true` when the argument list holds nothing but string and number literals, `,` and `+`. */
  private allArgumentsAreLiteral(first: number, limit: number): boolean {
    const ctx = this.ctx;
    const { kind } = ctx.tokens;
    if (limit - first > MAX_LITERAL_TOKENS) return false;
    for (let k = first; k < limit; k++) {
      if (kind[k] !== TOKEN_STRING && kind[k] !== TOKEN_NUMBER && !ctx.isPunct(k, ',') && !ctx.isPunct(k, '+')) return false;
    }
    return true;
  }

  /**
   * `true` when the first argument consists of literals only: strings and numbers, joined by `+`,
   * or a bracketed list of them (`['git', 'status']`).
   */
  private firstArgumentIsLiteral(first: number, limit: number): boolean {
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

  /** Binds `names` (local name, member or null) to what the expression starting at token `r` refers to. */
  private bindFrom(names: Array<[string, string | null]>, r: number): void {
    const ctx = this.ctx;
    let start = r;
    if (ctx.isId(start, 'await')) start++;
    if (!ctx.isId(start)) {
      for (const [name] of names) this.shadow(name);
      return;
    }
    let chain = this.parseChain(start);
    let path = this.resolve(chain);
    let end = chain.end;
    if (this.js && path[path.length - 1] === 'promisify' && ctx.isPunct(end, '(') && ctx.isId(end + 1)) {
      // `const run = promisify(exec)` sarmalanan işlevle aynı şeyi çalıştırır.
      chain = this.parseChain(end + 1);
      if (ctx.isPunct(chain.end, ')')) {
        path = this.resolve(chain);
        end = chain.end + 1;
      }
    }
    if (!this.endsStatement(end)) {
      for (const [name] of names) this.shadow(name);
      return;
    }
    for (const [name, member] of names) this.bind(name, member === null ? path : path.concat([member]), start);
  }

  /** `const x = ...` or `const { a, b: c } = ...`; `j` is the token after the keyword. */
  private declaration(j: number): void {
    const ctx = this.ctx;
    const { text, close } = ctx.tokens;
    if (ctx.isId(j) && ctx.isPunct(j + 1, '=') && !ctx.isPunct(j + 2, '=')) {
      this.bindFrom([[text[j], null]], j + 2);
      return;
    }
    if (!ctx.isPunct(j, '{')) return;
    const closing = close[j];
    if (closing < 0 || closing - j > MAX_LITERAL_TOKENS || !ctx.isPunct(closing + 1, '=')) return;
    const names: Array<[string, string | null]> = [];
    let k = j + 1;
    while (k < closing) {
      if (!ctx.isId(k)) return;
      const member = text[k];
      let local = member;
      k++;
      if (ctx.isPunct(k, ':') && ctx.isId(k + 1)) {
        local = text[k + 1];
        k += 2;
      }
      names.push([local, member]);
      if (ctx.isPunct(k, ',')) k++;
      else if (k < closing) return;
    }
    this.bindFrom(names, closing + 2);
  }

  private esImport(i: number): void {
    const ctx = this.ctx;
    const { text, close } = ctx.tokens;
    let j = i + 1;
    if (ctx.isString(j)) {
      this.importHit(this.moduleName(text[j]), i);
      return;
    }
    if (ctx.isId(j, 'type') && !ctx.isId(j + 1, 'from') && !ctx.isPunct(j + 1, ',')) j++;
    const names: Array<[string, string | null]> = [];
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
        if (!ctx.isId(k)) return;
        const member = text[k];
        let local = member;
        k++;
        if (ctx.isId(k, 'as') && ctx.isId(k + 1)) {
          local = text[k + 1];
          k += 2;
        }
        names.push([local, member]);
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

  private moduleName(literal: string): string {
    return literal.startsWith('node:') ? literal.slice(5) : literal;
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
        this.bindings.delete(name.segments[0]);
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
      while (ctx.isPunct(j, '\\')) j++;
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

/** Runs every `call` / `access` / `import` / `tokens` rule of `detector` for the language of `ctx`. */
export function scanCalls(ctx: ScanContext, detector: DetectorName): void {
  new CallScanner(ctx, compileRules(detector, ctx.language)).run();
}
