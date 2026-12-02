/**
 * Rule engine for the `route` rule kind (missing-auth detector).
 *
 * It finds route registrations (Express-style `app.get('/path', ...)`, NestJS controllers, Hapi / Fastify
 * route objects, Next.js and CommonJS handler exports in JavaScript; Flask / FastAPI decorators, Flask
 * `add_url_rule` and Django `urlpatterns` in Python), decides from the method and the path whether the route
 * needs a guard, and reports it when no authentication-looking identifier is visible in the route's own code
 * or in a router-level guard of the same file. It cannot see guards that live in another file, and it cannot
 * tell whether a visible guard is correct.
 *
 * Only objects that look like a router are considered: a name assigned from a framework constructor
 * in the same file (`express()`, `Router()`, `Flask(...)`, `APIRouter(...)`, ...) or a conventional name
 * (`app`, `router`, `server`, names ending in `Router` / `_bp` / `app`). `axios.post('/x')` is not a route.
 *
 * Python tarafı (`route_scanner.py`) bu dosyanın karşılığıdır; ikisi aynı kararları vermek zorundadır.
 */
import { STATIC_DETECTOR_DATA } from './rules.js';
import { TOKEN_IDENTIFIER, TOKEN_STRING } from './source-lexer.js';
import { TOKEN_WINDOW, type ScanContext } from './scan-context.js';
import type { RoutePattern, StaticDetectorRule } from './types.js';

type RouteCheck = RoutePattern['check'];

const MAX_ROUTER_GUARDS = 64;
const MAX_DECORATORS = 16;
const MAX_BODY_STATEMENTS = 2000;
const MAX_HANDLER_TOKENS = 2000;
const MAX_FUNCTION_BODIES = 4;
const CHECK_RANK: Record<RouteCheck, number> = { unguarded: 0, 'object-reference': 1, 'state-changing': 2, admin: 3 };
const PARAM_COLON = /^:([A-Za-z0-9_]+)/u;
const PARAM_ANGLE = /^<(?:[A-Za-z0-9_]+:)?([A-Za-z0-9_]+)>$/u;
const PARAM_BRACE = /^\{([A-Za-z0-9_]+)(?::[^}]*)?\}$/u;
const UPPERCASE = /[A-Z]/g;
const PAGES_REQUEST_NAMES = new Set(['req', 'request']);
const PAGES_RESPONSE_NAMES = new Set(['res', 'response']);

const auth = STATIC_DETECTOR_DATA.auth;
const GUARD_IDENTIFIER = new RegExp(auth.guardIdentifier, 'u');
const GUARD_IDENTIFIER_BY_LANGUAGE = {
  javascript: new RegExp(auth.guardIdentifierByLanguage.javascript, 'u'),
  python: new RegExp(auth.guardIdentifierByLanguage.python, 'u')
};
const GUARD_NEGATION = new RegExp(auth.guardNegation, 'u');
const GUARD_STRINGS = new Set(auth.guardStrings);
const ADMIN_SEGMENTS = new Set(auth.adminSegments);
const PUBLIC_SEGMENTS = new Set(auth.publicSegments);
const SENSITIVE_SEGMENTS = new Set(auth.sensitiveSegments);
const STATE_CHANGING = new Set(auth.stateChangingMethods);
const JS_ROUTE_METHODS = new Set(auth.jsRouteMethods);
const PY_ROUTE_METHODS = new Set(auth.pythonRouteMethods);
const NEXT_METHODS = new Set(auth.nextMethods);
const FRAMEWORK_CONSTRUCTORS = new Set(auth.frameworkConstructors);
const CONVENTIONAL_RECEIVERS = new Set(auth.conventionalReceivers);
const EXPLICIT_PUBLIC = new Set(auth.explicitPublicNames);
const EXPLICIT_PUBLIC_NAMES = auth.explicitPublicNames.map((name) => [name]);
const NEST_ROUTE_DECORATORS = new Set(auth.nestRouteDecorators);
const NEST_GUARD_DECORATORS = new Set(auth.nestGuardDecorators);
const ROUTE_OBJECT_CONSTRUCTORS = new Set(auth.routeObjectConstructors);
const DJANGO_ROUTE_FUNCTIONS = new Set(auth.djangoRouteFunctions);
const VIEW_STATE_CHANGING_METHODS = new Set(auth.viewStateChangingMethods);
const DJANGO_STATE_CHANGING_NAMES = new Set(auth.djangoStateChangingNames);
const STATE_CHANGING_LITERALS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const CLASS_MODIFIERS = new Set(['export', 'default', 'abstract', 'declare']);
/** A `{` after one of these opens a type literal (`(): Promise<{ id: string }>`), not a method body. */
const TYPE_POSITION = new Set([':', '<', ',', '|', '&', '?']);
const REGEX_GROUP = /^\(\?P<([A-Za-z0-9_]+)>/u;

function routeRules(): Map<RouteCheck, StaticDetectorRule> {
  const rules = new Map<RouteCheck, StaticDetectorRule>();
  for (const rule of STATIC_DETECTOR_DATA.rules) {
    if (rule.pattern.kind === 'route') rules.set(rule.pattern.check, rule);
  }
  return rules;
}

const ROUTE_RULES = routeRules();

/** Lower-cases ASCII letters only, so both implementations agree on every input. */
function asciiLower(text: string): string {
  return text.replace(UPPERCASE, (letter) => String.fromCharCode(letter.charCodeAt(0) + 32));
}

function parameterName(segment: string): string | null {
  const match = PARAM_COLON.exec(segment) ?? PARAM_ANGLE.exec(segment) ?? PARAM_BRACE.exec(segment);
  return match === null ? null : match[1];
}

function isIdLike(name: string): boolean {
  const plain = asciiLower(name).split('_').join('');
  return plain === 'id' || plain.endsWith('id') || plain === 'uuid' || plain === 'pk';
}

function isPublicPath(path: string): boolean {
  return asciiLower(path).split('/').some((segment) => PUBLIC_SEGMENTS.has(segment));
}

/**
 * Decides which check, if any, a route with this method and path calls for. A router whose name
 * contains `admin` (`adminRouter`, `admin_bp`) makes every route on it an admin route.
 */
export function classifyRoute(method: string, path: string, receiver: string): RouteCheck | null {
  const segments = asciiLower(path).split('/').filter((segment) => segment !== '');
  if (segments.some((segment) => ADMIN_SEGMENTS.has(segment)) || asciiLower(receiver).includes('admin')) return 'admin';
  if (method === 'use') return null;
  if (STATE_CHANGING.has(method)) return isPublicPath(path) ? null : 'state-changing';
  if (method !== 'get' && method !== 'head' && method !== 'route') return null;
  let idParameter = false;
  let sensitive = false;
  for (const segment of path.split('/')) {
    const name = parameterName(segment);
    if (name !== null) idParameter = idParameter || isIdLike(name);
    else if (SENSITIVE_SEGMENTS.has(asciiLower(segment))) sensitive = true;
  }
  return idParameter && sensitive ? 'object-reference' : null;
}

/**
 * A Django pattern in the form `classifyRoute` reads: `^` and `$` are dropped and a named regex group
 * (`(?P<pk>[0-9]+)`) at the start of a segment becomes `<pk>`.
 */
function djangoPath(pattern: string): string {
  let text = pattern.startsWith('^') ? pattern.slice(1) : pattern;
  if (text.endsWith('$')) text = text.slice(0, -1);
  return text.split('/').map((segment) => {
    const match = REGEX_GROUP.exec(segment);
    return match === null ? segment : `<${match[1]}>`;
  }).join('/');
}

/** The check of highest rank among the methods of one route, or null. */
function strongestCheck(methods: string[], path: string, receiver: string): RouteCheck | null {
  let check: RouteCheck | null = null;
  for (const method of methods) {
    const candidate = classifyRoute(method, path, receiver);
    if (candidate !== null && (check === null || CHECK_RANK[candidate] > CHECK_RANK[check])) check = candidate;
  }
  return check;
}

interface FunctionBody {
  start: number;
  end: number;
  params: number;
}

interface Decorator {
  /** Token of the `@`. */
  start: number;
  /** Last token (the `)` of the arguments, or the name). */
  end: number;
  name: string;
  /** Token of the `(` of the arguments, or -1. */
  args: number;
}

/** A Python `def` / `class` with its decorators: `[start, end)` in tokens. */
interface ViewDefinition {
  start: number;
  end: number;
  isClass: boolean;
  /** Memoised answers (-1: not computed yet). */
  changesState: number;
  explicitlyPublic: number;
}

class RouteScanner {
  /** `evidence[i]` = number of guard-looking tokens before token `i`. */
  private readonly evidence: number[];
  private readonly guardCache = new Map<string, boolean>();
  private readonly routers = new Set<string>();
  /** Names assigned from `Hapi.server(...)` / `new Server(...)`: they may register route objects. */
  private readonly servers = new Set<string>();
  private readonly languageGuard: RegExp;

  constructor(private readonly ctx: ScanContext) {
    const { count, kind, text } = ctx.tokens;
    this.languageGuard = GUARD_IDENTIFIER_BY_LANGUAGE[ctx.language];
    const marks = new Uint8Array(count);
    for (const sequence of auth.guardSequences) {
      for (const at of ctx.occurrences(sequence)) marks[at] = 1;
    }
    const evidence: number[] = new Array(count + 1);
    evidence[0] = 0;
    for (let i = 0; i < count; i++) {
      const hit = marks[i] === 1 ||
        (kind[i] === TOKEN_IDENTIFIER && this.isGuardName(text[i])) ||
        (kind[i] === TOKEN_STRING && GUARD_STRINGS.has(asciiLower(text[i])));
      evidence[i + 1] = evidence[i] + (hit ? 1 : 0);
    }
    this.evidence = evidence;
    this.collectRouters();
  }

  private isGuardName(name: string): boolean {
    const cached = this.guardCache.get(name);
    if (cached !== undefined) return cached;
    const plain = asciiLower(name).split('_').join('');
    // `noAuth`, `skipAuth`, `publicRoute` koruma değil, korumanın kaldırıldığını söyleyen adlardır.
    const result = (GUARD_IDENTIFIER.test(plain) || this.languageGuard.test(plain)) && !GUARD_NEGATION.test(plain);
    this.guardCache.set(name, result);
    return result;
  }

  private guarded(from: number, to: number): boolean {
    const count = this.ctx.tokens.count;
    const a = Math.max(0, Math.min(from, count));
    const b = Math.max(a, Math.min(to, count));
    return this.evidence[b] - this.evidence[a] > 0;
  }

  private report(check: RouteCheck | null, at: number): void {
    if (check === null) return;
    const rule = ROUTE_RULES.get(check);
    if (rule !== undefined && (rule.language === 'any' || rule.language === this.ctx.language)) this.ctx.report(rule, at);
  }

  /** Names assigned from a framework constructor: `const app = express()`, `router = APIRouter(...)`. */
  private collectRouters(): void {
    const ctx = this.ctx;
    const { count, text } = ctx.tokens;
    for (let i = 0; i + 2 < count; i++) {
      if (!ctx.isId(i) || !ctx.isPunct(i + 1, '=') || ctx.isPunct(i + 2, '=')) continue;
      let j = i + 2;
      if (ctx.isId(j, 'new') || ctx.isId(j, 'await')) j++;
      if (!ctx.isId(j)) continue;
      if (text[j] === 'require' && ctx.isPunct(j + 1, '(') && ctx.isString(j + 2) && ctx.isPunct(j + 3, ')') && ctx.isPunct(j + 4, '(')) {
        if (FRAMEWORK_CONSTRUCTORS.has(text[j + 2])) this.routers.add(text[i]);
        continue;
      }
      let last = text[j];
      j++;
      for (let segments = 0; segments < 4 && ctx.isPunct(j, '.') && ctx.isId(j + 1); segments++) {
        last = text[j + 1];
        j += 2;
      }
      if (ctx.isPunct(j, '(') && FRAMEWORK_CONSTRUCTORS.has(last)) this.routers.add(text[i]);
      if (ctx.isPunct(j, '(') && ROUTE_OBJECT_CONSTRUCTORS.has(last)) this.servers.add(text[i]);
    }
  }

  private isRouter(name: string): boolean {
    if (name === '') return false;
    if (this.routers.has(name) || CONVENTIONAL_RECEIVERS.has(name)) return true;
    const lower = asciiLower(name);
    return auth.conventionalReceiverSuffixes.some((suffix) => lower.endsWith(suffix));
  }

  /** End (exclusive) of the argument list that opens at token `open`. */
  private argumentsEnd(open: number): number {
    const closing = this.ctx.tokens.close[open];
    return closing >= 0 ? closing : Math.min(this.ctx.tokens.count, open + 1 + TOKEN_WINDOW);
  }

  /** Identifiers passed directly as arguments (`handler`, `adminRouter`), within the first tokens of a call. */
  private directArguments(open: number): string[] {
    const ctx = this.ctx;
    const { text } = ctx.tokens;
    const end = Math.min(this.argumentsEnd(open), open + 1 + MAX_ROUTER_GUARDS);
    const names: string[] = [];
    for (let k = open + 1; k < end; k++) {
      if (!ctx.isId(k) || ctx.isPunct(k - 1, '.')) continue;
      if (ctx.isPunct(k + 1, ',') || k + 1 === end) names.push(text[k]);
    }
    return names;
  }

  // ---- JavaScript: Express-style routers -------------------------------------------------------

  /** Token ranges of `function name(...) { ... }` and `const name = (...) => { ... }` bodies, by name. */
  private functionBodies(): Map<string, FunctionBody[]> {
    const ctx = this.ctx;
    const { count, text, close } = ctx.tokens;
    const bodies = new Map<string, FunctionBody[]>();
    for (let i = 0; i < count; i++) {
      if (!ctx.isId(i)) continue;
      let name = '';
      let params = -1;
      if (text[i] === 'function' && ctx.isId(i + 1) && ctx.isPunct(i + 2, '(')) {
        name = text[i + 1];
        params = i + 2;
      } else if ((text[i] === 'const' || text[i] === 'let' || text[i] === 'var') && ctx.isId(i + 1) && ctx.isPunct(i + 2, '=')) {
        let j = i + 3;
        if (ctx.isId(j, 'async')) j++;
        if (ctx.isId(j, 'function')) j++;
        if (ctx.isPunct(j, '(')) {
          name = text[i + 1];
          params = j;
        }
      }
      if (params < 0 || close[params] < 0) continue;
      // Parametrelerden sonra dönüş tipi ya da `=>` gelebilir; gövdenin açılış ayracı yakında olmalı.
      for (let k = close[params] + 1; k < Math.min(count, close[params] + 1 + MAX_DECORATORS); k++) {
        if (ctx.isPunct(k, '{')) {
          if (close[k] >= 0) {
            const list = bodies.get(name);
            if (list === undefined) bodies.set(name, [{ start: i, end: close[k], params }]);
            else if (list.length < MAX_FUNCTION_BODIES) list.push({ start: i, end: close[k], params });
          }
          break;
        }
        if (ctx.isPunct(k, ';')) break;
      }
    }
    return bodies;
  }

  /** `true` when `name` is defined in this file and every definition shows a guard. */
  private handlerIsGuarded(bodies: Map<string, FunctionBody[]>, name: string): boolean {
    const list = bodies.get(name);
    return list !== undefined && list.every((body) => this.guarded(body.start, body.end));
  }

  private scanExpress(bodies: Map<string, FunctionBody[]>): void {
    const ctx = this.ctx;
    const { count, text, open: openOf } = ctx.tokens;
    const routerGuards: Array<{ receiver: string; prefix: string | null; token: number }> = [];
    const guardedReceivers = new Set<string>();
    const guardedMounts = new Set<string>();
    const chainedPaths = new Map<number, { path: string; receiver: string }>();
    const sites: Array<{ token: number; method: string; path: string; receiver: string; open: number }> = [];

    for (let i = 2; i < count; i++) {
      if (!ctx.isId(i) || !ctx.isPunct(i - 1, '.') || !ctx.isPunct(i + 1, '(')) continue;
      const method = text[i];
      if (method !== 'route' && !JS_ROUTE_METHODS.has(method)) continue;
      const open = i + 1;
      let receiver = ctx.isId(i - 2) ? text[i - 2] : '';
      let path: string | null = ctx.isString(open + 1) && text[open + 1].startsWith('/') ? text[open + 1] : null;
      if (ctx.isPunct(i - 2, ')') && openOf[i - 2] >= 0) {
        // `router.route('/x').get(a).post(b)`: yol zincirin başındaki çağrıdan gelir.
        const previous = chainedPaths.get(openOf[i - 2]);
        if (previous !== undefined) {
          receiver = previous.receiver;
          if (path === null) path = previous.path;
        }
      }
      // `axios.post('/x')`, `cache.get('/x')`, `request(app).delete('/x')` yönlendirici değildir.
      if (!this.isRouter(receiver)) continue;
      if (path !== null) chainedPaths.set(open, { path, receiver });
      if (method === 'use' && this.guarded(open + 1, this.argumentsEnd(open))) {
        // `/api/*` gibi bir önek, yıldızdan önceki yolu korur.
        let prefix = path;
        if (prefix !== null) {
          const star = prefix.indexOf('*');
          if (star >= 0) prefix = prefix.slice(0, star);
        }
        if (routerGuards.length < MAX_ROUTER_GUARDS) routerGuards.push({ receiver, prefix, token: i });
        guardedReceivers.add(receiver);
        for (const name of this.directArguments(open)) guardedMounts.add(name);
        continue;
      }
      if (method === 'route' || path === null) continue;
      sites.push({ token: i - 2, method, path, receiver, open });
    }

    for (const site of sites) {
      const check = classifyRoute(site.method, site.path, site.receiver);
      if (check === null) continue;
      if (this.guarded(site.open + 1, this.argumentsEnd(site.open)) || guardedMounts.has(site.receiver)) continue;
      if (routerGuards.some((guard) => guard.receiver === site.receiver && guard.token < site.token &&
        (guard.prefix === null || site.path.startsWith(guard.prefix)))) continue;
      const handlers = this.directArguments(site.open);
      if (handlers.some((name) => this.handlerIsGuarded(bodies, name) || (site.method === 'use' && guardedReceivers.has(name)))) continue;
      this.report(check, site.token);
    }
  }

  // ---- JavaScript: Next.js handler exports -----------------------------------------------------

  /** `true` when the parameter list at `params` looks like `(req, res)`. */
  private isPagesSignature(params: number): boolean {
    const ctx = this.ctx;
    const { text, close } = ctx.tokens;
    if (!ctx.isPunct(params, '(') || !ctx.isId(params + 1) || !PAGES_REQUEST_NAMES.has(text[params + 1])) return false;
    const closing = close[params] >= 0 ? Math.min(close[params], params + MAX_DECORATORS * 2) : params + 1;
    for (let k = params + 2; k < closing; k++) {
      if (ctx.isId(k) && PAGES_RESPONSE_NAMES.has(text[k])) return true;
    }
    return false;
  }

  /** A pages-API handler has no method in its name: it changes state unless it only lets `GET` through. */
  private pagesHandlerChangesState(from: number, to: number): boolean {
    const ctx = this.ctx;
    const { text } = ctx.tokens;
    let changesState = false;
    let readsOnly = false;
    for (let k = from; k < Math.min(to, from + MAX_HANDLER_TOKENS); k++) {
      if (!ctx.isString(k)) continue;
      if (text[k] === 'GET') readsOnly = true;
      else if (text[k] === 'POST' || text[k] === 'PUT' || text[k] === 'PATCH' || text[k] === 'DELETE') changesState = true;
    }
    return changesState || !readsOnly;
  }

  private scanNextHandlers(bodies: Map<string, FunctionBody[]>): void {
    const ctx = this.ctx;
    const { count, text, close } = ctx.tokens;
    const exportsAt: number[] = [];
    for (let i = 0; i < count; i++) {
      if (ctx.isId(i, 'export') && ctx.startsLine(i)) exportsAt.push(i);
    }
    for (let e = 0; e < exportsAt.length; e++) {
      const i = exportsAt[e];
      const end = e + 1 < exportsAt.length ? exportsAt[e + 1] : count;
      let j = i + 1;
      const isDefault = ctx.isId(j, 'default');
      if (isDefault) j++;

      if (!isDefault && ctx.isPunct(j, '{') && close[j] >= 0) {
        // `async function POST() {}` ... `export { POST }` ya da `export { handler as POST }`
        for (let k = j + 1; k < Math.min(close[j], j + MAX_ROUTER_GUARDS); k++) {
          if (!ctx.isId(k) || ctx.isId(k, 'as')) continue;
          const local = text[k];
          const exported = ctx.isId(k + 1, 'as') && ctx.isId(k + 2) ? text[k + 2] : local;
          if (ctx.isId(k + 1, 'as')) k += 2;
          if (!NEXT_METHODS.has(exported) || exported === 'GET') continue;
          if (bodies.has(local) && !this.handlerIsGuarded(bodies, local)) this.report('state-changing', i);
        }
        continue;
      }
      if (isDefault && ctx.isId(j) && !ctx.isId(j, 'async') && !ctx.isId(j, 'function') && !ctx.isPunct(j + 1, '(') && !ctx.isPunct(j + 1, '=')) {
        // `const handler = async (req, res) => {...}` ... `export default handler`
        const list = bodies.get(text[j]);
        if (list === undefined || !list.some((body) => this.isPagesSignature(body.params))) continue;
        if (this.handlerIsGuarded(bodies, text[j])) continue;
        if (list.some((body) => this.pagesHandlerChangesState(body.start, body.end))) this.report('state-changing', i);
        continue;
      }

      if (ctx.isId(j, 'async')) j++;
      let method: string | null = null;
      let pagesHandler = false;
      if (ctx.isId(j, 'function')) {
        const named = ctx.isId(j + 1);
        const params = named ? j + 2 : j + 1;
        if (!isDefault && named && NEXT_METHODS.has(text[j + 1])) method = text[j + 1];
        else if (isDefault) pagesHandler = this.isPagesSignature(params);
      } else if (isDefault && ctx.isPunct(j, '(')) {
        // `export default async (req, res) => {...}`
        pagesHandler = close[j] >= 0 && ctx.isPunct(close[j] + 1, '=') && ctx.isPunct(close[j] + 2, '>') && this.isPagesSignature(j);
      } else if (!isDefault && (ctx.isId(j, 'const') || ctx.isId(j, 'let')) && ctx.isId(j + 1) && NEXT_METHODS.has(text[j + 1]) && ctx.isPunct(j + 2, '=')) {
        method = text[j + 1];
      }
      if (method === null && !pagesHandler) continue;
      if (this.guarded(i, end)) continue;
      if (pagesHandler ? this.pagesHandlerChangesState(i, end) : method !== 'GET') this.report('state-changing', i);
    }
  }

  // ---- JavaScript: CommonJS handler exports ----------------------------------------------------

  /**
   * `true` when the parameter list at `params` has exactly two parameters. A request handler export takes
   * `(req, res)`; `(req, res, next)` is middleware and `(req, res, options)` a helper that builds one.
   */
  private hasTwoParameters(params: number): boolean {
    const ctx = this.ctx;
    const { close, depth } = ctx.tokens;
    if (close[params] < 0 || close[params] > params + MAX_DECORATORS * 2) return false;
    let commas = 0;
    for (let k = params + 1; k < close[params]; k++) {
      if (depth[k] === depth[params] + 1 && ctx.isPunct(k, ',')) commas++;
    }
    return commas === 1;
  }

  /** End (exclusive) of the function whose parameter list opens at `params`: its `{ ... }` body, or the rest of the statement. */
  private functionEnd(params: number): number {
    const ctx = this.ctx;
    const { count, close, depth } = ctx.tokens;
    const after = close[params] + 1;
    for (let k = after; k < Math.min(count, after + MAX_DECORATORS); k++) {
      if (ctx.isPunct(k, '{')) return close[k] >= 0 ? close[k] + 1 : count;
      if (ctx.isPunct(k, ';')) return k;
    }
    // `(req, res) => res.json(x)`: the expression ends with the line that returns to the statement's depth.
    let k = after;
    while (k < count && !(ctx.startsLine(k) && depth[k] <= depth[params])) k++;
    return k;
  }

  /** `module.exports = handler`, `module.exports = (req, res) => {...}`, `module.exports = function (req, res) {...}`. */
  private scanCommonJsExports(bodies: Map<string, FunctionBody[]>): void {
    const ctx = this.ctx;
    const { count, text, close, depth } = ctx.tokens;
    for (let i = 0; i + 4 < count; i++) {
      if (!ctx.isId(i, 'module') || !ctx.startsLine(i) || depth[i] !== 0) continue;
      if (!ctx.isPunct(i + 1, '.') || !ctx.isId(i + 2, 'exports') || !ctx.isPunct(i + 3, '=') || ctx.isPunct(i + 4, '=')) continue;
      let j = i + 4;
      if (ctx.isId(j) && !ctx.isId(j, 'async') && !ctx.isId(j, 'function') && !ctx.isPunct(j + 1, '(') && !ctx.isPunct(j + 1, '.') && !ctx.isPunct(j + 1, '=')) {
        // `function handler(req, res) {...}` ... `module.exports = handler`
        const list = bodies.get(text[j]);
        if (list === undefined || !list.some((body) => this.isPagesSignature(body.params) && this.hasTwoParameters(body.params))) continue;
        if (this.handlerIsGuarded(bodies, text[j])) continue;
        if (list.some((body) => this.pagesHandlerChangesState(body.start, body.end))) this.report('state-changing', i);
        continue;
      }
      if (ctx.isId(j, 'async')) j++;
      let params = -1;
      if (ctx.isId(j, 'function')) params = ctx.isId(j + 1) ? j + 2 : j + 1;
      else if (ctx.isPunct(j, '(') && close[j] >= 0 && ctx.isPunct(close[j] + 1, '=') && ctx.isPunct(close[j] + 2, '>')) params = j;
      if (params < 0 || !ctx.isPunct(params, '(') || close[params] < 0) continue;
      if (!this.isPagesSignature(params) || !this.hasTwoParameters(params)) continue;
      const end = this.functionEnd(params);
      if (this.guarded(i, end)) continue;
      if (this.pagesHandlerChangesState(i, end)) this.report('state-changing', i);
    }
  }

  // ---- JavaScript: NestJS controllers ----------------------------------------------------------

  /** The decorator that starts at token `at` (`@Name`, `@a.b.Name(...)`), or null. */
  private decoratorAt(at: number): Decorator | null {
    const ctx = this.ctx;
    const { text, close } = ctx.tokens;
    if (!ctx.isPunct(at, '@') || !ctx.isId(at + 1)) return null;
    let k = at + 1;
    for (let n = 0; n < 8 && ctx.isPunct(k + 1, '.') && ctx.isId(k + 2); n++) k += 2;
    const args = ctx.isPunct(k + 1, '(') ? k + 1 : -1;
    const end = args < 0 ? k : close[args] >= 0 ? close[args] : args;
    return { start: at, end, name: text[k], args };
  }

  /** The decorator whose last token is `last`, or null. */
  private decoratorEndingAt(last: number): Decorator | null {
    const ctx = this.ctx;
    const { text, open: openOf } = ctx.tokens;
    let nameAt = last;
    let args = -1;
    if (ctx.isPunct(last, ')')) {
      args = openOf[last];
      if (args < 0) return null;
      nameAt = args - 1;
    }
    if (!ctx.isId(nameAt)) return null;
    let k = nameAt - 1;
    for (let n = 0; n < 8 && ctx.isPunct(k, '.') && ctx.isId(k - 1); n++) k -= 2;
    if (!ctx.isPunct(k, '@')) return null;
    return { start: k, end: last, name: text[nameAt], args };
  }

  /** Path argument of `@Controller(...)` / `@Get(...)`: a string, the first string of an array, or `{ path: '...' }`. */
  private decoratorPath(args: number): string {
    const ctx = this.ctx;
    const { text, close, depth } = ctx.tokens;
    if (args < 0) return '';
    const first = args + 1;
    if (ctx.isString(first)) return text[first];
    if (ctx.isPunct(first, '[') && ctx.isString(first + 1)) return text[first + 1];
    if (ctx.isPunct(first, '{') && close[first] >= 0) {
      for (let k = first + 1; k < Math.min(close[first], first + 1 + TOKEN_WINDOW); k++) {
        if (depth[k] === depth[first] + 1 && ctx.isId(k, 'path') && ctx.isPunct(k + 1, ':') && ctx.isString(k + 2)) return text[k + 2];
      }
    }
    return '';
  }

  private isPublicDecorator(decorator: Decorator): boolean {
    return EXPLICIT_PUBLIC.has(decorator.name);
  }

  /**
   * `@Controller('admin') class AdminController { @Delete(':id') remove() {...} }`. Only classes decorated with
   * `@Controller` are read; the route path is the controller prefix followed by the method path.
   */
  private scanNestControllers(globalGuard: boolean): void {
    const ctx = this.ctx;
    const { count, text, close } = ctx.tokens;
    for (let c = 0; c < count; c++) {
      if (!ctx.isId(c, 'class') || ctx.isPunct(c - 1, '.') || ctx.isPunct(c + 1, ':')) continue;
      let previous = c - 1;
      for (let n = 0; n < 4 && ctx.isId(previous) && CLASS_MODIFIERS.has(text[previous]); n++) previous--;
      const decorators: Decorator[] = [];
      while (decorators.length < MAX_DECORATORS) {
        const decorator = this.decoratorEndingAt(previous);
        if (decorator === null) break;
        decorators.push(decorator);
        previous = decorator.start - 1;
      }
      const controller = decorators.find((decorator) => decorator.name === 'Controller');
      if (controller === undefined) continue;
      // `class Name<T> extends Base implements A, B {`: the body opens within a few tokens.
      let body = -1;
      for (let k = c + 1; k < Math.min(count, c + 1 + MAX_ROUTER_GUARDS); k++) {
        if (ctx.isPunct(k, '{')) {
          body = k;
          break;
        }
        if (ctx.isPunct(k, ';') || ctx.isPunct(k, '@') || ctx.isPunct(k, '}')) break;
      }
      if (body < 0 || close[body] < 0) continue;
      const prefix = this.decoratorPath(controller.args);
      const className = ctx.isId(c + 1) ? text[c + 1] : '';
      const classGuarded = globalGuard || this.guarded(decorators[decorators.length - 1].start, c) ||
        decorators.some((decorator) => NEST_GUARD_DECORATORS.has(decorator.name));
      const classPublic = decorators.some((decorator) => this.isPublicDecorator(decorator));

      // Sınıf gövdesinin üst düzeyi: dekoratör grupları ve ardından gelen üye; iç ayraçlar atlanır.
      const bodyEnd = close[body];
      let group: Decorator[] = [];
      let k = body + 1;
      while (k < bodyEnd) {
        const decorator = this.decoratorAt(k);
        if (decorator !== null) {
          if (group.length < MAX_DECORATORS) group.push(decorator);
          k = decorator.end + 1;
          continue;
        }
        const memberStart = k;
        let memberEnd = bodyEnd - 1;
        let m = k;
        while (m < bodyEnd) {
          if (ctx.isPunct(m, '{') && !(m > memberStart && TYPE_POSITION.has(text[m - 1]) && !ctx.isString(m - 1))) {
            memberEnd = close[m] >= 0 ? close[m] : bodyEnd - 1;
            break;
          }
          if (ctx.isPunct(m, ';')) {
            memberEnd = m;
            break;
          }
          if (m > memberStart && ctx.isPunct(m, '@')) {
            memberEnd = m - 1;
            break;
          }
          if ((ctx.isPunct(m, '(') || ctx.isPunct(m, '[') || ctx.isPunct(m, '{')) && close[m] >= 0) m = close[m] + 1;
          else m++;
        }
        if (group.length > 0) this.nestMember(group, memberEnd, prefix, className, classGuarded, classPublic);
        group = [];
        k = memberEnd + 1;
      }
    }
  }

  private nestMember(group: Decorator[], memberEnd: number, prefix: string, className: string, classGuarded: boolean, classPublic: boolean): void {
    let check: RouteCheck | null = null;
    let at = -1;
    for (const decorator of group) {
      if (decorator.args < 0 || !NEST_ROUTE_DECORATORS.has(decorator.name)) continue;
      const candidate = classifyRoute(asciiLower(decorator.name), `${prefix}/${this.decoratorPath(decorator.args)}`, className);
      if (at < 0) at = decorator.start;
      if (candidate !== null && (check === null || CHECK_RANK[candidate] > CHECK_RANK[check])) check = candidate;
    }
    if (check === null) return;
    // `@Public()` korumayı bilerek kaldırır: yönetici yolunda yine de bildirilir.
    if (classPublic || group.some((decorator) => this.isPublicDecorator(decorator))) {
      if (check === 'admin') this.report(check, at);
      return;
    }
    if (classGuarded || group.some((decorator) => NEST_GUARD_DECORATORS.has(decorator.name))) return;
    if (this.guarded(group[0].start, memberEnd + 1)) return;
    this.report(check, at);
  }

  // ---- JavaScript: Hapi / Fastify route objects ------------------------------------------------

  /** `server.route({ method, path, handler, options })` and `server.route([{...}, {...}])`. */
  private scanRouteObjects(bodies: Map<string, FunctionBody[]>, globalGuard: boolean): void {
    const ctx = this.ctx;
    const { count, text, close } = ctx.tokens;
    for (let i = 2; i + 2 < count; i++) {
      if (!ctx.isId(i, 'route') || !ctx.isPunct(i - 1, '.') || !ctx.isPunct(i + 1, '(') || !ctx.isId(i - 2)) continue;
      const receiver = text[i - 2];
      if (!this.isRouter(receiver) && !this.servers.has(receiver)) continue;
      const argument = i + 2;
      if (ctx.isPunct(argument, '{')) {
        this.routeObject(argument, receiver, bodies, globalGuard);
      } else if (ctx.isPunct(argument, '[') && close[argument] >= 0) {
        let k = argument + 1;
        while (k < close[argument]) {
          if (ctx.isPunct(k, '{') && close[k] >= 0) {
            this.routeObject(k, receiver, bodies, globalGuard);
            k = close[k] + 1;
          } else if ((ctx.isPunct(k, '(') || ctx.isPunct(k, '[')) && close[k] >= 0) {
            k = close[k] + 1;
          } else {
            k++;
          }
        }
      }
    }
  }

  private routeObject(open: number, receiver: string, bodies: Map<string, FunctionBody[]>, globalGuard: boolean): void {
    const ctx = this.ctx;
    const { text, close } = ctx.tokens;
    const end = close[open];
    if (end < 0) return;
    let methods: string[] | null = null;
    let path: string | null = null;
    let handler = '';
    let k = open + 1;
    while (k < end) {
      if ((ctx.isId(k) || ctx.isString(k)) && ctx.isPunct(k + 1, ':') && k + 2 < end) {
        const key = text[k];
        const value = k + 2;
        if (key === 'method') {
          if (ctx.isString(value)) {
            methods = [asciiLower(text[value])];
          } else if (ctx.isPunct(value, '[') && close[value] >= 0) {
            methods = [];
            for (let m = value + 1; m < close[value] && methods.length < MAX_DECORATORS; m++) {
              if (ctx.isString(m)) methods.push(asciiLower(text[m]));
            }
          } else {
            // Yöntem bir değişkense bilinmez; durum değiştirebileceği varsayılır.
            methods = ['all'];
          }
        } else if ((key === 'path' || key === 'url') && ctx.isString(value) && text[value].startsWith('/')) {
          path = text[value];
        } else if (key === 'handler' && ctx.isId(value) && (ctx.isPunct(value + 1, ',') || value + 1 === end)) {
          handler = text[value];
        }
        k = value;
        continue;
      }
      if ((ctx.isPunct(k, '(') || ctx.isPunct(k, '[') || ctx.isPunct(k, '{')) && close[k] >= 0) k = close[k] + 1;
      else k++;
    }
    if (methods === null || path === null) return;
    const check = strongestCheck(methods.map((method) => (method === '*' ? 'all' : method)), path, receiver);
    if (check === null) return;
    // `auth: false` kimlik doğrulamayı bilerek kapatır: yönetici yolunda yine de bildirilir.
    if (ctx.anySequenceIn(auth.explicitPublicSequences, open, end + 1)) {
      if (check === 'admin') this.report(check, open);
      return;
    }
    if (globalGuard || this.guarded(open, end + 1) || (handler !== '' && this.handlerIsGuarded(bodies, handler))) return;
    this.report(check, open);
  }

  // ---- Python: Flask / FastAPI decorators, Flask add_url_rule, Django urlpatterns ----------------

  /** `methods=[...]` of the call whose argument list opens at `open`, lower-cased, or an empty list. */
  private listedMethods(open: number, limit: number): string[] {
    const ctx = this.ctx;
    const { text } = ctx.tokens;
    const listed: string[] = [];
    const end = Math.min(this.argumentsEnd(open), limit);
    for (let k = open + 1; k < end; k++) {
      if (!ctx.isId(k, 'methods') || !ctx.isPunct(k + 1, '=')) continue;
      for (let m = k + 2; m < end && m < k + 2 + MAX_DECORATORS; m++) {
        if (ctx.isString(m)) listed.push(asciiLower(text[m]));
        else if (ctx.isPunct(m, ']') || ctx.isPunct(m, ')')) break;
      }
      break;
    }
    return listed;
  }

  /** Name of a view passed as `name` or `Name.as_view(...)`, or ''. */
  private viewName(at: number): string {
    const ctx = this.ctx;
    if (!ctx.isId(at)) return '';
    if (ctx.isPunct(at + 1, ',') || ctx.isPunct(at + 1, ')')) return ctx.tokens.text[at];
    if (ctx.isPunct(at + 1, '.') && ctx.isId(at + 2, 'as_view') && ctx.isPunct(at + 3, '(')) return ctx.tokens.text[at];
    return '';
  }

  /** `include(...)`, `admin.site.urls`, `router.urls`: a list of patterns, not a view. */
  private isMount(at: number): boolean {
    const ctx = this.ctx;
    if (ctx.isId(at, 'include') && ctx.isPunct(at + 1, '(')) return true;
    if (!ctx.isId(at)) return false;
    let k = at;
    for (let n = 0; n < 8 && ctx.isPunct(k + 1, '.') && ctx.isId(k + 2); n++) k += 2;
    return k > at && ctx.isId(k, 'urls') && (ctx.isPunct(k + 1, ',') || ctx.isPunct(k + 1, ')'));
  }

  /** `true` when a view (function or class, decorators included) shows that it changes state. */
  private viewChangesState(definition: ViewDefinition): boolean {
    if (definition.changesState < 0) definition.changesState = this.computeChangesState(definition) ? 1 : 0;
    return definition.changesState === 1;
  }

  private viewIsPublic(definition: ViewDefinition): boolean {
    if (definition.explicitlyPublic < 0) {
      definition.explicitlyPublic = this.ctx.anySequenceIn(EXPLICIT_PUBLIC_NAMES, definition.start, definition.end) ? 1 : 0;
    }
    return definition.explicitlyPublic === 1;
  }

  private computeChangesState(definition: ViewDefinition): boolean {
    const ctx = this.ctx;
    const { text } = ctx.tokens;
    for (let k = definition.start; k < Math.min(definition.end, definition.start + MAX_HANDLER_TOKENS); k++) {
      if (ctx.isString(k)) {
        if (STATE_CHANGING_LITERALS.has(text[k])) return true;
      } else if (ctx.isId(k)) {
        if (DJANGO_STATE_CHANGING_NAMES.has(text[k])) return true;
        if (definition.isClass && text[k] === 'def' && ctx.isId(k + 1) && VIEW_STATE_CHANGING_METHODS.has(text[k + 1])) return true;
      }
    }
    return false;
  }

  private scanDecorators(): void {
    const ctx = this.ctx;
    const { count, text, depth, close } = ctx.tokens;
    // İfade başlangıçları: satırın ilk belirteci ve hiçbir ayracın içinde değil.
    const statements: number[] = [];
    const statementIndex = new Map<number, number>();
    const column: number[] = [];
    for (let i = 0; i < count; i++) {
      if (!ctx.startsLine(i) || depth[i] !== 0) continue;
      statementIndex.set(i, statements.length);
      statements.push(i);
      column.push(ctx.tokens.column[i]);
    }

    /** End (exclusive token) of the block that the header at statement `hi` opens. */
    const blockEnd = (hi: number): number => {
      let k = hi + 1;
      while (k < statements.length && k - hi < MAX_BODY_STATEMENTS && column[k] > column[hi]) k++;
      return k < statements.length ? statements[k] : count;
    };

    /** Token range `[first decorator, end of the decorated function)` for the decorator at statement `s`. */
    const extentOf = (s: number): [number, number] => {
      let lo = s;
      while (lo > 0 && s - lo < MAX_DECORATORS && ctx.isPunct(statements[lo - 1], '@')) lo--;
      let hi = s + 1;
      while (hi < statements.length && hi - s < MAX_DECORATORS && ctx.isPunct(statements[hi], '@')) hi++;
      if (hi >= statements.length) return [statements[lo], count];
      const header = statements[hi];
      if (!ctx.isId(header, 'def') && !ctx.isId(header, 'async') && !ctx.isId(header, 'class')) return [statements[lo], header];
      return [statements[lo], blockEnd(hi)];
    };

    // `def name`, `async def name`, `class Name`: views that add_url_rule and urlpatterns can point at.
    const definitions = new Map<string, ViewDefinition[]>();
    for (let s = 0; s < statements.length; s++) {
      const t = statements[s];
      let nameAt = -1;
      if ((ctx.isId(t, 'def') || ctx.isId(t, 'class')) && ctx.isId(t + 1)) nameAt = t + 1;
      else if (ctx.isId(t, 'async') && ctx.isId(t + 1, 'def') && ctx.isId(t + 2)) nameAt = t + 2;
      if (nameAt < 0) continue;
      let lo = s;
      while (lo > 0 && s - lo < MAX_DECORATORS && ctx.isPunct(statements[lo - 1], '@')) lo--;
      const definition: ViewDefinition = { start: statements[lo], end: blockEnd(s), isClass: ctx.isId(t, 'class'), changesState: -1, explicitlyPublic: -1 };
      const list = definitions.get(text[nameAt]);
      if (list === undefined) definitions.set(text[nameAt], [definition]);
      else if (list.length < MAX_FUNCTION_BODIES) list.push(definition);
    }
    const definitionsGuarded = (list: ViewDefinition[]): boolean => list.every((d) => this.guarded(d.start, d.end));

    const guardedReceivers = new Set<string>();
    const sites: Array<{ token: number; methods: string[]; path: string; receiver: string; guarded: boolean }> = [];

    for (let i = 0; i < count; i++) {
      // `router = APIRouter(dependencies=[Depends(verify_token)])`, `app.include_router(r, dependencies=[...])`
      if (ctx.isId(i, 'dependencies') && ctx.isPunct(i + 1, '=') && depth[i] > 0) {
        let open = i - 1;
        while (open >= 0 && i - open < MAX_ROUTER_GUARDS && !(ctx.isPunct(open, '(') && (close[open] < 0 || close[open] > i))) open--;
        if (open < 1 || !ctx.isPunct(open, '(') || !this.guarded(open + 1, this.argumentsEnd(open))) continue;
        if (ctx.isId(open - 1, 'include_router')) {
          for (const name of this.directArguments(open)) guardedReceivers.add(name);
        } else {
          let first = open - 1;
          while (first > 0 && open - first < MAX_DECORATORS && !ctx.startsLine(first)) first--;
          if (ctx.isId(first) && ctx.isPunct(first + 1, '=')) guardedReceivers.add(text[first]);
        }
        continue;
      }
      // Flask: `app.add_url_rule('/x', view_func=view, methods=[...])`, aynı `@app.route` mantığıyla.
      if (ctx.isId(i, 'add_url_rule') && ctx.isPunct(i - 1, '.') && ctx.isId(i - 2) && ctx.isPunct(i + 1, '(')) {
        const open = i + 1;
        const receiver = text[i - 2];
        if (!this.isRouter(receiver) || !ctx.isString(open + 1) || !text[open + 1].startsWith('/')) continue;
        const end = Math.min(this.argumentsEnd(open), open + 1 + TOKEN_WINDOW);
        let view = -1;
        let position = 0;
        for (let k = open + 1; k < end; k++) {
          if (depth[k] !== depth[open] + 1) continue;
          if (ctx.isId(k, 'view_func') && ctx.isPunct(k + 1, '=')) {
            view = k + 2;
            break;
          }
          if (ctx.isPunct(k, ',')) {
            position++;
            if (position === 2) view = k + 1;
          }
        }
        const name = view >= 0 ? this.viewName(view) : '';
        const linked = name === '' ? undefined : definitions.get(name);
        let methods = this.listedMethods(open, end);
        if (methods.length === 0) {
          // `MethodView`: yöntemleri sınıfın tanımladığı işlevlerden gelir.
          methods = linked !== undefined && linked.some((d) => d.isClass && this.viewChangesState(d)) ? ['route', 'post'] : ['route'];
        }
        const guarded = this.guarded(open + 1, this.argumentsEnd(open)) || (linked !== undefined && definitionsGuarded(linked));
        sites.push({ token: i - 2, methods, path: text[open + 1], receiver, guarded });
        continue;
      }
      if (!ctx.isPunct(i, '@') || !ctx.startsLine(i) || !ctx.isId(i + 1)) continue;
      const statement = statementIndex.get(i);
      if (statement === undefined) continue;
      let j = i + 1;
      const names = [text[j]];
      j++;
      while (names.length < 8 && ctx.isPunct(j, '.') && ctx.isId(j + 1)) {
        names.push(text[j + 1]);
        j += 2;
      }
      if (names.length < 2) continue;
      const method = names[names.length - 1];
      const receiver = names[names.length - 2];
      if (!this.isRouter(receiver)) continue;
      if (method === 'before_request') {
        // Flask: `@bp.before_request` işlevi kimlik denetimi yapıyorsa o blueprint korunur.
        const [from, to] = extentOf(statement);
        if (this.guarded(from, to)) guardedReceivers.add(receiver);
        continue;
      }
      if (!PY_ROUTE_METHODS.has(method) || !ctx.isPunct(j, '(') || !ctx.isString(j + 1) || !text[j + 1].startsWith('/')) continue;
      let methods = [method];
      if (method === 'route' || method === 'api_route') {
        const listed = this.listedMethods(j, count);
        if (listed.length > 0) methods = listed;
      }
      const [from, to] = extentOf(statement);
      sites.push({ token: i, methods, path: text[j + 1], receiver, guarded: this.guarded(from, to) });
    }

    // Dosyada kimlik doğrulamaya dair hiçbir iz yoksa salt okunur yollar da bildirilir.
    const fileShowsNoGuard = this.evidence[count] === 0;
    for (const site of sites) {
      let check = strongestCheck(site.methods, site.path, site.receiver);
      if (check === null && fileShowsNoGuard && !isPublicPath(site.path)) check = 'unguarded';
      if (check === null || guardedReceivers.has(site.receiver)) continue;
      if (site.guarded) continue;
      this.report(check, site.token);
    }

    // Django: `urlpatterns = [...]`, `urlpatterns += [...]`, `urlpatterns.append(...)`.
    for (let s = 0; s < statements.length; s++) {
      const t = statements[s];
      if (!ctx.isId(t, 'urlpatterns')) continue;
      const next = s + 1 < statements.length ? statements[s + 1] : count;
      if (ctx.isPunct(t + 1, '=') && !ctx.isPunct(t + 2, '=')) this.djangoPatterns(t + 2, next, definitions, fileShowsNoGuard);
      else if (ctx.isPunct(t + 1, '+') && ctx.isPunct(t + 2, '=')) this.djangoPatterns(t + 3, next, definitions, fileShowsNoGuard);
      else if (ctx.isPunct(t + 1, '.') && (ctx.isId(t + 2, 'append') || ctx.isId(t + 2, 'extend') || ctx.isId(t + 2, 'insert')) && ctx.isPunct(t + 3, '(')) {
        this.djangoPatterns(t + 4, this.argumentsEnd(t + 3), definitions, fileShowsNoGuard);
      }
    }
  }

  /**
   * `path('admin/x/', view)`, `re_path(r'^...$', view)` and `url(...)` calls in `[from, to)`. A view defined in the
   * same file is read (its guards, whether it changes state, an explicit public marker); otherwise the path alone
   * decides, as for an Express handler of another file. An inline `include([...])` passes its prefix on.
   */
  private djangoPatterns(from: number, to: number, definitions: Map<string, ViewDefinition[]>, fileShowsNoGuard: boolean): void {
    const ctx = this.ctx;
    const { text } = ctx.tokens;
    const mounts: Array<{ end: number; prefix: string }> = [];
    for (let k = from; k < Math.min(to, ctx.tokens.count); k++) {
      if (!ctx.isId(k) || !DJANGO_ROUTE_FUNCTIONS.has(text[k]) || !ctx.isPunct(k + 1, '(') || ctx.isPunct(k - 1, '.')) continue;
      if (!ctx.isString(k + 2) || !ctx.isPunct(k + 3, ',')) continue;
      while (mounts.length > 0 && mounts[mounts.length - 1].end < k) mounts.pop();
      const path = (mounts.length > 0 ? mounts[mounts.length - 1].prefix : '') + djangoPath(text[k + 2]);
      const open = k + 1;
      const end = this.argumentsEnd(open);
      const view = k + 4;
      if (this.isMount(view)) {
        // Derin iç içe `include` öneki sınırsız uzamasın: belli bir derinlikten sonra önek büyümez.
        mounts.push({ end, prefix: mounts.length < MAX_DECORATORS ? path : mounts[mounts.length - 1].prefix });
        continue;
      }
      const name = this.viewName(view);
      const linked = name === '' ? undefined : definitions.get(name);
      const methods = linked !== undefined && linked.some((d) => this.viewChangesState(d)) ? ['route', 'post'] : ['route'];
      let check = strongestCheck(methods, path, '');
      if (check === null && linked !== undefined && fileShowsNoGuard && !isPublicPath(path)) check = 'unguarded';
      if (check === null) continue;
      // `AllowAny`, `@login_not_required`: bilerek herkese açık; yönetici yolunda yine de bildirilir.
      const explicitlyPublic = ctx.anySequenceIn(EXPLICIT_PUBLIC_NAMES, open, end) ||
        (linked !== undefined && linked.some((d) => this.viewIsPublic(d)));
      if (explicitlyPublic) {
        if (check === 'admin') this.report(check, k);
        continue;
      }
      if (this.guarded(open + 1, end)) continue;
      if (linked !== undefined && linked.every((d) => this.guarded(d.start, d.end))) continue;
      this.report(check, k);
    }
  }

  run(): void {
    if (this.ctx.language === 'python') {
      this.scanDecorators();
    } else {
      const bodies = this.functionBodies();
      const globalGuard = this.ctx.anySequenceIn(auth.globalGuardSequences, 0, this.ctx.tokens.count);
      this.scanExpress(bodies);
      this.scanNextHandlers(bodies);
      this.scanCommonJsExports(bodies);
      this.scanNestControllers(globalGuard);
      this.scanRouteObjects(bodies, globalGuard);
    }
  }
}

/** Runs the `route` rules for the language of `ctx`. */
export function scanRoutes(ctx: ScanContext): void {
  new RouteScanner(ctx).run();
}
