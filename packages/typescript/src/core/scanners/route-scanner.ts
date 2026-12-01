/**
 * Rule engine for the `route` rule kind (missing-auth detector).
 *
 * It finds route registrations (Express-style `app.get('/path', ...)`, Flask/FastAPI decorators and
 * Next.js handler exports), decides from the method and the path whether the route needs a guard, and
 * reports it when no authentication-looking identifier is visible in the route's own code or in a
 * router-level guard of the same file. It cannot see guards that live in another file, and it cannot
 * tell whether a visible guard is correct.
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
const CHECK_RANK: Record<RouteCheck, number> = { 'object-reference': 1, 'state-changing': 2, admin: 3 };
const PARAM_COLON = /^:([A-Za-z0-9_]+)/u;
const PARAM_ANGLE = /^<(?:[A-Za-z0-9_]+:)?([A-Za-z0-9_]+)>$/u;
const PARAM_BRACE = /^\{([A-Za-z0-9_]+)(?::[^}]*)?\}$/u;
const UPPERCASE = /[A-Z]/g;
const PAGES_REQUEST_NAMES = new Set(['req', 'request']);
const PAGES_RESPONSE_NAMES = new Set(['res', 'response']);

const auth = STATIC_DETECTOR_DATA.auth;
const GUARD_IDENTIFIER = new RegExp(auth.guardIdentifier, 'u');
const GUARD_STRINGS = new Set(auth.guardStrings);
const ADMIN_SEGMENTS = new Set(auth.adminSegments);
const PUBLIC_SEGMENTS = new Set(auth.publicSegments);
const SENSITIVE_SEGMENTS = new Set(auth.sensitiveSegments);
const STATE_CHANGING = new Set(auth.stateChangingMethods);
const JS_ROUTE_METHODS = new Set(auth.jsRouteMethods);
const PY_ROUTE_METHODS = new Set(auth.pythonRouteMethods);
const NEXT_METHODS = new Set(auth.nextMethods);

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

/**
 * Decides which check, if any, a route with this method and path calls for. A router whose name
 * contains `admin` (`adminRouter`, `admin_bp`) makes every route on it an admin route.
 */
export function classifyRoute(method: string, path: string, receiver: string): RouteCheck | null {
  const segments = asciiLower(path).split('/').filter((segment) => segment !== '');
  if (segments.some((segment) => ADMIN_SEGMENTS.has(segment)) || asciiLower(receiver).includes('admin')) return 'admin';
  if (method === 'use') return null;
  if (STATE_CHANGING.has(method)) return segments.some((segment) => PUBLIC_SEGMENTS.has(segment)) ? null : 'state-changing';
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

class RouteScanner {
  /** `evidence[i]` = number of guard-looking tokens before token `i`. */
  private readonly evidence: number[];
  private readonly guardCache = new Map<string, boolean>();

  constructor(private readonly ctx: ScanContext) {
    const { count, kind, text } = ctx.tokens;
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
  }

  private isGuardName(name: string): boolean {
    const cached = this.guardCache.get(name);
    if (cached !== undefined) return cached;
    const result = GUARD_IDENTIFIER.test(asciiLower(name).split('_').join(''));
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
    if (rule !== undefined) this.ctx.report(rule, at);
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
  private functionBodies(): Map<string, [number, number]> {
    const ctx = this.ctx;
    const { count, text, close } = ctx.tokens;
    const bodies = new Map<string, [number, number]>();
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
          if (close[k] >= 0 && !bodies.has(name)) bodies.set(name, [i, close[k]]);
          break;
        }
        if (ctx.isPunct(k, ';')) break;
      }
    }
    return bodies;
  }

  private scanExpress(): void {
    const ctx = this.ctx;
    const { count, text, open: openOf } = ctx.tokens;
    const bodies = this.functionBodies();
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
      if (path !== null) chainedPaths.set(open, { path, receiver });
      if (method === 'use' && this.guarded(open + 1, this.argumentsEnd(open))) {
        if (routerGuards.length < MAX_ROUTER_GUARDS) routerGuards.push({ receiver, prefix: path, token: i });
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
      if (handlers.some((name) => {
        const body = bodies.get(name);
        return (body !== undefined && this.guarded(body[0], body[1])) || (site.method === 'use' && guardedReceivers.has(name));
      })) continue;
      this.report(check, site.token);
    }
  }

  // ---- JavaScript: Next.js handler exports -----------------------------------------------------

  private scanNextHandlers(): void {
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
      if (ctx.isId(j, 'async')) j++;
      let method: string | null = null;
      let pagesHandler = false;
      if (ctx.isId(j, 'function')) {
        const named = ctx.isId(j + 1);
        const params = named ? j + 2 : j + 1;
        if (!isDefault && named && NEXT_METHODS.has(text[j + 1])) {
          method = text[j + 1];
        } else if (isDefault && ctx.isPunct(params, '(') && ctx.isId(params + 1) && PAGES_REQUEST_NAMES.has(text[params + 1])) {
          const closing = close[params] >= 0 ? Math.min(close[params], params + MAX_DECORATORS * 2) : params + 1;
          for (let k = params + 2; k < closing; k++) {
            if (ctx.isId(k) && PAGES_RESPONSE_NAMES.has(text[k])) pagesHandler = true;
          }
        }
      } else if (!isDefault && (ctx.isId(j, 'const') || ctx.isId(j, 'let')) && ctx.isId(j + 1) && NEXT_METHODS.has(text[j + 1]) && ctx.isPunct(j + 2, '=')) {
        method = text[j + 1];
      }
      if (method === null && !pagesHandler) continue;
      if (this.guarded(i, end)) continue;
      if (pagesHandler) {
        // Yöntem bilinmiyor: yalnızca GET'e izin verdiği görülmüyorsa durum değiştiren işleyici sayılır.
        let changesState = false;
        let readsOnly = false;
        for (let k = i; k < Math.min(end, i + MAX_HANDLER_TOKENS); k++) {
          if (!ctx.isString(k)) continue;
          if (text[k] === 'GET') readsOnly = true;
          else if (text[k] === 'POST' || text[k] === 'PUT' || text[k] === 'PATCH' || text[k] === 'DELETE') changesState = true;
        }
        if (changesState || !readsOnly) this.report('state-changing', i);
      } else if (method !== 'GET') {
        this.report('state-changing', i);
      }
    }
  }

  // ---- Python: Flask / FastAPI decorators ------------------------------------------------------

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

    /** Token range `[first decorator, end of the decorated function)` for the decorator at statement `s`. */
    const extentOf = (s: number): [number, number] => {
      let lo = s;
      while (lo > 0 && s - lo < MAX_DECORATORS && ctx.isPunct(statements[lo - 1], '@')) lo--;
      let hi = s + 1;
      while (hi < statements.length && hi - s < MAX_DECORATORS && ctx.isPunct(statements[hi], '@')) hi++;
      if (hi >= statements.length) return [statements[lo], count];
      const header = statements[hi];
      if (!ctx.isId(header, 'def') && !ctx.isId(header, 'async') && !ctx.isId(header, 'class')) return [statements[lo], header];
      let k = hi + 1;
      while (k < statements.length && k - hi < MAX_BODY_STATEMENTS && column[k] > column[hi]) k++;
      return [statements[lo], k < statements.length ? statements[k] : count];
    };

    const guardedReceivers = new Set<string>();
    const sites: Array<{ token: number; statement: number; methods: string[]; path: string; receiver: string }> = [];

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
      if (method === 'before_request') {
        // Flask: `@bp.before_request` işlevi kimlik denetimi yapıyorsa o blueprint korunur.
        const [from, to] = extentOf(statement);
        if (this.guarded(from, to)) guardedReceivers.add(receiver);
        continue;
      }
      if (!PY_ROUTE_METHODS.has(method) || !ctx.isPunct(j, '(') || !ctx.isString(j + 1) || !text[j + 1].startsWith('/')) continue;
      let methods = [method];
      if (method === 'route' || method === 'api_route') {
        const listed: string[] = [];
        const end = this.argumentsEnd(j);
        for (let k = j + 2; k < end; k++) {
          if (!ctx.isId(k, 'methods') || !ctx.isPunct(k + 1, '=')) continue;
          for (let m = k + 2; m < end && m < k + 2 + MAX_DECORATORS; m++) {
            if (ctx.isString(m)) listed.push(asciiLower(text[m]));
            else if (ctx.isPunct(m, ']') || ctx.isPunct(m, ')')) break;
          }
          break;
        }
        if (listed.length > 0) methods = listed;
      }
      sites.push({ token: i, statement, methods, path: text[j + 1], receiver });
    }

    for (const site of sites) {
      let check: RouteCheck | null = null;
      for (const method of site.methods) {
        const candidate = classifyRoute(method, site.path, site.receiver);
        if (candidate !== null && (check === null || CHECK_RANK[candidate] > CHECK_RANK[check])) check = candidate;
      }
      if (check === null || guardedReceivers.has(site.receiver)) continue;
      const [from, to] = extentOf(site.statement);
      if (this.guarded(from, to)) continue;
      this.report(check, site.token);
    }
  }

  run(): void {
    if (this.ctx.language === 'python') {
      this.scanDecorators();
    } else {
      this.scanExpress();
      this.scanNextHandlers();
    }
  }
}

/** Runs the `route` rules for the language of `ctx`. */
export function scanRoutes(ctx: ScanContext): void {
  new RouteScanner(ctx).run();
}
