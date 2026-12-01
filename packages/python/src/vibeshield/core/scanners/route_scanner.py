"""Rule engine for the ``route`` rule kind (missing-auth detector).

It finds route registrations (Express-style ``app.get('/path', ...)``, Flask/FastAPI decorators and
Next.js handler exports), decides from the method and the path whether the route needs a guard, and
reports it when no authentication-looking identifier is visible in the route's own code or in a
router-level guard of the same file. It cannot see guards that live in another file, and it cannot
tell whether a visible guard is correct.

Only objects that look like a router are considered: a name assigned from a framework constructor
in the same file (``express()``, ``Router()``, ``Flask(...)``, ``APIRouter(...)``, ...) or a conventional name
(``app``, ``router``, ``server``, names ending in ``Router`` / ``_bp`` / ``app``). ``axios.post('/x')`` is not a route.

TypeScript tarafı (``route-scanner.ts``) bu dosyanın karşılığıdır; ikisi aynı kararları vermek zorundadır.
"""
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .rules import STATIC_DETECTOR_DATA
from .scan_context import TOKEN_WINDOW, ScanContext
from .source_lexer import TOKEN_IDENTIFIER, TOKEN_STRING

_MAX_ROUTER_GUARDS = 64
_MAX_DECORATORS = 16
_MAX_BODY_STATEMENTS = 2000
_MAX_HANDLER_TOKENS = 2000
_MAX_FUNCTION_BODIES = 4
_CHECK_RANK = {"unguarded": 0, "object-reference": 1, "state-changing": 2, "admin": 3}
_PARAM_PATTERNS = (
    re.compile(r"^:([A-Za-z0-9_]+)"),
    re.compile(r"^<(?:[A-Za-z0-9_]+:)?([A-Za-z0-9_]+)>\Z"),
    re.compile(r"^\{([A-Za-z0-9_]+)(?::[^}]*)?\}\Z"),
)
_ASCII_LOWER = {code: code + 32 for code in range(65, 91)}
_PAGES_REQUEST_NAMES = frozenset(("req", "request"))
_PAGES_RESPONSE_NAMES = frozenset(("res", "response"))
_STATE_CHANGING_LITERALS = frozenset(("POST", "PUT", "PATCH", "DELETE"))

_auth = STATIC_DETECTOR_DATA["auth"]
_GUARD_IDENTIFIER = re.compile(_auth["guardIdentifier"])
_GUARD_IDENTIFIER_BY_LANGUAGE = {
    "javascript": re.compile(_auth["guardIdentifierByLanguage"]["javascript"]),
    "python": re.compile(_auth["guardIdentifierByLanguage"]["python"]),
}
_GUARD_NEGATION = re.compile(_auth["guardNegation"])
_GUARD_STRINGS = frozenset(_auth["guardStrings"])
_ADMIN_SEGMENTS = frozenset(_auth["adminSegments"])
_PUBLIC_SEGMENTS = frozenset(_auth["publicSegments"])
_SENSITIVE_SEGMENTS = frozenset(_auth["sensitiveSegments"])
_STATE_CHANGING = frozenset(_auth["stateChangingMethods"])
_JS_ROUTE_METHODS = frozenset(_auth["jsRouteMethods"])
_PY_ROUTE_METHODS = frozenset(_auth["pythonRouteMethods"])
_NEXT_METHODS = frozenset(_auth["nextMethods"])
_FRAMEWORK_CONSTRUCTORS = frozenset(_auth["frameworkConstructors"])
_CONVENTIONAL_RECEIVERS = frozenset(_auth["conventionalReceivers"])
_CONVENTIONAL_SUFFIXES = tuple(_auth["conventionalReceiverSuffixes"])
_ROUTE_RULES: Dict[str, Dict[str, Any]] = {
    rule["pattern"]["check"]: rule for rule in STATIC_DETECTOR_DATA["rules"] if rule["pattern"]["kind"] == "route"
}

#: (first token, last token, parameter list) of one function definition
_FunctionBody = Tuple[int, int, int]


def _ascii_lower(text: str) -> str:
    """Lower-cases ASCII letters only, so both implementations agree on every input."""
    return text.translate(_ASCII_LOWER)


def _parameter_name(segment: str) -> Optional[str]:
    for pattern in _PARAM_PATTERNS:
        match = pattern.search(segment)
        if match is not None:
            return match.group(1)
    return None


def _is_id_like(name: str) -> bool:
    plain = _ascii_lower(name).replace("_", "")
    return plain == "id" or plain.endswith("id") or plain == "uuid" or plain == "pk"


def _is_public_path(path: str) -> bool:
    return any(segment in _PUBLIC_SEGMENTS for segment in _ascii_lower(path).split("/"))


def classify_route(method: str, path: str, receiver: str) -> Optional[str]:
    """Decides which check, if any, a route with this method and path calls for. A router whose name
    contains ``admin`` (``adminRouter``, ``admin_bp``) makes every route on it an admin route."""
    segments = [segment for segment in _ascii_lower(path).split("/") if segment != ""]
    if any(segment in _ADMIN_SEGMENTS for segment in segments) or "admin" in _ascii_lower(receiver):
        return "admin"
    if method == "use":
        return None
    if method in _STATE_CHANGING:
        return None if _is_public_path(path) else "state-changing"
    if method != "get" and method != "head" and method != "route":
        return None
    id_parameter = False
    sensitive = False
    for segment in path.split("/"):
        name = _parameter_name(segment)
        if name is not None:
            id_parameter = id_parameter or _is_id_like(name)
        elif _ascii_lower(segment) in _SENSITIVE_SEGMENTS:
            sensitive = True
    return "object-reference" if id_parameter and sensitive else None


class _RouteScanner:
    def __init__(self, ctx: ScanContext) -> None:
        self.ctx = ctx
        tokens = ctx.tokens
        count, kind, text = tokens.count, tokens.kind, tokens.text
        self._language_guard = _GUARD_IDENTIFIER_BY_LANGUAGE[ctx.language]
        marks = bytearray(count)
        for sequence in _auth["guardSequences"]:
            for at in ctx.occurrences(sequence):
                marks[at] = 1
        self._guard_cache: Dict[str, bool] = {}
        is_guard_name = self._is_guard_name
        #: ``evidence[i]`` = number of guard-looking tokens before token ``i``.
        evidence = [0] * (count + 1)
        total = 0
        for i in range(count):
            token_kind = kind[i]
            if (
                marks[i]
                or (token_kind == TOKEN_IDENTIFIER and is_guard_name(text[i]))
                or (token_kind == TOKEN_STRING and _ascii_lower(text[i]) in _GUARD_STRINGS)
            ):
                total += 1
            evidence[i + 1] = total
        self._evidence = evidence
        self._routers: Set[str] = set()
        self._collect_routers()

    def _is_guard_name(self, name: str) -> bool:
        cached = self._guard_cache.get(name)
        if cached is not None:
            return cached
        plain = _ascii_lower(name).replace("_", "")
        # `noAuth`, `skipAuth`, `publicRoute` koruma değil, korumanın kaldırıldığını söyleyen adlardır.
        result = (
            (_GUARD_IDENTIFIER.search(plain) is not None or self._language_guard.search(plain) is not None)
            and _GUARD_NEGATION.search(plain) is None
        )
        self._guard_cache[name] = result
        return result

    def _guarded(self, start: int, end: int) -> bool:
        count = self.ctx.tokens.count
        a = max(0, min(start, count))
        b = max(a, min(end, count))
        return self._evidence[b] - self._evidence[a] > 0

    def _report(self, check: Optional[str], at: int) -> None:
        if check is None:
            return
        rule = _ROUTE_RULES.get(check)
        if rule is not None and (rule["language"] == "any" or rule["language"] == self.ctx.language):
            self.ctx.report(rule, at)

    def _collect_routers(self) -> None:
        """Names assigned from a framework constructor: ``const app = express()``, ``router = APIRouter(...)``."""
        ctx = self.ctx
        tokens = ctx.tokens
        count, text = tokens.count, tokens.text
        is_id, is_punct = ctx.is_id, ctx.is_punct
        for i in range(count - 2):
            if not is_id(i) or not is_punct(i + 1, "=") or is_punct(i + 2, "="):
                continue
            j = i + 2
            if is_id(j, "new") or is_id(j, "await"):
                j += 1
            if not is_id(j):
                continue
            if text[j] == "require" and is_punct(j + 1, "(") and ctx.is_string(j + 2) and is_punct(j + 3, ")") and is_punct(j + 4, "("):
                if text[j + 2] in _FRAMEWORK_CONSTRUCTORS:
                    self._routers.add(text[i])
                continue
            last = text[j]
            j += 1
            segments = 0
            while segments < 4 and is_punct(j, ".") and is_id(j + 1):
                last = text[j + 1]
                j += 2
                segments += 1
            if is_punct(j, "(") and last in _FRAMEWORK_CONSTRUCTORS:
                self._routers.add(text[i])

    def _is_router(self, name: str) -> bool:
        if name == "":
            return False
        if name in self._routers or name in _CONVENTIONAL_RECEIVERS:
            return True
        return _ascii_lower(name).endswith(_CONVENTIONAL_SUFFIXES)

    def _arguments_end(self, open_at: int) -> int:
        """End (exclusive) of the argument list that opens at token ``open_at``."""
        closing = self.ctx.tokens.close[open_at]
        return closing if closing >= 0 else min(self.ctx.tokens.count, open_at + 1 + TOKEN_WINDOW)

    def _direct_arguments(self, open_at: int) -> List[str]:
        """Identifiers passed directly as arguments (``handler``, ``admin_router``), within the first tokens of a call."""
        ctx = self.ctx
        text = ctx.tokens.text
        end = min(self._arguments_end(open_at), open_at + 1 + _MAX_ROUTER_GUARDS)
        names: List[str] = []
        for k in range(open_at + 1, end):
            if not ctx.is_id(k) or ctx.is_punct(k - 1, "."):
                continue
            if ctx.is_punct(k + 1, ",") or k + 1 == end:
                names.append(text[k])
        return names

    # ---- JavaScript: Express-style routers -------------------------------------------------------

    def _function_bodies(self) -> Dict[str, List[_FunctionBody]]:
        """Token ranges of ``function name(...) { ... }`` and ``const name = (...) => { ... }`` bodies, by name."""
        ctx = self.ctx
        tokens = ctx.tokens
        count, text, close = tokens.count, tokens.text, tokens.close
        bodies: Dict[str, List[_FunctionBody]] = {}
        for i in range(count):
            if not ctx.is_id(i):
                continue
            name = ""
            params = -1
            word = text[i]
            if word == "function" and ctx.is_id(i + 1) and ctx.is_punct(i + 2, "("):
                name = text[i + 1]
                params = i + 2
            elif (word == "const" or word == "let" or word == "var") and ctx.is_id(i + 1) and ctx.is_punct(i + 2, "="):
                j = i + 3
                if ctx.is_id(j, "async"):
                    j += 1
                if ctx.is_id(j, "function"):
                    j += 1
                if ctx.is_punct(j, "("):
                    name = text[i + 1]
                    params = j
            if params < 0 or close[params] < 0:
                continue
            # Parametrelerden sonra dönüş tipi ya da `=>` gelebilir; gövdenin açılış ayracı yakında olmalı.
            for k in range(close[params] + 1, min(count, close[params] + 1 + _MAX_DECORATORS)):
                if ctx.is_punct(k, "{"):
                    if close[k] >= 0:
                        found = bodies.get(name)
                        if found is None:
                            bodies[name] = [(i, close[k], params)]
                        elif len(found) < _MAX_FUNCTION_BODIES:
                            found.append((i, close[k], params))
                    break
                if ctx.is_punct(k, ";"):
                    break
        return bodies

    def _handler_is_guarded(self, bodies: Dict[str, List[_FunctionBody]], name: str) -> bool:
        """True when ``name`` is defined in this file and every definition shows a guard."""
        found = bodies.get(name)
        return found is not None and all(self._guarded(body[0], body[1]) for body in found)

    def _scan_express(self, bodies: Dict[str, List[_FunctionBody]]) -> None:
        ctx = self.ctx
        tokens = ctx.tokens
        count, text, open_of = tokens.count, tokens.text, tokens.open
        router_guards: List[Tuple[str, Optional[str], int]] = []
        guarded_receivers: Set[str] = set()
        guarded_mounts: Set[str] = set()
        chained_paths: Dict[int, Tuple[str, str]] = {}
        sites: List[Tuple[int, str, str, str, int]] = []

        for i in range(2, count):
            if not ctx.is_id(i) or not ctx.is_punct(i - 1, ".") or not ctx.is_punct(i + 1, "("):
                continue
            method = text[i]
            if method != "route" and method not in _JS_ROUTE_METHODS:
                continue
            open_at = i + 1
            receiver = text[i - 2] if ctx.is_id(i - 2) else ""
            path: Optional[str] = text[open_at + 1] if ctx.is_string(open_at + 1) and text[open_at + 1].startswith("/") else None
            if ctx.is_punct(i - 2, ")") and open_of[i - 2] >= 0:
                # `router.route('/x').get(a).post(b)`: yol zincirin başındaki çağrıdan gelir.
                previous = chained_paths.get(open_of[i - 2])
                if previous is not None:
                    receiver = previous[1]
                    if path is None:
                        path = previous[0]
            # `axios.post('/x')`, `cache.get('/x')`, `request(app).delete('/x')` yönlendirici değildir.
            if not self._is_router(receiver):
                continue
            if path is not None:
                chained_paths[open_at] = (path, receiver)
            if method == "use" and self._guarded(open_at + 1, self._arguments_end(open_at)):
                # `/api/*` gibi bir önek, yıldızdan önceki yolu korur.
                prefix = path
                if prefix is not None:
                    star = prefix.find("*")
                    if star >= 0:
                        prefix = prefix[:star]
                if len(router_guards) < _MAX_ROUTER_GUARDS:
                    router_guards.append((receiver, prefix, i))
                guarded_receivers.add(receiver)
                guarded_mounts.update(self._direct_arguments(open_at))
                continue
            if method == "route" or path is None:
                continue
            sites.append((i - 2, method, path, receiver, open_at))

        for token, method, path, receiver, open_at in sites:
            check = classify_route(method, path, receiver)
            if check is None:
                continue
            if self._guarded(open_at + 1, self._arguments_end(open_at)) or receiver in guarded_mounts:
                continue
            if any(
                guard_receiver == receiver and guard_token < token and (prefix is None or path.startswith(prefix))
                for guard_receiver, prefix, guard_token in router_guards
            ):
                continue
            if any(
                self._handler_is_guarded(bodies, name) or (method == "use" and name in guarded_receivers)
                for name in self._direct_arguments(open_at)
            ):
                continue
            self._report(check, token)

    # ---- JavaScript: Next.js handler exports -----------------------------------------------------

    def _is_pages_signature(self, params: int) -> bool:
        """True when the parameter list at ``params`` looks like ``(req, res)``."""
        ctx = self.ctx
        text, close = ctx.tokens.text, ctx.tokens.close
        if not ctx.is_punct(params, "(") or not ctx.is_id(params + 1) or text[params + 1] not in _PAGES_REQUEST_NAMES:
            return False
        closing = min(close[params], params + _MAX_DECORATORS * 2) if close[params] >= 0 else params + 1
        for k in range(params + 2, closing):
            if ctx.is_id(k) and text[k] in _PAGES_RESPONSE_NAMES:
                return True
        return False

    def _pages_handler_changes_state(self, start: int, end: int) -> bool:
        """A pages-API handler has no method in its name: it changes state unless it only lets ``GET`` through."""
        ctx = self.ctx
        text = ctx.tokens.text
        changes_state = False
        reads_only = False
        for k in range(start, min(end, start + _MAX_HANDLER_TOKENS)):
            if not ctx.is_string(k):
                continue
            if text[k] == "GET":
                reads_only = True
            elif text[k] in _STATE_CHANGING_LITERALS:
                changes_state = True
        return changes_state or not reads_only

    def _scan_next_handlers(self, bodies: Dict[str, List[_FunctionBody]]) -> None:
        ctx = self.ctx
        tokens = ctx.tokens
        count, text, close = tokens.count, tokens.text, tokens.close
        is_id, is_punct = ctx.is_id, ctx.is_punct
        exports_at = [i for i in range(count) if is_id(i, "export") and ctx.starts_line(i)]
        for e, i in enumerate(exports_at):
            end = exports_at[e + 1] if e + 1 < len(exports_at) else count
            j = i + 1
            is_default = is_id(j, "default")
            if is_default:
                j += 1

            if not is_default and is_punct(j, "{") and close[j] >= 0:
                # `async function POST() {}` ... `export { POST }` ya da `export { handler as POST }`
                k = j + 1
                stop = min(close[j], j + _MAX_ROUTER_GUARDS)
                while k < stop:
                    if not is_id(k) or is_id(k, "as"):
                        k += 1
                        continue
                    local = text[k]
                    exported = text[k + 2] if is_id(k + 1, "as") and is_id(k + 2) else local
                    if is_id(k + 1, "as"):
                        k += 2
                    k += 1
                    if exported not in _NEXT_METHODS or exported == "GET":
                        continue
                    if local in bodies and not self._handler_is_guarded(bodies, local):
                        self._report("state-changing", i)
                continue
            if is_default and is_id(j) and not is_id(j, "async") and not is_id(j, "function") and not is_punct(j + 1, "(") and not is_punct(j + 1, "="):
                # `const handler = async (req, res) => {...}` ... `export default handler`
                found = bodies.get(text[j])
                if found is None or not any(self._is_pages_signature(body[2]) for body in found):
                    continue
                if self._handler_is_guarded(bodies, text[j]):
                    continue
                if any(self._pages_handler_changes_state(body[0], body[1]) for body in found):
                    self._report("state-changing", i)
                continue

            if is_id(j, "async"):
                j += 1
            method: Optional[str] = None
            pages_handler = False
            if is_id(j, "function"):
                named = is_id(j + 1)
                params = j + 2 if named else j + 1
                if not is_default and named and text[j + 1] in _NEXT_METHODS:
                    method = text[j + 1]
                elif is_default:
                    pages_handler = self._is_pages_signature(params)
            elif is_default and is_punct(j, "("):
                # `export default async (req, res) => {...}`
                pages_handler = close[j] >= 0 and is_punct(close[j] + 1, "=") and is_punct(close[j] + 2, ">") and self._is_pages_signature(j)
            elif (
                not is_default and (is_id(j, "const") or is_id(j, "let")) and is_id(j + 1)
                and text[j + 1] in _NEXT_METHODS and is_punct(j + 2, "=")
            ):
                method = text[j + 1]
            if method is None and not pages_handler:
                continue
            if self._guarded(i, end):
                continue
            if self._pages_handler_changes_state(i, end) if pages_handler else method != "GET":
                self._report("state-changing", i)

    # ---- Python: Flask / FastAPI decorators ------------------------------------------------------

    def _scan_decorators(self) -> None:
        ctx = self.ctx
        tokens = ctx.tokens
        count, text, depth, close = tokens.count, tokens.text, tokens.depth, tokens.close
        # İfade başlangıçları: satırın ilk belirteci ve hiçbir ayracın içinde değil.
        statements: List[int] = []
        statement_index: Dict[int, int] = {}
        column: List[int] = []
        for i in range(count):
            if not ctx.starts_line(i) or depth[i] != 0:
                continue
            statement_index[i] = len(statements)
            statements.append(i)
            column.append(tokens.column[i])

        def extent_of(s: int) -> Tuple[int, int]:
            """Token range ``[first decorator, end of the decorated function)`` for the decorator at statement ``s``."""
            lo = s
            while lo > 0 and s - lo < _MAX_DECORATORS and ctx.is_punct(statements[lo - 1], "@"):
                lo -= 1
            hi = s + 1
            while hi < len(statements) and hi - s < _MAX_DECORATORS and ctx.is_punct(statements[hi], "@"):
                hi += 1
            if hi >= len(statements):
                return statements[lo], count
            header = statements[hi]
            if not ctx.is_id(header, "def") and not ctx.is_id(header, "async") and not ctx.is_id(header, "class"):
                return statements[lo], header
            k = hi + 1
            while k < len(statements) and k - hi < _MAX_BODY_STATEMENTS and column[k] > column[hi]:
                k += 1
            return statements[lo], statements[k] if k < len(statements) else count

        guarded_receivers: Set[str] = set()
        sites: List[Tuple[int, int, List[str], str, str]] = []

        for i in range(count):
            # `router = APIRouter(dependencies=[Depends(verify_token)])`, `app.include_router(r, dependencies=[...])`
            if ctx.is_id(i, "dependencies") and ctx.is_punct(i + 1, "=") and depth[i] > 0:
                open_at = i - 1
                while open_at >= 0 and i - open_at < _MAX_ROUTER_GUARDS and not (
                    ctx.is_punct(open_at, "(") and (close[open_at] < 0 or close[open_at] > i)
                ):
                    open_at -= 1
                if open_at < 1 or not ctx.is_punct(open_at, "(") or not self._guarded(open_at + 1, self._arguments_end(open_at)):
                    continue
                if ctx.is_id(open_at - 1, "include_router"):
                    guarded_receivers.update(self._direct_arguments(open_at))
                else:
                    first = open_at - 1
                    while first > 0 and open_at - first < _MAX_DECORATORS and not ctx.starts_line(first):
                        first -= 1
                    if ctx.is_id(first) and ctx.is_punct(first + 1, "="):
                        guarded_receivers.add(text[first])
                continue
            if not ctx.is_punct(i, "@") or not ctx.starts_line(i) or not ctx.is_id(i + 1):
                continue
            statement = statement_index.get(i)
            if statement is None:
                continue
            j = i + 1
            names = [text[j]]
            j += 1
            while len(names) < 8 and ctx.is_punct(j, ".") and ctx.is_id(j + 1):
                names.append(text[j + 1])
                j += 2
            if len(names) < 2:
                continue
            method = names[-1]
            receiver = names[-2]
            if not self._is_router(receiver):
                continue
            if method == "before_request":
                # Flask: `@bp.before_request` işlevi kimlik denetimi yapıyorsa o blueprint korunur.
                start, end = extent_of(statement)
                if self._guarded(start, end):
                    guarded_receivers.add(receiver)
                continue
            if method not in _PY_ROUTE_METHODS or not ctx.is_punct(j, "(") or not ctx.is_string(j + 1) or not text[j + 1].startswith("/"):
                continue
            methods = [method]
            if method == "route" or method == "api_route":
                listed: List[str] = []
                end = self._arguments_end(j)
                for k in range(j + 2, end):
                    if not ctx.is_id(k, "methods") or not ctx.is_punct(k + 1, "="):
                        continue
                    for m in range(k + 2, min(end, k + 2 + _MAX_DECORATORS)):
                        if ctx.is_string(m):
                            listed.append(_ascii_lower(text[m]))
                        elif ctx.is_punct(m, "]") or ctx.is_punct(m, ")"):
                            break
                    break
                if listed:
                    methods = listed
            sites.append((i, statement, methods, text[j + 1], receiver))

        # Dosyada kimlik doğrulamaya dair hiçbir iz yoksa salt okunur yollar da bildirilir.
        file_shows_no_guard = self._evidence[count] == 0
        for token, statement, methods, path, receiver in sites:
            check: Optional[str] = None
            for method in methods:
                candidate = classify_route(method, path, receiver)
                if candidate is not None and (check is None or _CHECK_RANK[candidate] > _CHECK_RANK[check]):
                    check = candidate
            if check is None and file_shows_no_guard and not _is_public_path(path):
                check = "unguarded"
            if check is None or receiver in guarded_receivers:
                continue
            start, end = extent_of(statement)
            if self._guarded(start, end):
                continue
            self._report(check, token)

    def run(self) -> None:
        if self.ctx.language == "python":
            self._scan_decorators()
        else:
            bodies = self._function_bodies()
            self._scan_express(bodies)
            self._scan_next_handlers(bodies)


def scan_routes(ctx: ScanContext) -> None:
    """Runs the ``route`` rules for the language of ``ctx``."""
    _RouteScanner(ctx).run()
