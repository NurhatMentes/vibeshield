"""Rule engine for the ``route`` rule kind (missing-auth detector).

It finds route registrations (Express-style ``app.get('/path', ...)``, NestJS controllers, Hapi / Fastify
route objects, Next.js and CommonJS handler exports in JavaScript; Flask / FastAPI decorators, Flask
``add_url_rule`` and Django ``urlpatterns`` in Python), decides from the method and the path whether the route
needs a guard, and reports it when no authentication-looking identifier is visible in the route's own code
or in a router-level guard of the same file. It cannot see guards that live in another file, and it cannot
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
_EXPLICIT_PUBLIC = frozenset(_auth["explicitPublicNames"])
_EXPLICIT_PUBLIC_NAMES = [[name] for name in _auth["explicitPublicNames"]]
_NEST_ROUTE_DECORATORS = frozenset(_auth["nestRouteDecorators"])
_NEST_GUARD_DECORATORS = frozenset(_auth["nestGuardDecorators"])
_ROUTE_OBJECT_CONSTRUCTORS = frozenset(_auth["routeObjectConstructors"])
_DJANGO_ROUTE_FUNCTIONS = frozenset(_auth["djangoRouteFunctions"])
_VIEW_STATE_CHANGING_METHODS = frozenset(_auth["viewStateChangingMethods"])
_DJANGO_STATE_CHANGING_NAMES = frozenset(_auth["djangoStateChangingNames"])
_CLASS_MODIFIERS = frozenset(("export", "default", "abstract", "declare"))
#: A ``{`` after one of these opens a type literal (``(): Promise<{ id: string }>``), not a method body.
_TYPE_POSITION = frozenset((":", "<", ",", "|", "&", "?"))
_REGEX_GROUP = re.compile(r"^\(\?P<([A-Za-z0-9_]+)>")
_ROUTE_RULES: Dict[str, Dict[str, Any]] = {
    rule["pattern"]["check"]: rule for rule in STATIC_DETECTOR_DATA["rules"] if rule["pattern"]["kind"] == "route"
}

#: (first token, last token, parameter list) of one function definition
_FunctionBody = Tuple[int, int, int]
#: (``@`` token, last token, name, ``(`` of the arguments or -1) of one decorator
_Decorator = Tuple[int, int, str, int]


class _ViewDefinition:
    """A Python ``def`` / ``class`` with its decorators: ``[start, end)`` in tokens."""

    __slots__ = ("start", "end", "is_class", "changes_state", "explicitly_public")

    def __init__(self, start: int, end: int, is_class: bool) -> None:
        self.start = start
        self.end = end
        self.is_class = is_class
        #: Memoised answers (None: not computed yet).
        self.changes_state: Optional[bool] = None
        self.explicitly_public: Optional[bool] = None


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


def _django_path(pattern: str) -> str:
    """A Django pattern in the form ``classify_route`` reads: ``^`` and ``$`` are dropped and a named regex group
    (``(?P<pk>[0-9]+)``) at the start of a segment becomes ``<pk>``."""
    text = pattern[1:] if pattern.startswith("^") else pattern
    if text.endswith("$"):
        text = text[:-1]
    segments = []
    for segment in text.split("/"):
        match = _REGEX_GROUP.search(segment)
        segments.append(segment if match is None else "<" + match.group(1) + ">")
    return "/".join(segments)


def _strongest_check(methods: List[str], path: str, receiver: str) -> Optional[str]:
    """The check of highest rank among the methods of one route, or None."""
    check: Optional[str] = None
    for method in methods:
        candidate = classify_route(method, path, receiver)
        if candidate is not None and (check is None or _CHECK_RANK[candidate] > _CHECK_RANK[check]):
            check = candidate
    return check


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
        #: Names assigned from ``Hapi.server(...)`` / ``new Server(...)``: they may register route objects.
        self._servers: Set[str] = set()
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
            if is_punct(j, "(") and last in _ROUTE_OBJECT_CONSTRUCTORS:
                self._servers.add(text[i])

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

    # ---- JavaScript: CommonJS handler exports ----------------------------------------------------

    def _has_two_parameters(self, params: int) -> bool:
        """True when the parameter list at ``params`` has exactly two parameters. A request handler export takes
        ``(req, res)``; ``(req, res, next)`` is middleware and ``(req, res, options)`` a helper that builds one."""
        ctx = self.ctx
        close, depth = ctx.tokens.close, ctx.tokens.depth
        if close[params] < 0 or close[params] > params + _MAX_DECORATORS * 2:
            return False
        commas = 0
        for k in range(params + 1, close[params]):
            if depth[k] == depth[params] + 1 and ctx.is_punct(k, ","):
                commas += 1
        return commas == 1

    def _function_end(self, params: int) -> int:
        """End (exclusive) of the function whose parameter list opens at ``params``: its ``{ ... }`` body, or the rest of the statement."""
        ctx = self.ctx
        tokens = ctx.tokens
        count, close, depth = tokens.count, tokens.close, tokens.depth
        after = close[params] + 1
        for k in range(after, min(count, after + _MAX_DECORATORS)):
            if ctx.is_punct(k, "{"):
                return close[k] + 1 if close[k] >= 0 else count
            if ctx.is_punct(k, ";"):
                return k
        # `(req, res) => res.json(x)`: the expression ends with the line that returns to the statement's depth.
        k = after
        while k < count and not (ctx.starts_line(k) and depth[k] <= depth[params]):
            k += 1
        return k

    def _scan_common_js_exports(self, bodies: Dict[str, List[_FunctionBody]]) -> None:
        """``module.exports = handler``, ``module.exports = (req, res) => {...}``, ``module.exports = function (req, res) {...}``."""
        ctx = self.ctx
        tokens = ctx.tokens
        count, text, close, depth = tokens.count, tokens.text, tokens.close, tokens.depth
        is_id, is_punct = ctx.is_id, ctx.is_punct
        for i in range(count - 4):
            if not is_id(i, "module") or not ctx.starts_line(i) or depth[i] != 0:
                continue
            if not is_punct(i + 1, ".") or not is_id(i + 2, "exports") or not is_punct(i + 3, "=") or is_punct(i + 4, "="):
                continue
            j = i + 4
            if (
                is_id(j) and not is_id(j, "async") and not is_id(j, "function")
                and not is_punct(j + 1, "(") and not is_punct(j + 1, ".") and not is_punct(j + 1, "=")
            ):
                # `function handler(req, res) {...}` ... `module.exports = handler`
                found = bodies.get(text[j])
                if found is None or not any(
                    self._is_pages_signature(body[2]) and self._has_two_parameters(body[2]) for body in found
                ):
                    continue
                if self._handler_is_guarded(bodies, text[j]):
                    continue
                if any(self._pages_handler_changes_state(body[0], body[1]) for body in found):
                    self._report("state-changing", i)
                continue
            if is_id(j, "async"):
                j += 1
            params = -1
            if is_id(j, "function"):
                params = j + 2 if is_id(j + 1) else j + 1
            elif is_punct(j, "(") and close[j] >= 0 and is_punct(close[j] + 1, "=") and is_punct(close[j] + 2, ">"):
                params = j
            if params < 0 or not is_punct(params, "(") or close[params] < 0:
                continue
            if not self._is_pages_signature(params) or not self._has_two_parameters(params):
                continue
            end = self._function_end(params)
            if self._guarded(i, end):
                continue
            if self._pages_handler_changes_state(i, end):
                self._report("state-changing", i)

    # ---- JavaScript: NestJS controllers ----------------------------------------------------------

    def _decorator_at(self, at: int) -> Optional[_Decorator]:
        """The decorator that starts at token ``at`` (``@Name``, ``@a.b.Name(...)``), or None."""
        ctx = self.ctx
        text, close = ctx.tokens.text, ctx.tokens.close
        if not ctx.is_punct(at, "@") or not ctx.is_id(at + 1):
            return None
        k = at + 1
        n = 0
        while n < 8 and ctx.is_punct(k + 1, ".") and ctx.is_id(k + 2):
            k += 2
            n += 1
        args = k + 1 if ctx.is_punct(k + 1, "(") else -1
        end = k if args < 0 else (close[args] if close[args] >= 0 else args)
        return (at, end, text[k], args)

    def _decorator_ending_at(self, last: int) -> Optional[_Decorator]:
        """The decorator whose last token is ``last``, or None."""
        ctx = self.ctx
        text, open_of = ctx.tokens.text, ctx.tokens.open
        name_at = last
        args = -1
        if ctx.is_punct(last, ")"):
            args = open_of[last]
            if args < 0:
                return None
            name_at = args - 1
        if not ctx.is_id(name_at):
            return None
        k = name_at - 1
        n = 0
        while n < 8 and ctx.is_punct(k, ".") and ctx.is_id(k - 1):
            k -= 2
            n += 1
        if not ctx.is_punct(k, "@"):
            return None
        return (k, last, text[name_at], args)

    def _decorator_path(self, args: int) -> str:
        """Path argument of ``@Controller(...)`` / ``@Get(...)``: a string, the first string of an array, or ``{ path: '...' }``."""
        ctx = self.ctx
        tokens = ctx.tokens
        text, close, depth = tokens.text, tokens.close, tokens.depth
        if args < 0:
            return ""
        first = args + 1
        if ctx.is_string(first):
            return text[first]
        if ctx.is_punct(first, "[") and ctx.is_string(first + 1):
            return text[first + 1]
        if ctx.is_punct(first, "{") and close[first] >= 0:
            for k in range(first + 1, min(close[first], first + 1 + TOKEN_WINDOW)):
                if depth[k] == depth[first] + 1 and ctx.is_id(k, "path") and ctx.is_punct(k + 1, ":") and ctx.is_string(k + 2):
                    return text[k + 2]
        return ""

    def _scan_nest_controllers(self, global_guard: bool) -> None:
        """``@Controller('admin') class AdminController { @Delete(':id') remove() {...} }``. Only classes decorated with
        ``@Controller`` are read; the route path is the controller prefix followed by the method path."""
        ctx = self.ctx
        tokens = ctx.tokens
        count, text, close = tokens.count, tokens.text, tokens.close
        for c in range(count):
            if not ctx.is_id(c, "class") or ctx.is_punct(c - 1, ".") or ctx.is_punct(c + 1, ":"):
                continue
            previous = c - 1
            n = 0
            while n < 4 and ctx.is_id(previous) and text[previous] in _CLASS_MODIFIERS:
                previous -= 1
                n += 1
            decorators: List[_Decorator] = []
            while len(decorators) < _MAX_DECORATORS:
                decorator = self._decorator_ending_at(previous)
                if decorator is None:
                    break
                decorators.append(decorator)
                previous = decorator[0] - 1
            controller = next((decorator for decorator in decorators if decorator[2] == "Controller"), None)
            if controller is None:
                continue
            # `class Name<T> extends Base implements A, B {`: the body opens within a few tokens.
            body = -1
            for k in range(c + 1, min(count, c + 1 + _MAX_ROUTER_GUARDS)):
                if ctx.is_punct(k, "{"):
                    body = k
                    break
                if ctx.is_punct(k, ";") or ctx.is_punct(k, "@") or ctx.is_punct(k, "}"):
                    break
            if body < 0 or close[body] < 0:
                continue
            prefix = self._decorator_path(controller[3])
            class_name = text[c + 1] if ctx.is_id(c + 1) else ""
            class_guarded = (
                global_guard
                or self._guarded(decorators[-1][0], c)
                or any(decorator[2] in _NEST_GUARD_DECORATORS for decorator in decorators)
            )
            class_public = any(decorator[2] in _EXPLICIT_PUBLIC for decorator in decorators)

            # Sınıf gövdesinin üst düzeyi: dekoratör grupları ve ardından gelen üye; iç ayraçlar atlanır.
            body_end = close[body]
            group: List[_Decorator] = []
            k = body + 1
            while k < body_end:
                decorator = self._decorator_at(k)
                if decorator is not None:
                    if len(group) < _MAX_DECORATORS:
                        group.append(decorator)
                    k = decorator[1] + 1
                    continue
                member_start = k
                member_end = body_end - 1
                m = k
                while m < body_end:
                    if ctx.is_punct(m, "{") and not (m > member_start and text[m - 1] in _TYPE_POSITION and not ctx.is_string(m - 1)):
                        member_end = close[m] if close[m] >= 0 else body_end - 1
                        break
                    if ctx.is_punct(m, ";"):
                        member_end = m
                        break
                    if m > member_start and ctx.is_punct(m, "@"):
                        member_end = m - 1
                        break
                    if (ctx.is_punct(m, "(") or ctx.is_punct(m, "[") or ctx.is_punct(m, "{")) and close[m] >= 0:
                        m = close[m] + 1
                    else:
                        m += 1
                if group:
                    self._nest_member(group, member_end, prefix, class_name, class_guarded, class_public)
                group = []
                k = member_end + 1

    def _nest_member(
        self, group: List[_Decorator], member_end: int, prefix: str, class_name: str, class_guarded: bool, class_public: bool
    ) -> None:
        check: Optional[str] = None
        at = -1
        for start, _end, name, args in group:
            if args < 0 or name not in _NEST_ROUTE_DECORATORS:
                continue
            candidate = classify_route(_ascii_lower(name), prefix + "/" + self._decorator_path(args), class_name)
            if at < 0:
                at = start
            if candidate is not None and (check is None or _CHECK_RANK[candidate] > _CHECK_RANK[check]):
                check = candidate
        if check is None:
            return
        # `@Public()` korumayı bilerek kaldırır: yönetici yolunda yine de bildirilir.
        if class_public or any(decorator[2] in _EXPLICIT_PUBLIC for decorator in group):
            if check == "admin":
                self._report(check, at)
            return
        if class_guarded or any(decorator[2] in _NEST_GUARD_DECORATORS for decorator in group):
            return
        if self._guarded(group[0][0], member_end + 1):
            return
        self._report(check, at)

    # ---- JavaScript: Hapi / Fastify route objects ------------------------------------------------

    def _scan_route_objects(self, bodies: Dict[str, List[_FunctionBody]], global_guard: bool) -> None:
        """``server.route({ method, path, handler, options })`` and ``server.route([{...}, {...}])``."""
        ctx = self.ctx
        tokens = ctx.tokens
        count, text, close = tokens.count, tokens.text, tokens.close
        for i in range(2, count - 2):
            if not ctx.is_id(i, "route") or not ctx.is_punct(i - 1, ".") or not ctx.is_punct(i + 1, "(") or not ctx.is_id(i - 2):
                continue
            receiver = text[i - 2]
            if not self._is_router(receiver) and receiver not in self._servers:
                continue
            argument = i + 2
            if ctx.is_punct(argument, "{"):
                self._route_object(argument, receiver, bodies, global_guard)
            elif ctx.is_punct(argument, "[") and close[argument] >= 0:
                k = argument + 1
                while k < close[argument]:
                    if ctx.is_punct(k, "{") and close[k] >= 0:
                        self._route_object(k, receiver, bodies, global_guard)
                        k = close[k] + 1
                    elif (ctx.is_punct(k, "(") or ctx.is_punct(k, "[")) and close[k] >= 0:
                        k = close[k] + 1
                    else:
                        k += 1

    def _route_object(self, open_at: int, receiver: str, bodies: Dict[str, List[_FunctionBody]], global_guard: bool) -> None:
        ctx = self.ctx
        text, close = ctx.tokens.text, ctx.tokens.close
        end = close[open_at]
        if end < 0:
            return
        methods: Optional[List[str]] = None
        path: Optional[str] = None
        handler = ""
        k = open_at + 1
        while k < end:
            if (ctx.is_id(k) or ctx.is_string(k)) and ctx.is_punct(k + 1, ":") and k + 2 < end:
                key = text[k]
                value = k + 2
                if key == "method":
                    if ctx.is_string(value):
                        methods = [_ascii_lower(text[value])]
                    elif ctx.is_punct(value, "[") and close[value] >= 0:
                        methods = []
                        m = value + 1
                        while m < close[value] and len(methods) < _MAX_DECORATORS:
                            if ctx.is_string(m):
                                methods.append(_ascii_lower(text[m]))
                            m += 1
                    else:
                        # Yöntem bir değişkense bilinmez; durum değiştirebileceği varsayılır.
                        methods = ["all"]
                elif (key == "path" or key == "url") and ctx.is_string(value) and text[value].startswith("/"):
                    path = text[value]
                elif key == "handler" and ctx.is_id(value) and (ctx.is_punct(value + 1, ",") or value + 1 == end):
                    handler = text[value]
                k = value
                continue
            if (ctx.is_punct(k, "(") or ctx.is_punct(k, "[") or ctx.is_punct(k, "{")) and close[k] >= 0:
                k = close[k] + 1
            else:
                k += 1
        if methods is None or path is None:
            return
        check = _strongest_check(["all" if method == "*" else method for method in methods], path, receiver)
        if check is None:
            return
        # `auth: false` kimlik doğrulamayı bilerek kapatır: yönetici yolunda yine de bildirilir.
        if ctx.any_sequence_in(_auth["explicitPublicSequences"], open_at, end + 1):
            if check == "admin":
                self._report(check, open_at)
            return
        if global_guard or self._guarded(open_at, end + 1) or (handler != "" and self._handler_is_guarded(bodies, handler)):
            return
        self._report(check, open_at)

    # ---- Python: Flask / FastAPI decorators, Flask add_url_rule, Django urlpatterns ----------------

    def _listed_methods(self, open_at: int, limit: int) -> List[str]:
        """``methods=[...]`` of the call whose argument list opens at ``open_at``, lower-cased, or an empty list."""
        ctx = self.ctx
        text = ctx.tokens.text
        listed: List[str] = []
        end = min(self._arguments_end(open_at), limit)
        for k in range(open_at + 1, end):
            if not ctx.is_id(k, "methods") or not ctx.is_punct(k + 1, "="):
                continue
            for m in range(k + 2, min(end, k + 2 + _MAX_DECORATORS)):
                if ctx.is_string(m):
                    listed.append(_ascii_lower(text[m]))
                elif ctx.is_punct(m, "]") or ctx.is_punct(m, ")"):
                    break
            break
        return listed

    def _view_name(self, at: int) -> str:
        """Name of a view passed as ``name`` or ``Name.as_view(...)``, or ''."""
        ctx = self.ctx
        if not ctx.is_id(at):
            return ""
        if ctx.is_punct(at + 1, ",") or ctx.is_punct(at + 1, ")"):
            return ctx.tokens.text[at]
        if ctx.is_punct(at + 1, ".") and ctx.is_id(at + 2, "as_view") and ctx.is_punct(at + 3, "("):
            return ctx.tokens.text[at]
        return ""

    def _is_mount(self, at: int) -> bool:
        """``include(...)``, ``admin.site.urls``, ``router.urls``: a list of patterns, not a view."""
        ctx = self.ctx
        if ctx.is_id(at, "include") and ctx.is_punct(at + 1, "("):
            return True
        if not ctx.is_id(at):
            return False
        k = at
        n = 0
        while n < 8 and ctx.is_punct(k + 1, ".") and ctx.is_id(k + 2):
            k += 2
            n += 1
        return k > at and ctx.is_id(k, "urls") and (ctx.is_punct(k + 1, ",") or ctx.is_punct(k + 1, ")"))

    def _view_changes_state(self, definition: _ViewDefinition) -> bool:
        """True when a view (function or class, decorators included) shows that it changes state."""
        if definition.changes_state is None:
            definition.changes_state = self._compute_changes_state(definition)
        return definition.changes_state

    def _view_is_public(self, definition: _ViewDefinition) -> bool:
        if definition.explicitly_public is None:
            definition.explicitly_public = self.ctx.any_sequence_in(_EXPLICIT_PUBLIC_NAMES, definition.start, definition.end)
        return definition.explicitly_public

    def _compute_changes_state(self, definition: _ViewDefinition) -> bool:
        ctx = self.ctx
        text = ctx.tokens.text
        for k in range(definition.start, min(definition.end, definition.start + _MAX_HANDLER_TOKENS)):
            if ctx.is_string(k):
                if text[k] in _STATE_CHANGING_LITERALS:
                    return True
            elif ctx.is_id(k):
                if text[k] in _DJANGO_STATE_CHANGING_NAMES:
                    return True
                if definition.is_class and text[k] == "def" and ctx.is_id(k + 1) and text[k + 1] in _VIEW_STATE_CHANGING_METHODS:
                    return True
        return False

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

        def block_end(hi: int) -> int:
            """End (exclusive token) of the block that the header at statement ``hi`` opens."""
            k = hi + 1
            while k < len(statements) and k - hi < _MAX_BODY_STATEMENTS and column[k] > column[hi]:
                k += 1
            return statements[k] if k < len(statements) else count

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
            return statements[lo], block_end(hi)

        # `def name`, `async def name`, `class Name`: views that add_url_rule and urlpatterns can point at.
        definitions: Dict[str, List[_ViewDefinition]] = {}
        for s, t in enumerate(statements):
            name_at = -1
            if (ctx.is_id(t, "def") or ctx.is_id(t, "class")) and ctx.is_id(t + 1):
                name_at = t + 1
            elif ctx.is_id(t, "async") and ctx.is_id(t + 1, "def") and ctx.is_id(t + 2):
                name_at = t + 2
            if name_at < 0:
                continue
            lo = s
            while lo > 0 and s - lo < _MAX_DECORATORS and ctx.is_punct(statements[lo - 1], "@"):
                lo -= 1
            definition = _ViewDefinition(statements[lo], block_end(s), ctx.is_id(t, "class"))
            found = definitions.get(text[name_at])
            if found is None:
                definitions[text[name_at]] = [definition]
            elif len(found) < _MAX_FUNCTION_BODIES:
                found.append(definition)

        guarded_receivers: Set[str] = set()
        sites: List[Tuple[int, List[str], str, str, bool]] = []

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
            # Flask: `app.add_url_rule('/x', view_func=view, methods=[...])`, aynı `@app.route` mantığıyla.
            if ctx.is_id(i, "add_url_rule") and ctx.is_punct(i - 1, ".") and ctx.is_id(i - 2) and ctx.is_punct(i + 1, "("):
                open_at = i + 1
                receiver = text[i - 2]
                if not self._is_router(receiver) or not ctx.is_string(open_at + 1) or not text[open_at + 1].startswith("/"):
                    continue
                end = min(self._arguments_end(open_at), open_at + 1 + TOKEN_WINDOW)
                view = -1
                position = 0
                for k in range(open_at + 1, end):
                    if depth[k] != depth[open_at] + 1:
                        continue
                    if ctx.is_id(k, "view_func") and ctx.is_punct(k + 1, "="):
                        view = k + 2
                        break
                    if ctx.is_punct(k, ","):
                        position += 1
                        if position == 2:
                            view = k + 1
                name = self._view_name(view) if view >= 0 else ""
                linked = definitions.get(name) if name != "" else None
                methods = self._listed_methods(open_at, end)
                if not methods:
                    # `MethodView`: yöntemleri sınıfın tanımladığı işlevlerden gelir.
                    if linked is not None and any(d.is_class and self._view_changes_state(d) for d in linked):
                        methods = ["route", "post"]
                    else:
                        methods = ["route"]
                guarded = self._guarded(open_at + 1, self._arguments_end(open_at)) or (
                    linked is not None and all(self._guarded(d.start, d.end) for d in linked)
                )
                sites.append((i - 2, methods, text[open_at + 1], receiver, guarded))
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
                listed = self._listed_methods(j, count)
                if listed:
                    methods = listed
            start, end = extent_of(statement)
            sites.append((i, methods, text[j + 1], receiver, self._guarded(start, end)))

        # Dosyada kimlik doğrulamaya dair hiçbir iz yoksa salt okunur yollar da bildirilir.
        file_shows_no_guard = self._evidence[count] == 0
        for token, methods, path, receiver, guarded in sites:
            check = _strongest_check(methods, path, receiver)
            if check is None and file_shows_no_guard and not _is_public_path(path):
                check = "unguarded"
            if check is None or receiver in guarded_receivers:
                continue
            if guarded:
                continue
            self._report(check, token)

        # Django: `urlpatterns = [...]`, `urlpatterns += [...]`, `urlpatterns.append(...)`.
        for s, t in enumerate(statements):
            if not ctx.is_id(t, "urlpatterns"):
                continue
            following = statements[s + 1] if s + 1 < len(statements) else count
            if ctx.is_punct(t + 1, "=") and not ctx.is_punct(t + 2, "="):
                self._django_patterns(t + 2, following, definitions, file_shows_no_guard)
            elif ctx.is_punct(t + 1, "+") and ctx.is_punct(t + 2, "="):
                self._django_patterns(t + 3, following, definitions, file_shows_no_guard)
            elif (
                ctx.is_punct(t + 1, ".")
                and (ctx.is_id(t + 2, "append") or ctx.is_id(t + 2, "extend") or ctx.is_id(t + 2, "insert"))
                and ctx.is_punct(t + 3, "(")
            ):
                self._django_patterns(t + 4, self._arguments_end(t + 3), definitions, file_shows_no_guard)

    def _django_patterns(self, start: int, stop: int, definitions: Dict[str, List[_ViewDefinition]], file_shows_no_guard: bool) -> None:
        """``path('admin/x/', view)``, ``re_path(r'^...$', view)`` and ``url(...)`` calls in ``[start, stop)``. A view defined in
        the same file is read (its guards, whether it changes state, an explicit public marker); otherwise the path alone
        decides, as for an Express handler of another file. An inline ``include([...])`` passes its prefix on."""
        ctx = self.ctx
        text = ctx.tokens.text
        mounts: List[Tuple[int, str]] = []
        for k in range(start, min(stop, ctx.tokens.count)):
            if not ctx.is_id(k) or text[k] not in _DJANGO_ROUTE_FUNCTIONS or not ctx.is_punct(k + 1, "(") or ctx.is_punct(k - 1, "."):
                continue
            if not ctx.is_string(k + 2) or not ctx.is_punct(k + 3, ","):
                continue
            while mounts and mounts[-1][0] < k:
                mounts.pop()
            path = (mounts[-1][1] if mounts else "") + _django_path(text[k + 2])
            open_at = k + 1
            end = self._arguments_end(open_at)
            view = k + 4
            if self._is_mount(view):
                # Derin iç içe `include` öneki sınırsız uzamasın: belli bir derinlikten sonra önek büyümez.
                mounts.append((end, path if len(mounts) < _MAX_DECORATORS else mounts[-1][1]))
                continue
            name = self._view_name(view)
            linked = definitions.get(name) if name != "" else None
            methods = ["route", "post"] if linked is not None and any(self._view_changes_state(d) for d in linked) else ["route"]
            check = _strongest_check(methods, path, "")
            if check is None and linked is not None and file_shows_no_guard and not _is_public_path(path):
                check = "unguarded"
            if check is None:
                continue
            # `AllowAny`, `@login_not_required`: bilerek herkese açık; yönetici yolunda yine de bildirilir.
            explicitly_public = ctx.any_sequence_in(_EXPLICIT_PUBLIC_NAMES, open_at, end) or (
                linked is not None and any(self._view_is_public(d) for d in linked)
            )
            if explicitly_public:
                if check == "admin":
                    self._report(check, k)
                continue
            if self._guarded(open_at + 1, end):
                continue
            if linked is not None and all(self._guarded(d.start, d.end) for d in linked):
                continue
            self._report(check, k)

    def run(self) -> None:
        if self.ctx.language == "python":
            self._scan_decorators()
        else:
            bodies = self._function_bodies()
            global_guard = self.ctx.any_sequence_in(_auth["globalGuardSequences"], 0, self.ctx.tokens.count)
            self._scan_express(bodies)
            self._scan_next_handlers(bodies)
            self._scan_common_js_exports(bodies)
            self._scan_nest_controllers(global_guard)
            self._scan_route_objects(bodies, global_guard)


def scan_routes(ctx: ScanContext) -> None:
    """Runs the ``route`` rules for the language of ``ctx``."""
    _RouteScanner(ctx).run()
