"""Rule engine for the ``call``, ``reference``, ``access``, ``import`` and ``tokens`` rule kinds (RCE and
deserialization detectors).

It walks the token stream once. Along the way it keeps a table of names bound by imports, ``require``,
destructuring and plain aliases (``run = subprocess.run``), so that a call is matched by what the name
refers to and not by how it is spelled. A binding made inside a block (JavaScript ``{...}``) or a
function body (Python ``def``) ends with it; nothing else about scopes is modelled.

Next to the bindings it keeps the constants of the current scope: a name declared once with a literal
value (``const m = 'exec'``, ``kw = {'shell': True}``, ``use_shell = True``). Such a value is followed only
when the name has no other assignment anywhere in that scope (an index of all assignments is built once,
on the first candidate), the definition is not inside a branch, and it is read from the same scope after
the definition. Nothing else is followed: not into nested blocks or functions, not across calls or files.
A constant may only add a finding or raise its severity: a value that would switch an option off, a
member name that is not a sink, or a pattern the scanner did not read before never removes or lowers
what the same code gives without constant tracking.

TypeScript tarafı (``call-scanner.ts``) bu dosyanın karşılığıdır; ikisi aynı kararları vermek zorundadır.
"""
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .rules import STATIC_DETECTOR_DATA
from .scan_context import TOKEN_WINDOW, ScanContext
from .source_lexer import TOKEN_IDENTIFIER, TOKEN_NUMBER, TOKEN_PUNCTUATION, TOKEN_STRING

_SEVERITY_RANK = {"warning": 1, "high": 2, "critical": 3}
_MAX_CHAIN_SEGMENTS = 8
_MAX_LITERAL_TOKENS = 64
_MAX_STAR_MODULES = 8
_MAX_DECLARATORS = 16
_MAX_GROUP_TOKENS = 16
_UNCLOSED_CALL_WINDOW = 32
_JS_GLOBAL_OBJECTS = frozenset(("globalThis", "window", "global", "self"))
_PY_GLOBAL_OBJECTS = frozenset(("builtins", "__builtins__"))
_JS_INDIRECT_CALLS = frozenset(("call", "apply"))
_STATEMENT_ENDS = frozenset((";", ",", ")", "}", "]"))
_LITERAL_PUNCTUATION = frozenset((",", "+", "[", "]", "(", ")"))
_JS_FALSE_VALUES = frozenset(("false", "null", "undefined", "0"))
_PY_FALSE_VALUES = frozenset(("False", "None", "0"))
_NOT_A_FUNCTION_VALUE = frozenset(("undefined", "null", "true", "false"))
#: Python built-ins that reach a member by a name: ``getattr(os, 'system')``, ``vars(os)['system']``.
_PY_MEMBER_LOOKUPS = frozenset(("getattr", "vars"))
#: A member name written as a string literal; anything else (escapes, dots, spaces) is not followed.
_MEMBER_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
#: Keywords after which ``(`` starts a parenthesised expression, not a call.
_JS_KEYWORDS_BEFORE_GROUP = frozenset(("await", "return", "new", "typeof", "void", "delete", "throw", "yield", "case", "in", "of", "else", "do"))
_PY_KEYWORDS_BEFORE_GROUP = frozenset((
    "return", "await", "yield", "in", "not", "and", "or", "if", "else", "elif", "while", "assert", "del", "raise", "lambda",
))
#: Bound to a name that was redefined locally, so it no longer refers to a watched function.
_LOCAL_BINDING = ["<local>"]
#: At most this many constants are remembered per scope; later ones are unknown.
_MAX_SCOPE_CONSTANTS = 512
#: Longest chain of constant aliases (``const b = a``) and nested spreads (``{ ...a }``) that is followed.
_MAX_VALUE_DEPTH = 4
_JS_VALUE_KEYWORDS = frozenset(("true", "false", "null", "undefined"))
_PY_VALUE_KEYWORDS = frozenset(("True", "False", "None"))
#: ``if (c) const ...`` cannot occur, but ``if (c) var m = ...`` can: a declaration right after these is conditional.
_JS_BRANCH_HEADS = frozenset(("if", "while", "for", "with"))
#: Keywords whose next name is declared (and so assigned).
_JS_DECLARING = frozenset(("const", "let", "var", "function", "class", "as"))
_PY_DECLARING = frozenset(("def", "class", "as"))
#: Python statements whose names are all assigned (or removed): ``import a, b``, ``global a``, ``del a``.
_PY_NAME_STATEMENTS = frozenset(("import", "global", "nonlocal", "del"))
#: Python names that can rebind any module-level name (``globals()['x'] = 1``, ``setattr(module, 'x', 1)``): no constants then.
_PY_NAMESPACE_WRITERS = frozenset(("globals", "setattr", "exec", "__setattr__"))
#: JavaScript calls that change the object given as their first argument (``Object.assign(opts, ...)``).
_JS_OBJECT_WRITERS = frozenset(("assign", "defineProperty", "defineProperties", "merge", "extend", "mixin"))
#: Operator characters of compound assignments (``+=``, ``>>=``, ``//=``, ``**=``, ``??=``, Python ``:=``).
_JS_ASSIGNMENT_OPERATORS = frozenset(("+", "-", "*", "/", "%", "&", "|", "^", "?", "<", ">"))
_PY_ASSIGNMENT_OPERATORS = frozenset(("+", "-", "*", "/", "%", "&", "|", "^", "@", "<", ">", ":"))

#: (rule, pattern, compiled firstArgString or None)
_CallRule = Tuple[Dict[str, Any], Dict[str, Any], Optional["re.Pattern[str]"]]
#: (path, token index after the chain, already resolved, segments as written)
_Chain = Tuple[List[str], int, bool, int]
_BindingNames = List[Tuple[str, Optional[str]]]


class _CompiledRules:
    def __init__(self, language: str) -> None:
        self.calls: Dict[str, List[_CallRule]] = {}
        self.references: Dict[str, Dict[str, Any]] = {}
        self.access: Dict[str, Dict[str, Any]] = {}
        self.imports: Dict[str, Dict[str, Any]] = {}
        self.tokens: List[Tuple[Dict[str, Any], List[List[str]]]] = []
        #: Every target and every dotted prefix of a target: the paths worth remembering as a binding.
        self.interesting: Set[str] = set(_PY_GLOBAL_OBJECTS if language == "python" else _JS_GLOBAL_OBJECTS)
        #: First segments of all targets.
        self.roots: Set[str] = set()
        #: True when a rule needs to know which names are functions defined in the file.
        self.needs_functions = False

    def add_target(self, target: str) -> None:
        segments = target.split(".")
        self.roots.add(segments[0])
        for length in range(1, len(segments) + 1):
            self.interesting.add(".".join(segments[:length]))


_compiled_cache: Dict[Tuple[str, str], _CompiledRules] = {}


def _compile_rules(detector: str, language: str) -> _CompiledRules:
    key = (detector, language)
    cached = _compiled_cache.get(key)
    if cached is not None:
        return cached
    compiled = _CompiledRules(language)
    for rule in STATIC_DETECTOR_DATA["rules"]:
        if rule["language"] != language or detector not in rule["detectors"]:
            continue
        pattern = rule["pattern"]
        kind = pattern["kind"]
        if kind == "call":
            first_arg = pattern.get("firstArgString")
            entry = (rule, pattern, None if first_arg is None else re.compile(first_arg))
            if pattern["args"] == "identifier":
                compiled.needs_functions = True
            for target in pattern["targets"]:
                compiled.add_target(target)
                compiled.calls.setdefault(target, []).append(entry)
        elif kind == "reference":
            for target in pattern["targets"]:
                compiled.add_target(target)
                compiled.references[target] = rule
        elif kind == "access":
            for target in pattern["targets"]:
                compiled.add_target(target)
                compiled.access[target] = rule
        elif kind == "import":
            for name in pattern["modules"]:
                compiled.imports[name] = rule
        elif kind == "tokens":
            compiled.tokens.append((rule, pattern["sequences"]))
    _compiled_cache[key] = compiled
    return compiled


class _Constant:
    """A value held by a name of the current scope (see ``_define_constant``)."""

    __slots__ = ("level", "token", "name", "object", "hops")

    def __init__(self) -> None:
        #: Number of open scopes when it was defined: it is only read at the same level.
        self.level = 0
        #: The literal token (string, number, ``true``, ``None``, ...), or -1.
        self.token = -1
        #: The value as a member name (``'exec'``, ``'sys' + 'tem'``), or None.
        self.name: Optional[str] = None
        #: ``{`` of an object or dict literal, or ``(`` of Python ``dict(...)``; -1 otherwise.
        self.object = -1
        #: Number of ``const b = a`` steps that led to this value.
        self.hops = 0


class _Scope:
    __slots__ = ("limit", "start", "saved", "saved_constants", "constants", "body_column")

    def __init__(self, limit: int, start: int) -> None:
        #: JavaScript: index of the closing brace. Python: column of the ``def`` statement.
        self.limit = limit
        #: First token: JavaScript ``{``, Python ``def``; 0 for the module.
        self.start = start
        self.saved: Dict[str, Optional[List[str]]] = {}
        self.saved_constants: Dict[str, Optional[_Constant]] = {}
        #: Constants defined in this scope so far.
        self.constants = 0
        #: Python: column of the first statement of the body, -1 until it is seen.
        self.body_column = -1


class _WriteIndex:
    """Every place where a name is assigned, declared or possibly changed; built on demand, once per scan."""

    __slots__ = ("is_write", "previous", "next", "def_end", "dynamic")

    def __init__(
        self, is_write: bytearray, previous: List[int], next_write: List[int], def_end: Dict[int, int], dynamic: bool
    ) -> None:
        self.is_write = is_write
        #: Previous and next write of the same name, or -1.
        self.previous = previous
        self.next = next_write
        #: Python: token at which the body of the ``def`` at each key ends.
        self.def_end = def_end
        #: Python: the file writes names dynamically (``globals()``, ``setattr``, ``exec``), so no name is a constant.
        self.dynamic = dynamic


class _CallScanner:
    def __init__(self, ctx: ScanContext, rules: _CompiledRules) -> None:
        self.ctx = ctx
        self.rules = rules
        self.js = ctx.language == "javascript"
        self.globals = _JS_GLOBAL_OBJECTS if self.js else _PY_GLOBAL_OBJECTS
        self.bindings: Dict[str, List[str]] = {}
        self.scopes: List[_Scope] = []
        #: The module (or script) scope; never left.
        self.root = _Scope(-1, 0)
        self.constants: Dict[str, _Constant] = {}
        self.object_cache: Dict[Tuple[str, int], bool] = {}
        self.writes: Optional[_WriteIndex] = None
        #: Set by ``_literal_name`` when a part of the name came from a constant.
        self.name_from_constant = False
        #: Set by ``_destructured_names`` for a pattern that is only read because of this feature (see ``_declaration``).
        self.weak_pattern = False
        self.star_modules: List[List[str]] = []
        self.option_cache: Dict[Tuple[str, int], bool] = {}
        self.functions: Set[str] = set()
        for name, target in STATIC_DETECTOR_DATA["defaultBindings"][ctx.language].items():
            if target in rules.interesting:
                self.bindings[name] = target.split(".")
        if self.js and rules.needs_functions:
            self._collect_functions()

    def run(self) -> None:
        ctx = self.ctx
        tokens = ctx.tokens
        count, kind, text, close, column, depth, first = (
            tokens.count, tokens.kind, tokens.text, tokens.close, tokens.column, tokens.depth, tokens.first
        )
        is_id, is_punct = ctx.is_id, ctx.is_punct
        js = self.js
        scopes = self.scopes
        statement_column = 0
        for i in range(count):
            if js:
                while scopes and i > scopes[-1].limit:
                    self._leave_scope()
            elif first[i] and depth[i] == 0:
                statement_column = column[i]
                while scopes and statement_column <= scopes[-1].limit:
                    self._leave_scope()
                scope = scopes[-1] if scopes else self.root
                if scope.body_column < 0 and (scope is self.root or statement_column > scope.limit):
                    scope.body_column = statement_column
            token_kind = kind[i]
            if token_kind != TOKEN_IDENTIFIER:
                if token_kind != TOKEN_PUNCTUATION:
                    continue
                if text[i] == "{" and js and close[i] >= 0:
                    scopes.append(_Scope(close[i], i))
                elif text[i] == "(" and self._is_grouping(i):
                    self._reference(i)
                continue
            # `a.b` üye erişimidir; `...b` (yayma) değildir.
            if is_punct(i - 1, ".") and not is_punct(i - 2, "."):
                continue
            word = text[i]
            if js:
                if word == "import" and not is_punct(i + 1, "(") and not is_punct(i + 1, "."):
                    self._es_import(i)
                    continue
                if word == "const" or word == "let" or word == "var":
                    self._declaration(i + 1)
                    continue
                if (word == "function" or word == "class") and is_id(i + 1):
                    self._shadow(text[i + 1])
                    continue
                if is_id(i - 1, "function") or is_id(i - 1, "class"):
                    continue
                if self._starts_statement(i) and is_punct(i + 1, "=") and not is_punct(i + 2, "=") and not is_punct(i + 2, ">"):
                    self._bind_from([(word, None)], i + 2)
                    continue
            else:
                if word == "import" and self._starts_statement(i):
                    self._py_import(i)
                    continue
                if word == "from" and self._starts_statement(i):
                    self._py_from_import(i)
                    continue
                if (word == "def" or word == "class") and is_id(i + 1):
                    self._shadow(text[i + 1])
                    # İşlev gövdesindeki atamalar yalnızca o gövdede geçerlidir.
                    if word == "def":
                        scopes.append(_Scope(statement_column, i))
                    continue
                if is_id(i - 1, "def") or is_id(i - 1, "class"):
                    continue
                if self._starts_statement(i) and depth[i] == 0 and is_punct(i + 1, "=") and not is_punct(i + 2, "="):
                    # Yalnızca gövdenin kendi satırındaki atama sabittir; `if x:` altındaki ya da aynı satırdaki atama dal içindedir.
                    if first[i] and statement_column == self._current_scope().body_column:
                        self._define_constant(i, i + 2)
                    self._bind_from([(word, None)], i + 2)
                    continue
            self._reference(i)
        for rule, sequences in self.rules.tokens:
            for sequence in sequences:
                for at in ctx.occurrences(sequence):
                    ctx.report(rule, at)

    # ---- scopes and bindings ---------------------------------------------------------------------

    def _leave_scope(self) -> None:
        scope = self.scopes.pop()
        for name, previous in scope.saved.items():
            if previous is None:
                self.bindings.pop(name, None)
            else:
                self.bindings[name] = previous
        for name, previous_constant in scope.saved_constants.items():
            if previous_constant is None:
                self.constants.pop(name, None)
            else:
                self.constants[name] = previous_constant

    def _current_scope(self) -> _Scope:
        return self.scopes[-1] if self.scopes else self.root

    def _set_binding(self, name: str, path: Optional[List[str]]) -> None:
        if self.scopes:
            saved = self.scopes[-1].saved
            if name not in saved:
                saved[name] = self.bindings.get(name)
        if path is None:
            self.bindings.pop(name, None)
        else:
            self.bindings[name] = path

    def _starts_statement(self, i: int) -> bool:
        ctx = self.ctx
        if ctx.starts_line(i):
            return True
        return ctx.is_punct(i - 1, ";") or ctx.is_punct(i - 1, "{") or ctx.is_punct(i - 1, "}") or (not self.js and ctx.is_punct(i - 1, ":"))

    def _ends_statement(self, i: int) -> bool:
        ctx = self.ctx
        tokens = ctx.tokens
        if i >= tokens.count or ctx.starts_line(i):
            return True
        if tokens.kind[i] == TOKEN_PUNCTUATION:
            return tokens.text[i] in _STATEMENT_ENDS
        # TypeScript: `require('x') as typeof import('x')`
        return self.js and tokens.kind[i] == TOKEN_IDENTIFIER and tokens.text[i] == "as"

    def _shadow(self, name: str) -> None:
        """Marks ``name`` as locally redefined when it would otherwise resolve to a watched function."""
        if name in self.bindings or name in self.rules.roots:
            self._set_binding(name, _LOCAL_BINDING)

    def _normalize(self, path: List[str]) -> List[str]:
        """Drops leading global objects: ``globalThis.eval`` and ``builtins.eval`` are ``eval``."""
        start = 0
        while start < len(path) - 1 and path[start] in self.globals:
            start += 1
        return path if start == 0 else path[start:]

    def _bind(self, name: str, path: List[str], at: int, weak: bool = False) -> None:
        normal = self._normalize(path)
        joined = ".".join(normal)
        if joined not in self.rules.interesting:
            if not weak:
                self._shadow(name)
            return
        self._set_binding(name, normal)
        access_rule = self.rules.access.get(joined)
        if access_rule is not None:
            self.ctx.report(access_rule, at)

    def _import_hit(self, module_name: str, at: int) -> None:
        rule = self.rules.imports.get(module_name)
        if rule is not None:
            self.ctx.report(rule, at)

    @staticmethod
    def _module_name(literal: str) -> str:
        return literal[5:] if literal.startswith("node:") else literal

    # ---- constants -------------------------------------------------------------------------------

    def _constant(self, name: str) -> Optional[_Constant]:
        """The constant ``name`` holds, when it was defined in the current scope."""
        value = self.constants.get(name)
        return value if value is not None and value.level == len(self.scopes) else None

    def _define_constant(self, at: int, start: int) -> None:
        """Remembers the value of the name at token ``at`` when the expression at ``start`` is a constant and ``at``
        is the only assignment of that name in the current scope (nested blocks and functions included)."""
        scope = self._current_scope()
        if scope.constants >= _MAX_SCOPE_CONSTANTS:
            return
        value = self._constant_value(start)
        if value is None:
            return
        writes = self._write_index()
        if writes.dynamic:
            return
        count = self.ctx.tokens.count
        end = count
        if scope is not self.root:
            end = scope.limit if self.js else writes.def_end.get(scope.start, count)
        next_write = writes.next[at]
        if writes.is_write[at] != 1 or writes.previous[at] >= scope.start or 0 <= next_write < end:
            return
        name = self.ctx.tokens.text[at]
        if name not in scope.saved_constants:
            scope.saved_constants[name] = self.constants.get(name)
        scope.constants += 1
        value.level = len(self.scopes)
        self.constants[name] = value

    def _constant_value(self, start: int) -> Optional[_Constant]:
        """The constant that starts at token ``start`` and ends the statement: string literals (joined with ``+``),
        a number, ``true`` / ``False`` / ``None``..., an object or dict literal, Python ``dict(...)`` or a constant
        of the same scope. None for anything else."""
        ctx = self.ctx
        tokens = ctx.tokens
        kind, text, close = tokens.kind, tokens.text, tokens.close
        value = _Constant()
        end = start + 1
        token_kind = kind[start]
        if token_kind == TOKEN_STRING:
            while end - start < _MAX_GROUP_TOKENS:
                if ctx.is_punct(end, "+") and ctx.is_string(end + 1):
                    end += 2
                elif not self.js and ctx.is_string(end):
                    end += 1
                else:
                    break
            if end == start + 1:
                value.token = start
            value.name = self._literal_name(start, end)
            if value.token < 0 and value.name is None:
                return None
        elif token_kind == TOKEN_NUMBER:
            value.token = start
        elif token_kind == TOKEN_IDENTIFIER:
            word = text[start]
            if word in (_JS_VALUE_KEYWORDS if self.js else _PY_VALUE_KEYWORDS):
                value.token = start
            elif not self.js and word == "dict" and ctx.is_punct(start + 1, "(") and close[start + 1] > start:
                value.object = start + 1
                end = close[start + 1] + 1
            else:
                # `const b = a`: aynı kapsamdaki bir sabitin değeri kopyalanır.
                source = self._constant(word)
                if source is None or source.hops >= _MAX_VALUE_DEPTH:
                    return None
                value.token = source.token
                value.name = source.name
                value.object = source.object
                value.hops = source.hops + 1
        elif ctx.is_punct(start, "{") and close[start] > start:
            value.object = start
            end = close[start] + 1
        else:
            return None
        return value if self._ends_statement(end) else None

    def _write_index(self) -> _WriteIndex:
        if self.writes is None:
            self.writes = self._collect_writes()
        return self.writes

    def _is_member(self, i: int) -> bool:
        """True when token ``i`` is a name after a member dot (``a.b``), not after a spread (``...b``)."""
        return self.ctx.is_punct(i - 1, ".") and not self.ctx.is_punct(i - 2, ".")

    def _compound_assignment(self, j: int) -> bool:
        """True when a compound assignment operator (``+=``, ``>>=``, ``??=``, ``:=`` ...) starts at token ``j``."""
        ctx = self.ctx
        tokens = ctx.tokens
        count, kind, text = tokens.count, tokens.kind, tokens.text
        operators = _JS_ASSIGNMENT_OPERATORS if self.js else _PY_ASSIGNMENT_OPERATORS
        k = j
        while k - j < 3 and k < count and kind[k] == TOKEN_PUNCTUATION and text[k] in operators:
            k += 1
        if k == j or not ctx.is_punct(k, "="):
            return False
        # `<=` ve `>=` karşılaştırmadır.
        return not (k == j + 1 and (text[j] == "<" or text[j] == ">"))

    def _collect_writes(self) -> _WriteIndex:
        """One pass over the tokens that marks every name that may be assigned there: plain and compound
        assignments, declarations, parameters of arrow functions and lambdas, loop and ``catch`` targets,
        destructuring, imports, ``global`` / ``del``, and any ``name.member`` or ``name[...]`` (which may change the
        value). A mark too many only makes a constant unknown."""
        ctx = self.ctx
        tokens = ctx.tokens
        count, kind, text, close, depth, column, first = (
            tokens.count, tokens.kind, tokens.text, tokens.close, tokens.depth, tokens.column, tokens.first
        )
        is_id, is_punct = ctx.is_id, ctx.is_punct
        js = self.js
        is_write = bytearray(count)
        def_end: Dict[int, int] = {}
        defs: List[Tuple[int, int]] = []
        # Ayraçlı bir hedef (`([a, b]) =>`) bir kez işaretlenir; içindeki hedefler yeniden taranmaz.
        marked_to = 0

        def mark_range(start: int, end: int) -> None:
            nonlocal marked_to
            for k in range(max(start, marked_to), end):
                if kind[k] == TOKEN_IDENTIFIER:
                    is_write[k] = 1
            if end > marked_to:
                marked_to = end

        # Python: 1 = names up to the end of the statement, 2 = `for` targets up to `in`, 3 = lambda parameters up to `:`.
        mode = 0
        mode_depth = 0
        statement_column = 0
        dynamic = False
        for i in range(count):
            if not js and first[i] and depth[i] == 0:
                statement_column = column[i]
                while defs and statement_column <= defs[-1][0]:
                    def_end[defs.pop()[1]] = i
                mode = 0
            if mode != 0 and depth[i] < mode_depth:
                mode = 0
            token_kind = kind[i]
            if token_kind == TOKEN_PUNCTUATION:
                t = text[i]
                if (t == "(" or t == "[" or t == "{") and close[i] > i:
                    after = close[i] + 1
                    assigned = is_punct(after, "=") and not is_punct(after + 1, "=") and not is_punct(after + 1, ">")
                    if js:
                        arrow = t == "(" and is_punct(after, "=") and is_punct(after + 1, ">")
                        declared = t != "(" and (is_id(i - 1, "const") or is_id(i - 1, "let") or is_id(i - 1, "var"))
                        if arrow or (assigned and t != "(") or declared or (t == "(" and is_id(i - 1, "catch")):
                            mark_range(i + 1, close[i])
                    elif assigned and t != "{" and depth[i] == 0:
                        mark_range(i + 1, close[i])
                elif not js and mode == 1 and t == ";" and depth[i] == 0:
                    mode = 0
                elif not js and mode == 3 and t == ":" and depth[i] == mode_depth:
                    mode = 0
                continue
            if token_kind != TOKEN_IDENTIFIER or self._is_member(i):
                continue
            word = text[i]
            write = mode != 0
            if not js and word in _PY_NAMESPACE_WRITERS:
                dynamic = True
            if not js:
                if mode == 2 and word == "in" and depth[i] == mode_depth:
                    mode = 0
                    write = False
                elif mode == 0 and (word == "for" or word == "lambda"):
                    mode = 2 if word == "for" else 3
                    mode_depth = depth[i]
                elif mode == 0 and word in _PY_NAME_STATEMENTS and self._starts_statement(i):
                    mode = 1
                    mode_depth = 0
                if word == "def" and is_id(i + 1):
                    defs.append((statement_column, i))
            if not write:
                if is_punct(i + 1, "="):
                    # JavaScript `m => ...` da bir parametre bildirir; Python'da ayraç içindeki `ad=` bir anahtar sözcüklü bağımsız değişkendir.
                    write = not is_punct(i + 2, "=") and (js or depth[i] == 0)
                elif self._compound_assignment(i + 1):
                    write = True
                elif (is_punct(i + 1, ".") and is_id(i + 2)) or is_punct(i + 1, "["):
                    write = True
                elif js:
                    write = (
                        (is_punct(i + 1, "+") and is_punct(i + 2, "+")) or (is_punct(i + 1, "-") and is_punct(i + 2, "-"))
                        or (is_punct(i - 1, "+") and is_punct(i - 2, "+")) or (is_punct(i - 1, "-") and is_punct(i - 2, "-"))
                        or (is_punct(i - 1, "(") and is_id(i - 2, "for") and (is_id(i + 1, "of") or is_id(i + 1, "in")))
                        or (is_punct(i - 1, "(") and is_id(i - 2) and text[i - 2] in _JS_OBJECT_WRITERS)
                    )
                elif depth[i] == 0:
                    # `a, b = ...` ve `x: int = 1`
                    write = is_punct(i + 1, ",") or (bool(first[i]) and is_punct(i + 1, ":"))
                if not write and is_id(i - 1) and text[i - 1] in (_JS_DECLARING if js else _PY_DECLARING):
                    write = True
            if write:
                is_write[i] = 1
        for _column, def_at in defs:
            def_end[def_at] = count
        previous = [-1] * count
        next_write = [-1] * count
        last: Dict[str, int] = {}
        for i in range(count):
            if is_write[i] != 1:
                continue
            if self._is_member(i):
                is_write[i] = 0
                continue
            name = text[i]
            before = last.get(name)
            if before is not None:
                previous[i] = before
                next_write[before] = i
            last[name] = i
        return _WriteIndex(is_write, previous, next_write, def_end, dynamic)

    # ---- expressions -----------------------------------------------------------------------------

    def _is_grouping(self, i: int) -> bool:
        """True when the ``(`` at ``i`` groups an expression instead of opening a call."""
        tokens = self.ctx.tokens
        kind, text, close = tokens.kind, tokens.text, tokens.close
        if close[i] < 0 or close[i] - i > _MAX_GROUP_TOKENS:
            return False
        # Python'da satır başındaki `(` her zaman bir ifadedir; JavaScript'te önceki satırın çağrısı olabilir.
        if i == 0 or (not self.js and self.ctx.starts_line(i)):
            return True
        before = kind[i - 1]
        if before == TOKEN_STRING or before == TOKEN_NUMBER:
            return False
        if before == TOKEN_IDENTIFIER:
            return text[i - 1] in (_JS_KEYWORDS_BEFORE_GROUP if self.js else _PY_KEYWORDS_BEFORE_GROUP)
        return text[i - 1] != ")" and text[i - 1] != "]"

    def _parse_chain(self, i: int) -> Optional[_Chain]:
        """Reads a chain that starts at token ``i``: a name, ``require('x')``, ``__import__('x')``, Python
        ``getattr(x, 'name')`` / ``vars(x)['name']`` or a parenthesised expression whose last comma element is a
        chain (``(eval)``, ``(0, eval)``, ``(await import('x'))``), followed by member accesses (also ``['name']`` in
        JavaScript and ``.__dict__['name']`` in Python). Returns None when ``i`` does not start one."""
        ctx = self.ctx
        tokens = ctx.tokens
        text, close = tokens.text, tokens.close
        is_id, is_punct, is_string = ctx.is_id, ctx.is_punct, ctx.is_string
        js = self.js
        resolved = False
        if is_punct(i, "("):
            closing = close[i]
            if closing < 0 or closing - i > _MAX_GROUP_TOKENS:
                return None
            start = i + 1
            inner_depth = tokens.depth[i] + 1
            for k in range(i + 1, closing):
                if is_punct(k, ",") and tokens.depth[k] == inner_depth:
                    start = k + 1
            if js and is_id(start, "await"):
                start += 1
            if not is_id(start):
                return None
            inner = self._parse_chain(start)
            if inner is None or inner[1] != closing:
                return None
            path = self._resolve(inner)
            j = closing + 1
            resolved = True
        elif is_id(i):
            word = text[i]
            path = [word]
            j = i + 1
            if js:
                if (word == "require" or word == "import") and is_punct(i + 1, "(") and is_string(i + 2) and is_punct(i + 3, ")"):
                    name = self._module_name(text[i + 2])
                    self._import_hit(name, i)
                    path = [name]
                    j = i + 4
                    resolved = True
            elif word in _PY_MEMBER_LOOKUPS and is_punct(i + 1, "(") and word not in self.bindings:
                member = self._member_lookup(i)
                if member is not None:
                    # `getattr` çağrısının kendi kuralı (değişken adlı `getattr`) da değerlendirilir; ad bir sabitten gelse de
                    # (sabit bir bulguyu yalnızca ekleyebilir, kaldıramaz).
                    self._call([word], i, i + 1, False)
                    path, j = member
                    resolved = True
            else:
                name_at = -1
                if word == "__import__" and is_punct(i + 1, "(") and is_string(i + 2) and is_punct(i + 3, ")"):
                    name_at = i + 2
                elif (
                    word == "importlib" and is_punct(i + 1, ".") and is_id(i + 2, "import_module")
                    and is_punct(i + 3, "(") and is_string(i + 4) and is_punct(i + 5, ")")
                ):
                    name_at = i + 4
                if name_at >= 0:
                    segments = text[name_at].split(".")
                    path = segments if len(segments) <= _MAX_CHAIN_SEGMENTS else [text[name_at]]
                    self._import_hit(text[name_at], i)
                    # Sabit adla yapılan `__import__('os')` çağrısı da (düşük önem derecesiyle) bildirilir.
                    if word == "__import__":
                        self._call(["__import__"], i, i + 1, False)
                    j = name_at + 2
                    resolved = True
        else:
            return None
        written = len(path)
        extra = 0
        while len(path) < _MAX_CHAIN_SEGMENTS:
            # TypeScript'in `!` (non-null) işareti zinciri bölmez.
            if js and is_punct(j, "!") and not is_punct(j + 1, "="):
                j += 1
            if is_punct(j, ".") and is_id(j + 1):
                path = path + [text[j + 1]]
                j += 2
            elif js and is_punct(j, "?") and is_punct(j + 1, ".") and is_id(j + 2):
                path = path + [text[j + 2]]
                j += 3
            elif js and is_punct(j, "[") and is_string(j + 1) and is_punct(j + 2, "]"):
                path = path + [text[j + 1]]
                j += 3
            elif js and is_punct(j, "?") and is_punct(j + 1, ".") and is_punct(j + 2, "[") and is_string(j + 3) and is_punct(j + 4, "]"):
                path = path + [text[j + 3]]
                j += 5
            elif is_punct(j, "[") and (js or (len(path) >= 2 and path[-1] == "__dict__")):
                # `x['ev' + 'al']`; Python: `os.__dict__['system']` is `os.system`.
                name = self._subscript_name(j)
                if name is None:
                    break
                path = (path if js else path[:-1]) + [name]
                j = close[j] + 1
            else:
                break
            extra += 1
        return path, j, resolved, 2 if resolved else written + extra

    def _literal_name(self, start: int, end: int) -> Optional[str]:
        """Joins a member name written as string literals in ``[start, end)``: ``'system'``, ``'sys' + 'tem'``
        and, in Python, ``'sys' 'tem'``; a name that holds such a constant counts as its value. Returns None for
        anything else or when the result is not a plain name."""
        ctx = self.ctx
        tokens = ctx.tokens
        kind, text = tokens.kind, tokens.text
        if start >= end or end - start > _MAX_GROUP_TOKENS:
            return None
        parts: List[str] = []
        k = start
        while True:
            if kind[k] == TOKEN_STRING:
                parts.append(text[k])
            else:
                # Aynı kapsamda bir kez atanmış sabit: `const m = 'exec'; cp[m]`
                value = self._constant(text[k]) if kind[k] == TOKEN_IDENTIFIER else None
                if value is None or value.name is None:
                    return None
                parts.append(value.name)
                self.name_from_constant = True
            k += 1
            if k >= end:
                break
            if ctx.is_punct(k, "+"):
                k += 1
            elif self.js:
                return None
            if k >= end:
                return None
        name = "".join(parts)
        return name if _MEMBER_NAME.fullmatch(name) is not None else None

    def _subscript_name(self, open_at: int) -> Optional[str]:
        """Name inside the brackets that open at ``open_at`` (``['exec']``, ``['ex' + 'ec']``), or None."""
        closing = self.ctx.tokens.close[open_at]
        if closing < 0:
            return None
        return self._literal_name(open_at + 1, closing)

    def _member_lookup(self, i: int) -> Optional[Tuple[List[str], int]]:
        """Python ``getattr(x, 'name')`` (with or without a default) and ``vars(x)['name']`` starting at token
        ``i``: the path of ``x.name`` and the token after the expression, or None when the name is not a literal."""
        ctx = self.ctx
        tokens = ctx.tokens
        text, close = tokens.text, tokens.close
        open_at = i + 1
        closing = close[open_at]
        if closing < 0 or closing - open_at > _MAX_GROUP_TOKENS or not (ctx.is_id(open_at + 1) or ctx.is_punct(open_at + 1, "(")):
            return None
        inner = self._parse_chain(open_at + 1)
        if inner is None:
            return None
        inner_end = inner[1]
        if text[i] == "getattr":
            if not ctx.is_punct(inner_end, ","):
                return None
            name = self._literal_name(inner_end + 1, self._next_comma(inner_end + 1, closing))
            end = closing + 1
        else:
            if inner_end != closing or not ctx.is_punct(closing + 1, "["):
                return None
            name = self._subscript_name(closing + 1)
            end = close[closing + 1] + 1
        if name is None:
            return None
        return self._resolve(inner) + [name], end

    def _resolve(self, chain: _Chain) -> List[str]:
        path = chain[0]
        if chain[2]:
            return self._normalize(path)
        start = 0
        while start < len(path) - 1 and path[start] in self.globals and path[start] not in self.bindings:
            start += 1
        bound = self.bindings.get(path[start])
        if bound is not None:
            return self._normalize(bound + path[start + 1:])
        if len(path) - start == 1:
            for module_segments in self.star_modules:
                candidate = module_segments + [path[start]]
                if ".".join(candidate) in self.rules.calls:
                    return candidate
        return path if start == 0 else path[start:]

    def _reference(self, i: int) -> None:
        """A name (or parenthesised expression) used in an expression: reports access, call and reference rules."""
        ctx = self.ctx
        chain = self._parse_chain(i)
        if chain is None:
            return
        path = self._resolve(chain)
        end = chain[1]
        indirect = False
        if self.js and len(path) >= 2 and path[-1] in _JS_INDIRECT_CALLS and ctx.is_punct(end, "("):
            path = path[:-1]
            indirect = True
        at = i + 1 if ctx.is_punct(i, "(") else i
        self._access(path, at)
        open_at = -1
        if ctx.is_punct(end, "("):
            open_at = end
        elif self.js and ctx.is_punct(end, "?") and ctx.is_punct(end + 1, ".") and ctx.is_punct(end + 2, "("):
            open_at = end + 2
        if open_at < 0:
            self._value_reference(path, i, end)
            return
        if self.js and chain[3] == 1:
            # `exec(args) {` bir yöntem tanımıdır, çağrı değil; ayraç aynı satırda açılır.
            closing = ctx.tokens.close[open_at]
            if closing >= 0 and ctx.is_punct(closing + 1, "{") and ctx.tokens.line[closing + 1] == ctx.tokens.line[closing]:
                return
        self._call(path, at, open_at, indirect)

    def _access(self, path: List[str], at: int) -> None:
        access = self.rules.access
        if not access:
            return
        joined = path[0]
        for length in range(2, len(path) + 1):
            joined += "." + path[length - 1]
            rule = access.get(joined)
            if rule is not None:
                self.ctx.report(rule, at)
                return

    def _value_reference(self, path: List[str], i: int, end: int) -> None:
        """``xs.map(eval)``, ``map(os.system, cmds)``, ``Thread(target=os.system)``: the function itself is handed over."""
        references = self.rules.references
        # Şablon metninde `(test, exec, publish)` gibi düzyazı listeleri olağandır; değer aktarımı orada aranmaz.
        if not references or self.ctx.template_text:
            return
        rule = references.get(".".join(path))
        if rule is None:
            return
        ctx = self.ctx
        tokens = ctx.tokens
        is_id, is_punct = ctx.is_id, ctx.is_punct
        if not is_punct(end, ",") and not is_punct(end, ")") and not is_punct(end, "]"):
            return
        before = i - 1
        if not self.js and is_punct(before, "=") and is_id(before - 1) and tokens.depth[i] > 0:
            before -= 2
        if not is_punct(before, "(") and not is_punct(before, ",") and not is_punct(before, "["):
            return
        # Çevreleyen ayracı bul: parametre listesi (işlev tanımı) ve promisify(...) değer aktarımı sayılmaz.
        opener = before
        steps = 0
        while steps < _MAX_LITERAL_TOKENS and opener >= 0 and not is_punct(opener, "(") and not is_punct(opener, "[") and not is_punct(opener, "{"):
            opener = tokens.open[opener] - 1 if tokens.open[opener] >= 0 else opener - 1
            steps += 1
        # Yalnızca çağrı bağımsız değişkenleri ve dizi öğeleri: `{ exec, spawn }` bir yapı çözme ya da içe aktarma listesidir.
        if opener < 0 or is_punct(opener, "{"):
            return
        if is_punct(opener, "("):
            if is_id(opener - 1, "promisify") or is_id(opener - 1, "function") or is_id(opener - 2, "function") or is_id(opener - 2, "def"):
                return
            if is_id(opener - 1, "import"):
                return
            closing = tokens.close[opener]
            if self.js and closing >= 0 and (is_punct(closing + 1, "{") or (is_punct(closing + 1, "=") and is_punct(closing + 2, ">"))):
                return
            # `(0, eval)(x)`: çağrı, parantezli ifadenin kendisi üzerinden bildirilir.
            if closing >= 0 and is_punct(closing + 1, "(") and self._is_grouping(opener):
                return
        ctx.report(rule, i + 1 if tokens.text[i] == "(" else i)

    def _call(self, path: List[str], at: int, open_at: int, indirect: bool) -> None:
        candidates = self.rules.calls.get(".".join(path))
        if candidates is None:
            return
        # Şablon metninde bağımsız değişkensiz bir çağrı (`eval()`) düzyazıdaki bir addır ve hiçbir şey çalıştırmaz.
        if self.ctx.template_text and self.ctx.tokens.close[open_at] == open_at + 1:
            return
        best = None
        for candidate in candidates:
            if not self._arguments_match(candidate, open_at, indirect):
                continue
            if best is None or _SEVERITY_RANK[candidate[0]["severity"]] > _SEVERITY_RANK[best[0]["severity"]]:
                best = candidate
        if best is not None:
            self.ctx.report(best[0], at)

    # ---- arguments -------------------------------------------------------------------------------

    def _arguments_end(self, open_at: int) -> int:
        """End (exclusive) of the argument list that opens at token ``open_at``."""
        closing = self.ctx.tokens.close[open_at]
        # Kapanmayan bir çağrının yalnızca ilk birkaç belirtecine bakılır; yoksa her açık ayraç uzun bir tarama başlatır.
        return closing if closing >= 0 else min(self.ctx.tokens.count, open_at + 1 + _UNCLOSED_CALL_WINDOW)

    def _next_comma(self, start: int, limit: int) -> int:
        """Index of the next ``,`` at the nesting level of ``start``, or ``limit``. Brackets are skipped as a whole."""
        is_punct = self.ctx.is_punct
        close = self.ctx.tokens.close
        k = start
        while k < limit:
            if is_punct(k, ","):
                return k
            k = close[k] + 1 if close[k] > k else k + 1
        return limit

    def _argument_start(self, open_at: int, index: int, limit: int) -> int:
        """First token of the argument at position ``index``, or -1."""
        start = open_at + 1
        for _ in range(index):
            comma = self._next_comma(start, limit)
            if comma >= limit:
                return -1
            start = comma + 1
        return start if start < limit else -1

    def _arguments_match(self, candidate: _CallRule, open_at: int, indirect: bool) -> bool:
        ctx = self.ctx
        tokens = ctx.tokens
        _rule, pattern, first_arg_string = candidate
        first = open_at + 1
        limit = self._arguments_end(open_at)
        mode = pattern["args"]
        if mode == "dynamic" or mode == "static":
            arg_index = pattern.get("argIndex")
            if arg_index is None:
                start = first if first < limit else -1
            else:
                start = self._argument_start(open_at, arg_index, limit)
            dynamic = start >= 0 and (indirect or not self._argument_is_literal(start, limit))
            if dynamic != (mode == "dynamic"):
                return False
        elif mode == "dynamic-any" or mode == "static-all":
            dynamic = first < limit and (indirect or not self._all_arguments_are_literal(first, limit))
            if dynamic != (mode == "dynamic-any"):
                return False
        elif mode == "identifier":
            if not ctx.is_id(first) or not (first + 1 >= limit or ctx.is_punct(first + 1, ",")):
                return False
            if tokens.text[first] in _NOT_A_FUNCTION_VALUE or tokens.text[first] in self.functions:
                return False
        if pattern.get("firstArg") == "string":
            if not (ctx.is_string(first) or ctx.is_punct(first, "`") or ctx.is_punct(first, '"') or ctx.is_punct(first, "'")):
                return False
        if first_arg_string is not None:
            # Satır sonu içeren dize hiçbir zaman eşleşmez: `$` iki dilde satır sonunda farklı davranır.
            if first >= limit or tokens.kind[first] != TOKEN_STRING or "\n" in tokens.text[first]:
                return False
            if first_arg_string.search(tokens.text[first]) is None:
                return False
        option = pattern.get("option")
        if option is not None and not self._option_enabled(option, open_at, limit):
            return False
        arg_tokens = pattern.get("argTokens")
        if arg_tokens is not None and not ctx.any_sequence_in(arg_tokens, first, limit):
            return False
        not_arg_tokens = pattern.get("notArgTokens")
        if not_arg_tokens is not None and ctx.any_sequence_in(not_arg_tokens, first, limit):
            unless = pattern.get("notArgTokensUnless")
            if unless is None or not ctx.any_sequence_in(unless, first, limit):
                return False
        return True

    def _all_arguments_are_literal(self, first: int, limit: int) -> bool:
        """True when the argument list holds nothing but string and number literals, ``,``, ``+`` and list brackets."""
        kind, text = self.ctx.tokens.kind, self.ctx.tokens.text
        if limit - first > _MAX_LITERAL_TOKENS:
            return False
        for k in range(first, limit):
            if kind[k] != TOKEN_STRING and kind[k] != TOKEN_NUMBER and (kind[k] != TOKEN_PUNCTUATION or text[k] not in _LITERAL_PUNCTUATION):
                return False
        return True

    def _argument_is_literal(self, first: int, limit: int) -> bool:
        """True when the argument that starts at ``first`` consists of literals only: strings and numbers,
        joined by ``+``, or a bracketed list of them (``['git', 'status']``)."""
        ctx = self.ctx
        kind, close = ctx.tokens.kind, ctx.tokens.close
        j = first
        for _ in range(_MAX_LITERAL_TOKENS):
            if j < limit and kind[j] == TOKEN_STRING:
                while j < limit and kind[j] == TOKEN_STRING:
                    j += 1
            elif j < limit and kind[j] == TOKEN_NUMBER:
                j += 1
            elif ctx.is_punct(j, "[") or ctx.is_punct(j, "("):
                end = close[j]
                if end < 0 or end > limit or end - j > _MAX_LITERAL_TOKENS:
                    return False
                for k in range(j + 1, end):
                    if kind[k] != TOKEN_STRING and kind[k] != TOKEN_NUMBER and not ctx.is_punct(k, ","):
                        return False
                j = end + 1
            else:
                return False
            if j >= limit or ctx.is_punct(j, ","):
                return True
            if not ctx.is_punct(j, "+"):
                return False
            j += 1
        return False

    def _is_false_value(self, start: int, end: int, constants: bool = False) -> bool:
        """True when the value in ``[start, end)`` is one of the literals that switch an option off. With ``constants``
        (only inside an object reached through a constant, which is never read without this feature) a constant
        holding such a literal counts too; in the call itself a constant never switches an option off."""
        tokens = self.ctx.tokens
        kind, text = tokens.kind, tokens.text
        false_values = _JS_FALSE_VALUES if self.js else _PY_FALSE_VALUES
        if end - start != 1:
            return False
        at = start
        if constants and kind[at] == TOKEN_IDENTIFIER and text[at] not in false_values:
            value = self._constant(text[at])
            if value is None or value.token < 0:
                return False
            at = value.token
        if kind[at] != TOKEN_IDENTIFIER and kind[at] != TOKEN_NUMBER:
            return False
        return text[at] in false_values

    def _option_enabled(self, name: str, open_at: int, limit: int) -> bool:
        """True when the call passes option ``name`` with a value that is not a "false" literal: a property of
        an object literal argument (JavaScript) or a keyword argument (Python). Only the top level counts. The
        object may also be a constant of the current scope (``spawn(c, a, opts)``, ``{ ...opts }``, ``**kw``)."""
        key = (name, open_at)
        cached = self.option_cache.get(key)
        if cached is not None:
            return cached
        ctx = self.ctx
        text, close = ctx.tokens.text, ctx.tokens.close
        enabled = False
        if not self.js:
            enabled = self._keywords_enable(name, open_at, limit, 0)
        else:
            start = open_at + 1
            while start < limit and not enabled:
                end = self._next_comma(start, limit)
                if ctx.is_punct(start, "{"):
                    closing = close[start]
                    if start < closing < limit:
                        enabled = self._object_enables(name, start, 0)
                elif end == start + 1 and ctx.is_id(start):
                    value = self._constant(text[start])
                    if value is not None and value.object >= 0:
                        enabled = self._object_enables(name, value.object, 1)
                start = end + 1
        self.option_cache[key] = enabled
        return enabled

    def _keywords_enable(self, name: str, open_at: int, limit: int, level: int) -> bool:
        """Python: a keyword argument ``name=...`` in ``(open_at, limit)`` that is not false, or a ``**`` expansion that sets it."""
        ctx = self.ctx
        is_id, is_punct = ctx.is_id, ctx.is_punct
        start = open_at + 1
        while start < limit:
            end = self._next_comma(start, limit)
            if is_id(start, name) and is_punct(start + 1, "=") and not is_punct(start + 2, "="):
                if not self._is_false_value(start + 2, end, level > 0):
                    return True
            elif is_punct(start, "*") and is_punct(start + 1, "*") and self._spread_enables(name, start + 2, end, level):
                return True
            start = end + 1
        return False

    def _object_enables(self, name: str, open_at: int, level: int) -> bool:
        """True when the object literal (JavaScript), dict literal or ``dict(...)`` call (Python) that opens at
        ``open_at`` sets option ``name`` to something that is not false. Each object is read once per option name."""
        key = (name, open_at)
        cached = self.object_cache.get(key)
        if cached is not None:
            return cached
        # Kendini yayan bir nesne (döngü) okunurken `false` görülür.
        self.object_cache[key] = False
        ctx = self.ctx
        text, close = ctx.tokens.text, ctx.tokens.close
        is_id, is_punct = ctx.is_id, ctx.is_punct
        js = self.js
        closing = close[open_at]
        enabled = False
        if is_punct(open_at, "("):
            enabled = self._keywords_enable(name, open_at, closing, level)
        else:
            entry = open_at + 1
            while entry < closing and not enabled:
                entry_end = self._next_comma(entry, closing)
                named = (js and is_id(entry, name)) or (ctx.is_string(entry) and text[entry] == name)
                if named and is_punct(entry + 1, ":"):
                    enabled = not self._is_false_value(entry + 2, entry_end, level > 0)
                elif js and is_id(entry, name) and entry + 1 == entry_end:
                    # `{ shell }` kısaltması: değeri aynı adlı sabittir.
                    enabled = not self._is_false_value(entry, entry_end, level > 0)
                elif js and is_punct(entry, ".") and is_punct(entry + 1, ".") and is_punct(entry + 2, "."):
                    enabled = self._spread_enables(name, entry + 3, entry_end, level)
                elif not js and is_punct(entry, "*") and is_punct(entry + 1, "*"):
                    enabled = self._spread_enables(name, entry + 2, entry_end, level)
                entry = entry_end + 1
        self.object_cache[key] = enabled
        return enabled

    def _spread_enables(self, name: str, start: int, end: int, level: int) -> bool:
        """The operand of ``...`` / ``**`` in ``[start, end)``: a constant, an object or dict literal, or Python ``dict(...)``."""
        ctx = self.ctx
        text, close = ctx.tokens.text, ctx.tokens.close
        if level >= _MAX_VALUE_DEPTH:
            return False
        if end == start + 1 and ctx.is_id(start):
            value = self._constant(text[start])
            return value is not None and value.object >= 0 and self._object_enables(name, value.object, level + 1)
        if ctx.is_punct(start, "{") and close[start] == end - 1:
            return self._object_enables(name, start, level + 1)
        if not self.js and ctx.is_id(start, "dict") and ctx.is_punct(start + 1, "(") and close[start + 1] == end - 1:
            return self._object_enables(name, start + 1, level + 1)
        return False

    def _collect_functions(self) -> None:
        """Names that are functions in this file: declarations, function-valued constants and Promise executor parameters."""
        ctx = self.ctx
        tokens = ctx.tokens
        count, text, close = tokens.count, tokens.text, tokens.close
        is_id, is_punct = ctx.is_id, ctx.is_punct

        def is_function_at(j: int) -> bool:
            k = j
            if is_id(k, "async"):
                k += 1
            if is_id(k, "function"):
                return True
            if is_id(k) and is_punct(k + 1, "=") and is_punct(k + 2, ">"):
                return True
            return is_punct(k, "(") and close[k] >= 0 and is_punct(close[k] + 1, "=") and is_punct(close[k] + 2, ">")

        for i in range(count):
            if not is_id(i):
                continue
            word = text[i]
            if word == "function" and is_id(i + 1):
                self.functions.add(text[i + 1])
            elif (word == "const" or word == "let" or word == "var") and is_id(i + 1) and is_punct(i + 2, "=") and is_function_at(i + 3):
                self.functions.add(text[i + 1])
            elif word == "Promise" and is_punct(i + 1, "("):
                # `new Promise((resolve, reject) => ...)`: yürütücünün parametreleri işlevdir.
                k = i + 2
                if is_id(k, "async"):
                    k += 1
                if is_id(k, "function"):
                    k += 2 if is_id(k + 1) else 1
                if is_id(k) and is_punct(k + 1, "="):
                    self.functions.add(text[k])
                elif is_punct(k, "("):
                    if is_id(k + 1):
                        self.functions.add(text[k + 1])
                    if is_punct(k + 2, ",") and is_id(k + 3):
                        self.functions.add(text[k + 3])

    # ---- binding statements ----------------------------------------------------------------------

    def _bind_from(self, names: _BindingNames, r: int, weak: bool = False) -> int:
        """Binds ``names`` (local name, member or None) to what the expression starting at token ``r`` refers to.
        Returns the token index after that expression, or -1 when it is not a plain chain. A ``weak`` binding
        only records watched paths and never marks a name as locally redefined."""
        ctx = self.ctx
        start = r
        if self.js and ctx.is_punct(start, "<"):
            # TypeScript tip dönüşümü: `<any>require('x')`
            for k in range(start + 1, start + 8):
                if ctx.is_punct(k, ">"):
                    start = k + 1
                    break
        if self.js and ctx.is_id(start, "await"):
            start += 1
        chain = self._parse_chain(start) if ctx.is_id(start) or ctx.is_punct(start, "(") else None
        if chain is None:
            if not weak:
                for name, _member in names:
                    self._shadow(name)
            return -1
        path = self._resolve(chain)
        end = chain[1]
        if self.js and path[-1] == "promisify" and ctx.is_punct(end, "(") and ctx.is_id(end + 1):
            # `const run = promisify(exec)` sarmalanan işlevle aynı şeyi çalıştırır.
            chain = self._parse_chain(end + 1)
            if chain is not None and ctx.is_punct(chain[1], ")"):
                path = self._resolve(chain)
                end = chain[1] + 1
        if not self._ends_statement(end):
            if not weak:
                for name, _member in names:
                    self._shadow(name)
            return -1
        for name, member in names:
            self._bind(name, path if member is None else path + [member], start, weak)
        return end

    def _destructured_names(self, open_at: int, closing: int) -> Optional[_BindingNames]:
        """Reads the names of ``{ a, b: c, d = 1, ...rest }`` between ``open_at`` and its closing brace; None when it is not a pattern."""
        ctx = self.ctx
        text = ctx.tokens.text
        names: _BindingNames = []
        k = open_at + 1
        while k < closing:
            entry_end = self._next_comma(k, closing)
            if ctx.is_punct(k, "."):
                pass  # `...rest` hiçbir adı bağlamaz.
            elif ctx.is_id(k):
                member = text[k]
                local: Optional[str] = member
                if ctx.is_punct(k + 1, ":"):
                    local = text[k + 2] if ctx.is_id(k + 2) else None
                if local is not None:
                    names.append((local, member))
            elif ctx.is_string(k) and ctx.is_punct(k + 1, ":"):
                # `{ 'exec': run }`: tırnaklı anahtar yalnızca düz bir adsa izlenir.
                if _MEMBER_NAME.fullmatch(text[k]) is None or not ctx.is_id(k + 2):
                    return None
                names.append((text[k + 2], text[k]))
                self.weak_pattern = True
            elif ctx.is_punct(k, "["):
                # `{ ['exec']: run }`: hesaplanan anahtar yalnızca sabit bir adsa izlenir.
                self.name_from_constant = False
                computed = self._subscript_name(k)
                if self.name_from_constant:
                    self.weak_pattern = True
                after = ctx.tokens.close[k] + 1
                if computed is None or not ctx.is_punct(after, ":") or not ctx.is_id(after + 1):
                    return None
                names.append((text[after + 1], computed))
            else:
                return None
            k = entry_end + 1
        return names

    def _declaration(self, j: int) -> None:
        """``const x = ..., { a, b: c } = ...``; ``j`` is the token after the keyword."""
        ctx = self.ctx
        tokens = ctx.tokens
        count, kind, text, close, opener = tokens.count, tokens.kind, tokens.text, tokens.close, tokens.open
        is_id, is_punct = ctx.is_id, ctx.is_punct
        # `if (c) var m = ...` ve `else var m = ...` koşullu bir atamadır: sabit sayılmaz.
        before = j - 2
        branch = (
            is_id(before, "else") or is_id(before, "do")
            or (is_punct(before, ")") and opener[before] > 0 and is_id(opener[before] - 1) and text[opener[before] - 1] in _JS_BRANCH_HEADS)
        )
        at = j
        for _ in range(_MAX_DECLARATORS):
            names: Optional[_BindingNames] = None
            after = at
            if is_id(at):
                names = [(text[at], None)]
                after = at + 1
            elif is_punct(at, "{") and close[at] >= 0 and close[at] - at <= _MAX_LITERAL_TOKENS:
                self.weak_pattern = False
                names = self._destructured_names(at, close[at])
                after = close[at] + 1
                if names is not None and self.weak_pattern:
                    # Bu desen sabit izlemeden önce hiç okunmuyordu: yalnızca izlenen yolları bağlar, hiçbir adı gölgelemez.
                    if is_punct(after, "=") and not is_punct(after + 1, "="):
                        self._bind_from(names, after + 1, True)
                    return
            if names is None:
                return
            if is_punct(after, ":"):
                # TypeScript tip bildirimi: atamadaki `=` işaretine kadar atlanır.
                stop = min(count, after + _MAX_LITERAL_TOKENS)
                k = after + 1
                while k < stop and not (is_punct(k, "=") and not is_punct(k + 1, ">")) and not is_punct(k, ";") and not is_punct(k, ","):
                    k = close[k] + 1 if close[k] > k else k + 1
                after = k
            if not is_punct(after, "=") or is_punct(after + 1, "="):
                for name, _member in names:
                    self._shadow(name)
                if not is_punct(after, ","):
                    return
                at = after + 1
                continue
            if not branch and len(names) == 1 and names[0][1] is None and is_id(at):
                self._define_constant(at, after + 1)
            end = self._bind_from(names, after + 1)
            if end < 0:
                # Düz bir zincir değil: aynı bildirimin sonraki değişkenine kadar ifadeyi atla.
                end = after + 1
                stop = min(count, end + _MAX_LITERAL_TOKENS)
                while (
                    end < stop and not is_punct(end, ",") and not is_punct(end, ";") and not is_punct(end, ")")
                    and not is_punct(end, "}") and not is_punct(end, "]")
                ):
                    # Yeni satırda bir işleçle sürmeyen ifade bitmiştir.
                    if end > after + 1 and ctx.starts_line(end) and kind[end] != TOKEN_PUNCTUATION and kind[end - 1] != TOKEN_PUNCTUATION:
                        return
                    # Kapanmayan bir ayraçtan sonra ifadenin nerede bittiği bilinemez.
                    if close[end] < 0 and (is_punct(end, "(") or is_punct(end, "[") or is_punct(end, "{")):
                        return
                    end = close[end] + 1 if close[end] > end else end + 1
            elif self.js and is_id(end, "as"):
                # `= require('x') as T, next = ...`
                stop = min(count, end + _MAX_LITERAL_TOKENS)
                while end < stop and not is_punct(end, ",") and not is_punct(end, ";") and not ctx.starts_line(end):
                    end = close[end] + 1 if close[end] > end else end + 1
            if not is_punct(end, ","):
                return
            at = end + 1

    def _es_import(self, i: int) -> None:
        ctx = self.ctx
        text, close = ctx.tokens.text, ctx.tokens.close
        is_id, is_punct = ctx.is_id, ctx.is_punct
        j = i + 1
        if ctx.is_string(j):
            self._import_hit(self._module_name(text[j]), i)
            return
        if is_id(j) and is_punct(j + 1, "=") and is_id(j + 2, "require"):
            # TypeScript: `import cp = require('child_process')`
            self._bind_from([(text[j], None)], j + 2)
            return
        if is_id(j, "type") and not is_id(j + 1, "from") and not is_punct(j + 1, ","):
            j += 1
        names: _BindingNames = []
        if is_id(j) and not is_id(j, "from"):
            names.append((text[j], None))
            j += 1
            if is_punct(j, ","):
                j += 1
        if is_punct(j, "*") and is_id(j + 1, "as") and is_id(j + 2):
            names.append((text[j + 2], None))
            j += 3
        elif is_punct(j, "{"):
            closing = close[j]
            if closing < 0 or closing - j > TOKEN_WINDOW:
                return
            k = j + 1
            while k < closing:
                # `{ exec, type ExecOptions }`: tip içe aktarımı ad bağlamaz ama listeyi de bozmaz.
                type_only = is_id(k, "type") and is_id(k + 1) and not is_id(k + 1, "as")
                if type_only:
                    k += 1
                if not is_id(k):
                    return
                member = text[k]
                local = member
                k += 1
                if is_id(k, "as") and is_id(k + 1):
                    local = text[k + 1]
                    k += 2
                # `{ default as cp }` modülün kendisidir.
                if not type_only:
                    names.append((local, None if member == "default" else member))
                if is_punct(k, ","):
                    k += 1
                elif k < closing:
                    return
            j = closing + 1
        if not is_id(j, "from") or not ctx.is_string(j + 1):
            return
        name = self._module_name(text[j + 1])
        self._import_hit(name, i)
        for local, member in names:
            self._bind(local, [name] if member is None else [name, member], i)

    def _dotted_name(self, j: int) -> Optional[Tuple[List[str], int]]:
        """Reads ``a.b.c`` starting at token ``j``; returns the segments and the next token index, or None."""
        ctx = self.ctx
        text = ctx.tokens.text
        if not ctx.is_id(j):
            return None
        segments = [text[j]]
        k = j + 1
        while len(segments) < _MAX_CHAIN_SEGMENTS and ctx.is_punct(k, ".") and ctx.is_id(k + 1):
            segments.append(text[k + 1])
            k += 2
        return segments, k

    def _py_import(self, i: int) -> None:
        """``import a.b as c, d``"""
        ctx = self.ctx
        text = ctx.tokens.text
        j = i + 1
        for _ in range(_MAX_LITERAL_TOKENS):
            name = self._dotted_name(j)
            if name is None:
                return
            segments, j = name
            self._import_hit(".".join(segments), i)
            if ctx.is_id(j, "as") and ctx.is_id(j + 1):
                self._bind(text[j + 1], segments, i)
                j += 2
            else:
                # `import pickle` adı kendisine bağlar; önceki yerel tanım geçersiz kalır.
                self._set_binding(segments[0], None)
            if not ctx.is_punct(j, ","):
                return
            j += 1

    def _py_from_import(self, i: int) -> None:
        """``from a.b import x as y, z`` (also parenthesised, and ``import *``)"""
        ctx = self.ctx
        text = ctx.tokens.text
        module_name = self._dotted_name(i + 1)
        if module_name is None or not ctx.is_id(module_name[1], "import"):
            return
        module_segments = module_name[0]
        j = module_name[1] + 1
        if ctx.is_punct(j, "("):
            j += 1
        if ctx.is_punct(j, "*"):
            if len(self.star_modules) < _MAX_STAR_MODULES:
                self.star_modules.append(module_segments)
            return
        for _ in range(TOKEN_WINDOW):
            if not ctx.is_id(j):
                return
            member = text[j]
            local = member
            j += 1
            if ctx.is_id(j, "as") and ctx.is_id(j + 1):
                local = text[j + 1]
                j += 2
            self._bind(local, module_segments + [member], i)
            if not ctx.is_punct(j, ","):
                return
            j += 1


def scan_calls(ctx: ScanContext, detector: str) -> None:
    """Runs every ``call`` / ``reference`` / ``access`` / ``import`` / ``tokens`` rule of ``detector`` for the language of ``ctx``."""
    _CallScanner(ctx, _compile_rules(detector, ctx.language)).run()
