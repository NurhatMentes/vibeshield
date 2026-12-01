"""Rule engine for the ``call``, ``access``, ``import`` and ``tokens`` rule kinds (RCE and deserialization detectors).

It walks the token stream once. Along the way it keeps a table of names bound by imports, ``require``,
destructuring and plain aliases (``run = subprocess.run``), so that a call is matched by what the name
refers to and not by how it is spelled. Scopes are not modelled: a binding holds from where it is
written to the end of the file, or until the name is bound again.

TypeScript tarafı (``call-scanner.ts``) bu dosyanın karşılığıdır; ikisi aynı kararları vermek zorundadır.
"""
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .rules import STATIC_DETECTOR_DATA
from .scan_context import TOKEN_WINDOW, ScanContext
from .source_lexer import TOKEN_IDENTIFIER, TOKEN_NUMBER, TOKEN_STRING

_SEVERITY_RANK = {"warning": 1, "high": 2, "critical": 3}
_MAX_CHAIN_SEGMENTS = 8
_MAX_LITERAL_TOKENS = 64
_MAX_STAR_MODULES = 8
_JS_GLOBAL_OBJECTS = frozenset(("globalThis", "window", "global", "self"))
_PY_BUILTIN_MODULES = frozenset(("builtins", "__builtins__"))
_JS_INDIRECT_CALLS = frozenset(("call", "apply"))
_STATEMENT_ENDS = frozenset((";", ",", ")", "}"))
#: Bound to a name that was redefined locally, so it no longer refers to a watched function.
_LOCAL_BINDING = ["<local>"]


class _CompiledRules:
    def __init__(self) -> None:
        #: target -> list of (rule, pattern, compiled firstArgString or None)
        self.calls: Dict[str, List[Tuple[Dict[str, Any], Dict[str, Any], Optional["re.Pattern[str]"]]]] = {}
        self.access: Dict[str, Dict[str, Any]] = {}
        self.imports: Dict[str, Dict[str, Any]] = {}
        self.tokens: List[Tuple[Dict[str, Any], List[List[str]]]] = []
        #: Every target and every dotted prefix of a target: the paths worth remembering as a binding.
        self.interesting: Set[str] = set()
        #: First segments of all targets.
        self.roots: Set[str] = set()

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
    compiled = _CompiledRules()
    for rule in STATIC_DETECTOR_DATA["rules"]:
        if rule["language"] != language or detector not in rule["detectors"]:
            continue
        pattern = rule["pattern"]
        kind = pattern["kind"]
        if kind == "call":
            first_arg = pattern.get("firstArgString")
            entry = (rule, pattern, None if first_arg is None else re.compile(first_arg))
            for target in pattern["targets"]:
                compiled.add_target(target)
                compiled.calls.setdefault(target, []).append(entry)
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


class _CallScanner:
    def __init__(self, ctx: ScanContext, rules: _CompiledRules) -> None:
        self.ctx = ctx
        self.rules = rules
        self.js = ctx.language == "javascript"
        self.bindings: Dict[str, List[str]] = {}
        self.star_modules: List[List[str]] = []
        for name, target in STATIC_DETECTOR_DATA["defaultBindings"][ctx.language].items():
            if target in rules.interesting:
                self.bindings[name] = target.split(".")

    def run(self) -> None:
        ctx = self.ctx
        tokens = ctx.tokens
        count, kind, text = tokens.count, tokens.kind, tokens.text
        is_id, is_punct = ctx.is_id, ctx.is_punct
        js = self.js
        for i in range(count):
            if kind[i] != TOKEN_IDENTIFIER:
                if js and text[i] == "(" and is_punct(i, "(") and ctx.is_number(i + 1) and is_punct(i + 2, ",") and is_id(i + 3):
                    self._comma_call(i + 3)
                continue
            if is_punct(i - 1, "."):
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
                    continue
                if is_id(i - 1, "def") or is_id(i - 1, "class"):
                    continue
                if self._starts_statement(i) and tokens.depth[i] == 0 and is_punct(i + 1, "=") and not is_punct(i + 2, "="):
                    self._bind_from([(word, None)], i + 2)
                    continue
            self._reference(i)
        for rule, sequences in self.rules.tokens:
            for sequence in sequences:
                for at in ctx.occurrences(sequence):
                    ctx.report(rule, at)

    def _starts_statement(self, i: int) -> bool:
        ctx = self.ctx
        if ctx.starts_line(i):
            return True
        return ctx.is_punct(i - 1, ";") or ctx.is_punct(i - 1, "{") or ctx.is_punct(i - 1, "}") or (not self.js and ctx.is_punct(i - 1, ":"))

    def _ends_statement(self, i: int) -> bool:
        tokens = self.ctx.tokens
        if i >= tokens.count or tokens.line[i] > tokens.line[i - 1]:
            return True
        return tokens.kind[i] != TOKEN_IDENTIFIER and tokens.kind[i] != TOKEN_STRING and tokens.text[i] in _STATEMENT_ENDS

    def _shadow(self, name: str) -> None:
        """Marks ``name`` as locally redefined when it would otherwise resolve to a watched function."""
        if name in self.bindings or name in self.rules.roots:
            self.bindings[name] = _LOCAL_BINDING

    def _bind(self, name: str, path: List[str], at: int) -> None:
        joined = ".".join(path)
        if joined not in self.rules.interesting:
            self._shadow(name)
            return
        self.bindings[name] = path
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

    def _parse_chain(self, i: int) -> Tuple[List[str], int, bool]:
        """Returns (path, token index after the chain, starts with a module expression)."""
        ctx = self.ctx
        text = ctx.tokens.text
        is_id, is_punct, is_string = ctx.is_id, ctx.is_punct, ctx.is_string
        word = text[i]
        path = [word]
        j = i + 1
        module = False
        if self.js:
            if (word == "require" or word == "import") and is_punct(i + 1, "(") and is_string(i + 2) and is_punct(i + 3, ")"):
                name = self._module_name(text[i + 2])
                self._import_hit(name, i)
                path = [name]
                j = i + 4
                module = True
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
                j = name_at + 2
                module = True
        js = self.js
        while len(path) < _MAX_CHAIN_SEGMENTS:
            if is_punct(j, ".") and is_id(j + 1):
                path.append(text[j + 1])
                j += 2
            elif js and is_punct(j, "?") and is_punct(j + 1, ".") and is_id(j + 2):
                path.append(text[j + 2])
                j += 3
            elif js and is_punct(j, "[") and is_string(j + 1) and is_punct(j + 2, "]"):
                path.append(text[j + 1])
                j += 3
            elif js and is_punct(j, "?") and is_punct(j + 1, ".") and is_punct(j + 2, "[") and is_string(j + 3) and is_punct(j + 4, "]"):
                path.append(text[j + 3])
                j += 5
            else:
                break
        return path, j, module

    def _resolve(self, path: List[str], module: bool) -> List[str]:
        if module:
            return path
        if self.js:
            while len(path) > 1 and path[0] in _JS_GLOBAL_OBJECTS:
                path = path[1:]
        elif len(path) > 1 and path[0] in _PY_BUILTIN_MODULES:
            path = path[1:]
        bound = self.bindings.get(path[0])
        if bound is not None:
            return bound + path[1:]
        if len(path) == 1:
            for module_segments in self.star_modules:
                candidate = module_segments + path
                if ".".join(candidate) in self.rules.calls:
                    return candidate
        return path

    def _comma_call(self, i: int) -> None:
        """``(0, eval)(x)``"""
        path, end, module = self._parse_chain(i)
        if self.ctx.is_punct(end, ")") and self.ctx.is_punct(end + 1, "("):
            self._call(self._resolve(path, module), i, end + 1, False)

    def _reference(self, i: int) -> None:
        """A name used in an expression: reports access rules and, when it is called, call rules."""
        ctx = self.ctx
        written, end, module = self._parse_chain(i)
        path = self._resolve(written, module)
        indirect = False
        if self.js and len(path) >= 2 and path[-1] in _JS_INDIRECT_CALLS and ctx.is_punct(end, "("):
            path = path[:-1]
            indirect = True
        self._access(path, i)
        open_at = -1
        if ctx.is_punct(end, "("):
            open_at = end
        elif self.js and ctx.is_punct(end, "?") and ctx.is_punct(end + 1, ".") and ctx.is_punct(end + 2, "("):
            open_at = end + 2
        if open_at < 0:
            return
        if self.js and len(written) == 1 and not module:
            # `exec(args) { ... }` bir yöntem tanımıdır, çağrı değil.
            close = ctx.tokens.close[open_at]
            if close >= 0 and ctx.is_punct(close + 1, "{"):
                return
        self._call(path, i, open_at, indirect)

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

    def _call(self, path: List[str], at: int, open_at: int, indirect: bool) -> None:
        candidates = self.rules.calls.get(".".join(path))
        if candidates is None:
            return
        best = None
        for candidate in candidates:
            if not self._arguments_match(candidate, open_at, indirect):
                continue
            if best is None or _SEVERITY_RANK[candidate[0]["severity"]] > _SEVERITY_RANK[best[0]["severity"]]:
                best = candidate
        if best is not None:
            self.ctx.report(best[0], at)

    def _arguments_match(self, candidate: Tuple[Dict[str, Any], Dict[str, Any], Optional["re.Pattern[str]"]], open_at: int, indirect: bool) -> bool:
        ctx = self.ctx
        tokens = ctx.tokens
        _rule, pattern, first_arg_string = candidate
        first = open_at + 1
        closing = tokens.close[open_at]
        limit = closing if closing >= 0 else min(tokens.count, first + TOKEN_WINDOW)
        args = pattern["args"]
        if args == "dynamic":
            if first >= limit:
                return False
            if not indirect and self._first_argument_is_literal(first, limit):
                return False
        elif args == "dynamic-any":
            if first >= limit:
                return False
            if not indirect and self._all_arguments_are_literal(first, limit):
                return False
        elif args == "string":
            if not (ctx.is_string(first) or ctx.is_punct(first, "`") or ctx.is_punct(first, '"') or ctx.is_punct(first, "'")):
                return False
        if first_arg_string is not None:
            # Satır sonu içeren dize hiçbir zaman eşleşmez: `$` iki dilde satır sonunda farklı davranır.
            if first >= limit or tokens.kind[first] != TOKEN_STRING or "\n" in tokens.text[first]:
                return False
            if first_arg_string.search(tokens.text[first]) is None:
                return False
        arg_tokens = pattern.get("argTokens")
        if arg_tokens is not None and not ctx.any_sequence_in(arg_tokens, first, limit):
            return False
        not_arg_tokens = pattern.get("notArgTokens")
        if not_arg_tokens is not None and ctx.any_sequence_in(not_arg_tokens, first, limit):
            return False
        return True

    def _all_arguments_are_literal(self, first: int, limit: int) -> bool:
        """True when the argument list holds nothing but string and number literals, ``,`` and ``+``."""
        ctx = self.ctx
        kind = ctx.tokens.kind
        if limit - first > _MAX_LITERAL_TOKENS:
            return False
        for k in range(first, limit):
            if kind[k] != TOKEN_STRING and kind[k] != TOKEN_NUMBER and not ctx.is_punct(k, ",") and not ctx.is_punct(k, "+"):
                return False
        return True

    def _first_argument_is_literal(self, first: int, limit: int) -> bool:
        """True when the first argument consists of literals only: strings and numbers, joined by ``+``,
        or a bracketed list of them (``['git', 'status']``)."""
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

    def _bind_from(self, names: List[Tuple[str, Optional[str]]], r: int) -> None:
        """Binds ``names`` (local name, member or None) to what the expression starting at token ``r`` refers to."""
        ctx = self.ctx
        start = r
        if ctx.is_id(start, "await"):
            start += 1
        if not ctx.is_id(start):
            for name, _member in names:
                self._shadow(name)
            return
        written, end, module = self._parse_chain(start)
        path = self._resolve(written, module)
        if self.js and path[-1] == "promisify" and ctx.is_punct(end, "(") and ctx.is_id(end + 1):
            # `const run = promisify(exec)` sarmalanan işlevle aynı şeyi çalıştırır.
            written, inner_end, module = self._parse_chain(end + 1)
            if ctx.is_punct(inner_end, ")"):
                path = self._resolve(written, module)
                end = inner_end + 1
        if not self._ends_statement(end):
            for name, _member in names:
                self._shadow(name)
            return
        for name, member in names:
            self._bind(name, path if member is None else path + [member], start)

    def _declaration(self, j: int) -> None:
        """``const x = ...`` or ``const { a, b: c } = ...``; ``j`` is the token after the keyword."""
        ctx = self.ctx
        text, close = ctx.tokens.text, ctx.tokens.close
        if ctx.is_id(j) and ctx.is_punct(j + 1, "=") and not ctx.is_punct(j + 2, "="):
            self._bind_from([(text[j], None)], j + 2)
            return
        if not ctx.is_punct(j, "{"):
            return
        closing = close[j]
        if closing < 0 or closing - j > _MAX_LITERAL_TOKENS or not ctx.is_punct(closing + 1, "="):
            return
        names: List[Tuple[str, Optional[str]]] = []
        k = j + 1
        while k < closing:
            if not ctx.is_id(k):
                return
            member = text[k]
            local = member
            k += 1
            if ctx.is_punct(k, ":") and ctx.is_id(k + 1):
                local = text[k + 1]
                k += 2
            names.append((local, member))
            if ctx.is_punct(k, ","):
                k += 1
            elif k < closing:
                return
        self._bind_from(names, closing + 2)

    def _es_import(self, i: int) -> None:
        ctx = self.ctx
        text, close = ctx.tokens.text, ctx.tokens.close
        j = i + 1
        if ctx.is_string(j):
            self._import_hit(self._module_name(text[j]), i)
            return
        if ctx.is_id(j, "type") and not ctx.is_id(j + 1, "from") and not ctx.is_punct(j + 1, ","):
            j += 1
        names: List[Tuple[str, Optional[str]]] = []
        if ctx.is_id(j) and not ctx.is_id(j, "from"):
            names.append((text[j], None))
            j += 1
            if ctx.is_punct(j, ","):
                j += 1
        if ctx.is_punct(j, "*") and ctx.is_id(j + 1, "as") and ctx.is_id(j + 2):
            names.append((text[j + 2], None))
            j += 3
        elif ctx.is_punct(j, "{"):
            closing = close[j]
            if closing < 0 or closing - j > TOKEN_WINDOW:
                return
            k = j + 1
            while k < closing:
                if not ctx.is_id(k):
                    return
                member = text[k]
                local = member
                k += 1
                if ctx.is_id(k, "as") and ctx.is_id(k + 1):
                    local = text[k + 1]
                    k += 2
                names.append((local, member))
                if ctx.is_punct(k, ","):
                    k += 1
                elif k < closing:
                    return
            j = closing + 1
        if not ctx.is_id(j, "from") or not ctx.is_string(j + 1):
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
                self.bindings.pop(segments[0], None)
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
            while ctx.is_punct(j, "\\"):
                j += 1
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
    """Runs every ``call`` / ``access`` / ``import`` / ``tokens`` rule of ``detector`` for the language of ``ctx``."""
    _CallScanner(ctx, _compile_rules(detector, ctx.language)).run()
