"""Heuristic static detectors: shared vectors, rule table, input handling, bounds and running time.

The TypeScript counterpart is ``packages/typescript/tests/static-detectors.test.ts``; both suites read
``test-vectors/static-detectors.json`` and ``test-vectors/static-detector-rules.json``.
"""
import json
import time
from pathlib import Path

import pytest

from vibeshield import (
    STATIC_DETECTOR_RULES,
    detect_missing_auth_middleware,
    detect_rce_patterns,
    detect_unsafe_deserialization,
)
from vibeshield.core.scanners.rules import STATIC_DETECTOR_DATA
from vibeshield.core.scanners.scan_context import DEFAULT_SCAN_MAX_LENGTH, MAX_EXCERPT_LENGTH, MAX_SCAN_FINDINGS
from vibeshield.core.scanners.source_lexer import MAX_RECOVERIES, TOKEN_STRING, lex_source, tokenize

ROOT = Path(__file__).resolve().parents[3]
VECTORS = json.loads((ROOT / "test-vectors" / "static-detectors.json").read_text(encoding="utf-8"))["cases"]
RULE_FILE = json.loads((ROOT / "test-vectors" / "static-detector-rules.json").read_text(encoding="utf-8"))
README = (ROOT / "README.md").read_text(encoding="utf-8")
DETECTORS = {
    "rce": detect_rce_patterns,
    "deserialization": detect_unsafe_deserialization,
    "auth": detect_missing_auth_middleware,
}
ALL_DETECTORS = list(DETECTORS.values())
EMPTY_RESULT = {"safe": True, "heuristic": True, "complete": True, "findings": []}


# ---- shared vectors ---------------------------------------------------------------------------

@pytest.mark.parametrize("case", VECTORS, ids=[f"{c['detector']}/{c['language']}: {c['name']}" for c in VECTORS])
def test_shared_vector(case):
    result = DETECTORS[case["detector"]](case["code"], language=case["language"])
    assert [[finding["rule"], finding["line"]] for finding in result["findings"]] == case["expect"]
    assert result == case["result"]
    assert result["safe"] is (len(case["expect"]) == 0)


def test_vectors_exercise_every_rule():
    exercised = {rule for case in VECTORS for rule, _line in case["expect"]}
    assert [rule["id"] for rule in STATIC_DETECTOR_RULES if rule["id"] not in exercised] == []


def test_vectors_have_clean_cases_for_every_detector_and_language():
    for detector in DETECTORS:
        for language in ("javascript", "python"):
            assert any(c["detector"] == detector and c["language"] == language and not c["expect"] for c in VECTORS)


# ---- rule table -------------------------------------------------------------------------------

def test_rule_table_is_the_shared_json_file():
    assert STATIC_DETECTOR_DATA["rules"] == RULE_FILE["rules"]
    assert STATIC_DETECTOR_DATA["auth"] == RULE_FILE["auth"]
    assert STATIC_DETECTOR_DATA["defaultBindings"] == RULE_FILE["defaultBindings"]
    assert list(STATIC_DETECTOR_RULES) == RULE_FILE["rules"]
    assert isinstance(STATIC_DETECTOR_RULES, tuple)


def test_public_rule_table_is_a_read_only_copy():
    """Changing the exported table must not change what the detectors do."""
    with pytest.raises(TypeError):
        STATIC_DETECTOR_RULES[0]["severity"] = "warning"
    eval_rule = next(rule for rule in STATIC_DETECTOR_RULES if rule["id"] == "py-eval")
    eval_rule["pattern"]["args"] = "static"
    assert detect_rce_patterns("eval(x)")["findings"][0]["severity"] == "critical"
    assert next(rule for rule in STATIC_DETECTOR_DATA["rules"] if rule["id"] == "py-eval")["pattern"]["args"] == "dynamic"
    eval_rule["pattern"]["args"] = "dynamic"


def test_literal_argument_rules_say_that_the_argument_is_constant():
    literal_rules = [rule for rule in STATIC_DETECTOR_RULES if rule["id"].endswith("-literal")]
    assert len(literal_rules) > 5
    for rule in literal_rules:
        assert "The argument here is a constant" in rule["suggestion"]


def test_rule_table_rows_are_complete():
    ids = [rule["id"] for rule in STATIC_DETECTOR_RULES]
    assert len(set(ids)) == len(ids)
    for rule in STATIC_DETECTOR_RULES:
        assert rule["language"] in ("javascript", "python", "any")
        assert rule["severity"] in ("critical", "high", "warning")
        assert rule["description"] and rule["suggestion"] and rule["detectors"]


def test_rule_table_is_the_table_printed_in_the_readme():
    begin = README.index("<!-- BEGIN STATIC DETECTOR RULES")
    end = README.index("<!-- END STATIC DETECTOR RULES -->")
    rows = [line for line in README[begin:end].split("\n")[1:] if line != ""]
    detector_labels = {"rce": "RCE", "deserialization": "deserialization", "auth": "missing auth"}
    language_labels = {"javascript": "JavaScript / TypeScript", "python": "Python", "any": "both"}
    expected = ["| Rule | Detector | Language | Severity | Reports |", "|------|----------|----------|----------|---------|"]
    for rule in STATIC_DETECTOR_RULES:
        detectors = ", ".join(detector_labels[name] for name in rule["detectors"])
        expected.append(f"| `{rule['id']}` | {detectors} | {language_labels[rule['language']]} | {rule['severity']} | {rule['description']} |")
    assert rows == expected


# ---- README samples ---------------------------------------------------------------------------

def test_readme_python_samples_print_what_the_code_returns():
    samples = [
        (detect_rce_patterns, "import subprocess\nsubprocess.run('grep ' + q, shell=True)", None, "py-subprocess-shell"),
        (detect_unsafe_deserialization, "from pickle import loads\nloads(blob)", None, "py-pickle-load"),
        (detect_missing_auth_middleware, "@app.route('/admin')\ndef admin(): ...", None, "auth-admin-route"),
        (detect_rce_patterns, "eval(input)", "javascript", "js-eval"),
    ]
    for detect, code, language, rule in samples:
        assert detect(code, language=language)["findings"][0]["rule"] == rule
        assert f"# '{rule}'" in README
    assert """detect_rce_patterns("import subprocess\\nsubprocess.run('grep ' + q, shell=True)")["findings"][0]["rule"]""" in README
    assert """detect_rce_patterns("eval(input)", language="javascript")["findings"][0]["rule"]""" in README


def test_readme_states_the_limits_it_enforces():
    assert f"at most {MAX_SCAN_FINDINGS} findings" in README
    assert f"{MAX_EXCERPT_LENGTH} characters" in README
    assert "default 1 048 576 characters" in README
    assert "not a replacement for a SAST tool or for code review" in README


# ---- input handling ---------------------------------------------------------------------------

@pytest.mark.parametrize("detect", ALL_DETECTORS)
def test_empty_input_is_an_empty_complete_result(detect):
    assert detect("") == EMPTY_RESULT
    assert detect("   \n\n  ") == EMPTY_RESULT


@pytest.mark.parametrize("detect", ALL_DETECTORS)
def test_input_that_is_not_a_string_is_rejected(detect):
    for value in (None, 123, {}, ["eval(x)"], b"eval(x)", bytearray(b"eval(x)")):
        with pytest.raises(TypeError, match="^code must be a string$"):
            detect(value)


@pytest.mark.parametrize("detect", ALL_DETECTORS)
def test_invalid_options_are_rejected(detect):
    with pytest.raises(TypeError):
        detect("x", langauge="python")
    with pytest.raises(TypeError):
        detect("x", "python")
    with pytest.raises(TypeError, match="^language must be 'javascript', 'typescript' or 'python'$"):
        detect("x", language="ruby")
    for max_length in (0, -1, 1.5, float("nan"), float("inf"), "100", True, 2 ** 53):
        with pytest.raises(TypeError, match="^max_length must be a positive integer$"):
            detect("x", max_length=max_length)


@pytest.mark.parametrize("detect", ALL_DETECTORS)
def test_input_above_the_limit_is_flagged_and_not_scanned(detect):
    assert detect("eval(x);\n" * 3, max_length=10) == {
        "safe": False,
        "heuristic": True,
        "complete": False,
        "findings": [{
            "rule": "scan-limit",
            "line": 1,
            "severity": "high",
            "pattern": "Input larger than the scan limit",
            "suggestion": "The source was not scanned. Split it, or raise the limit if the input is trusted.",
            "excerpt": "",
        }],
    }


def test_default_limit():
    assert DEFAULT_SCAN_MAX_LENGTH == 1_048_576
    at_limit = "eval(x)" + " " * (DEFAULT_SCAN_MAX_LENGTH - 7)
    assert [f["rule"] for f in detect_rce_patterns(at_limit)["findings"]] == ["py-eval"]
    assert [f["rule"] for f in detect_rce_patterns(at_limit + " ")["findings"]] == ["scan-limit"]


def test_limit_is_counted_in_code_points():
    astral = "eval(x); //" + "\U0001F600" * 20
    assert [f["rule"] for f in detect_rce_patterns(astral, language="javascript", max_length=31)["findings"]] == ["js-eval"]
    assert [f["rule"] for f in detect_rce_patterns(astral, language="javascript", max_length=30)["findings"]] == ["scan-limit"]


def test_python_is_the_default_language():
    assert [f["line"] for f in detect_rce_patterns("# eval(x)\neval(x)")["findings"]] == [2]
    assert [f["line"] for f in detect_rce_patterns("# eval(x)\neval(x)", language="javascript")["findings"]] == [1, 2]
    assert len(detect_rce_patterns("eval(x as string)", language="typescript")["findings"]) == 1


# ---- bounded results --------------------------------------------------------------------------

def test_literal_contents_are_never_returned():
    """Audit A29: string, template, regex and comment contents must not appear in a result."""
    sources = [
        "const q = `\n  apikey=sk_live_SECRET123 ${eval(x)}\n`;",
        "eval(x) // token: sk_live_SECRET123",
        "const k = /sk_live_SECRET123/; eval(x)",
        "const password = 'sk_live_SECRET123'; eval(x + 'sk_live_SECRET123');",
        'eval(x); /* sk_live_SECRET123 */ const t = "sk_live_SECRET123";',
    ]
    for source in sources:
        result = detect_rce_patterns(source, language="javascript")
        assert result["findings"]
        assert "SECRET123" not in json.dumps(result)
    python = detect_rce_patterns("token = 'sk_live_SECRET123'; eval(x)  # sk_live_SECRET123\n")
    assert len(python["findings"]) == 1
    assert "SECRET123" not in json.dumps(python)


def test_string_literals_are_shown_as_a_placeholder():
    result = detect_rce_patterns("require('child_process').exec('rm -rf ' + dir);", language="javascript")
    assert result["findings"][0]["excerpt"] == "require('…').exec('…' + dir);"


def test_excerpts_are_one_bounded_line():
    long_line = "const a = [" + "someIdentifier, " * 500 + "]; eval(payload); const b = [" + "other, " * 500 + "];"
    identifier = "x" * 5000
    for source in (long_line, f"eval({identifier});", f"eval(\n{identifier}\n)"):
        findings = detect_rce_patterns(source, language="javascript")["findings"]
        assert len(findings) == 1
        assert len(findings[0]["excerpt"]) <= MAX_EXCERPT_LENGTH
        assert "\n" not in findings[0]["excerpt"] and "\r" not in findings[0]["excerpt"]
        assert "eval" in findings[0]["excerpt"]


def test_number_of_findings_is_capped():
    result = detect_rce_patterns("eval(x)\n" * (MAX_SCAN_FINDINGS + 25))
    assert len(result["findings"]) == MAX_SCAN_FINDINGS
    assert result["complete"] is False
    assert result["safe"] is False
    assert detect_rce_patterns("eval(x)\n" * MAX_SCAN_FINDINGS)["complete"] is True


def test_every_result_is_marked_heuristic():
    assert detect_rce_patterns("eval(x)")["heuristic"] is True
    assert detect_unsafe_deserialization("json.loads(x)")["heuristic"] is True
    assert detect_missing_auth_middleware("@app.get('/')\ndef home(): pass")["heuristic"] is True


# ---- a construct that is never closed is reported, not trusted (H2) --------------------------

def _incomplete(line):
    return {
        "rule": "scan-incomplete",
        "line": line,
        "severity": "high",
        "pattern": "Template literal, block comment, JSX text or multi-line string that is never closed",
        "suggestion": (
            "The construct that opens on this line is still open at the end of the input, so the code after it could not be "
            "classified reliably. The scan restarted on the next line; review the rest of the file by hand."
        ),
        "excerpt": "",
    }


_OPENERS = [
    ("const a = 1;\nconst s = `abc;\nconst b = 2;\n", "javascript"),
    ("const a = 1;\n/* abc\nconst b = 2;\n", "javascript"),
    ("const a = 1;\nconst A = <div><div>x</div> open\nconst b = 2;\n", "javascript"),
    ("a = 1\ns = '''abc\nb = 2\n", "python"),
    ('a = 1\ns = f"""abc {a}\nb = 2\n', "python"),
]


@pytest.mark.parametrize("detect", ALL_DETECTORS)
def test_unterminated_construct_is_unsafe_and_incomplete(detect):
    for source, language in _OPENERS:
        assert detect(source, language=language) == {"safe": False, "heuristic": True, "complete": False, "findings": [_incomplete(2)]}


def test_scanning_continues_after_the_opening_line():
    result = detect_rce_patterns("const s = `abc;\neval(x);\n", language="javascript")
    assert result["complete"] is False
    assert [(f["rule"], f["line"]) for f in result["findings"]] == [("scan-incomplete", 1), ("js-eval", 2)]


def test_restarts_are_bounded():
    result = detect_rce_patterns("`${\n" * (MAX_RECOVERIES + 4) + "eval(x);\n", language="javascript")
    assert [f["rule"] for f in result["findings"]] == ["scan-incomplete"] * (MAX_RECOVERIES + 1)
    assert len(lex_source("`${\n" * 50, "javascript").unterminated) == MAX_RECOVERIES + 1


def test_closed_constructs_are_complete():
    for source in ("const s = `a\nb`;", "/* a\nb */", "const A = <p>a\nb</p>;"):
        assert detect_rce_patterns(source, language="javascript") == EMPTY_RESULT
    assert detect_rce_patterns("s = '''a\nb'''")["complete"] is True


# ---- lexer pre-pass ---------------------------------------------------------------------------

@pytest.mark.parametrize("source,language", [
    ("const a = 'x'; // c\nconst b = `t ${a + `n ${1}`} u`; /* m\nn */ const r = /[/]'/g;", "javascript"),
    ("a = 'x'  # c\nb = f\"t {a + 1} u {{literal}}\"\nc = '''m\nn'''\nd = rb'\\x00'", "python"),
    ("unterminated `template ${", "javascript"),
    ('unterminated """triple', "python"),
    ("'\\", "javascript"),
    ('\U0001F600 = "\U0001F600" // \U0001F600', "javascript"),
])
def test_code_view_keeps_length_and_line_breaks(source, language):
    code = lex_source(source, language).code
    assert len(code) == len(source)
    assert [ch for ch in code if ch in "\r\n"] == [ch for ch in source if ch in "\r\n"]


def test_code_view_blanks_comments_strings_and_prefixes():
    assert lex_source("const a = 'x'; // c", "javascript").code == "const a = ' ';     "
    assert lex_source('a = rb"x" # c', "python").code == 'a =   " "    '
    assert lex_source("s = `a ${b} c`", "javascript").code == "s = `  ${b}  `"
    assert lex_source('s = f"a {b} c"', "python").code == 's =  "  {b}  "'


def test_string_literal_is_one_token_that_keeps_its_content():
    tokens = tokenize(lex_source("require('node:fs')", "javascript"))
    assert tokens.text == ["require", "(", "node:fs", ")"]
    assert tokens.kind[2] == TOKEN_STRING
    long = tokenize(lex_source("x('" + "a" * 300 + "')", "javascript"))
    assert long.text[2] == ""
    assert long.kind[2] == TOKEN_STRING


def test_line_breaks():
    """Audit A30: \\n, \\r\\n and \\r each end a line."""
    assert tokenize(lex_source("a\nb\r\nc\rd", "javascript")).line == [1, 2, 3, 4]


def test_jsx_text_is_blank_and_jsx_expressions_are_code():
    """H1"""
    assert lex_source("const a = <p>Don't `x` {b} // c</p>;", "javascript").code == "const a = <p>          {b}     </p>;"
    assert lex_source("const a = <T,>(x) => x; // </U>", "javascript").code == "const a = <T,>(x) => x;        "
    assert lex_source("x = <br />; y = `z`", "javascript").code == "x = <br />; y = ` `"


def test_slash_after_a_statement_head_is_a_regex():
    """H1"""
    assert lex_source("if (m) /'/.test(s); eval(x)", "javascript").code == "if (m) / /.test(s); eval(x)"
    assert lex_source("y = (a) / 2 / b; eval(x)", "javascript").code == "y = (a) / 2 / b; eval(x)"


def test_line_separators_end_a_line_comment():
    """L1"""
    assert lex_source("// a\u2028b // c\u2029d", "javascript").code == "    \u2028b     \u2029d"


def test_fstring_format_specs_named_characters_and_raw_fstrings():
    """M3"""
    assert lex_source("f\"{a:'>10} {b!r:{w}}\"; c", "python").code == " \"{a:    } {b!r:{w}}\"; c"
    assert lex_source('f"\\N{DASH}{a}"; c', "python").code == ' "        {a}"; c'
    assert lex_source('rf"\\{a}"; c', "python").code == '  " {a}"; c'


def test_columns_are_code_points_and_line_starts_are_known():
    """M4"""
    tokens = tokenize(lex_source("x = '''\n\U0001F600\U0001F600'''; y\n  \U0001F600z = 1 + \\\n2\n", "python"))
    assert tokens.text == ["x", "=", "\n\U0001F600\U0001F600", ";", "y", "\U0001F600z", "=", "1", "+", "2"]
    assert tokens.column == [0, 2, 4, 5, 7, 2, 5, 7, 9, 0]
    assert tokens.first == [True, False, False, False, False, True, False, False, False, False]


def test_jsx_text_regex_after_a_head_and_named_characters_are_not_returned():
    """M3"""
    cases = [
        ("if (ok) /hunter2secret/.test(s), eval(x)", "javascript", "if (ok) / /.test(s), eval(x)"),
        ("<p>password is hunter2secret {eval(x)}</p>", "javascript", "<p> {eval(x)}</p>"),
        ('print(f"\\N{hunter2secret}", eval(x))', "python", "print( '…', eval(x))"),
        ("print(f\"{'hunter2secret'}\", eval(x))", "python", "print( \"{'…'}\", eval(x))"),
    ]
    for source, language, excerpt in cases:
        result = detect_rce_patterns(source, language=language)
        assert [f["excerpt"] for f in result["findings"]] == [excerpt]
        assert "hunter2secret" not in json.dumps(result)


# ---- linear time ------------------------------------------------------------------------------

def _fill(unit: str, size: int) -> str:
    return unit * (size // len(unit))


def _hostile(size: int):
    nested = "".join(f"{' ' * (i % 60)}@a.post('/x')\n{' ' * (i % 60)}def f():\n" for i in range(size // 84))
    guards = "app.use(requireAuth)\n" * (size // 50) + "app.post('/x', h)\n" * (size // 50)
    return [
        ("unclosed calls", _fill("eval(", size)),
        ("many findings", _fill("eval(x)\n", size)),
        ("unclosed regex classes", _fill("/[", size)),
        ("quotes", _fill("'", size)),
        ("unclosed template interpolations", _fill("`${", size)),
        ("unclosed f-string fields", _fill('f"{', size)),
        ("triple quotes", _fill('"""', size)),
        ("one name and blanks", "eval" + " " * (size - 4)),
        ("backslashes in a string", '"' + "\\" * (size - 1)),
        ("regex literals", _fill("x = /a/ ", size)),
        ("member chains", _fill("a.b.", size)),
        ("unclosed imports", _fill("import { a, ", size)),
        ("unclosed destructuring", _fill("const { a, b } = ", size)),
        ("unclosed from-imports", _fill("from a import (", size)),
        ("unclosed subprocess calls", _fill("subprocess.run(", size)),
        ("open parentheses", _fill("(", size)),
        ("one long identifier", _fill("a", size)),
        ("admin routes", _fill("app.get('/admin')\n", size)),
        ("route decorators", _fill("@app.route('/admin')\ndef f(): pass\n", size)),
        ("nested decorators", nested),
        ("router guards then routes", guards),
        ("dependencies keywords", _fill("dependencies=", size)),
        ("unclosed JSX tags", _fill("x = <a>", size)),
        ("JSX elements", _fill("x = <a>t</a>;", size)),
        ("JSX tags with open expressions", _fill("<a b={", size)),
        ("many distinct JSX tag names", "".join(f"x = <t{i}>y</t{i}>;" for i in range(size // 16))[:size]),
        ("regex candidates after heads", _fill("if (x) /", size)),
        ("restarts", _fill("`${\n", size)),
        ("open blocks", _fill("{ const exec = 1; ", size)),
        ("groups", _fill("(a, eval)", size)),
        ("value references", _fill("f(eval, exec, ", size)),
        ("unclosed format specs", _fill('f"{x:', size)),
        ("nested defs", "".join(f"{' ' * (i % 40)}def f{i}():\n{' ' * (i % 40 + 1)}eval = {i}\n" for i in range(size // 50))[:size]),
        ("declarator lists", _fill("const a = f(1), ", size)),
        ("declarations with an open parenthesis", _fill("const f = (", size)),
        ("option objects", _fill("spawn('a', { shell: x, ", size)),
        ("multi-line templates", _fill("`\n", size)),
        ("template text of calls", "`\n" + _fill("eval(x)\n", size)[:size - 4] + "`"),
        ("template text of open calls", "`\n" + _fill("eval(", size)[:size - 4] + "`"),
        ("template text with interpolations", "`\n" + _fill("${a}\n", size)[:size - 4] + "`"),
        ("nested multi-line templates", "`\n${" * (size // 6) + "}`" * (size // 6)),
        ("stray backticks around calls", _fill("a[0] /`/\neval(x)\n", size)),
        ("template text with quotes and comments", "`\n" + _fill("x('/* \"\n", size)[:size - 4] + "`"),
        ("NestJS controllers", _fill("@Controller('admin') class A { @Delete(':id') @UseGuards(G) x(@Param('id') id) { return 1; } }\n", size)),
        ("decorated class keywords", _fill("@Controller() class ", size)),
        ("controller members without bodies", "@Controller('admin') class A {\n" + _fill("@Get() x\n", size)[:max(0, size - 40)] + "}"),
        ("route objects", _fill("server.route({ method: ['PUT', 'POST'], path: '/admin/{id}', options: { auth: false }, handler: h });\n", size)),
        ("nested route objects", "server.route({ method: 'POST', path: '/admin', options: " + "{ a: " * (size // 10) + "1" + " }" * (size // 10) + " });"),
        ("nested route registrations", "server.route({ method: 'POST', path: '/admin', handler: " * (size // 64) + "h" + " })" * (size // 64)),
        ("module.exports handlers", _fill("module.exports = (req, res) => save(req,\n", size)),
        ("urlpatterns", "urlpatterns = [\n" + _fill("    path('admin/users/<int:pk>/', view),\n", size)[:max(0, size - 20)] + "]"),
        ("nested includes", "urlpatterns = [" + "path('admin/', include([" * (size // 32) + "path('x/', v)" + "]))" * (size // 32) + "]"),
        ("add_url_rule calls", _fill("app.add_url_rule('/admin/x', 'e', view, methods=['POST'])\n", size)),
        ("nested add_url_rule calls", "app.add_url_rule('/admin/x', 'e', " * (size // 40) + "v" + ")" * (size // 40)),
    ]


# Ölçülen süreler bu sınırların çok altında (1 MB için en kötü durum ~2,3 sn, 256 KB için ~0,6 sn).
# Sınırlar yalnızca karesel davranışı yakalayacak kadar geniş: eski tarayıcı 200 KB'ta 7-13 sn sürüyordu.
QUARTER_LIMIT_SECONDS = 8.0
FULL_LIMIT_SECONDS = 30.0


@pytest.mark.parametrize("name,source", _hostile(256 * 1024), ids=[name for name, _ in _hostile(8)])
def test_linear_time_on_hostile_input(name, source):
    assert len(source) > 180_000
    for language in ("javascript", "python"):
        for detect in (detect_rce_patterns, detect_missing_auth_middleware):
            started = time.perf_counter()
            result = detect(source, language=language)
            assert time.perf_counter() - started < QUARTER_LIMIT_SECONDS
            assert len(result["findings"]) <= MAX_SCAN_FINDINGS


@pytest.mark.parametrize("name", [
    "unclosed calls", "unclosed template interpolations", "unclosed f-string fields", "router guards then routes",
    "template text of open calls", "template text with interpolations", "nested multi-line templates",
])
def test_linear_time_on_one_megabyte(name):
    source = dict(_hostile(1_000_000))[name]
    assert 700_000 < len(source) <= DEFAULT_SCAN_MAX_LENGTH
    for language in ("javascript", "python"):
        for detect in ALL_DETECTORS:
            started = time.perf_counter()
            detect(source, language=language)
            assert time.perf_counter() - started < FULL_LIMIT_SECONDS
