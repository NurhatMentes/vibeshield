from vibeshield.core.scanners.rce_detector import detect_rce_patterns


def scan(code, language=None):
    """Rule ids and lines of the findings, in report order."""
    return [(finding["rule"], finding["line"]) for finding in detect_rce_patterns(code, language=language)["findings"]]


class TestRceDetector:
    # ── Basic and Clean Code Tests ─────────────────────────────────────
    def test_empty_code_is_safe(self):
        assert detect_rce_patterns("") == {"safe": True, "heuristic": True, "complete": True, "findings": []}

    def test_whitespace_only_code_is_safe(self):
        result = detect_rce_patterns("   \n\n   ")
        assert result["safe"] is True
        assert len(result["findings"]) == 0

    def test_clean_python_code_is_safe(self):
        code = """
def greet(name):
    print(f"Hello, {name}!")
    return len(name)
"""
        result = detect_rce_patterns(code)
        assert result["safe"] is True
        assert len(result["findings"]) == 0

    # ── Comment and String Masking Tests ───────────────────────────────
    def test_commented_rce_is_safe(self):
        assert scan("# eval(user_input)\n# os.system(cmd)") == []

    def test_rce_in_normal_string_is_safe(self):
        assert scan("query = 'SELECT * FROM users WHERE eval_code = 1'") == []
        assert scan("help_text = 'never call eval(user_input) or os.system(cmd)'") == []

    # ── Rule 1: Eval, Exec, Compile ────────────────────────────────────
    def test_eval_of_a_literal_is_not_reported(self):
        assert scan("eval('1 + 1')") == []

    def test_eval_dynamic_is_critical(self):
        result = detect_rce_patterns("eval('1 + ' + user_input)")
        assert result["safe"] is False
        assert result["findings"] == [{
            "rule": "py-eval",
            "line": 1,
            "severity": "critical",
            "pattern": "eval() with a non-literal argument",
            "suggestion": "Do not evaluate text as code. Use ast.literal_eval for literals or json.loads for data.",
            "excerpt": "eval('…' + user_input)",
        }]

    def test_exec_of_a_literal_is_not_reported(self):
        assert scan("exec('print(1)')") == []

    def test_exec_dynamic_is_critical(self):
        result = detect_rce_patterns("exec(user_code)")
        assert [(f["rule"], f["severity"]) for f in result["findings"]] == [("py-exec", "critical")]

    def test_compile_of_a_literal_is_not_reported(self):
        assert scan("compile('1 + 1', '<string>', 'eval')") == []

    def test_compile_dynamic_is_high(self):
        result = detect_rce_patterns("compile(source, '<string>', 'exec')")
        assert [(f["rule"], f["severity"]) for f in result["findings"]] == [("py-compile", "high")]

    # ── Rule 2: os commands ────────────────────────────────────────────
    def test_os_system_of_a_literal_is_not_reported(self):
        assert scan("os.system('ls -la')") == []

    def test_os_system_dynamic_is_critical(self):
        result = detect_rce_patterns("os.system('ping ' + host)")
        assert [(f["rule"], f["severity"]) for f in result["findings"]] == [("py-shell-command", "critical")]

    def test_os_popen_of_a_literal_is_not_reported(self):
        assert scan("os.popen('ls')") == []

    def test_os_popen_dynamic_is_critical(self):
        assert scan("os.popen(cmd)") == [("py-shell-command", 1)]

    def test_os_spawn_dynamic_is_a_warning(self):
        result = detect_rce_patterns("os.spawnlp(os.P_WAIT, program, program)")
        assert [(f["rule"], f["severity"]) for f in result["findings"]] == [("py-process-dynamic-command", "warning")]

    # ── Rule 3: subprocess ─────────────────────────────────────────────
    def test_subprocess_run_safe_list(self):
        result = detect_rce_patterns("subprocess.run(['ls', '-la'])")
        assert result["safe"] is True

    def test_subprocess_run_shell_true_with_a_literal_is_not_reported(self):
        assert scan("subprocess.run('ls -la', shell=True)") == []

    def test_subprocess_run_shell_true_dynamic_is_critical(self):
        result = detect_rce_patterns("subprocess.run('ls ' + path, shell=True)")
        assert [(f["rule"], f["severity"]) for f in result["findings"]] == [("py-subprocess-shell", "critical")]

    def test_subprocess_run_no_shell_dynamic_is_warning(self):
        result = detect_rce_patterns("subprocess.run(cmd_list)")
        assert [(f["rule"], f["severity"]) for f in result["findings"]] == [("py-process-dynamic-command", "warning")]

    def test_subprocess_popen_shell_true_dynamic_is_critical(self):
        result = detect_rce_patterns("subprocess.Popen(f'echo {msg}', shell=True)")
        assert [(f["rule"], f["severity"]) for f in result["findings"]] == [("py-subprocess-shell", "critical")]

    # ── Rule 4: dynamic import ─────────────────────────────────────────
    def test_import_of_a_literal_is_not_reported(self):
        assert scan("__import__('os')") == []

    def test_import_dynamic_is_high(self):
        result = detect_rce_patterns("__import__(module_name)")
        assert [(f["rule"], f["severity"]) for f in result["findings"]] == [("py-dunder-import", "high")]

    # ── Removed rules: reflection helpers are ordinary Python ──────────
    def test_globals_locals_getattr_setattr_are_not_reported(self):
        assert scan("g = globals()\nl = locals()\ngetattr(obj, name)\nsetattr(obj, name, value)\ngetattr(obj, 'attr')") == []

    # ── Names that only look like sinks (P-48) ─────────────────────────
    def test_methods_named_like_sinks_are_not_reported(self):
        assert scan("re.compile(p)\nmodel.eval()\nuvicorn.run(app)\nplatform.system()") == []

    def test_sinks_the_old_detector_missed(self):
        code = "subprocess.getoutput(cmd)\nawait asyncio.create_subprocess_shell(cmd)\ne = eval\ne(x)"
        assert scan(code) == [("py-shell-command", 1), ("py-shell-command", 2), ("py-eval", 4)]

    # ── Advanced F-string Interpolation & Nested Cases ────────────────
    def test_f_string_nested_rce_is_critical(self):
        result = detect_rce_patterns('f"User output: {eval(user_code)}"')
        assert result["safe"] is False
        assert len(result["findings"]) == 1
        finding = result["findings"][0]
        assert finding["rule"] == "py-eval"
        assert finding["severity"] == "critical"
        assert "eval" in finding["excerpt"]
        assert "User output" not in finding["excerpt"]

    def test_multiple_findings_are_sorted_by_line(self):
        code = """
os.system(command)
# some comment
eval(dynamic_expr)
"""
        result = detect_rce_patterns(code)
        assert result["safe"] is False
        assert [f["line"] for f in result["findings"]] == [2, 4]

    def test_literal_arguments(self):
        for literal in ("1000", "3.14", '"hello"', "'world'", "'a' 'b'", "'a' + 'b'", "0x1F"):
            assert scan(f"eval({literal})") == [], literal
        for expression in ("x", "a + b", "'a' + b", "f'{a}'", "-x"):
            assert scan(f"eval({expression})") == [("py-eval", 1)], expression

    def test_javascript_source(self):
        code = "const { exec } = require('child_process');\n// eval(x)\nexec('ls ' + dir);\neval(input);"
        assert scan(code, "javascript") == [("js-child-process-exec", 3), ("js-eval", 4)]
