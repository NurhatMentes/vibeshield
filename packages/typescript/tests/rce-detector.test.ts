import { describe, it, expect } from 'vitest';
import { detectRcePatterns } from '../src/core/scanners/rce-detector.js';

/** Rule ids and lines of the findings, in report order. */
const scan = (code: string, language?: 'javascript' | 'python'): Array<[string, number]> =>
  detectRcePatterns(code, language === undefined ? undefined : { language }).findings.map((finding) => [finding.rule, finding.line]);

const CHILD_PROCESS = "const { exec, execSync, spawn, execFileSync } = require('child_process');\n";

describe('RCE Pattern Detector', () => {
  // ── EVAL TESTS ────────────────────────────────────────────────────────
  describe('eval()', () => {
    it('does not report eval of a string literal (nothing in it can come from input)', () => {
      expect(detectRcePatterns('eval("1 + 1");')).toEqual({ safe: true, heuristic: true, complete: true, findings: [] });
    });

    it('should flag dynamic eval with concatenation as critical', () => {
      const result = detectRcePatterns('eval("1 + " + x);');
      expect(result.safe).toBe(false);
      expect(result.findings).toEqual([{
        rule: 'js-eval',
        line: 1,
        severity: 'critical',
        pattern: 'eval() with a non-literal argument',
        suggestion: 'Do not evaluate text as code. Parse data with JSON.parse or safeJsonParse and map names to functions explicitly.',
        excerpt: "eval('…' + x);"
      }]);
    });

    it('should flag dynamic eval with template literals as critical', () => {
      const result = detectRcePatterns('eval(`1 + ${x}`);');
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
    });

    it('should flag dynamic eval with variable as critical', () => {
      const result = detectRcePatterns('eval(userCode);');
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
      expect(result.findings[0].excerpt).toBe('eval(userCode);');
    });
  });

  // ── FUNCTION CONSTRUCTOR TESTS ────────────────────────────────────────
  describe('Function Constructor', () => {
    it('does not report a Function constructor built from literals only', () => {
      expect(scan('const fn = new Function("a", "b", "return a + b");')).toEqual([]);
      expect(scan('const fn = Function("return 1");')).toEqual([]);
    });

    it('should flag dynamic new Function with variable as critical', () => {
      const result = detectRcePatterns('const fn = new Function("a", body);');
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].rule).toBe('js-function-constructor');
      expect(result.findings[0].severity).toBe('critical');
    });
  });

  // ── TIMERS TESTS ──────────────────────────────────────────────────────
  describe('setTimeout and setInterval', () => {
    it('should flag setTimeout with static string literal as high severity', () => {
      const result = detectRcePatterns('setTimeout("alert(1)", 1000);');
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('high');
      expect(result.findings[0].rule).toBe('js-timer-string');
      expect(result.findings[0].excerpt).toBe("setTimeout('…', 1000);");
    });

    it('should flag setInterval with static string literal as high severity', () => {
      expect(scan('setInterval("alert(1)", 1000);')).toEqual([['js-timer-string', 1]]);
    });

    it('does not report a timer whose first argument is an identifier (A9: it is almost always a callback)', () => {
      expect(scan('setTimeout(payloadVar, 1000);')).toEqual([]);
      expect(scan('setTimeout(callback, 100); setInterval(this.tick.bind(this), 1000);')).toEqual([]);
    });

    it('should allow safe arrow functions in setTimeout', () => {
      expect(scan('setTimeout(() => { doSomething(); }, 1000);')).toEqual([]);
    });

    it('should allow safe function declarations in setTimeout', () => {
      expect(scan('setTimeout(function() { doSomething(); }, 1000);')).toEqual([]);
    });
  });

  // ── CHILD_PROCESS TESTS ───────────────────────────────────────────────
  describe('child_process methods', () => {
    it('does not report exec, execSync or spawn with literal arguments', () => {
      expect(scan('child_process.exec("ls");')).toEqual([]);
      expect(scan(CHILD_PROCESS + 'spawn("ls", ["-la"]);\nexecSync("git status");')).toEqual([]);
    });

    it('should flag dynamic exec as critical', () => {
      const result = detectRcePatterns('child_process.exec("ls " + dir);');
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
      expect(result.findings[0].rule).toBe('js-child-process-exec');
    });

    it('should flag spawn with shell: true option as critical', () => {
      const result = detectRcePatterns(CHILD_PROCESS + 'spawn("ls", ["-la"], { shell: true });');
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
      expect(result.findings[0].rule).toBe('js-child-process-shell-option');
      expect(result.findings[0].line).toBe(2);
    });

    it('reports a non-literal program for execFileSync as a warning', () => {
      const result = detectRcePatterns(CHILD_PROCESS + 'execFileSync(cmdVar, ["arg"]);');
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('warning');
      expect(result.findings[0].rule).toBe('js-child-process-dynamic-command');
    });

    it('does not report exec/spawn names that do not come from child_process (A9)', () => {
      expect(scan('const m = /(\\d+)/.exec(line);\nre.exec(text);\ndb.exec(sql);\nfunction spawn(worker) {}\nclass A { exec(q) {} }')).toEqual([]);
    });
  });

  // ── VM TESTS ──────────────────────────────────────────────────────────
  describe('vm methods', () => {
    it('does not report vm.runInContext with a literal source', () => {
      expect(scan('vm.runInContext("x = 1", context);')).toEqual([]);
    });

    it('should flag dynamic vm.runInNewContext as critical', () => {
      const result = detectRcePatterns('vm.runInNewContext(userCode, sandbox);');
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
      expect(result.findings[0].rule).toBe('js-vm-run');
    });
  });

  // ── SANDBOX ESCAPE TESTS ──────────────────────────────────────────────
  describe('Sandbox escapes', () => {
    it('should flag process.mainModule as critical', () => {
      const result = detectRcePatterns('const main = process.mainModule;');
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
      expect(result.findings[0].rule).toBe('js-process-internals');
    });

    it('should flag process.binding as critical', () => {
      expect(scan('process.binding("fs");')).toEqual([['js-process-internals', 1]]);
    });
  });

  // ── DYNAMIC REQUIRE/IMPORT TESTS ──────────────────────────────────────
  describe('Dynamic require/import', () => {
    it('should allow static require', () => {
      expect(scan('const fs = require("fs");')).toEqual([]);
    });

    it('should flag dynamic require as high severity', () => {
      const result = detectRcePatterns('const mod = require(moduleName);');
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('high');
      expect(result.findings[0].rule).toBe('js-dynamic-require');
    });

    it('should allow static import()', () => {
      expect(scan('const mod = await import("./module.js");')).toEqual([]);
    });

    it('reports dynamic import() as a warning', () => {
      const result = detectRcePatterns('const mod = await import(modulePath);');
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('warning');
      expect(result.findings[0].rule).toBe('js-dynamic-import');
    });
  });

  // ── COMMENTS AND STRING LITERAL MASKING TESTS ─────────────────────────
  describe('Masking comments and string literals', () => {
    it('should ignore RCE patterns inside single-line comments', () => {
      expect(scan('// eval(doBadStuff());\nconst x = 1;')).toEqual([]);
    });

    it('should ignore RCE patterns inside multi-line comments', () => {
      expect(scan('/*\n eval(doBadStuff());\n*/\nconst x = 1;')).toEqual([]);
    });

    it('should ignore RCE patterns inside string literals', () => {
      expect(scan('const myString = "eval(hello)";')).toEqual([]);
    });

    it('should ignore RCE patterns inside template literals without interpolation', () => {
      expect(scan('const myString = `eval(hello)`;')).toEqual([]);
    });

    it('should flag RCE patterns inside template literal interpolations', () => {
      const result = detectRcePatterns('const myString = `Some text ${eval(payload)}`;');
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
      expect(result.findings[0].rule).toBe('js-eval');
    });

    it('keeps scanning after a regex literal that contains a quote (A2)', () => {
      expect(scan("const r = /'/;\neval(userInput);\nrequire('child_process').exec(userInput);")).toEqual([
        ['js-eval', 2],
        ['js-child-process-exec', 3]
      ]);
    });
  });

  // ── MULTI-LINE AND COMPLEX SCENARIOS ──────────────────────────────────
  describe('Multi-line and complex scenarios', () => {
    it('should correctly report correct line numbers and sort findings', () => {
      const code = `
        const { exec } = require('child_process');
        eval(first); // Line 3
        const y = 2;
        exec("dynamic" + val); // Line 5
      `;
      expect(scan(code)).toEqual([['js-eval', 3], ['js-child-process-exec', 5]]);
    });
  });

  describe('literal arguments', () => {
    it('should not flag numeric literals', () => {
      expect(scan('eval(1000); eval(3.14); eval(0x1F); eval(1e3); eval(10n);')).toEqual([]);
    });

    it('should not flag string literals', () => {
      expect(scan('eval("hello"); eval(\'world\'); eval(`template`); eval("a" + "b");')).toEqual([]);
    });

    it('should flag variables and operations', () => {
      expect(scan('eval(a + b);')).toEqual([['js-eval', 1]]);
      expect(scan('eval(myVar);')).toEqual([['js-eval', 1]]);
      expect(scan('eval("a" + b);')).toEqual([['js-eval', 1]]);
    });
  });

  describe('Python source', () => {
    it('scans Python when asked to', () => {
      expect(scan('import os\nos.system("ping " + host)\n# eval(x)\nsubprocess.run(cmd, shell=True)', 'python')).toEqual([
        ['py-shell-command', 2],
        ['py-subprocess-shell', 4]
      ]);
    });
  });
});
