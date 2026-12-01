import { describe, it, expect } from 'vitest';
import { detectRcePatterns } from '../src/core/scanners/rce-detector.js';

/** Rule ids and lines of the findings, in report order. */
const scan = (code: string, language?: 'javascript' | 'python'): Array<[string, number]> =>
  detectRcePatterns(code, language === undefined ? undefined : { language }).findings.map((finding) => [finding.rule, finding.line]);

/**
 * The cases, counts, lines and severities below are the ones this file had before the detectors were
 * rebuilt; only the field names changed (`rule` instead of the old `pattern` label, `excerpt` instead of
 * `originalCode`). The one deliberate difference is marked where it occurs.
 */
describe('RCE Pattern Detector', () => {
  // ── EVAL TESTS ────────────────────────────────────────────────────────
  describe('eval()', () => {
    it('should flag static eval as high severity', () => {
      const code = 'eval("1 + 1");';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0]).toEqual({
        rule: 'js-eval-literal',
        line: 1,
        severity: 'high',
        pattern: 'eval() with a constant argument',
        suggestion:
          'Write the code directly instead of evaluating a string. The argument here is a constant, so nothing in it comes from input; the call is reported because the pattern is easy to extend unsafely.',
        excerpt: "eval('…');"
      });
    });

    it('should flag dynamic eval with concatenation as critical', () => {
      const code = 'eval("1 + " + x);';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
      expect(result.findings[0].rule).toBe('js-eval');
      expect(result.findings[0].excerpt).toBe("eval('…' + x);");
    });

    it('should flag dynamic eval with template literals as critical', () => {
      const code = 'eval(`1 + ${x}`);';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
      expect(result.findings[0].excerpt).toBe('eval(` ${x}`);');
    });

    it('should flag dynamic eval with variable as critical', () => {
      const code = 'eval(payload);';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
      expect(result.findings[0].excerpt).toBe('eval(payload);');
    });
  });

  // ── FUNCTION CONSTRUCTOR TESTS ────────────────────────────────────────
  describe('Function Constructor', () => {
    it('should flag static new Function as high severity', () => {
      const code = 'const fn = new Function("return 1;");';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('high');
      expect(result.findings[0].rule).toBe('js-function-constructor-literal');
      expect(result.findings[0].excerpt).toBe("const fn = new Function('…');");
    });

    it('should flag static Function (without new) as high severity', () => {
      const code = 'const fn = Function("return 1;");';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('high');
      expect(result.findings[0].excerpt).toBe("const fn = Function('…');");
    });

    it('should flag dynamic new Function with variable as critical', () => {
      const code = 'const fn = new Function("a", "b", userCode);';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
      expect(result.findings[0].excerpt).toBe("const fn = new Function('…', '…', userCode);");
    });
  });

  // ── TIMERS TESTS ──────────────────────────────────────────────────────
  describe('setTimeout and setInterval', () => {
    it('should flag setTimeout with static string literal as high severity', () => {
      const code = 'setTimeout("alert(1)", 1000);';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('high');
      expect(result.findings[0].rule).toBe('js-timer-string');
      expect(result.findings[0].excerpt).toBe("setTimeout('…', 1000);");
    });

    it('should flag setInterval with static string literal as high severity', () => {
      const code = 'setInterval("alert(1)", 1000);';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('high');
      expect(result.findings[0].rule).toBe('js-timer-string');
    });

    it('should flag setTimeout with an identifier that is not a known function', () => {
      const code = 'setTimeout(payloadVar, 1000);';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      // Deliberate difference: this used to be `critical`. Audit finding A9 showed that the same shape
      // (`setTimeout(callback, 100)`) is ordinary code, so an unknown identifier is reported as a warning.
      expect(result.findings[0].severity).toBe('warning');
      expect(result.findings[0].rule).toBe('js-timer-identifier');
      expect(result.findings[0].excerpt).toBe('setTimeout(payloadVar, 1000);');
    });

    it('should flag setTimeout with an assembled string as critical', () => {
      const result = detectRcePatterns('setTimeout("run(" + payloadVar + ")", 1000);');
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
      expect(result.findings[0].rule).toBe('js-timer-string-dynamic');
    });

    it('does not report a timer whose argument is a function defined in the file (A9)', () => {
      expect(scan('function tick() {}\nsetInterval(tick, 1000);')).toEqual([]);
      expect(scan('await new Promise((r) => { setTimeout(r, 50); });')).toEqual([]);
      expect(scan('setInterval(this.tick.bind(this), 1000);')).toEqual([]);
    });

    it('should allow safe arrow functions in setTimeout', () => {
      const code = 'setTimeout(() => { doSomething(); }, 1000);';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(true);
      expect(result.findings).toHaveLength(0);
    });

    it('should allow safe function declarations in setTimeout', () => {
      const code = 'setTimeout(function() { doSomething(); }, 1000);';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(true);
      expect(result.findings).toHaveLength(0);
    });
  });

  // ── CHILD_PROCESS TESTS ───────────────────────────────────────────────
  describe('child_process methods', () => {
    it('should flag static exec as warning', () => {
      const code = 'child_process.exec("ls");';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('warning');
      expect(result.findings[0].rule).toBe('js-child-process-literal');
      expect(result.findings[0].excerpt).toBe("child_process.exec('…');");
    });

    it('should flag dynamic exec as critical', () => {
      const code = 'exec("ls " + folder);';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
      expect(result.findings[0].rule).toBe('js-child-process-exec');
      expect(result.findings[0].excerpt).toBe("exec('…' + folder);");
    });

    it('should flag spawn with shell: true option as critical', () => {
      const code = 'spawn("ls", [], { shell: true });';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
      expect(result.findings[0].rule).toBe('js-child-process-shell-option');
    });

    it('should flag static spawn as warning', () => {
      const code = 'spawn("ls", ["-la"]);';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('warning');
      expect(result.findings[0].rule).toBe('js-child-process-literal');
    });

    it('should flag static execSync as warning', () => {
      const code = 'execSync("whoami");';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('warning');
    });

    it('should flag dynamic execFileSync as critical', () => {
      const code = 'execFileSync(userCmd);';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
    });

    it('does not report exec/spawn names that belong to something else (A9)', () => {
      expect(scan('const m = /(\\d+)/.exec(line);\nre.exec(text);\ndb.exec(sql);\nfunction spawn(worker) {}\nclass A { exec(q) {} }')).toEqual([]);
      expect(scan("import { exec } from './db.js';\nexec(query);")).toEqual([]);
    });
  });

  // ── VM TESTS ──────────────────────────────────────────────────────────
  describe('vm methods', () => {
    it('should flag static vm.runInContext as high severity', () => {
      const code = 'vm.runInContext("const x = 1;", context);';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('high');
      expect(result.findings[0].rule).toBe('js-vm-run-literal');
      expect(result.findings[0].excerpt).toBe("vm.runInContext('…', context);");
    });

    it('should flag dynamic vm.runInNewContext as critical', () => {
      const code = 'runInNewContext(dynamicCode);';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
      expect(result.findings[0].rule).toBe('js-vm-run');
    });
  });

  // ── SANDBOX ESCAPE TESTS ──────────────────────────────────────────────
  describe('Sandbox escapes', () => {
    it('should flag process.mainModule as critical', () => {
      const code = 'const m = process.mainModule;';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
      expect(result.findings[0].rule).toBe('js-process-internals');
      expect(result.findings[0].excerpt).toBe('const m = process.mainModule;');
    });

    it('should flag process.binding as critical', () => {
      const code = 'process.binding("fs");';
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
      expect(result.findings[0].rule).toBe('js-process-internals');
    });
  });

  // ── DYNAMIC REQUIRE/IMPORT TESTS ──────────────────────────────────────
  describe('Dynamic require/import', () => {
    it('should allow static require', () => {
      const result = detectRcePatterns('const fs = require("fs");');
      expect(result.safe).toBe(true);
      expect(result.findings).toHaveLength(0);
    });

    it('should flag dynamic require as high severity', () => {
      const result = detectRcePatterns('const mod = require(someVar);');
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('high');
      expect(result.findings[0].rule).toBe('js-dynamic-require');
    });

    it('should allow static import()', () => {
      const result = detectRcePatterns('import("fs");');
      expect(result.safe).toBe(true);
      expect(result.findings).toHaveLength(0);
    });

    it('should flag dynamic import() as high severity', () => {
      const result = detectRcePatterns('import(userSuppliedModule);');
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('high');
      expect(result.findings[0].rule).toBe('js-dynamic-import');
    });
  });

  // ── COMMENTS AND STRING LITERAL MASKING TESTS ─────────────────────────
  describe('Masking comments and string literals', () => {
    it('should ignore RCE patterns inside single-line comments', () => {
      const result = detectRcePatterns('// eval("doBadStuff()");\nconst x = 1;');
      expect(result.safe).toBe(true);
      expect(result.findings).toHaveLength(0);
    });

    it('should ignore RCE patterns inside multi-line comments', () => {
      const result = detectRcePatterns('/*\n eval("doBadStuff()");\n*/\nconst x = 1;');
      expect(result.safe).toBe(true);
      expect(result.findings).toHaveLength(0);
    });

    it('should ignore RCE patterns inside string literals', () => {
      const result = detectRcePatterns('const myString = "eval(\'hello\')";');
      expect(result.safe).toBe(true);
      expect(result.findings).toHaveLength(0);
    });

    it('should ignore RCE patterns inside template literals without interpolation', () => {
      const result = detectRcePatterns("const myString = `eval('hello')`;");
      expect(result.safe).toBe(true);
      expect(result.findings).toHaveLength(0);
    });

    it('should flag RCE patterns inside template literal interpolations', () => {
      const result = detectRcePatterns('const myString = `Some text ${eval(payload)}`;');
      expect(result.safe).toBe(false);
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
        const x = 1;
        eval("static"); // Line 3 - high
        const y = 2;
        exec("dynamic" + val); // Line 5 - critical
      `;
      const result = detectRcePatterns(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(2);
      expect(result.findings[0].line).toBe(3);
      expect(result.findings[0].severity).toBe('high');
      expect(result.findings[1].line).toBe(5);
      expect(result.findings[1].severity).toBe('critical');
    });
  });

  // The old `isDynamic` helper is gone; the same decisions are asserted through the detector.
  describe('literal and non-literal arguments', () => {
    it('should treat numeric literals as constants', () => {
      expect(scan('eval(1000);')).toEqual([['js-eval-literal', 1]]);
      expect(scan('eval(3.14);')).toEqual([['js-eval-literal', 1]]);
      expect(scan('eval(0x1F);')).toEqual([['js-eval-literal', 1]]);
    });

    it('should treat string literals as constants', () => {
      expect(scan('eval("hello");')).toEqual([['js-eval-literal', 1]]);
      expect(scan("eval('world');")).toEqual([['js-eval-literal', 1]]);
      expect(scan('eval(`template`);')).toEqual([['js-eval-literal', 1]]);
      expect(scan('eval("a" + "b");')).toEqual([['js-eval-literal', 1]]);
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
