import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  STATIC_DETECTOR_RULES,
  detectMissingAuthMiddleware,
  detectRcePatterns,
  detectUnsafeDeserialization,
  type DetectionResult,
  type StaticScanOptions
} from '../src/index.js';
import { STATIC_DETECTOR_DATA } from '../src/core/scanners/rules.js';
import { DEFAULT_SCAN_MAX_LENGTH, MAX_EXCERPT_LENGTH, MAX_SCAN_FINDINGS } from '../src/core/scanners/scan-context.js';
import { lexSource, tokenize, MAX_RECOVERIES, TOKEN_STRING } from '../src/core/scanners/source-lexer.js';

type Detector = (code: string, options?: StaticScanOptions) => DetectionResult;

interface VectorCase {
  name: string;
  detector: 'rce' | 'deserialization' | 'auth';
  language: 'javascript' | 'typescript' | 'python';
  code: string;
  expect: Array<[string, number]>;
  result: DetectionResult;
}

const DETECTORS: Record<VectorCase['detector'], Detector> = {
  rce: detectRcePatterns,
  deserialization: detectUnsafeDeserialization,
  auth: detectMissingAuthMiddleware
};
const read = (path: string): string => readFileSync(new URL(`../../../${path}`, import.meta.url), 'utf8');
const VECTORS = JSON.parse(read('test-vectors/static-detectors.json')).cases as VectorCase[];
const RULE_FILE = JSON.parse(read('test-vectors/static-detector-rules.json'));
const README = read('README.md');

describe('static detectors: shared vectors (test-vectors/static-detectors.json)', () => {
  it.each(VECTORS.map((testCase) => [`${testCase.detector}/${testCase.language}: ${testCase.name}`, testCase] as const))('%s', (_name, testCase) => {
    const result = DETECTORS[testCase.detector](testCase.code, { language: testCase.language });
    expect(result.findings.map((finding) => [finding.rule, finding.line])).toEqual(testCase.expect);
    expect(result).toEqual(testCase.result);
    expect(result.safe).toBe(testCase.expect.length === 0);
  });

  it('exercises every rule of the table at least once', () => {
    const exercised = new Set(VECTORS.flatMap((testCase) => testCase.expect.map(([rule]) => rule)));
    expect(STATIC_DETECTOR_RULES.map((rule) => rule.id).filter((id) => !exercised.has(id))).toEqual([]);
  });

  it('has cases without findings for every detector and language', () => {
    for (const detector of ['rce', 'deserialization', 'auth']) {
      for (const language of ['javascript', 'python']) {
        expect(VECTORS.some((c) => c.detector === detector && c.language === language && c.expect.length === 0)).toBe(true);
      }
    }
  });
});

describe('static detectors: rule table', () => {
  it('is the table of test-vectors/static-detector-rules.json', () => {
    expect(STATIC_DETECTOR_DATA.rules).toEqual(RULE_FILE.rules);
    expect(STATIC_DETECTOR_DATA.auth).toEqual(RULE_FILE.auth);
    expect(STATIC_DETECTOR_DATA.defaultBindings).toEqual(RULE_FILE.defaultBindings);
    expect([...STATIC_DETECTOR_RULES]).toEqual(RULE_FILE.rules);
  });

  it('has unique ids and complete rows', () => {
    const ids = STATIC_DETECTOR_RULES.map((rule) => rule.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const rule of STATIC_DETECTOR_RULES) {
      expect(rule.id).toMatch(/^(js|py|auth)-[a-z0-9-]+$/);
      expect(['javascript', 'python', 'any']).toContain(rule.language);
      expect(['critical', 'high', 'warning']).toContain(rule.severity);
      expect(rule.description.length).toBeGreaterThan(0);
      expect(rule.suggestion.length).toBeGreaterThan(0);
      expect(rule.detectors.length).toBeGreaterThan(0);
    }
  });

  it('is frozen all the way down, so a caller cannot switch a rule off for everyone', () => {
    expect(Object.isFrozen(STATIC_DETECTOR_RULES)).toBe(true);
    expect(Object.isFrozen(STATIC_DETECTOR_RULES[0])).toBe(true);
    expect(Object.isFrozen(STATIC_DETECTOR_RULES[0].pattern)).toBe(true);
    expect(Object.isFrozen(STATIC_DETECTOR_DATA.auth.publicSegments)).toBe(true);
    expect(() => { (STATIC_DETECTOR_RULES[0] as { severity: string }).severity = 'warning'; }).toThrow(TypeError);
    expect(detectRcePatterns('eval(x)').findings[0].severity).toBe('critical');
  });

  it('gives every literal-argument rule a suggestion that says the argument is constant', () => {
    const literalRules = STATIC_DETECTOR_RULES.filter((rule) => rule.id.endsWith('-literal'));
    expect(literalRules.length).toBeGreaterThan(5);
    for (const rule of literalRules) expect(rule.suggestion).toContain('The argument here is a constant');
  });

  it('is the rule table printed in the README', () => {
    const begin = README.indexOf('<!-- BEGIN STATIC DETECTOR RULES');
    const end = README.indexOf('<!-- END STATIC DETECTOR RULES -->');
    expect(begin).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(begin);
    const rows = README.slice(begin, end).split('\n').slice(1).filter((line) => line !== '');
    const detectorLabels: Record<string, string> = { rce: 'RCE', deserialization: 'deserialization', auth: 'missing auth' };
    const languageLabels: Record<string, string> = { javascript: 'JavaScript / TypeScript', python: 'Python', any: 'both' };
    const expected = [
      '| Rule | Detector | Language | Severity | Reports |',
      '|------|----------|----------|----------|---------|',
      ...STATIC_DETECTOR_RULES.map((rule) =>
        `| \`${rule.id}\` | ${rule.detectors.map((name) => detectorLabels[name]).join(', ')} | ${languageLabels[rule.language]} | ${rule.severity} | ${rule.description} |`)
    ];
    expect(rows).toEqual(expected);
  });
});

describe('static detectors: README samples', () => {
  it('prints what the code returns', () => {
    const result = detectRcePatterns("const { exec } = require('child_process');\nexec('ls ' + dir);");
    expect(result).toEqual({
      safe: false,
      heuristic: true,
      complete: true,
      findings: [{
        rule: 'js-child-process-exec',
        line: 2,
        severity: 'critical',
        pattern: 'child_process.exec/execSync or shelljs.exec with a non-literal command',
        suggestion: 'exec runs its argument through a shell. Use execFile or spawn with an argument array and a fixed program.',
        excerpt: "exec('…' + dir);"
      }]
    });
    const finding = result.findings[0];
    expect(README).toContain(`//     rule: '${finding.rule}', line: ${finding.line}, severity: '${finding.severity}',`);
    expect(README).toContain(`//     pattern: '${finding.pattern}',`);
    expect(README).toContain(`//     suggestion: '${finding.suggestion}',`);
    expect(README).toContain(`//     excerpt: "${finding.excerpt}" }] }`);
    expect(detectUnsafeDeserialization('import pickle as p\np.loads(blob)', { language: 'python' }).findings[0].rule).toBe('py-pickle-load');
    expect(detectMissingAuthMiddleware("app.delete('/admin/users/:id', removeUser);").findings[0].rule).toBe('auth-admin-route');
    expect(README).toContain("detectUnsafeDeserialization('import pickle as p\\np.loads(blob)', { language: 'python' }).findings[0].rule; // 'py-pickle-load'");
    expect(README).toContain("// 'auth-admin-route'");
  });

  it('states the limits it enforces', () => {
    expect(README).toContain(`at most ${MAX_SCAN_FINDINGS} findings`);
    expect(README).toContain(`${MAX_EXCERPT_LENGTH} characters`);
    expect(README).toContain('default 1 048 576 characters');
    expect(README).toContain('not a replacement for a SAST tool or for code review');
  });
});

describe('static detectors: input handling', () => {
  const all: Array<[string, Detector]> = [
    ['detectRcePatterns', detectRcePatterns],
    ['detectUnsafeDeserialization', detectUnsafeDeserialization],
    ['detectMissingAuthMiddleware', detectMissingAuthMiddleware]
  ];

  it.each(all)('%s returns an empty, complete result for an empty string', (_name, detect) => {
    expect(detect('')).toEqual({ safe: true, heuristic: true, complete: true, findings: [] });
    expect(detect('   \n\n  ')).toEqual({ safe: true, heuristic: true, complete: true, findings: [] });
  });

  it.each(all)('%s rejects input that is not a string instead of calling it safe', (_name, detect) => {
    for (const value of [null, undefined, 123, {}, ['eval(x)'], Buffer.from('eval(x)')]) {
      expect(() => detect(value as never)).toThrow(new TypeError('code must be a string'));
    }
  });

  it.each(all)('%s rejects unknown or invalid options', (_name, detect) => {
    expect(() => detect('x', { langauge: 'python' } as never)).toThrow(new TypeError('unknown option; supported options: language, maxLength'));
    expect(() => detect('x', { language: 'ruby' } as never)).toThrow(new TypeError("language must be 'javascript', 'typescript' or 'python'"));
    expect(() => detect('x', 'python' as never)).toThrow(new TypeError('options must be a plain object'));
    expect(() => detect('x', null as never)).toThrow(new TypeError('options must be a plain object'));
    for (const maxLength of [0, -1, 1.5, NaN, Infinity, '100', null]) {
      expect(() => detect('x', { maxLength } as never)).toThrow(new TypeError('maxLength must be a positive integer'));
    }
  });

  it.each(all)('%s reads options from the own keys of a plain object only (L8)', (_name, detect) => {
    class Options { language = 'python'; }
    const inherited = Object.create({ language: 'python', maxLength: 1 });
    for (const value of [new Map([['language', 'python']]), new Date(), [], new Options(), inherited, () => undefined]) {
      expect(() => detect('x', value as never)).toThrow(new TypeError('options must be a plain object'));
    }
    const bare = Object.assign(Object.create(null), { language: 'python' });
    expect(detect('# eval(x)', bare).safe).toBe(true);
    expect(detect('x', { language: undefined, maxLength: undefined }).safe).toBe(true);
  });

  it.each(all)('%s flags input above the limit and does not scan it', (_name, detect) => {
    const result = detect('eval(x);\n'.repeat(3), { maxLength: 10 });
    expect(result).toEqual({
      safe: false,
      heuristic: true,
      complete: false,
      findings: [{
        rule: 'scan-limit',
        line: 1,
        severity: 'high',
        pattern: 'Input larger than the scan limit',
        suggestion: 'The source was not scanned. Split it, or raise the limit if the input is trusted.',
        excerpt: ''
      }]
    });
  });

  it('applies the default limit of 1 048 576 code points', () => {
    expect(DEFAULT_SCAN_MAX_LENGTH).toBe(1_048_576);
    const atLimit = 'eval(x);' + ' '.repeat(DEFAULT_SCAN_MAX_LENGTH - 8);
    expect(detectRcePatterns(atLimit).findings.map((finding) => finding.rule)).toEqual(['js-eval']);
    expect(detectRcePatterns(atLimit + ' ').findings.map((finding) => finding.rule)).toEqual(['scan-limit']);
  });

  it('counts the limit in code points, as the Python implementation does', () => {
    const astral = 'eval(x); //' + '\u{1F600}'.repeat(20);
    expect(astral.length).toBe(51);
    expect(detectRcePatterns(astral, { maxLength: 31 }).findings.map((finding) => finding.rule)).toEqual(['js-eval']);
    expect(detectRcePatterns(astral, { maxLength: 30 }).findings.map((finding) => finding.rule)).toEqual(['scan-limit']);
  });

  it('uses JavaScript unless a language is given', () => {
    expect(detectRcePatterns('# eval(x)\neval(x)').findings.map((finding) => finding.line)).toEqual([1, 2]);
    expect(detectRcePatterns('# eval(x)\neval(x)', { language: 'python' }).findings.map((finding) => finding.line)).toEqual([2]);
    expect(detectRcePatterns('eval(x as string)', { language: 'typescript' }).findings).toHaveLength(1);
  });
});

describe('static detectors: results are bounded and never echo literals', () => {
  it('does not return string, template, regex or comment contents (A29)', () => {
    const sources = [
      'const q = `\n  apikey=sk_live_SECRET123 ${eval(x)}\n`;',
      'eval(x) // token: sk_live_SECRET123',
      "const k = /sk_live_SECRET123/; eval(x)",
      "const password = 'sk_live_SECRET123'; eval(x + 'sk_live_SECRET123');",
      'eval(x); /* sk_live_SECRET123 */ const t = "sk_live_SECRET123";'
    ];
    for (const source of sources) {
      const result = detectRcePatterns(source);
      expect(result.findings.length).toBeGreaterThan(0);
      expect(JSON.stringify(result)).not.toContain('SECRET123');
    }
    const python = detectRcePatterns("token = 'sk_live_SECRET123'; eval(x)  # sk_live_SECRET123\n", { language: 'python' });
    expect(python.findings).toHaveLength(1);
    expect(JSON.stringify(python)).not.toContain('SECRET123');
  });

  it('does not return JSX text, a regex after an if head or f-string named characters either (M3)', () => {
    const cases: Array<[string, 'javascript' | 'python', string]> = [
      ['if (ok) /hunter2secret/.test(s), eval(x)', 'javascript', 'if (ok) / /.test(s), eval(x)'],
      ['<p>password is hunter2secret {eval(x)}</p>', 'javascript', '<p> {eval(x)}</p>'],
      ['print(f"\\N{hunter2secret}", eval(x))', 'python', "print( '…', eval(x))"],
      ['print(f"{\'hunter2secret\'}", eval(x))', 'python', 'print( "{\'…\'}", eval(x))']
    ];
    for (const [source, language, excerpt] of cases) {
      const result = detectRcePatterns(source, { language });
      expect(result.findings.map((finding) => finding.excerpt)).toEqual([excerpt]);
      expect(JSON.stringify(result)).not.toContain('hunter2secret');
    }
  });

  it('shows string literals as a placeholder in the excerpt', () => {
    expect(detectRcePatterns("require('child_process').exec('rm -rf ' + dir);").findings[0].excerpt).toBe("require('…').exec('…' + dir);");
  });

  it('keeps excerpts on one line and within the length limit', () => {
    const longLine = `const a = [${'someIdentifier, '.repeat(500)}]; eval(payload); const b = [${'other, '.repeat(500)}];`;
    const identifier = 'x'.repeat(5000);
    for (const source of [longLine, `eval(${identifier});`, `eval(\n${identifier}\n)`]) {
      const { findings } = detectRcePatterns(source);
      expect(findings).toHaveLength(1);
      expect(Array.from(findings[0].excerpt).length).toBeLessThanOrEqual(MAX_EXCERPT_LENGTH);
      expect(findings[0].excerpt).not.toMatch(/[\r\n]/);
      expect(findings[0].excerpt).toContain('eval');
    }
  });

  it('caps the number of findings and says so', () => {
    const result = detectRcePatterns('eval(x);\n'.repeat(MAX_SCAN_FINDINGS + 25));
    expect(result.findings).toHaveLength(MAX_SCAN_FINDINGS);
    expect(result.complete).toBe(false);
    expect(result.safe).toBe(false);
    expect(detectRcePatterns('eval(x);\n'.repeat(MAX_SCAN_FINDINGS)).complete).toBe(true);
  });

  it('marks every result as heuristic', () => {
    expect(detectRcePatterns('eval(x)').heuristic).toBe(true);
    expect(detectUnsafeDeserialization('JSON.parse(x)').heuristic).toBe(true);
    expect(detectMissingAuthMiddleware("app.get('/', home)").heuristic).toBe(true);
  });
});

describe('static detectors: a construct that is never closed is reported, not trusted (H2)', () => {
  const all: Array<[string, Detector]> = [
    ['detectRcePatterns', detectRcePatterns],
    ['detectUnsafeDeserialization', detectUnsafeDeserialization],
    ['detectMissingAuthMiddleware', detectMissingAuthMiddleware]
  ];
  const incomplete = (line: number) => ({
    rule: 'scan-incomplete',
    line,
    severity: 'high',
    pattern: 'Template literal, block comment, JSX text or multi-line string that is never closed',
    suggestion:
      'The construct that opens on this line is still open at the end of the input, so the code after it could not be classified reliably. The scan restarted on the next line; review the rest of the file by hand.',
    excerpt: ''
  });
  const openers: Array<[string, string, 'javascript' | 'python']> = [
    ['template literal', 'const a = 1;\nconst s = `abc;\nconst b = 2;\n', 'javascript'],
    ['block comment', 'const a = 1;\n/* abc\nconst b = 2;\n', 'javascript'],
    ['JSX text', 'const a = 1;\nconst A = <div><div>x</div> open\nconst b = 2;\n', 'javascript'],
    ['triple-quoted string', "a = 1\ns = '''abc\nb = 2\n", 'python'],
    ['triple-quoted f-string', 'a = 1\ns = f"""abc {a}\nb = 2\n', 'python']
  ];

  it.each(all)('%s: safe is false and complete is false', (_name, detect) => {
    for (const [, source, language] of openers) {
      expect(detect(source, { language })).toEqual({ safe: false, heuristic: true, complete: false, findings: [incomplete(2)] });
    }
  });

  it('keeps reporting what follows the opening line', () => {
    const result = detectRcePatterns('const s = `abc;\neval(x);\n');
    expect(result.complete).toBe(false);
    expect(result.findings.map((finding) => [finding.rule, finding.line])).toEqual([['scan-incomplete', 1], ['js-eval', 2]]);
  });

  it('does not restart more than MAX_RECOVERIES times', () => {
    const result = detectRcePatterns('`${\n'.repeat(MAX_RECOVERIES + 4) + 'eval(x);\n');
    expect(result.findings.map((finding) => finding.rule)).toEqual(new Array(MAX_RECOVERIES + 1).fill('scan-incomplete'));
    expect(lexSource('`${\n'.repeat(50), 'javascript').unterminated).toHaveLength(MAX_RECOVERIES + 1);
  });

  it('a closed construct is complete', () => {
    for (const source of ['const s = `a\nb`;', '/* a\nb */', 'const A = <p>a\nb</p>;']) {
      expect(detectRcePatterns(source)).toEqual({ safe: true, heuristic: true, complete: true, findings: [] });
    }
    expect(detectRcePatterns("s = '''a\nb'''", { language: 'python' }).complete).toBe(true);
  });
});

describe('static detectors: lexer pre-pass', () => {
  const views: Array<[string, 'javascript' | 'python']> = [
    ["const a = 'x'; // c\nconst b = `t ${a + `n ${1}`} u`; /* m\nn */ const r = /[/]'/g;", 'javascript'],
    ["a = 'x'  # c\nb = f\"t {a + 1} u {{literal}}\"\nc = '''m\nn'''\nd = rb'\\x00'", 'python'],
    ['unterminated `template ${', 'javascript'],
    ['unterminated """triple', 'python'],
    ["'\\", 'javascript'],
    ['\u{1F600} = "\u{1F600}" // \u{1F600}', 'javascript']
  ];

  it.each(views)('keeps length and line breaks: %j', (source, language) => {
    const { code } = lexSource(source, language);
    expect(code.length).toBe(source.length);
    expect(code.replace(/[^\r\n]/g, '')).toBe(source.replace(/[^\r\n]/g, ''));
  });

  it('blanks comments, string contents and Python string prefixes', () => {
    expect(lexSource("const a = 'x'; // c", 'javascript').code).toBe("const a = ' ';     ");
    expect(lexSource('a = rb"x" # c', 'python').code).toBe('a =   " "    ');
    expect(lexSource('s = `a ${b} c`', 'javascript').code).toBe('s = `  ${b}  `');
    expect(lexSource('s = f"a {b} c"', 'python').code).toBe('s =  "  {b}  "');
  });

  it('turns a complete string literal into one token that keeps its content', () => {
    const tokens = tokenize(lexSource("require('node:fs')", 'javascript'));
    expect(tokens.text).toEqual(['require', '(', 'node:fs', ')']);
    expect(tokens.kind[2]).toBe(TOKEN_STRING);
    const long = tokenize(lexSource(`x('${'a'.repeat(300)}')`, 'javascript'));
    expect(long.text[2]).toBe('');
    expect(long.kind[2]).toBe(TOKEN_STRING);
  });

  it('counts \\n, \\r\\n and \\r as line breaks (A30)', () => {
    expect(tokenize(lexSource('a\nb\r\nc\rd', 'javascript')).line).toEqual([1, 2, 3, 4]);
  });

  it('blanks JSX text and keeps JSX expressions as code (H1)', () => {
    expect(lexSource("const a = <p>Don't `x` {b} // c</p>;", 'javascript').code).toBe('const a = <p>          {b}     </p>;');
    expect(lexSource('const a = <T,>(x) => x; // </U>', 'javascript').code).toBe('const a = <T,>(x) => x;        ');
    expect(lexSource('x = <br />; y = `z`', 'javascript').code).toBe('x = <br />; y = ` `');
  });

  it('reads a slash after an if/while/for head as a regex literal, after any other ) as division (H1)', () => {
    expect(lexSource("if (m) /'/.test(s); eval(x)", 'javascript').code).toBe('if (m) / /.test(s); eval(x)');
    expect(lexSource('y = (a) / 2 / b; eval(x)', 'javascript').code).toBe('y = (a) / 2 / b; eval(x)');
  });

  it('ends a line comment at U+2028 and U+2029 (L1)', () => {
    expect(lexSource('// a\u2028b // c\u2029d', 'javascript').code).toBe('    \u2028b     \u2029d');
  });

  it('handles f-string format specs, named characters and raw f-strings (M3)', () => {
    expect(lexSource('f"{a:\'>10} {b!r:{w}}"; c', 'python').code).toBe(' "{a:    } {b!r:{w}}"; c');
    expect(lexSource('f"\\N{DASH}{a}"; c', 'python').code).toBe(' "        {a}"; c');
    expect(lexSource('rf"\\{a}"; c', 'python').code).toBe('  " {a}"; c');
  });

  it('counts columns in code points and knows which tokens start a line (M4)', () => {
    const tokens = tokenize(lexSource("x = '''\n\u{1F600}\u{1F600}'''; y\n  \u{1F600}z = 1 + \\\n2\n", 'python'));
    expect(tokens.text).toEqual(['x', '=', '\n\u{1F600}\u{1F600}', ';', 'y', '\u{1F600}z', '=', '1', '+', '2']);
    expect(tokens.column).toEqual([0, 2, 4, 5, 7, 2, 5, 7, 9, 0]);
    expect(tokens.first).toEqual([true, false, false, false, false, true, false, false, false, false]);
  });
});

describe('static detectors: linear time on hostile input', () => {
  // Ölçülen süreler bu sınırların çok altında (en kötü durum ~0,6 sn); sınır yalnızca
  // karesel davranışı (aynı girdide dakikalar) yakalayacak kadar geniş tutuldu.
  const LIMIT_MS = 10_000;
  const size = 1_000_000;
  const fill = (unit: string): string => unit.repeat(Math.floor(size / unit.length));
  const hostile: Array<[string, string]> = [
    ['unclosed calls', fill('eval(')],
    ['many findings', fill('eval(x)\n')],
    ['unclosed regex classes', fill('/[')],
    ['quotes', fill("'")],
    ['unclosed template interpolations', fill('`${')],
    ['unclosed f-string fields', fill('f"{')],
    ['triple quotes', fill('"""')],
    ['one name and blanks', 'eval' + ' '.repeat(size - 4)],
    ['backslashes in a string', '"' + '\\'.repeat(size - 1)],
    ['regex literals', fill('x = /a/ ')],
    ['member chains', fill('a.b.')],
    ['unclosed imports', fill('import { a, ')],
    ['unclosed destructuring', fill('const { a, b } = ')],
    ['unclosed from-imports', fill('from a import (')],
    ['unclosed subprocess calls', fill('subprocess.run(')],
    ['open parentheses', fill('(')],
    ['one long identifier', fill('a')],
    ['admin routes', fill("app.get('/admin')\n")],
    ['route decorators', fill("@app.route('/admin')\ndef f(): pass\n")],
    ['nested decorators', Array.from({ length: 12000 }, (_, i) => `${' '.repeat(i % 60)}@a.post('/x')\n${' '.repeat(i % 60)}def f():\n`).join('')],
    ['router guards then routes', "app.use(requireAuth)\n".repeat(20000) + "app.post('/x', h)\n".repeat(20000)],
    ['dependencies keywords', fill('dependencies=')],
    ['unclosed JSX tags', fill('x = <a>')],
    ['JSX elements', fill('x = <a>t</a>;')],
    ['JSX tags with open expressions', fill('<a b={')],
    ['many distinct JSX tag names', Array.from({ length: 60000 }, (_, i) => `x = <t${i}>y</t${i}>;`).join('').slice(0, size)],
    ['regex candidates after heads', fill('if (x) /')],
    ['restarts', fill('`${\n')],
    ['open blocks', fill('{ const exec = 1; ')],
    ['groups', fill('(a, eval)')],
    ['value references', fill('f(eval, exec, ')],
    ['unclosed format specs', fill('f"{x:')],
    ['nested defs', Array.from({ length: 20000 }, (_, i) => `${' '.repeat(i % 40)}def f${i}():\n${' '.repeat((i % 40) + 1)}eval = ${i}\n`).join('').slice(0, size)],
    ['declarator lists', fill('const a = f(1), ')],
    ['declarations with an open parenthesis', fill('const f = (')],
    ['option objects', fill("spawn('a', { shell: x, ")],
    ['multi-line templates', fill('`\n')],
    ['template text of calls', '`\n' + fill('eval(x)\n').slice(0, size - 4) + '`'],
    ['template text of open calls', '`\n' + fill('eval(').slice(0, size - 4) + '`'],
    ['template text with interpolations', '`\n' + fill('${a}\n').slice(0, size - 4) + '`'],
    ['nested multi-line templates', '`\n${'.repeat(Math.floor(size / 6)) + '}`'.repeat(Math.floor(size / 6))],
    ['stray backticks around calls', fill('a[0] /`/\neval(x)\n')],
    ['template text with quotes and comments', '`\n' + fill("x('/* \"\n").slice(0, size - 4) + '`'],
    ['NestJS controllers', fill("@Controller('admin') class A { @Delete(':id') @UseGuards(G) x(@Param('id') id) { return 1; } }\n")],
    ['decorated class keywords', fill('@Controller() class ')],
    ['controller members without bodies', "@Controller('admin') class A {\n" + fill('@Get() x\n').slice(0, size - 40) + '}'],
    ['route objects', fill("server.route({ method: ['PUT', 'POST'], path: '/admin/{id}', options: { auth: false }, handler: h });\n")],
    ['nested route objects', "server.route({ method: 'POST', path: '/admin', options: " + '{ a: '.repeat(size / 10) + '1' + ' }'.repeat(size / 10) + ' });'],
    ['nested route registrations', "server.route({ method: 'POST', path: '/admin', handler: ".repeat(size / 64) + 'h' + ' })'.repeat(size / 64)],
    ['module.exports handlers', fill('module.exports = (req, res) => save(req,\n')],
    ['urlpatterns', 'urlpatterns = [\n' + fill("    path('admin/users/<int:pk>/', view),\n").slice(0, size - 20) + ']'],
    ['nested includes', 'urlpatterns = [' + "path('admin/', include([".repeat(size / 32) + "path('x/', v)" + ']))'.repeat(size / 32) + ']'],
    ['add_url_rule calls', fill("app.add_url_rule('/admin/x', 'e', view, methods=['POST'])\n")],
    ['nested add_url_rule calls', "app.add_url_rule('/admin/x', 'e', ".repeat(size / 40) + 'v' + ')'.repeat(size / 40)]
  ];

  it.each(hostile)('%s', (_name, source) => {
    expect(source.length).toBeGreaterThan(700_000);
    expect(source.length).toBeLessThanOrEqual(DEFAULT_SCAN_MAX_LENGTH);
    for (const language of ['javascript', 'python'] as const) {
      for (const detect of [detectRcePatterns, detectUnsafeDeserialization, detectMissingAuthMiddleware]) {
        const started = performance.now();
        const result = detect(source, { language });
        expect(performance.now() - started).toBeLessThan(LIMIT_MS);
        expect(result.findings.length).toBeLessThanOrEqual(MAX_SCAN_FINDINGS);
      }
    }
  }, 120_000);
});
