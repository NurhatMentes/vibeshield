import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { detectRcePatterns } from '../src/core/scanners/rce-detector.js';
import { detectUnsafeDeserialization } from '../src/core/scanners/deserialization-detector.js';
import { detectMissingAuthMiddleware } from '../src/core/scanners/missing-auth-detector.js';
import type { DetectionResult, StaticScanOptions } from '../src/core/scanners/types.js';

type Detector = 'rce' | 'deserialization' | 'auth';
interface Case { name?: string; id?: string; detector: Detector; language: 'javascript' | 'python'; code: string }
interface Rule { id: string; language: string; pattern: { kind: string; targets?: string[] } }
type Snapshot = Array<[string, number, string]>;

const read = (name: string) => JSON.parse(readFileSync(new URL(`../../../test-vectors/${name}`, import.meta.url), 'utf8'));
const BASELINE = read('static-detectors-baseline.json') as Record<string, unknown>;
const RULES = (read('static-detector-rules.json') as { rules: Rule[] }).rules;
const DETECTORS: Record<Detector, (code: string, options?: StaticScanOptions) => DetectionResult> = {
  rce: detectRcePatterns,
  deserialization: detectUnsafeDeserialization,
  auth: detectMissingAuthMiddleware
};
const RANK: Record<string, number> = { warning: 1, high: 2, critical: 3 };

// Çağrı hedefleri kesişen kurallar bir ailedir: aynı çağrı için kurallardan yalnızca biri seçilir.
const FAMILY = new Map<string, string>();
const find = (id: string): string => {
  let root = id;
  while (FAMILY.has(root) && FAMILY.get(root) !== root) root = FAMILY.get(root) as string;
  return root;
};
const byTarget = new Map<string, string>();
for (const rule of RULES) {
  FAMILY.set(rule.id, rule.id);
  if (rule.pattern.kind !== 'call') continue;
  for (const target of rule.pattern.targets ?? []) {
    const key = `${rule.language}:${target}`;
    const other = byTarget.get(key);
    if (other === undefined) byTarget.set(key, rule.id);
    else FAMILY.set(find(rule.id), find(other));
  }
}

/** Findings of the pinned baseline that the current result no longer has (same family, same line, at least the same severity). */
function lostFindings(baseline: Snapshot, result: DetectionResult): Snapshot {
  return baseline.filter(([rule, line, severity]) => !result.findings.some((finding) =>
    find(finding.rule) === find(rule) && finding.line === line && RANK[finding.severity] >= RANK[severity]));
}

describe.each([
  ['static-detectors.json', (c: Case) => `${c.detector}/${c.language}: ${c.name}`],
  ['static-detectors-dev-corpus.json', (c: Case) => c.id as string],
  ['static-detectors-heldout.json', (c: Case) => c.id as string]
] as const)('static detectors never lose a finding of the pinned baseline (%s)', (file, keyOf) => {
  const cases = (read(file) as { cases: Case[] }).cases;
  const pinned = BASELINE[file] as Record<string, Snapshot>;

  it('the baseline covers the file', () => {
    expect(Object.keys(pinned).length).toBeGreaterThan(0);
  });

  it('no finding is removed or lowered', () => {
    const lost: string[] = [];
    for (const testCase of cases) {
      const baseline = pinned[keyOf(testCase)];
      if (baseline === undefined) continue;
      const missing = lostFindings(baseline, DETECTORS[testCase.detector](testCase.code, { language: testCase.language }));
      if (missing.length > 0) lost.push(`${keyOf(testCase)}: ${JSON.stringify(missing)}`);
    }
    expect(lost).toEqual([]);
  });
});

describe('the monotonicity check itself', () => {
  it('reports a lowered severity and accepts a stronger rule of the same family', () => {
    const result = (rule: string, severity: 'warning' | 'high' | 'critical'): DetectionResult => ({
      safe: false, heuristic: true, complete: true,
      findings: [{ rule, line: 3, severity, pattern: '', suggestion: '', excerpt: '' }]
    });
    expect(lostFindings([['py-subprocess-shell', 3, 'critical']], result('py-process-dynamic-command', 'warning'))).toHaveLength(1);
    expect(lostFindings([['py-process-dynamic-command', 3, 'warning']], result('py-subprocess-shell', 'critical'))).toHaveLength(0);
    expect(lostFindings([['py-dynamic-attribute', 3, 'high']], result('py-shell-command', 'critical'))).toHaveLength(1);
  });
});
