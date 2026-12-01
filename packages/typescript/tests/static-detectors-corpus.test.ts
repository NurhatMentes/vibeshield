import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { detectRcePatterns } from '../src/core/scanners/rce-detector.js';
import { detectUnsafeDeserialization } from '../src/core/scanners/deserialization-detector.js';
import { detectMissingAuthMiddleware } from '../src/core/scanners/missing-auth-detector.js';

type Language = 'javascript' | 'python';
interface CorpusCase { id: string; language: Language; label: 'vulnerable' | 'benign'; detector: 'rce' | 'deserialization' | 'auth'; code: string }
interface Measured { n: number; reported: number; reportedHighOrCritical: number }
interface Corpus { measured: Record<string, Measured>; cases: CorpusCase[] }

const load = (name: string) =>
  JSON.parse(readFileSync(new URL(`../../../test-vectors/${name}`, import.meta.url), 'utf8')) as Corpus;

const DETECTORS = {
  rce: detectRcePatterns,
  deserialization: detectUnsafeDeserialization,
  auth: detectMissingAuthMiddleware,
};

function count(corpus: Corpus, language: Language, label: string): Measured {
  const result = { n: 0, reported: 0, reportedHighOrCritical: 0 };
  for (const item of corpus.cases) {
    if (item.language !== language || item.label !== label) continue;
    const findings = DETECTORS[item.detector](item.code, { language }).findings;
    result.n += 1;
    if (findings.length > 0) result.reported += 1;
    if (findings.some((f) => f.severity === 'high' || f.severity === 'critical')) result.reportedHighOrCritical += 1;
  }
  return result;
}

// Sayılar tek tek maddelere göre değil toplam olarak sabitlenir: tespit ölçülenin altına düşmemeli,
// zararsız kodda rapor ölçülenin üstüne çıkmamalı. "heldout" kurallar dondurulduktan sonra yazıldı;
// "dev-corpus" ise kurallar değişirken görüldü, yalnızca gerileme tabanı olarak durur.
describe.each([
  ['held-out corpus (written after the rules were frozen)', 'static-detectors-heldout.json'],
  ['development corpus (seen while the rules changed)', 'static-detectors-dev-corpus.json'],
])('static detectors — %s', (_title, file) => {
  const corpus = load(file);

  it.each(['javascript', 'python'] as const)('%s: detection does not fall below the measured counts', (language) => {
    const measured = corpus.measured[`${language}_vulnerable`];
    const actual = count(corpus, language, 'vulnerable');
    expect(actual.n).toBe(measured.n);
    expect(actual.reported).toBeGreaterThanOrEqual(measured.reported);
    expect(actual.reportedHighOrCritical).toBeGreaterThanOrEqual(measured.reportedHighOrCritical);
  });

  it.each(['javascript', 'python'] as const)('%s: reports on benign code do not rise above the measured counts', (language) => {
    const measured = corpus.measured[`${language}_benign`];
    const actual = count(corpus, language, 'benign');
    expect(actual.n).toBe(measured.n);
    expect(actual.reported).toBeLessThanOrEqual(measured.reported);
    expect(actual.reportedHighOrCritical).toBeLessThanOrEqual(measured.reportedHighOrCritical);
  });
});
