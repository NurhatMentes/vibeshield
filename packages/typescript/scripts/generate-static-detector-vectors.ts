/**
 * Refreshes the `result` field of every case in `test-vectors/static-detectors.json` from the
 * TypeScript implementation. The cases (`name`, `detector`, `language`, `code`) and their
 * expectations (`expect`: rule id and line, in report order) are written by hand in that file;
 * this script fails when the implementation disagrees with a hand-written expectation instead of
 * overwriting it. Both test suites assert `expect` and `result`, so the Python implementation
 * must produce identical findings, including descriptions and excerpts.
 *
 * Run with: npx vite-node scripts/generate-static-detector-vectors.ts
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { detectUnsafeDeserialization } from '../src/core/scanners/deserialization-detector.js';
import { detectMissingAuthMiddleware } from '../src/core/scanners/missing-auth-detector.js';
import { detectRcePatterns } from '../src/core/scanners/rce-detector.js';
import type { DetectionResult, ScanLanguage, StaticScanOptions } from '../src/core/scanners/types.js';

interface VectorCase {
  name: string;
  detector: 'rce' | 'deserialization' | 'auth';
  language: ScanLanguage;
  code: string;
  expect: Array<[string, number]>;
  result?: DetectionResult;
}

const DETECTORS: Record<VectorCase['detector'], (code: string, options?: StaticScanOptions) => DetectionResult> = {
  rce: detectRcePatterns,
  deserialization: detectUnsafeDeserialization,
  auth: detectMissingAuthMiddleware
};

const file = new URL('../../../test-vectors/static-detectors.json', import.meta.url);
const vectors = JSON.parse(readFileSync(file, 'utf8')) as { description: string; cases: VectorCase[] };

let mismatches = 0;
for (const testCase of vectors.cases) {
  const result = DETECTORS[testCase.detector](testCase.code, { language: testCase.language });
  const actual = JSON.stringify(result.findings.map((finding) => [finding.rule, finding.line]));
  if (actual !== JSON.stringify(testCase.expect)) {
    mismatches++;
    console.error(`MISMATCH ${testCase.detector}/${testCase.language}: ${testCase.name}\n  expected ${JSON.stringify(testCase.expect)}\n  actual   ${actual}`);
  }
  testCase.result = result;
}
if (mismatches > 0) {
  console.error(`${mismatches} case(s) disagree with their hand-written expectation; nothing was written.`);
  process.exit(1);
}
writeFileSync(file, JSON.stringify(vectors, null, 1) + '\n');
console.log(`wrote ${vectors.cases.length} cases to test-vectors/static-detectors.json`);
