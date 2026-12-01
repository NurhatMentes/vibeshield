/**
 * Runs every example (`examples/*.ts`) and the showcase (`scripts/showcase.ts`) in its own process and fails
 * when one exits non-zero (the self-checking examples exit 1 when a claim they print does not hold). No external network: examples use mocks or a loopback server.
 *
 * Run with: npm run examples
 */

import { spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { packageBin } from './package-bin.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const viteNode = packageBin('vite-node');
const files = [
  ...readdirSync(join(root, 'examples')).filter((name) => name.endsWith('.ts')).sort().map((name) => `examples/${name}`),
  'scripts/showcase.ts',
];

let failed = 0;
for (const file of files) {
  const started = Date.now();
  const run = spawnSync(process.execPath, [viteNode, file], { cwd: root, encoding: 'utf8', timeout: 120_000 });
  const output = `${run.stdout}${run.stderr}`;
  const ok = run.status === 0;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${file} (${Date.now() - started} ms)`);
  if (!ok) {
    failed++;
    console.log(output.split('\n').slice(-15).join('\n'));
  }
}
if (failed > 0) {
  console.error(`${failed} example(s) failed`);
  process.exit(1);
}
console.log(`${files.length} examples ran.`);
