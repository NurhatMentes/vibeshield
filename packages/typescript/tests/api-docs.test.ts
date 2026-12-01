import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import * as api from '../src/index.js';
import { collectExports, loadDescriptions, renderApiDocs } from '../scripts/api-docs.js';

// docs/api-typescript.md is generated from src/index.ts (npx vite-node scripts/generate-api-docs.ts).
// These tests fail when an export is added without a description or the generated file is stale.
const DOC = new URL('../../../docs/api-typescript.md', import.meta.url);

describe('API reference', () => {
  const entries = collectExports();

  it('documents every runtime export of the package entry', () => {
    const documented = new Set(entries.map((entry) => entry.name));
    const missing = Object.keys(api).filter((name) => !documented.has(name));
    expect(missing).toEqual([]);
    const text = readFileSync(DOC, 'utf8');
    for (const name of Object.keys(api)) expect(text).toContain(`### \`${name}\``);
  }, 60_000);

  it('has a description for every export and none for a name that is not exported', () => {
    const { exports } = loadDescriptions();
    const names = new Set(entries.map((entry) => entry.name));
    expect(entries.filter((entry) => entry.description === '').map((entry) => entry.name)).toEqual([]);
    expect(Object.keys(exports).filter((name) => !names.has(name))).toEqual([]);
  }, 60_000);

  it('is up to date (regenerate with scripts/generate-api-docs.ts)', () => {
    expect(readFileSync(DOC, 'utf8')).toBe(renderApiDocs(entries));
  }, 60_000);
});
