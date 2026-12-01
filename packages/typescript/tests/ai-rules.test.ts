import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';
import ts from 'typescript';

// ai-rules/ is generated from ai-rules/master/rules.md (python ai-rules/generate.py).
const REPO = new URL('../../../', import.meta.url);
const sheet = readFileSync(new URL('ai-rules/typescript/ai-instructions.md', REPO), 'utf8');

/** Property names of the named interfaces in src/types/index.ts. */
function optionKeys(interfaces: string[]): string[] {
  const path = new URL('packages/typescript/src/types/index.ts', REPO).pathname;
  const source = ts.createSourceFile(path, readFileSync(path, 'utf8'), ts.ScriptTarget.ES2022, true);
  const keys: string[] = [];
  source.forEachChild((node) => {
    if (ts.isInterfaceDeclaration(node) && interfaces.includes(node.name.text)) {
      for (const member of node.members) if (member.name !== undefined) keys.push(member.name.getText(source));
    }
  });
  return keys;
}

describe('ai-rules', () => {
  it('the generated files are up to date', () => {
    const run = spawnSync('python3', ['ai-rules/generate.py', '--check'], { cwd: new URL(REPO).pathname, encoding: 'utf8' });
    if (run.error !== undefined) return; // no python3 on this machine: the Python suite runs the same check
    expect(run.stderr).toBe('');
    expect(run.status).toBe(0);
  });

  it('the option reference names every option of vibeShield()', () => {
    const keys = optionKeys(['VibeShieldOptions', 'SecurityOptions', 'ErrorOptions', 'CacheOptions', 'CryptoOptions', 'LoggingOptions']);
    expect(keys.length).toBeGreaterThan(20);
    // `budget` is declared on the type but is a `vibeFetch` option; the sheet says so instead of listing it.
    const missing = keys.filter((key) => key !== 'budget' && !sheet.includes(key));
    expect(missing).toEqual([]);
  });
});
