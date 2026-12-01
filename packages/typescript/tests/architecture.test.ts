import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { packageBin } from '../scripts/package-bin.js';

const packageRoot = join(dirname(fileURLToPath(import.meta.url)), '..');
const cli = packageBin('dependency-cruiser', 'depcruise');
const config = join(packageRoot, '.dependency-cruiser.cjs');

function cruise(cwd: string, target: string) {
  const result = spawnSync(process.execPath, [cli, target, '--config', config, '--output-type', 'err'], {
    cwd,
    encoding: 'utf8',
  });
  return { status: result.status, output: `${result.stdout}${result.stderr}` };
}

describe('architecture (same rules as `npm run lint:arch`)', () => {
  it('src satisfies the dependency rules', () => {
    const { status, output } = cruise(packageRoot, 'src');
    expect(output).toContain('no dependency violations found');
    expect(status).toBe(0);
  }, 60_000);

  describe('the rules actually fire', () => {
    const sandbox = mkdtempSync(join(tmpdir(), 'vibeshield-arch-'));
    afterAll(() => rmSync(sandbox, { recursive: true, force: true }));

    function fixture(files: Record<string, string>) {
      const dir = mkdtempSync(join(sandbox, 'case-'));
      writeFileSync(join(dir, 'tsconfig.json'), JSON.stringify({ compilerOptions: { module: 'NodeNext', moduleResolution: 'NodeNext' } }));
      for (const [name, body] of Object.entries(files)) {
        mkdirSync(dirname(join(dir, name)), { recursive: true });
        writeFileSync(join(dir, name), body);
      }
      return dir;
    }

    it('rejects core importing adapters', () => {
      const dir = fixture({
        'src/core/a.ts': "import { b } from '../adapters/b.js';\nexport const a = b;\n",
        'src/adapters/b.ts': 'export const b = 1;\n',
      });
      const { status, output } = cruise(dir, 'src');
      expect(status).not.toBe(0);
      expect(output).toContain('core-must-not-import-adapters');
    }, 60_000);

    it('rejects circular dependencies', () => {
      const dir = fixture({
        'src/core/a.ts': "import { b } from './b.js';\nexport const a = () => b;\n",
        'src/core/b.ts': "import { a } from './a.js';\nexport const b = () => a;\n",
      });
      const { status, output } = cruise(dir, 'src');
      expect(status).not.toBe(0);
      expect(output).toContain('no-circular');
    }, 60_000);

    it('rejects node_modules imports in core and adapters but allows Node built-ins', () => {
      const dir = fixture({
        'src/core/a.ts': "import { readFileSync } from 'node:fs';\nexport const a = readFileSync;\n",
        'src/adapters/b.ts': "import left from 'left-pad';\nexport const b = left;\n",
        'node_modules/left-pad/package.json': '{"name":"left-pad","version":"1.0.0","main":"index.js"}',
        'node_modules/left-pad/index.js': 'module.exports = () => "";\n',
      });
      const { status, output } = cruise(dir, 'src');
      expect(status).not.toBe(0);
      expect(output).toContain('no-third-party-in-core-and-adapters');
      expect(output).not.toMatch(/src\/core\/a\.ts/);
    }, 60_000);
  });
});
