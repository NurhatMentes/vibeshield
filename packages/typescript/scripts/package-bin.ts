import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const packageRoot = join(dirname(fileURLToPath(import.meta.url)), '..');

/**
 * Path of a command-line entry point of an installed dev dependency, read from its own `bin` field,
 * so a test that starts the tool with `process.execPath` survives the file being renamed between versions.
 */
export function packageBin(packageName: string, command: string = packageName): string {
  const packageDir = join(packageRoot, 'node_modules', packageName);
  const manifest = JSON.parse(readFileSync(join(packageDir, 'package.json'), 'utf8')) as { bin?: string | Record<string, string> };
  const entry = typeof manifest.bin === 'string' ? manifest.bin : manifest.bin?.[command];
  if (entry === undefined) throw new Error(`${packageName} declares no "${command}" command`);
  return join(packageDir, entry);
}
