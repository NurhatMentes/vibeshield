/**
 * Builds `docs/api-typescript.md` from the real export surface of `src/index.ts`.
 *
 * Names, kinds and signatures come from the TypeScript compiler; the one-line English descriptions come from
 * `docs/api-descriptions.json`, shared with the Python generator. `tests/api-docs.test.ts` fails when the
 * file is stale or an export has no description, so the reference cannot drift from the code.
 *
 * Regenerate with: npx vite-node scripts/generate-api-docs.ts
 */

import { readFileSync } from 'node:fs';
import { dirname, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const PACKAGE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export interface ApiEntry {
  name: string;
  kind: 'function' | 'class' | 'constant' | 'type' | 'interface';
  /** `core/<domain>` or `adapters`: where the code lives, the same grouping both languages use. */
  group: string;
  signature: string;
  description: string;
}

export interface DescriptionFile {
  exports: Record<string, { description: string; python?: string | string[] | null }>;
  pythonOnly: Record<string, { description: string }>;
}

export const DESCRIPTIONS_PATH = resolve(PACKAGE_ROOT, '../../docs/api-descriptions.json');

export function loadDescriptions(): DescriptionFile {
  return JSON.parse(readFileSync(DESCRIPTIONS_PATH, 'utf8')) as DescriptionFile;
}

function groupOf(fileName: string): string {
  const parts = relative(resolve(PACKAGE_ROOT, 'src'), fileName).split(sep);
  if (parts[0] === 'core' && parts.length > 2) return `core/${parts[1]}`;
  if (parts[0] === 'adapters') return 'adapters';
  return parts[0] === 'types' ? 'types' : parts[0];
}

/** Every public export of the package entry, resolved through re-exports. */
export function collectExports(): ApiEntry[] {
  const configPath = resolve(PACKAGE_ROOT, 'tsconfig.json');
  const config = ts.readConfigFile(configPath, ts.sys.readFile);
  const parsed = ts.parseJsonConfigFileContent(config.config, ts.sys, PACKAGE_ROOT);
  const entryFile = resolve(PACKAGE_ROOT, 'src/index.ts');
  const program = ts.createProgram([entryFile], { ...parsed.options, noEmit: true });
  const checker = program.getTypeChecker();
  const source = program.getSourceFile(entryFile);
  if (source === undefined) throw new Error('src/index.ts not found');
  const moduleSymbol = checker.getSymbolAtLocation(source);
  if (moduleSymbol === undefined) throw new Error('src/index.ts has no exports');

  const descriptions = loadDescriptions().exports;
  const flags = ts.TypeFormatFlags.NoTruncation | ts.TypeFormatFlags.UseAliasDefinedOutsideCurrentScope;
  const entries: ApiEntry[] = [];

  for (const exported of checker.getExportsOfModule(moduleSymbol)) {
    const symbol = exported.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(exported) : exported;
    const declaration = symbol.declarations?.[0];
    if (declaration === undefined) continue;
    const name = exported.getName();
    const description = descriptions[name]?.description ?? '';
    const group = groupOf(declaration.getSourceFile().fileName);
    let kind: ApiEntry['kind'];
    let signature: string;

    if (symbol.flags & ts.SymbolFlags.Function) {
      kind = 'function';
      const type = checker.getTypeOfSymbolAtLocation(symbol, declaration);
      const signatures = type.getCallSignatures();
      signature = signatures
        .map((candidate) => `${name}${checker.signatureToString(candidate, declaration, flags, ts.SignatureKind.Call)}`)
        .join('\n');
    } else if (symbol.flags & ts.SymbolFlags.Class) {
      kind = 'class';
      const type = checker.getTypeOfSymbolAtLocation(symbol, declaration);
      const construct = type.getConstructSignatures()[0];
      const params = (construct?.getParameters() ?? []).map((parameter) => {
        const parameterType = checker.getTypeOfSymbolAtLocation(parameter, declaration);
        const written = parameter.valueDeclaration;
        const optional = written !== undefined && ts.isParameter(written) && (written.questionToken !== undefined || written.initializer !== undefined) ? '?' : '';
        return `${parameter.getName()}${optional}: ${checker.typeToString(parameterType, declaration, flags)}`;
      });
      signature = `new ${name}(${params.join(', ')})`;
    } else if (symbol.flags & ts.SymbolFlags.Interface) {
      kind = 'interface';
      signature = `interface ${name}`;
    } else if (symbol.flags & ts.SymbolFlags.TypeAlias) {
      kind = 'type';
      signature = `type ${name}`;
    } else {
      kind = 'constant';
      const type = checker.getTypeOfSymbolAtLocation(symbol, declaration);
      const text = checker.typeToString(type, declaration, flags);
      signature = `const ${name}: ${text.length > 90 ? `${text.slice(0, 87)}...` : text}`;
    }
    entries.push({ name, kind, group, signature, description });
  }

  const order = (entry: ApiEntry) => `${entry.group}\u0000${entry.kind === 'type' || entry.kind === 'interface' ? '1' : '0'}${entry.name.toLowerCase()}`;
  return entries.sort((a, b) => (order(a) < order(b) ? -1 : order(a) > order(b) ? 1 : 0));
}

export function renderApiDocs(entries: ApiEntry[] = collectExports()): string {
  const lines: string[] = [
    '# TypeScript API reference (`vibeshield-core`)',
    '',
    '<!-- Generated by packages/typescript/scripts/generate-api-docs.ts from src/index.ts. Do not edit by hand. -->',
    '',
    'Every name below is exported from the package root: `import { name } from \'vibeshield-core\'`.',
    'Signatures are printed by the TypeScript compiler; descriptions are the first sentence of each doc comment.',
    'Python counterparts have the same names in snake_case: see [api-python.md](api-python.md).',
    '',
  ];
  const groups = [...new Set(entries.map((entry) => entry.group))];
  for (const group of groups) {
    lines.push(`## ${group}`, '');
    for (const entry of entries.filter((candidate) => candidate.group === group)) {
      lines.push(`### \`${entry.name}\``, '');
      lines.push('```ts', entry.signature, '```', '');
      lines.push(`${entry.description === '' ? '_No description._' : entry.description} (${entry.kind})`, '');
    }
  }
  return `${lines.join('\n').trimEnd()}\n`;
}
