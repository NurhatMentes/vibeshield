/**
 * Type-checks every TypeScript code block of the README files against the public entry (`src/index.ts`).
 *
 * A block is compiled as its own module with `vibeshield-core` mapped to the source entry, under the strict
 * settings of the package. Names a sample uses without defining them (`db`, `handler`, `request`, ...) stand
 * for the reader's own code and are declared in `PRELUDE`; everything imported from `vibeshield-core` is real.
 *
 * Run with: npx vite-node scripts/check-readme-examples.ts
 */

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const PACKAGE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const REPO_ROOT = resolve(PACKAGE_ROOT, '../..');
export const README_FILES = ['README.md', 'packages/typescript/README.md', 'packages/python/README.md'];

/** What the samples assume the reader already has. */
const PRELUDE = `
type ExpressHandler = (req: any, res: any, next?: any) => any;
interface ExpressApp {
  get(path: string, ...h: ExpressHandler[]): void;
  post(path: string, ...h: ExpressHandler[]): void;
  put(path: string, ...h: ExpressHandler[]): void;
  delete(path: string, ...h: ExpressHandler[]): void;
  use(...h: any[]): void;
}
declare const llmResponse: string;
declare const rawBody: string;
declare const init: RequestInit;
declare const db: any;
declare const app: ExpressApp;
declare const handler: (req: Request, ctx?: any) => Promise<Response>;
declare function getSessionUser(req: Request): Promise<{ id: string; role: string }>;
declare function loadPost(id: string): Promise<any>;
declare const BILLING_SYSTEM_PROMPT: string;
declare function callModel(...messages: string[]): Promise<string>;
declare const secret: string;
declare const password: string;
declare const user: any;
declare module 'express' {
  function express(): ExpressApp;
  namespace express { function json(): ExpressHandler; }
  export default express;
}
`;

export interface CodeBlock {
  file: string;
  line: number;
  language: string;
  code: string;
}

export function extractBlocks(files: string[] = README_FILES): CodeBlock[] {
  const blocks: CodeBlock[] = [];
  for (const file of files) {
    const text = readFileSync(join(REPO_ROOT, file), 'utf8');
    const fence = /^```(\w+)[^\n]*\n([\s\S]*?)^```/gm;
    for (let match = fence.exec(text); match !== null; match = fence.exec(text)) {
      const line = text.slice(0, match.index).split('\n').length;
      blocks.push({ file, line, language: match[1], code: match[2] });
    }
  }
  return blocks;
}

/** Compiler errors of every `typescript` / `ts` block, as `file:line: message` strings. Empty when all compile. */
export function checkReadmeTypeScript(): { checked: number; errors: string[] } {
  const blocks = extractBlocks().filter((block) => block.language === 'typescript' || block.language === 'ts');
  const dir = mkdtempSync(join(tmpdir(), 'vibeshield-readme-'));
  try {
    writeFileSync(join(dir, 'package.json'), '{"type":"module"}');
    writeFileSync(join(dir, 'prelude.d.ts'), PRELUDE);
    const files: string[] = [join(dir, 'prelude.d.ts')];
    const origin = new Map<string, CodeBlock>();
    blocks.forEach((block, index) => {
      const name = join(dir, `block-${String(index).padStart(2, '0')}.ts`);
      // `export {}` makes the block a module, so its top-level names do not clash with other blocks.
      writeFileSync(name, `export {};\n${block.code}`);
      files.push(name);
      origin.set(name, block);
    });
    mkdirSync(dir, { recursive: true });
    const program = ts.createProgram(files, {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.NodeNext,
      moduleResolution: ts.ModuleResolutionKind.NodeNext,
      strict: true,
      noEmit: true,
      skipLibCheck: true,
      lib: ['lib.es2022.d.ts', 'lib.dom.d.ts'],
      types: ['node'],
      typeRoots: [join(PACKAGE_ROOT, 'node_modules/@types')],
      baseUrl: dir,
      paths: { 'vibeshield-core': [join(PACKAGE_ROOT, 'src/index.ts')] },
    });
    const errors: string[] = [];
    for (const diagnostic of ts.getPreEmitDiagnostics(program)) {
      if (diagnostic.file === undefined) {
        errors.push(ts.flattenDiagnosticMessageText(diagnostic.messageText, '\n'));
        continue;
      }
      const block = origin.get(diagnostic.file.fileName);
      if (block === undefined) continue; // an error inside the library itself is the typecheck script's business
      const { line } = diagnostic.file.getLineAndCharacterOfPosition(diagnostic.start ?? 0);
      // The generated module starts with one extra line (`export {};`).
      errors.push(`${block.file}:${block.line + line}: ${ts.flattenDiagnosticMessageText(diagnostic.messageText, ' ')}`);
    }
    return { checked: blocks.length, errors };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
