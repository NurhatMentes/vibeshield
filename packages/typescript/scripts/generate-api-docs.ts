/**
 * Regenerates `docs/api-typescript.md` from the export surface of `src/index.ts`.
 *
 * Run with: npx vite-node scripts/generate-api-docs.ts
 */

import { writeFileSync } from 'node:fs';
import { renderApiDocs } from './api-docs.js';

const target = new URL('../../../docs/api-typescript.md', import.meta.url);
writeFileSync(target, renderApiDocs());
console.log(`wrote ${target.pathname}`);
