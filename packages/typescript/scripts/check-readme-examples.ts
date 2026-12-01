/**
 * CLI of the README example check: exits 1 and lists the offending blocks when a TypeScript sample
 * no longer compiles against the public entry.
 *
 * Run with: npm run check:readme
 */

import { checkReadmeTypeScript } from './readme-examples.js';

const { checked, errors } = checkReadmeTypeScript();
if (errors.length > 0) {
  console.error(errors.join('\n'));
  console.error(`README check failed: ${errors.length} error(s) in ${checked} TypeScript block(s).`);
  process.exit(1);
}
console.log(`README check passed: ${checked} TypeScript block(s) compile against the public entry.`);
