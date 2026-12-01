import { describe, expect, it } from 'vitest';
import { checkReadmeTypeScript, extractBlocks } from '../scripts/readme-examples.js';

// Every TypeScript sample in the README files must compile against the public entry (npm run check:readme).
describe('README code samples', () => {
  it('there are samples to check', () => {
    expect(extractBlocks().filter((block) => block.language === 'typescript').length).toBeGreaterThan(10);
  });

  it('compile against src/index.ts under strict settings', () => {
    const { errors } = checkReadmeTypeScript();
    expect(errors).toEqual([]);
  }, 120_000);
});
