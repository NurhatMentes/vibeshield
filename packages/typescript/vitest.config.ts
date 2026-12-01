import { defineConfig } from 'vitest/config';

// Coverage instrumentation roughly doubles run time; heavy property tests (tens of thousands of inputs)
// would then hit the 5 s default on slow CI machines. Only the coverage run gets the longer limit.
const coverageRun = process.argv.includes('--coverage');

// `npm test` is unchanged; `npm run test:coverage` measures which lines and branches of src/ the suite executes.
export default defineConfig({
  test: {
    testTimeout: coverageRun ? 30_000 : 5_000,
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      reporter: ['text-summary', 'lcov'],
      reportsDirectory: 'coverage',
    },
  },
});
