import { defineConfig } from 'vitest/config';

// `npm test` is unchanged; `npm run test:coverage` measures which lines and branches of src/ the suite executes.
export default defineConfig({
  test: {
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      reporter: ['text-summary', 'lcov'],
      reportsDirectory: 'coverage',
    },
  },
});
