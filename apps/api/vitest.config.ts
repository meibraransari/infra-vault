import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // Both suites run by default. test/meta/test-inventory.test.ts fails the run
    // when a listed file disappears or a new one is not accounted for.
    include: ['test/**/*.test.ts', 'src/**/*.test.ts'],

    // Run test files one after another: they share one database and Redis
    // rate-limit keys per IP and route, so parallel files would disturb each other.
    fileParallelism: false,

    // Rate-limit enforcement tests send many sequential requests.
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
});
