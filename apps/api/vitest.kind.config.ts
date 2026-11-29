import swc from 'unplugin-swc';
import { defineProject } from 'vitest/config';

/**
 * End-to-end tests against a disposable kind cluster. Run them with
 * "pnpm test:kind" from the repository root, which creates and deletes the
 * cluster; they are not part of "pnpm test".
 */
export default defineProject({
  plugins: [swc.vite({ module: { type: 'es6' } })],
  test: {
    name: 'api-kind',
    include: ['test/kind/**/*.e2e.test.ts'],
    globalSetup: ['./test/global-setup.ts'],
    environment: 'node',
    fileParallelism: false,
    testTimeout: 60_000,
    hookTimeout: 180_000,
  },
});
