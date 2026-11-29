import { fileURLToPath } from 'node:url';
import swc from 'unplugin-swc';
import { defineProject } from 'vitest/config';

/** Load tests (pnpm test:load): long-running, never part of pnpm test. */
export default defineProject({
  plugins: [swc.vite({ module: { type: 'es6' } })],
  root: fileURLToPath(new URL('.', import.meta.url)),
  test: {
    name: 'api-load',
    include: ['test/load/**/*.load.ts'],
    globalSetup: ['./test/global-setup.ts'],
    environment: 'node',
    testTimeout: 3_600_000,
    hookTimeout: 300_000,
    fileParallelism: false,
  },
});
