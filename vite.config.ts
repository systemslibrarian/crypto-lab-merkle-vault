/// <reference types="vitest/config" />
import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-merkle-vault/',
  plugins: [
    // The Challenge runs student Python in the page. Both files it needs are served
    // from this site: the Python runtime and the take-home kit built from python/.
    pyodideAssets(),
    pythonKit({
      directory: 'python',
      fileName: 'merkle-vault-python-kit.zip',
      prefix: 'merkle-vault-python-kit',
    }),
  ],
  worker: { format: 'es' as const },
  build: { target: 'es2022' },
  test: {
    globals: true,
    environment: 'node',
    // Playwright specs live in e2e/ and run via `npm run test:a11y`.
    // Keep them out of the vitest (unit) run.
    exclude: ['**/node_modules/**', '**/dist/**', 'e2e/**'],
  },
});
