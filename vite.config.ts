import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vitest/config'

/**
 * Mirrors the package.json `browser` map for the dev server. The map is keyed
 * on `dist/` paths, so it does not apply when the browser tests load `src/`.
 */
const browserEncodeAlias = {
  './encode.js': fileURLToPath(
    new URL('./src/encode-browser.ts', import.meta.url)
  )
}

export default defineConfig({
  // vitest runs in Node.js and uses the `node:zlib` implementation
  resolve: { alias: process.env.VITEST ? {} : browserEncodeAlias },
  test: {
    include: ['test/node/**/*.test.ts', 'src/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'lcov'],
      include: ['src/**/*.ts']
    }
  }
})
