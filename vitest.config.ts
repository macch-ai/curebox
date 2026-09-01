// Not using vitest/config's defineConfig: eslint-plugin-import's resolver
// can't follow that package's subpath export, so this stays a plain object.
export default {
  test: {
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      exclude: ['src/**/*.test.ts', 'src/global.d.ts', 'src/shared/contracts.ts'],
    },
  },
};
