import { defineConfig } from 'vitest/config'

// Unit + component tests for the frontend.
//   *.test.ts  — canonical HTTP-message utilities & zustand stores (node env).
//   *.test.tsx — React component tests (jsdom env), e.g. per-pane toggle
//                independence. These lock the parse/prettify/display behaviour
//                that has historically regressed when reimplemented ad hoc.
//
// JSX is transformed by esbuild using the automatic runtime (matching
// tsconfig "jsx": "react-jsx"). We intentionally do NOT use @vitejs/plugin-react
// here — its Fast-Refresh preamble is meant for the browser dev server and
// breaks under the test transform.
export default defineConfig({
  esbuild: { jsx: 'automatic' },
  test: {
    environment: 'node',
    environmentMatchGlobs: [['**/*.test.tsx', 'jsdom']],
    include: ['src/**/*.test.{ts,tsx}'],
  },
})
