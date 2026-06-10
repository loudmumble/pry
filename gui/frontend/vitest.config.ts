import { defineConfig } from 'vitest/config'

// Unit tests for the canonical HTTP-message utilities (copyAs, decodeBody).
// These lock the parse/prettify/header behaviour that has historically
// regressed when reimplemented per-component. Node environment is sufficient —
// the tested code paths use only TextDecoder/atob/JSON/URL, not the DOM.
export default defineConfig({
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts'],
  },
})
