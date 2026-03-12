/**
 * Type-safe check for Wails runtime availability.
 * Returns true when running inside the Wails desktop app (window.go is set).
 * Returns false during SSR or when running outside Wails (e.g. dev server without backend).
 */
export function isWailsReady(): boolean {
  return typeof window !== 'undefined' && 'go' in window
}
