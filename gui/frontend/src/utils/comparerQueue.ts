/**
 * Places items sent to the Comparer: the first empty pane (A, then B), or —
 * when both are full — B moves to A and the new item goes to B, so two
 * consecutive sends always end up side by side.
 */
export function placeIncoming(a: string, b: string, items: string[]): { a: string; b: string } {
  for (const item of items) {
    if (!a) a = item
    else if (!b) b = item
    else { a = b; b = item }
  }
  return { a, b }
}
