import { create } from 'zustand'
import { placeIncoming } from '../utils/comparerQueue'

/**
 * Persistent state for the Comparer tool. Items sent from context menus are
 * placed immediately into the first empty pane (A, then B), or — when both
 * are full — B is shifted to A and the new item lands in B. Keeping `textA`
 * and `textB` in Zustand ensures switching tabs never loses sent items.
 */
interface ComparerStore {
  textA: string
  textB: string
  incoming: string[]
  setTextA: (text: string) => void
  setTextB: (text: string) => void
  /** Place text into the next free pane (A, then B, then shift B→A). */
  send: (text: string) => void
  clear: () => void
  consumeTextA: () => string
  consumeTextB: () => string
  consumeIncoming: () => string[]
}

export const useComparerStore = create<ComparerStore>((set, get) => ({
  textA: '',
  textB: '',
  incoming: [],
  setTextA: (text) => set({ textA: text }),
  setTextB: (text) => set({ textB: text }),
  send: (text) =>
    set((s) => {
      const placed = placeIncoming(s.textA, s.textB, [text])
      return { textA: placed.a, textB: placed.b }
    }),
  clear: () => set({ textA: '', textB: '', incoming: [] }),
  consumeTextA: () => {
    const t = get().textA
    set({ textA: '' })
    return t
  },
  consumeTextB: () => {
    const t = get().textB
    set({ textB: '' })
    return t
  },
  consumeIncoming: () => {
    const items = get().incoming
    if (items.length > 0) set({ incoming: [] })
    return items
  },
}))

export { placeIncoming } from '../utils/comparerQueue'
