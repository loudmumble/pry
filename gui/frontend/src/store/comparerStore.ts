import { create } from 'zustand'

/**
 * Hands text to the Comparer. Items sent from context menus queue up in
 * `incoming`; the Comparer places each one in the first empty pane (A, then
 * B), or — when both are full — moves B to A and puts the new item in B, so
 * two consecutive "Send to Comparer" actions always compare with each other.
 */
interface ComparerStore {
  textA: string
  textB: string
  incoming: string[]
  setTextA: (text: string) => void
  setTextB: (text: string) => void
  /** Queue text for the Comparer to place in the next free pane. */
  send: (text: string) => void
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
  send: (text) => set((s) => ({ incoming: [...s.incoming, text] })),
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
