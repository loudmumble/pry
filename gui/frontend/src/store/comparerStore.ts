import { create } from 'zustand'

interface ComparerStore {
  textA: string
  textB: string
  setTextA: (text: string) => void
  setTextB: (text: string) => void
  consumeTextA: () => string
  consumeTextB: () => string
}

export const useComparerStore = create<ComparerStore>((set, get) => ({
  textA: '',
  textB: '',
  setTextA: (text) => set({ textA: text }),
  setTextB: (text) => set({ textB: text }),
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
}))
