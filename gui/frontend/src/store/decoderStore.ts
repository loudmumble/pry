import { create } from 'zustand'

interface DecoderStore {
  text: string
  setText: (text: string) => void
}

export const useDecoderStore = create<DecoderStore>((set) => ({
  text: '',
  setText: (text) => set({ text }),
}))
