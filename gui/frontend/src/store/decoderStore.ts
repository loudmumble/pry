import { create } from 'zustand'

/** Text sent to the Decoder from a context menu; the Decoder consumes it. */
interface DecoderStore {
  text: string
  setText: (text: string) => void
  consumeText: () => string
}

export const useDecoderStore = create<DecoderStore>((set, get) => ({
  text: '',
  setText: (text) => set({ text }),
  consumeText: () => {
    const t = get().text
    if (t) set({ text: '' })
    return t
  },
}))
