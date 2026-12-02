import { create } from 'zustand'

export type DecoderOpType = 'decode' | 'encode' | 'hash'

export interface DecoderRow {
  id: string
  input: string
  op: DecoderOpType
  scheme: string
  output: string
  error: string | null
  loading: boolean
}

export const createDecoderRow = (input = ''): DecoderRow => ({
  id: `${Date.now()}-${Math.random()}`,
  input,
  op: 'decode',
  scheme: 'base64',
  output: '',
  error: null,
  loading: false,
})

/**
 * Persistent state for the Decoder tool so switching tabs never wipes
 * Decoder chain rows or text sent via "Send to Decoder".
 */
interface DecoderStore {
  text: string
  rows: DecoderRow[]
  smartInput: string
  hashInput: string
  setText: (text: string) => void
  consumeText: () => string
  setRows: (updater: DecoderRow[] | ((prev: DecoderRow[]) => DecoderRow[])) => void
  updateRow: (id: string, updates: Partial<DecoderRow>) => void
  addRow: (fromOutput?: string) => void
  removeRow: (id: string) => void
  setSmartInput: (input: string) => void
  setHashInput: (input: string) => void
}

export const useDecoderStore = create<DecoderStore>((set, get) => ({
  text: '',
  rows: [createDecoderRow()],
  smartInput: '',
  hashInput: '',

  setText: (text) =>
    set((s) => {
      if (!text) return { text }
      const rows = s.rows
      const nextRows =
        rows.length > 0 && !rows[0].input
          ? [{ ...rows[0], input: text, output: '', error: null }, ...rows.slice(1)]
          : [createDecoderRow(text), ...rows]
      return { text, rows: nextRows }
    }),

  consumeText: () => {
    const t = get().text
    if (t) set({ text: '' })
    return t
  },

  setRows: (updater) =>
    set((s) => ({
      rows: typeof updater === 'function' ? updater(s.rows) : updater,
    })),

  updateRow: (id, updates) =>
    set((s) => ({
      rows: s.rows.map((r) => (r.id === id ? { ...r, ...updates } : r)),
    })),

  addRow: (fromOutput) =>
    set((s) => ({
      rows: [...s.rows, createDecoderRow(fromOutput)],
    })),

  removeRow: (id) =>
    set((s) => ({
      rows: s.rows.filter((r) => r.id !== id),
    })),

  setSmartInput: (smartInput) => set({ smartInput }),
  setHashInput: (hashInput) => set({ hashInput }),
}))
