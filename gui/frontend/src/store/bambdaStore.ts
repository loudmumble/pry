import { create } from 'zustand'
import { persist } from 'zustand/middleware'

export interface Bambda {
  id: string
  name: string
  code: string
  enabled: boolean
}

interface BambdaStore {
  bambdas: Bambda[]
  selectedId: string | null

  addBambda: (name: string, code: string) => string
  updateBambda: (id: string, updates: Partial<Pick<Bambda, 'name' | 'code' | 'enabled'>>) => void
  deleteBambda: (id: string) => void
  toggleBambda: (id: string) => void
  setSelectedId: (id: string | null) => void
}

export const BAMBDA_TEMPLATE = [
  'function bambda(request, response) {',
  '  return response.status >= 500;',
  '}',
].join('\n')

export const useBambdaStore = create<BambdaStore>()(
  persist(
    (set) => ({
      bambdas: [],
      selectedId: null,

      addBambda: (name, code) => {
        const id = `bambda-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`
        set((state) => ({
          bambdas: [...state.bambdas, { id, name, code, enabled: false }],
          selectedId: id,
        }))
        return id
      },

      updateBambda: (id, updates) => {
        set((state) => ({
          bambdas: state.bambdas.map((b) =>
            b.id === id ? { ...b, ...updates } : b
          ),
        }))
      },

      deleteBambda: (id) => {
        set((state) => ({
          bambdas: state.bambdas.filter((b) => b.id !== id),
          selectedId: state.selectedId === id ? null : state.selectedId,
        }))
      },

      toggleBambda: (id) => {
        set((state) => ({
          bambdas: state.bambdas.map((b) =>
            b.id === id ? { ...b, enabled: !b.enabled } : b
          ),
        }))
      },

      setSelectedId: (id) => set({ selectedId: id }),
    }),
    { name: 'proteus-bambdas' }
  )
)
