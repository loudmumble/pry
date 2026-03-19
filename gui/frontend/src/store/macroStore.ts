import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'

export interface Extraction {
  name: string
  pattern: string
  group: number
  type?: string
}

export interface Validation {
  type: string
  value: string
}

export interface MacroStep {
  Name: string
  Method: string
  URL: string
  Headers: Record<string, string>
  Body: string
  Extractions: Extraction[]
  Validations: Validation[]
}

export interface Macro {
  Name: string
  Steps: MacroStep[]
  Variables: Record<string, string>
}

export interface StepResult {
  StepName: string
  StatusCode: number
  DurationMs: number
  ExtractedValues: Record<string, string>
  ValidationsPassed: boolean
  Error: string
}

export interface MacroResult {
  Steps: StepResult[]
  Variables: Record<string, string>
  TotalDurationMs: number
  Success: boolean
}

interface MacroGoApp {
  MacroCreate?: (name: string) => Promise<Macro>
  MacroExecute?: (m: Macro) => Promise<MacroResult>
  MacroSave?: (m: Macro, path: string) => Promise<void>
  MacroLoad?: (path: string) => Promise<Macro>
}

function getGoApp(): MacroGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as MacroGoApp
}

interface MacroStore {
  macro: Macro | null
  result: MacroResult | null
  loading: boolean
  error: string | null

  setMacro: (macro: Macro | null) => void
  addStep: (step: MacroStep) => void
  removeStep: (index: number) => void
  updateStep: (index: number, step: MacroStep) => void
  reorderSteps: (from: number, to: number) => void
  clearResult: () => void

  createMacro: (name: string) => Promise<void>
  executeMacro: () => Promise<void>
  saveMacro: (path: string) => Promise<void>
  loadMacro: (path: string) => Promise<void>
}

export const useMacroStore = create<MacroStore>((set, get) => ({
  macro: null,
  result: null,
  loading: false,
  error: null,

  setMacro: (macro) => set({ macro }),
  clearResult: () => set({ result: null, error: null }),

  addStep: (step) =>
    set((state) => {
      if (!state.macro) return state
      return { macro: { ...state.macro, Steps: [...state.macro.Steps, step] } }
    }),

  removeStep: (index) =>
    set((state) => {
      if (!state.macro) return state
      const steps = state.macro.Steps.filter((_, i) => i !== index)
      return { macro: { ...state.macro, Steps: steps } }
    }),

  updateStep: (index, step) =>
    set((state) => {
      if (!state.macro) return state
      const steps = state.macro.Steps.map((s, i) => (i === index ? step : s))
      return { macro: { ...state.macro, Steps: steps } }
    }),

  reorderSteps: (from, to) =>
    set((state) => {
      if (!state.macro) return state
      const steps = [...state.macro.Steps]
      const [removed] = steps.splice(from, 1)
      steps.splice(to, 0, removed)
      return { macro: { ...state.macro, Steps: steps } }
    }),

  createMacro: async (name) => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (!app.MacroCreate) {
        set({ error: 'MacroCreate not available', loading: false })
        return
      }
      const macro = await app.MacroCreate(name)
      set({ macro, loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  executeMacro: async () => {
    if (!isWailsReady()) return
    const macro = get().macro
    if (!macro) return
    try {
      set({ loading: true, error: null, result: null })
      const app = getGoApp()
      if (!app.MacroExecute) {
        set({ error: 'MacroExecute not available', loading: false })
        return
      }
      const result = await app.MacroExecute(macro)
      set({ result, loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  saveMacro: async (path) => {
    if (!isWailsReady()) return
    const macro = get().macro
    if (!macro) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (!app.MacroSave) {
        set({ error: 'MacroSave not available', loading: false })
        return
      }
      await app.MacroSave(macro, path)
      set({ loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  loadMacro: async (path) => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (!app.MacroLoad) {
        set({ error: 'MacroLoad not available', loading: false })
        return
      }
      const macro = await app.MacroLoad(path)
      set({ macro, loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },
}))
