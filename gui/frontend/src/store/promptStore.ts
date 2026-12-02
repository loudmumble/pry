import { create } from 'zustand'

export interface PromptRequest {
  title: string
  message: string
  defaultValue?: string
  placeholder?: string
  confirmLabel?: string
  resolve: (value: string | null) => void
}

interface PromptStore {
  current: PromptRequest | null
  openPrompt: (opts: Omit<PromptRequest, 'resolve'>) => Promise<string | null>
  submit: (value: string) => void
  cancel: () => void
}

/**
 * In-app replacement for `window.prompt()`, which silently returns `null`
 * in WebKitGTK / Wails desktop builds.
 */
export const usePromptStore = create<PromptStore>((set, get) => ({
  current: null,

  openPrompt: (opts) =>
    new Promise<string | null>((resolve) => {
      // Cancel any previously dangling prompt
      const prev = get().current
      if (prev) prev.resolve(null)
      set({ current: { ...opts, resolve } })
    }),

  submit: (value) => {
    const cur = get().current
    set({ current: null })
    cur?.resolve(value)
  },

  cancel: () => {
    const cur = get().current
    set({ current: null })
    cur?.resolve(null)
  },
}))

export function showPrompt(
  title: string,
  message: string,
  defaultValue = '',
  opts?: { placeholder?: string; confirmLabel?: string },
): Promise<string | null> {
  return usePromptStore.getState().openPrompt({
    title,
    message,
    defaultValue,
    placeholder: opts?.placeholder,
    confirmLabel: opts?.confirmLabel,
  })
}
