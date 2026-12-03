import { create } from 'zustand'

export interface PromptRequest {
  kind: 'prompt'
  title: string
  message: string
  defaultValue?: string
  placeholder?: string
  confirmLabel?: string
  resolve: (value: string | null) => void
}

export interface ConfirmRequest {
  kind: 'confirm'
  title: string
  message: string
  confirmLabel?: string
  cancelLabel?: string
  danger?: boolean
  resolve: (confirmed: boolean) => void
}

export type DialogRequest = PromptRequest | ConfirmRequest

interface PromptStore {
  current: DialogRequest | null
  openPrompt: (opts: Omit<PromptRequest, 'kind' | 'resolve'>) => Promise<string | null>
  openConfirm: (opts: Omit<ConfirmRequest, 'kind' | 'resolve'>) => Promise<boolean>
  submit: (value: string) => void
  confirm: () => void
  cancel: () => void
}

function dismissCurrent(cur: DialogRequest | null) {
  if (!cur) return
  if (cur.kind === 'prompt') cur.resolve(null)
  else cur.resolve(false)
}

/**
 * In-app replacement for `window.prompt()` and `window.confirm()`, which
 * silently fail or return null in WebKitGTK / Wails desktop builds.
 */
export const usePromptStore = create<PromptStore>((set, get) => ({
  current: null,

  openPrompt: (opts) =>
    new Promise<string | null>((resolve) => {
      dismissCurrent(get().current)
      set({ current: { kind: 'prompt', ...opts, resolve } })
    }),

  openConfirm: (opts) =>
    new Promise<boolean>((resolve) => {
      dismissCurrent(get().current)
      set({ current: { kind: 'confirm', ...opts, resolve } })
    }),

  submit: (value) => {
    const cur = get().current
    set({ current: null })
    if (cur?.kind === 'prompt') cur.resolve(value)
    else if (cur?.kind === 'confirm') cur.resolve(true)
  },

  confirm: () => {
    const cur = get().current
    set({ current: null })
    if (cur?.kind === 'confirm') cur.resolve(true)
    else if (cur?.kind === 'prompt') cur.resolve(cur.defaultValue ?? '')
  },

  cancel: () => {
    const cur = get().current
    set({ current: null })
    dismissCurrent(cur)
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

export function showConfirm(
  title: string,
  message: string,
  opts?: { confirmLabel?: string; cancelLabel?: string; danger?: boolean },
): Promise<boolean> {
  return usePromptStore.getState().openConfirm({
    title,
    message,
    confirmLabel: opts?.confirmLabel,
    cancelLabel: opts?.cancelLabel,
    danger: opts?.danger,
  })
}
