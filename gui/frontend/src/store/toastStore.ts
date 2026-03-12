import { create } from 'zustand'

export interface Toast {
  id: string
  message: string
  level: 'error' | 'warn' | 'info' | 'success'
  timestamp: number
}

interface ToastStore {
  toasts: Toast[]
  addToast: (message: string, level: Toast['level']) => void
  removeToast: (id: string) => void
}

export const useToastStore = create<ToastStore>((set) => ({
  toasts: [],

  addToast: (message, level) => {
    const toast: Toast = {
      id: `toast-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      message,
      level,
      timestamp: Date.now(),
    }
    set((state) => ({
      toasts: [...state.toasts, toast].slice(-10),
    }))
    // Auto-remove after 6 seconds
    setTimeout(() => {
      set((state) => ({
        toasts: state.toasts.filter((t) => t.id !== toast.id),
      }))
    }, 6000)
  },

  removeToast: (id) => {
    set((state) => ({
      toasts: state.toasts.filter((t) => t.id !== id),
    }))
  },
}))
