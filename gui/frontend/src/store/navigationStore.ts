import { create } from 'zustand'

interface NavigationState {
  highlightedTool: string | null
  highlightTool: (toolId: string) => void
}

let highlightTimer: ReturnType<typeof setTimeout> | null = null

export const useNavigationStore = create<NavigationState>((set) => ({
  highlightedTool: null,

  highlightTool: (toolId: string) => {
    if (highlightTimer) clearTimeout(highlightTimer)
    set({ highlightedTool: toolId })
    highlightTimer = setTimeout(() => {
      set({ highlightedTool: null })
      highlightTimer = null
    }, 1500)
  },
}))
