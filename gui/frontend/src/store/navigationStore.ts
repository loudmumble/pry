import { create } from 'zustand'

interface NavigationState {
  highlightedTool: string | null
  highlightTool: (toolId: string) => void

  // URL to open in DOM Editor (set by context menu, consumed by DomEditorTool)
  pendingDomUrl: string | null
  setPendingDomUrl: (url: string | null) => void
}

let highlightTimer: ReturnType<typeof setTimeout> | null = null

export const useNavigationStore = create<NavigationState>((set) => ({
  highlightedTool: null,
  pendingDomUrl: null,

  highlightTool: (toolId: string) => {
    if (highlightTimer) clearTimeout(highlightTimer)
    set({ highlightedTool: toolId })
    highlightTimer = setTimeout(() => {
      set({ highlightedTool: null })
      highlightTimer = null
    }, 1500)
  },

  setPendingDomUrl: (url) => set({ pendingDomUrl: url }),
}))
