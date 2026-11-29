import { create } from 'zustand'

interface NavigationState {
  highlightedTool: string | null
  highlightTool: (toolId: string) => void

  // Imperative navigation — set by status bar / context menus, consumed by AppShell
  pendingNavigation: string | null
  navigateTo: (toolId: string) => void
  clearNavigation: () => void

  // URL to open in DOM Editor (set by context menu, consumed by DomEditorTool)
  pendingDomUrl: string | null
  setPendingDomUrl: (url: string | null) => void

  // URL to open in the embedded proxy browser (consumed by BrowserTool)
  pendingBrowserUrl: string | null
  setPendingBrowserUrl: (url: string | null) => void
}

let highlightTimer: ReturnType<typeof setTimeout> | null = null

export const useNavigationStore = create<NavigationState>((set) => ({
  highlightedTool: null,
  pendingDomUrl: null,
  pendingBrowserUrl: null,
  pendingNavigation: null,

  highlightTool: (toolId: string) => {
    if (highlightTimer) clearTimeout(highlightTimer)
    set({ highlightedTool: toolId, pendingNavigation: toolId })
    highlightTimer = setTimeout(() => {
      set({ highlightedTool: null })
      highlightTimer = null
    }, 1500)
  },

  navigateTo: (toolId: string) => set({ pendingNavigation: toolId }),
  clearNavigation: () => set({ pendingNavigation: null }),

  setPendingDomUrl: (url) => set({ pendingDomUrl: url }),
  setPendingBrowserUrl: (url) => set({ pendingBrowserUrl: url }),
}))
