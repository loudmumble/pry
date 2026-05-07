import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'

export interface NotebookNote {
  id: string
  title: string
  content: string
  tags: string[]
  finding_ref: string
  request_ref: string
  created_at: string
  updated_at: string
}

interface NotebookGoApp {
  NotebookOpen?: (dbPath: string) => Promise<void>
  NotebookClose?: () => Promise<void>
  NotebookList?: (tag: string) => Promise<NotebookNote[]>
  NotebookGet?: (id: string) => Promise<NotebookNote | null>
  NotebookCreate?: (note: Partial<NotebookNote>) => Promise<string>
  NotebookUpdate?: (id: string, note: Partial<NotebookNote>) => Promise<void>
  NotebookDelete?: (id: string) => Promise<void>
  NotebookSearch?: (query: string) => Promise<NotebookNote[]>
}

function getApp(): NotebookGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as NotebookGoApp
}

interface NotebookStore {
  notes: NotebookNote[]
  selectedNote: NotebookNote | null
  searchQuery: string
  filterTag: string

  loadNotes: (tag?: string) => Promise<void>
  selectNote: (note: NotebookNote | null) => void
  createNote: (title: string, content: string, tags: string[], findingRef?: string, requestRef?: string) => Promise<void>
  updateNote: (id: string, updates: Partial<NotebookNote>) => Promise<void>
  deleteNote: (id: string) => Promise<void>
  searchNotes: (query: string) => Promise<void>
  setFilterTag: (tag: string) => void
}

export const useNotebookStore = create<NotebookStore>((set, get) => ({
  notes: [],
  selectedNote: null,
  searchQuery: '',
  filterTag: '',

  loadNotes: async (tag?: string) => {
    const app = getApp()
    if (!app.NotebookList) return
    try {
      const notes = await app.NotebookList(tag || get().filterTag || '')
      set({ notes: notes || [] })
    } catch { /* ignore */ }
  },

  selectNote: (note) => set({ selectedNote: note }),

  createNote: async (title, content, tags, findingRef, requestRef) => {
    const app = getApp()
    if (!app.NotebookCreate) return
    const id = await app.NotebookCreate({ title, content, tags, finding_ref: findingRef || '', request_ref: requestRef || '' })
    if (id) {
      await get().loadNotes()
      const notes = get().notes
      const created = notes.find(n => n.id === id)
      if (created) set({ selectedNote: created })
    }
  },

  updateNote: async (id, updates) => {
    const app = getApp()
    if (!app.NotebookUpdate) return
    await app.NotebookUpdate(id, updates)
    await get().loadNotes()
    const selected = get().selectedNote
    if (selected?.id === id) {
      const updated = get().notes.find(n => n.id === id)
      if (updated) set({ selectedNote: updated })
    }
  },

  deleteNote: async (id) => {
    const app = getApp()
    if (!app.NotebookDelete) return
    await app.NotebookDelete(id)
    set((s) => ({
      notes: s.notes.filter(n => n.id !== id),
      selectedNote: s.selectedNote?.id === id ? null : s.selectedNote,
    }))
  },

  searchNotes: async (query) => {
    const app = getApp()
    if (!app.NotebookSearch) return
    try {
      const notes = await app.NotebookSearch(query)
      set({ notes: notes || [], searchQuery: query })
    } catch { /* ignore */ }
  },

  setFilterTag: (tag) => {
    set({ filterTag: tag })
    get().loadNotes(tag)
  },
}))
