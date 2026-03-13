import { create } from 'zustand'

export interface Alert {
  id: string
  timestamp: Date
  type: 'finding' | 'info' | 'error' | 'warning'
  title: string
  detail: string
  severity?: 'critical' | 'high' | 'medium' | 'low' | 'info'
  confidence?: 'certain' | 'firm' | 'tentative'
  url?: string
  read: boolean
}

interface AlertState {
  alerts: Alert[]
  unreadCount: number
  severityFilter: string
  typeFilter: string

  addAlert: (alert: Omit<Alert, 'id' | 'timestamp' | 'read'>) => void
  markRead: (id: string) => void
  markAllRead: () => void
  clearAlerts: () => void
  setSeverityFilter: (filter: string) => void
  setTypeFilter: (filter: string) => void
}

export const useAlertStore = create<AlertState>((set) => ({
  alerts: [],
  unreadCount: 0,
  severityFilter: 'all',
  typeFilter: 'all',

  addAlert: (alertData) => {
    const alert: Alert = {
      ...alertData,
      id: `alert-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: new Date(),
      read: false,
    }
    set((state) => ({
      alerts: [alert, ...state.alerts].slice(0, 500),
      unreadCount: state.unreadCount + 1,
    }))
  },

  markRead: (id) =>
    set((state) => {
      const alert = state.alerts.find((a) => a.id === id)
      if (!alert || alert.read) return state
      return {
        alerts: state.alerts.map((a) => (a.id === id ? { ...a, read: true } : a)),
        unreadCount: Math.max(0, state.unreadCount - 1),
      }
    }),

  markAllRead: () =>
    set((state) => ({
      alerts: state.alerts.map((a) => ({ ...a, read: true })),
      unreadCount: 0,
    })),

  clearAlerts: () => set({ alerts: [], unreadCount: 0 }),

  setSeverityFilter: (filter) => set({ severityFilter: filter }),
  setTypeFilter: (filter) => set({ typeFilter: filter }),
}))
