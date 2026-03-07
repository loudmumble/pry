import { useEffect } from 'react'
import { AppShell } from './components/Layout/AppShell'
import { useProxyStore } from './store/proxyStore'
import { useScannerStore } from './store/scannerStore'
import { useExtensionStore } from './store/extensionStore'
import { useIntruderStore } from './store/intruderStore'
import type { IntruderResult } from './store/intruderStore'

import { proxy, main, scanner } from '../wailsjs/go/models'
export function App() {
  const {
    fetchStatus,
    fetchHistory,
    fetchQueue,
    addHistoryEntry,
    addToQueue,
    removeFromQueue,
    setStatus,
  } = useProxyStore()

  const { addFinding, fetchFindings, fetchPassiveScanEnabled } = useScannerStore()
  const { fetchExtensions, addLog } = useExtensionStore()
  const { addResult } = useIntruderStore()

  useEffect(() => {
    // Initial data load
    fetchStatus()
    fetchHistory()
    fetchQueue()
    fetchFindings()
    fetchPassiveScanEnabled()
    fetchExtensions()

    // Safe Wails event registration
    let unsubs: Array<() => void> = []
    
    if (typeof window !== 'undefined' && (window as any).runtime && (window as any).runtime.EventsOn) {
      const EventsOn = (window as any).runtime.EventsOn
      
      unsubs.push(EventsOn('proxy:request', (data: { entry: proxy.RequestEntry }) => {
        if (data?.entry) {
          addHistoryEntry(data.entry)
          const cur = useProxyStore.getState().status
          setStatus({ ...cur, request_count: (cur.request_count || 0) + 1 })
        }
      }))

      unsubs.push(EventsOn('intercept:queued', (data: { item: main.InterceptQueueItem }) => {
        if (data?.item) addToQueue(data.item)
      }))

      unsubs.push(EventsOn('intercept:cleared', (data: { id: string } | string) => {
        const id = typeof data === 'string' ? data : data?.id
        if (id) removeFromQueue(id)
      }))

      unsubs.push(EventsOn('scanner:finding', (data: { finding: scanner.Finding }) => {
        if (data?.finding) addFinding(data.finding)
      }))

      unsubs.push(EventsOn('extension:output', (data: { id: string; message: string; level: string }) => {
        if (data) addLog({ extensionId: data.id || 'unknown', message: data.message || '', level: data.level || 'info' })
      }))

      unsubs.push(EventsOn('proxy:status', (data: main.ProxyStatus) => {
        if (data) {
                  const currentStatus = useProxyStore.getState().status;
                  setStatus({ ...currentStatus, ...data, request_count: data.request_count ?? currentStatus.request_count ?? 0 });
                }
      }))

      unsubs.push(EventsOn('intruder:result', (data: IntruderResult & { attackId: string }) => {
        if (data) addResult(data)
      }))
    }

    return () => {
      unsubs.forEach(fn => fn && fn())
    }
  }, [])

  return <AppShell />
}

export default App
