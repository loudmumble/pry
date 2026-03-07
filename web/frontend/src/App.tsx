import { useEffect } from 'react'
import { AppShell } from './components/Layout/AppShell'
import { useProxyStore } from './store/proxyStore'
import { useScannerStore } from './store/scannerStore'
import { useExtensionStore } from './store/extensionStore'
import { useIntruderStore } from './store/intruderStore'
import type { IntruderResult } from './store/intruderStore'
import { EventsOn } from '../wailsjs/runtime/runtime'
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

    // Subscribe to Wails events
    const offRequest = EventsOn('proxy:request', (data: { entry: proxy.RequestEntry }) => {
      if (data?.entry) {
        addHistoryEntry(data.entry)
        const cur = useProxyStore.getState().status
        setStatus({ ...cur, request_count: (cur.request_count || 0) + 1 })
      }
    })

    const offInterceptQueued = EventsOn('intercept:queued', (data: { item: main.InterceptQueueItem }) => {
      if (data?.item) addToQueue(data.item)
    })

    const offInterceptCleared = EventsOn('intercept:cleared', (data: { id: string } | string) => {
      const id = typeof data === 'string' ? data : data?.id
      if (id) removeFromQueue(id)
    })

    const offScannerFinding = EventsOn('scanner:finding', (data: { finding: scanner.Finding }) => {
      if (data?.finding) addFinding(data.finding)
    })

    const offExtensionOutput = EventsOn('extension:output', (data: { id: string; message: string; level: string }) => {
      if (data) addLog({ extensionId: data.id || 'unknown', message: data.message || '', level: data.level || 'info' })
    })

    const offProxyStatus = EventsOn('proxy:status', (data: main.ProxyStatus) => {
      if (data) {
            const currentStatus = useProxyStore.getState().status;
            setStatus({ ...currentStatus, ...data, request_count: data.request_count ?? currentStatus.request_count ?? 0 });
          }
    })

    const offIntruderResult = EventsOn('intruder:result', (data: IntruderResult & { attackId: string }) => {
      if (data) addResult(data)
    })

    return () => {
      offRequest()
      offInterceptQueued()
      offInterceptCleared()
      offScannerFinding()
      offExtensionOutput()
      offProxyStatus()
      offIntruderResult()
    }
  }, [])

  return <AppShell />
}

export default App
