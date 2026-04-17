import { useEffect } from 'react'
import { AppShell } from './components/Layout/AppShell'
import { useProxyStore, normalizeEntry } from './store/proxyStore'
import { decodeBody } from './utils/decodeBody'
import { useScannerStore } from './store/scannerStore'
import { useExtensionStore } from './store/extensionStore'
import { useIntruderStore } from './store/intruderStore'
import type { IntruderResult } from './store/intruderStore'
import { useBambdaStore } from './store/bambdaStore'
import { useRepeaterStore, type RepeaterTab } from './store/repeaterStore'
import { setupErrorWatchers } from './store/errorWatcher'
import { useAlertStore } from './store/alertStore'
import { useToastStore } from './store/toastStore'

import { proxy, main, scanner } from '../wailsjs/go/models'

export function App() {
  const {
    fetchStatus,
    fetchHistory,
    fetchQueue,
    fetchResponseQueue,
    fetchResponseInterceptEnabled,
    addHistoryEntry,
    addToQueue,
    removeFromQueue,
    addToResponseQueue,
    removeFromResponseQueue,
    setStatus,
  } = useProxyStore()

  const { addFinding, fetchFindings, fetchPassiveScanEnabled, fetchAutoFuzzEnabled } = useScannerStore()
  const { fetchExtensions, addLog } = useExtensionStore()
  const { addResult } = useIntruderStore()
  const addAlert = useAlertStore((s) => s.addAlert)
  const addToast = useToastStore((s) => s.addToast)

  useEffect(() => {
    // Initial data load
    fetchStatus()
    fetchHistory()
    fetchQueue()
    fetchResponseQueue()
    fetchResponseInterceptEnabled()
    fetchFindings()
    fetchPassiveScanEnabled()
    fetchAutoFuzzEnabled()
    fetchExtensions()

    // Surface store errors as toasts
    const cleanupErrorWatchers = setupErrorWatchers()

    // Safe Wails event registration
    const unsubs: Array<() => void> = []

    if (typeof window !== 'undefined' && 'runtime' in window) {
      const rt = (window as unknown as Record<string, Record<string, (...args: unknown[]) => () => void>>).runtime
      if (typeof rt.EventsOn !== 'function') return

      const EventsOn = rt.EventsOn.bind(rt)

      unsubs.push(EventsOn('proxy:request', (data: unknown) => {
        const d = data as { entry?: proxy.RequestEntry } | null
        if (d?.entry) {
          addHistoryEntry(normalizeEntry(d.entry))
          const cur = useProxyStore.getState().status
          setStatus({ ...cur, request_count: (cur.request_count || 0) + 1 })

          // Evaluate enabled bambdas — highlight matching entries in HTTP history
          // NOTE: Function() is intentional — bambdas are user-authored JS filter scripts
          if (d.entry.id) {
            const { bambdas } = useBambdaStore.getState()
            const active = bambdas.filter((b) => b.enabled)
            if (active.length > 0) {
              const req = {
                url: d.entry.url,
                method: d.entry.method,
                headers: d.entry.request_headers ?? {},
                body: decodeBody(d.entry.request_body),
              }
              const resp = {
                status: d.entry.response_status ?? 0,
                headers: d.entry.response_headers ?? {},
                body: decodeBody(d.entry.response_body),
              }
              for (const bambda of active) {
                try {
                  // eslint-disable-next-line no-new-func
                  const fn = Function('request', 'response',
                    bambda.code + "\nreturn typeof bambda === 'function' ? bambda(request, response) : false;")
                  if (fn(req, resp) === true) {
                    useProxyStore.getState().setAnnotation(d.entry.id, 'yellow', undefined)
                    break
                  }
                } catch {
                  // Malformed bambda code — skip silently
                }
              }
            }
          }
        }
      }))

      // intercept:queued — Go emits InterceptQueueItem DIRECTLY (not wrapped)
      unsubs.push(EventsOn('intercept:queued', (data: unknown) => {
        const item = data as main.InterceptQueueItem | null
        if (item?.id) {
          addToQueue(item)
        }
      }))

      unsubs.push(EventsOn('intercept:cleared', (data: unknown) => {
        const id = typeof data === 'string' ? data : (data as { id?: string })?.id
        if (id) removeFromQueue(id)
      }))

      unsubs.push(EventsOn('intercept:response:queued', (data: unknown) => {
        const item = data as main.ResponseInterceptQueueItem | null
        if (item?.id) {
          addToResponseQueue(item)
        }
      }))

      unsubs.push(EventsOn('intercept:response:cleared', (data: unknown) => {
        const id = typeof data === 'string' ? data : (data as { id?: string })?.id
        if (id) removeFromResponseQueue(id)
      }))
      unsubs.push(EventsOn('scanner:finding', (data: unknown) => {
        const finding = data as scanner.Finding | null
        if (finding?.check_name) {
          addFinding(finding)
          addAlert({
            type: 'finding',
            title: finding.check_name || 'Unknown Finding',
            detail: finding.description || finding.evidence || '',
            severity: finding.severity as 'critical' | 'high' | 'medium' | 'low' | 'info' | undefined,
            url: finding.url,
          })
          const sevLevel = finding.severity === 'critical' || finding.severity === 'high' ? 'warn' : 'info'
          addToast(`Finding: ${finding.check_name}`, sevLevel)
        }
      }))

      // extension:output — Go emits { id, message, level }
      unsubs.push(EventsOn('extension:output', (data: unknown) => {
        const d = data as { id?: string; message?: string; level?: string } | null
        if (d) {
          addLog({
            extensionId: d.id || 'unknown',
            message: d.message || '',
            level: d.level || 'info',
          })
        }
      }))

      // scanner:discovery — Realtime subdomain results
      unsubs.push(EventsOn('scanner:discovery', (data: unknown) => {
        if (typeof data === 'string') {
          useScannerStore.setState(s => ({
            discoveryResults: [...s.discoveryResults, data]
          }))
        }
      }))

      unsubs.push(EventsOn('scanner:discovery:done', () => {
        useScannerStore.setState({ discoveryRunning: false })
      }))

      // proxy:status — Go emits partial ProxyStatus map
      unsubs.push(EventsOn('proxy:status', (data: unknown) => {
        const d = data as Partial<main.ProxyStatus> | null
        if (d) {
          const currentStatus = useProxyStore.getState().status
          setStatus({
            ...currentStatus,
            ...d,
            request_count: d.request_count ?? currentStatus.request_count ?? 0,
          })
        }
      }))

      // ai:error — surface auto-investigate and other AI failures
      unsubs.push(EventsOn('ai:error', (data: unknown) => {
        const msg = typeof data === 'string' ? data : String(data)
        addToast(msg, 'warn')
      }))

      // repeater:complete — async repeat result from Go
      unsubs.push(EventsOn('repeater:complete', (data: unknown) => {
        const d = data as { op_id?: string; response?: { status: number; headers: Record<string, string[]>; body: string; duration_ms: number; size: number } } | null
        if (d?.op_id && d?.response) {
          const { tabs, updateTab } = useRepeaterStore.getState()
          const opTime = parseInt(d.op_id.replace('rep-', ''), 10)
          const opTimeSec = Math.floor(opTime / 1000)
          const matchingTab = tabs.find((t: RepeaterTab) => {
            if (!t.loading) return false
            const tabTimeMatch = t.id.match(/^tab-(\d+)-/)
            if (!tabTimeMatch) return false
            const tabTime = parseInt(tabTimeMatch[1], 10)
            return Math.abs(tabTime - opTimeSec) <= 1
          })
          if (matchingTab) {
            updateTab(matchingTab.id, {
              response: d.response,
              loading: false,
              history: [...matchingTab.history, { request: matchingTab.rawRequest, response: d.response }],
              historyIndex: matchingTab.history.length,
            })
          }
        }
      }))

      // repeater:error — async repeat error from Go
      unsubs.push(EventsOn('repeater:error', (data: unknown) => {
        const d = data as { op_id?: string; error?: string } | null
        if (d?.op_id && d?.error) {
          const { tabs, updateTab } = useRepeaterStore.getState()
          const opTime = parseInt(d.op_id.replace('rep-', ''), 10)
          const opTimeSec = Math.floor(opTime / 1000)
          const matchingTab = tabs.find((t: RepeaterTab) => {
            if (!t.loading) return false
            const tabTimeMatch = t.id.match(/^tab-(\d+)-/)
            if (!tabTimeMatch) return false
            const tabTime = parseInt(tabTimeMatch[1], 10)
            return Math.abs(tabTime - opTimeSec) <= 1
          })
          if (matchingTab) {
            updateTab(matchingTab.id, { loading: false, error: d.error })
            addToast(`Repeater error: ${d.error}`, 'error')
          }
        }
      }))

      // intruder:result — Go emits to dynamic event "intruder:result:{attackId}"
      // We need to subscribe when an attack starts. Subscribe to a generic
      // event and also set up a watcher for attack ID changes.
      const subscribeIntruderResults = () => {
        const state = useIntruderStore.getState()
        if (state.attackId) {
          const eventName = `intruder:result:${state.attackId}`
          const unsub = EventsOn(eventName, (data: unknown) => {
            const d = data as (IntruderResult & { done?: boolean }) | null
            if (d) {
              if (d.done) {
                useIntruderStore.getState().setIsRunning(false)
              } else {
                addResult(d)
              }
            }
          })
          return unsub
        }
        return null
      }

      // Subscribe to intruder store changes to catch new attacks
      let intruderUnsub: (() => void) | null = null
      const storeUnsub = useIntruderStore.subscribe((state, prevState) => {
        if (state.attackId && state.attackId !== prevState.attackId) {
          // Clean up previous subscription
          if (intruderUnsub) intruderUnsub()
          intruderUnsub = subscribeIntruderResults()
        }
        if (!state.attackId && prevState.attackId) {
          if (intruderUnsub) {
            intruderUnsub()
            intruderUnsub = null
          }
        }
      })

      // Initial subscribe if attack already running
      intruderUnsub = subscribeIntruderResults()

      unsubs.push(() => {
        storeUnsub()
        if (intruderUnsub) intruderUnsub()
      })
    }

    return () => {
      unsubs.forEach((fn) => fn && fn())
      cleanupErrorWatchers()
    }
  }, [])

  return <AppShell />
}

export default App
