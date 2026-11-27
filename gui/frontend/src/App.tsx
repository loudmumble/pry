import { useEffect } from 'react'
import { AppShell } from './components/Layout/AppShell'
import { useProxyStore, normalizeEntry } from './store/proxyStore'
import { decodeBody } from './utils/decodeBody'
import { useScannerStore } from './store/scannerStore'
import { useExtensionStore } from './store/extensionStore'
import { useIntruderStore } from './store/intruderStore'
import type { IntruderResult } from './store/intruderStore'
import { useBambdaStore } from './store/bambdaStore'
import { evaluateBambdas } from './utils/sandbox'
import { setupErrorWatchers } from './store/errorWatcher'
import { useAlertStore } from './store/alertStore'
import { useToastStore } from './store/toastStore'
import { useSettingsStore } from './store/settingsStore'
import { useTrackerStore } from './store/trackerStore'
import { useCrawlerStore } from './store/crawlerStore'

import { proxy, main, scanner } from '../wailsjs/go/models'

function hostOf(url: string): string {
  try {
    return new URL(url).host
  } catch {
    return ''
  }
}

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

  const { fetchFindings, fetchPassiveScanEnabled, fetchAutoFuzzEnabled, subscribe: scannerSubscribe } = useScannerStore()
  const { fetchExtensions, addLog } = useExtensionStore()
  const { addResult } = useIntruderStore()
  const addAlert = useAlertStore((s) => s.addAlert)
  const addToast = useToastStore((s) => s.addToast)

  useEffect(() => {
    // Initial data load. Settings load first, then seed per-tool defaults that
    // live in their own (non-persisted) stores from the saved settings.
    useSettingsStore.getState().load().then(() => {
      const s = useSettingsStore.getState().settings
      const intr = useIntruderStore.getState()
      intr.setAttackType(s.intruder_attack_type as 'sniper' | 'battering_ram' | 'pitchfork' | 'cluster_bomb')
      intr.setConcurrency(s.intruder_concurrency)
      intr.setThrottleMs(s.intruder_throttle)

      // Crawler default: respect-robots toggle.
      useCrawlerStore.getState().setRespectRobots(s.crawler_respect_robots)

      // Tracker defaults: DB path, severity filter, and optional auto-open.
      useTrackerStore.setState({ dbPath: s.tracker_db_path })
      useTrackerStore.getState().setFilter({
        severity: s.tracker_severity_filter === 'all' ? '' : s.tracker_severity_filter,
      })
      if (s.tracker_auto_open && s.tracker_db_path) {
        void useTrackerStore.getState().openDB(s.tracker_db_path)
      }
    })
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

          // Evaluate enabled bambdas in the script sandbox and highlight the
          // entry when one matches.
          if (d.entry.id) {
            const entryId = d.entry.id
            const active = useBambdaStore.getState().bambdas.filter((b) => b.enabled)
            if (active.length > 0) {
              void evaluateBambdas(
                active.map((b) => ({ id: b.id, code: b.code })),
                {
                  request: {
                    url: d.entry.url,
                    host: hostOf(d.entry.url),
                    method: d.entry.method,
                    headers: d.entry.request_headers ?? {},
                    body: decodeBody(d.entry.request_body),
                  },
                  response: {
                    status: d.entry.response_status ?? 0,
                    headers: d.entry.response_headers ?? {},
                    body: decodeBody(d.entry.response_body),
                  },
                },
              ).then((outcome) => {
                if (outcome.matchId) useProxyStore.getState().setAnnotation(entryId, 'yellow', undefined)
                if (outcome.timedOutId) {
                  // A bambda that never returns would stall every later entry.
                  const store = useBambdaStore.getState()
                  const hung = store.bambdas.find((b) => b.id === outcome.timedOutId)
                  if (hung?.enabled) {
                    store.updateBambda(hung.id, { enabled: false })
                    useToastStore.getState().addToast(`Bambda "${hung.name}" did not return in time and was disabled`, 'error')
                  }
                }
              })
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
      // scannerStore.subscribe() wires scanner:finding/progress/complete into the
      // store. Must run always-on (not just when Scanner tab is mounted) so findings
      // are captured during scans triggered from any other tab.
      unsubs.push(scannerSubscribe())

      // scanner:finding — UX side-effects only (alert badge + toast); storage is
      // handled above by scannerSubscribe().
      unsubs.push(EventsOn('scanner:finding', (data: unknown) => {
        const finding = data as scanner.Finding | null
        if (finding?.check_name) {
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

      // intruder:result — Go emits to dynamic event "intruder:result:{attackId}"
      // We need to subscribe when an attack starts. Subscribe to a generic
      // event and also set up a watcher for attack ID changes.
      let intruderUnsub: (() => void) | null = null
      const subscribeIntruderResults = () => {
        const state = useIntruderStore.getState()
        if (state.attackId) {
          const eventName = `intruder:result:${state.attackId}`
          const unsub = EventsOn(eventName, (data: unknown) => {
            const d = data as (IntruderResult & { done?: boolean }) | null
            if (d) {
              if (d.done) {
                useIntruderStore.getState().setIsRunning(false)
                // A completed attack emits no further events — release this
                // listener now instead of waiting for the next attack/unmount.
                // (attackId is intentionally kept so result detail stays fetchable.)
                unsub()
                if (intruderUnsub === unsub) intruderUnsub = null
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
