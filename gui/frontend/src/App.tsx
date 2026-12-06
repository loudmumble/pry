import { useEffect } from 'react'
import { AppShell } from './components/Layout/AppShell'
import { PromptModal } from './components/Common/PromptModal'
import { GlobalInputContextMenu } from './components/Common/GlobalInputContextMenu'
import { useProxyStore, normalizeEntry } from './store/proxyStore'
import { decodeBody } from './utils/decodeBody'
import { useScannerStore } from './store/scannerStore'
import { useExtensionStore } from './store/extensionStore'
import { createIntruderEventRouter } from './utils/intruderEvents'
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
import { useReconStore } from './store/reconStore'
import { useInvestigationStore } from './store/investigationStore'
import { useAiStore } from './store/aiStore'
import { useScopeStore } from './store/scopeStore'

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

    void useScopeStore.getState().fetchScope()

    // Safe Wails event registration
    const unsubs: Array<() => void> = []

    if (typeof window !== 'undefined' && 'runtime' in window) {
      const rt = (window as unknown as Record<string, Record<string, (...args: unknown[]) => () => void>>).runtime
      if (typeof rt.EventsOn === 'function') {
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

        // history:pruned — refresh proxy history list after retention prune
        unsubs.push(EventsOn('history:pruned', () => {
          void fetchHistory()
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

        // Global tool store subscriptions — kept alive across tab switches so
        // long-running scans, crawls, recon, investigations, and AI auto-analyze
        // never drop events when inactive tabs unmount.
        unsubs.push(scannerSubscribe())
        unsubs.push(useCrawlerStore.getState().subscribePageEvents())
        unsubs.push(useReconStore.getState().subscribe())
        unsubs.push(useInvestigationStore.getState().subscribe())
        unsubs.push(useAiStore.getState().subscribeToProxy())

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

        // scanner:discovery — Realtime subdomain results (completion handled by scannerSubscribe)
        unsubs.push(EventsOn('scanner:discovery', (data: unknown) => {
          if (typeof data === 'string') {
            useScannerStore.setState(s => ({
              discoveryResults: [...s.discoveryResults, data]
            }))
          }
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

        // intruder:event — every Intruder attack event, tagged with its id.
        // The router holds events that arrive before StartIntruderAttack has
        // returned the id, so a fast attack loses nothing.
        const intruderRouter = createIntruderEventRouter({
          onResult: (_id, result) => addResult(result as unknown as IntruderResult),
          onPlanned: (_id, planned) => useIntruderStore.getState().setPlanned(planned),
          onDone: (_id, sent, stopped) => useIntruderStore.getState().finishAttack(sent, stopped),
        })
        unsubs.push(EventsOn('intruder:event', (data: unknown) => intruderRouter.handle(data)))
        intruderRouter.activate(useIntruderStore.getState().attackId)
        const storeUnsub = useIntruderStore.subscribe((state, prevState) => {
          if (state.attackId !== prevState.attackId) intruderRouter.activate(state.attackId)
        })
        unsubs.push(storeUnsub)
      }
    }

    return () => {
      unsubs.forEach((fn) => fn && fn())
      cleanupErrorWatchers()
    }
  }, [])

  return (
    <>
      <AppShell />
      <PromptModal />
      <GlobalInputContextMenu />
    </>
  )
}

export default App
