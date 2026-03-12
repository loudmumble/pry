import { useToastStore } from './toastStore'
import { useProxyStore } from './proxyStore'
import { useScannerStore } from './scannerStore'
import { useExtensionStore } from './extensionStore'
import { useIntruderStore } from './intruderStore'

/**
 * Subscribe to all Zustand store error fields and surface them as toasts.
 * Call once at app startup. Returns cleanup function.
 *
 * Uses Zustand v5 subscribe(listener) — no selector middleware needed.
 */
export function setupErrorWatchers(): () => void {
  const unsubs: Array<() => void> = []

  let prevProxyError: string | null = null
  unsubs.push(
    useProxyStore.subscribe((state) => {
      if (state.error && state.error !== prevProxyError) {
        useToastStore.getState().addToast(`[Proxy] ${state.error}`, 'error')
      }
      prevProxyError = state.error
    })
  )

  let prevScannerError: string | null = null
  unsubs.push(
    useScannerStore.subscribe((state) => {
      if (state.error && state.error !== prevScannerError) {
        useToastStore.getState().addToast(`[Scanner] ${state.error}`, 'error')
      }
      prevScannerError = state.error
    })
  )

  let prevExtensionError: string | null = null
  unsubs.push(
    useExtensionStore.subscribe((state) => {
      if (state.error && state.error !== prevExtensionError) {
        useToastStore.getState().addToast(`[Extensions] ${state.error}`, 'error')
      }
      prevExtensionError = state.error
    })
  )

  let prevIntruderError: string | null = null
  unsubs.push(
    useIntruderStore.subscribe((state) => {
      if (state.error && state.error !== prevIntruderError) {
        useToastStore.getState().addToast(`[Intruder] ${state.error}`, 'error')
      }
      prevIntruderError = state.error
    })
  )

  return () => {
    unsubs.forEach((fn) => fn())
  }
}
