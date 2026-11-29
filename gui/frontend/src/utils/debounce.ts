// Trailing-edge debounce with flush/cancel. Used where every keystroke would
// otherwise trigger a write (Repeater project persistence).

export interface Debounced {
  /** Schedule a call; restarts the wait. */
  call: () => void
  /** Run now if a call is pending. */
  flush: () => void
  /** Drop a pending call. */
  cancel: () => void
  pending: () => boolean
}

export function debounce(fn: () => void, ms: number, timers: {
  set: (cb: () => void, ms: number) => unknown
  clear: (h: unknown) => void
} = { set: (cb, d) => setTimeout(cb, d), clear: (h) => clearTimeout(h as ReturnType<typeof setTimeout>) }): Debounced {
  let handle: unknown = null
  const run = () => { handle = null; fn() }
  return {
    call: () => {
      if (handle !== null) timers.clear(handle)
      handle = timers.set(run, ms)
    },
    flush: () => {
      if (handle === null) return
      timers.clear(handle)
      run()
    },
    cancel: () => {
      if (handle !== null) timers.clear(handle)
      handle = null
    },
    pending: () => handle !== null,
  }
}
