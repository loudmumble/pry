import { describe, it, expect } from 'vitest'
import { debounce } from './debounce'

function fakeTimers() {
  let now = 0
  let next = 1
  const q = new Map<number, { at: number; cb: () => void }>()
  return {
    set: (cb: () => void, ms: number) => { const id = next++; q.set(id, { at: now + ms, cb }); return id },
    clear: (h: unknown) => { q.delete(h as number) },
    advance: (ms: number) => {
      now += ms
      for (const [id, t] of [...q]) if (t.at <= now) { q.delete(id); t.cb() }
    },
  }
}

describe('debounce', () => {
  it('collapses a burst into one trailing call', () => {
    const t = fakeTimers(); let n = 0
    const d = debounce(() => { n++ }, 300, t)
    for (let i = 0; i < 20; i++) { d.call(); t.advance(50) }
    expect(n).toBe(0)
    t.advance(300)
    expect(n).toBe(1)
  })
  it('flush runs a pending call immediately, once', () => {
    const t = fakeTimers(); let n = 0
    const d = debounce(() => { n++ }, 300, t)
    d.call(); d.flush(); t.advance(1000)
    expect(n).toBe(1)
    d.flush()
    expect(n).toBe(1)
  })
  it('cancel drops the pending call', () => {
    const t = fakeTimers(); let n = 0
    const d = debounce(() => { n++ }, 300, t)
    d.call(); d.cancel(); t.advance(1000)
    expect(n).toBe(0)
    expect(d.pending()).toBe(false)
  })
})
