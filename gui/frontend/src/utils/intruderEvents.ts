// Routes "intruder:event" messages to the attack the Intruder tool is
// showing. The backend starts sending as soon as the attack starts, which can
// be before StartIntruderAttack has returned the id to the frontend, so
// events for an id not yet active are held (up to a cap) and replayed when it
// becomes active.

export interface IntruderEvent {
  attack_id: string
  planned?: number
  done?: boolean
  sent?: number
  stopped?: boolean
  [k: string]: unknown
}

export interface IntruderEventHandlers {
  onResult: (attackId: string, result: Record<string, unknown>) => void
  onPlanned: (attackId: string, planned: number) => void
  onDone: (attackId: string, sent: number, stopped: boolean) => void
}

export const MAX_HELD_EVENTS = 20000

export function createIntruderEventRouter(h: IntruderEventHandlers) {
  let active: string | null = null
  const held = new Map<string, IntruderEvent[]>()
  let heldCount = 0

  const deliver = (e: IntruderEvent) => {
    if (typeof e.planned === 'number') h.onPlanned(e.attack_id, e.planned)
    else if (e.done) h.onDone(e.attack_id, typeof e.sent === 'number' ? e.sent : -1, e.stopped === true)
    else {
      const { attack_id: _id, ...result } = e
      void _id
      h.onResult(e.attack_id, result)
    }
  }

  return {
    handle(data: unknown) {
      const e = data as IntruderEvent | null
      if (!e || typeof e.attack_id !== 'string') return
      if (e.attack_id === active) { deliver(e); return }
      if (heldCount >= MAX_HELD_EVENTS) return
      const list = held.get(e.attack_id) ?? []
      list.push(e)
      held.set(e.attack_id, list)
      heldCount++
    },
    /** Make id the shown attack and replay what arrived for it early. */
    activate(id: string | null) {
      active = id
      // Anything held for other attacks is stale now.
      const mine = id ? held.get(id) ?? [] : []
      held.clear()
      heldCount = 0
      mine.forEach(deliver)
    },
  }
}
