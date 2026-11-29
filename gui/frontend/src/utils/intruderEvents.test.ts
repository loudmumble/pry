import { describe, it, expect } from 'vitest'
import { createIntruderEventRouter } from './intruderEvents'

function setup() {
  const log: string[] = []
  const r = createIntruderEventRouter({
    onResult: (a, res) => log.push(`${a}:result:${res.id}`),
    onPlanned: (a, n) => log.push(`${a}:planned:${n}`),
    onDone: (a, sent, stopped) => log.push(`${a}:done:${sent}:${stopped}`),
  })
  return { r, log }
}

describe('intruder event router', () => {
  it('keeps events that arrive before the attack id is known', () => {
    const { r, log } = setup()
    r.handle({ attack_id: 'a1', planned: 3 })
    r.handle({ attack_id: 'a1', id: 1 })
    expect(log).toEqual([])
    r.activate('a1')
    r.handle({ attack_id: 'a1', id: 2 })
    r.handle({ attack_id: 'a1', done: true, sent: 2 })
    expect(log).toEqual(['a1:planned:3', 'a1:result:1', 'a1:result:2', 'a1:done:2:false'])
  })
  it('ignores events for other attacks and drops stale held ones', () => {
    const { r, log } = setup()
    r.handle({ attack_id: 'old', id: 9 })
    r.activate('new')
    r.handle({ attack_id: 'old', id: 10 })
    r.activate('old')
    expect(log).toEqual(['old:result:10'])
  })
  it('passes stop through', () => {
    const { r, log } = setup()
    r.activate('a')
    r.handle({ attack_id: 'a', done: true, sent: 5, stopped: true })
    r.handle(null)
    r.handle({ id: 1 })
    expect(log).toEqual(['a:done:5:true'])
  })
})
