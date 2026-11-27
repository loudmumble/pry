import { describe, it, expect, afterEach } from 'vitest'
import {
  runGeneratorScript, cachedGeneratorResult, evaluateBambdas, setSandboxWorkerFactory, type SandboxWorker,
} from './sandbox'
import {
  handleSandboxRequest, runGenerator, runBambdas, lockDown, BLOCKED_GLOBALS, type SandboxRequest,
} from './sandboxCore'

const msg = {
  request: { url: 'https://a.test/x', host: 'a.test', method: 'GET', headers: {}, body: '' },
  response: { status: 500, headers: {}, body: 'oops' },
}

/** Runs the real worker code in-process, replying asynchronously like a worker does. */
function inProcessWorker(): SandboxWorker & { terminated: boolean } {
  const w: SandboxWorker & { terminated: boolean } = {
    terminated: false,
    onmessage: null,
    onerror: null,
    postMessage(req: SandboxRequest) {
      setTimeout(() => {
        if (w.terminated) return
        handleSandboxRequest(req, (reply) => w.onmessage?.({ data: reply }))
      }, 0)
    },
    terminate() { w.terminated = true },
  }
  return w
}

/** Announces the bambda it is "running" and then never answers. */
function hangingWorker(created: { terminated: boolean }[]): SandboxWorker {
  const w = {
    terminated: false,
    onmessage: null as SandboxWorker['onmessage'],
    onerror: null as SandboxWorker['onerror'],
    postMessage(req: SandboxRequest) {
      if (req.kind === 'bambdas') {
        setTimeout(() => w.onmessage?.({ data: { id: req.id, kind: 'progress', bambdaId: req.bambdas[req.bambdas.length - 1].id } }), 0)
      }
    },
    terminate() { w.terminated = true },
  }
  created.push(w)
  return w
}

afterEach(() => setSandboxWorkerFactory(null))

describe('sandbox core', () => {
  it('runs a generator and stringifies its payloads', () => {
    expect(runGenerator('function generate(){ return [1, "b"] }')).toEqual({ payloads: ['1', 'b'], error: null })
  })
  it('reports generator problems', () => {
    expect(runGenerator('function generate(){ throw new Error("boom") }').error).toBe('boom')
    expect(runGenerator('var x = 1').error).toContain('generate()')
    expect(runGenerator('function generate(){ return "abc" }').error).toContain('array')
    expect(runGenerator('function generate( {').error).not.toBe(null)
  })
  it('returns the first bambda that answers true and reports the ones that throw', () => {
    const starts: string[] = []
    const out = runBambdas([
      { id: 'bad', code: 'function bambda(){ throw new Error("nope") }' },
      { id: 'truthy', code: 'function bambda(){ return 1 }' },
      { id: 'hit', code: 'function bambda(request, response){ return response.status >= 500 }' },
      { id: 'never', code: 'function bambda(){ return true }' },
    ], msg, (id) => starts.push(id))
    expect(out.matchId).toBe('hit')
    expect(out.errors).toEqual({ bad: 'nope' })
    expect(starts).toEqual(['bad', 'truthy', 'hit'])
  })
  it('removes network and storage APIs from a scope and its prototypes', () => {
    const proto = { fetch: () => 1, importScripts: () => 1 }
    const scope = Object.create(proto) as Record<string, unknown>
    scope.WebSocket = function () { /* stub */ }
    scope.navigator = { sendBeacon: () => true }
    lockDown(scope)
    for (const name of BLOCKED_GLOBALS) expect(scope[name]).toBe(undefined)
    expect((scope.navigator as { sendBeacon?: unknown }).sendBeacon).toBe(undefined)
    expect(runGenerator('function generate(){ return [typeof window, typeof go] }').payloads).toEqual(['undefined', 'undefined'])
  })
})

describe('sandbox client', () => {
  it('runs generator scripts through the worker and caches the result', async () => {
    let created = 0
    setSandboxWorkerFactory(() => { created++; return inProcessWorker() })
    const script = 'function generate(){ return ["a", "b", "c"] } // cache-test'
    expect(cachedGeneratorResult(script)).toBe(undefined)
    expect((await runGeneratorScript(script)).payloads).toEqual(['a', 'b', 'c'])
    expect(cachedGeneratorResult(script)?.payloads.length).toBe(3)
    await runGeneratorScript(script)
    expect(created).toBe(1)
  })
  it('evaluates bambdas in order, one job at a time', async () => {
    setSandboxWorkerFactory(inProcessWorker)
    const bambdas = [{ id: 'five', code: 'function bambda(q, r){ return r.status >= 500 }' }]
    const results = await Promise.all([
      evaluateBambdas(bambdas, msg),
      evaluateBambdas(bambdas, { ...msg, response: { ...msg.response, status: 200 } }),
    ])
    expect(results.map((r) => r.matchId)).toEqual(['five', null])
  })
  it('stops a generator that never returns and recovers for the next job', async () => {
    const created: { terminated: boolean }[] = []
    setSandboxWorkerFactory(() => hangingWorker(created))
    const res = await runGeneratorScript('function generate(){ for(;;){} } // hang-test', 30)
    expect(res.error).toContain('stopped')
    expect(created[0].terminated).toBe(true)
    setSandboxWorkerFactory(inProcessWorker)
    expect((await runGeneratorScript('function generate(){ return [1] } // after-hang')).payloads).toEqual(['1'])
  })
  it('names the bambda that hung', async () => {
    const created: { terminated: boolean }[] = []
    setSandboxWorkerFactory(() => hangingWorker(created))
    const out = await evaluateBambdas([{ id: 'ok', code: '' }, { id: 'loop', code: '' }], msg)
    expect(out.timedOutId).toBe('loop')
    expect(out.matchId).toBe(null)
    expect(created[0].terminated).toBe(true)
  })
  it('reports an unavailable sandbox instead of running the script on the page', async () => {
    setSandboxWorkerFactory(null)
    const res = await runGeneratorScript('function generate(){ return [1] } // unavailable')
    expect(res.payloads).toEqual([])
    expect(res.error).toContain('not available')
    expect((await evaluateBambdas([{ id: 'a', code: '' }], msg)).skipped).toContain('not available')
  })
})
