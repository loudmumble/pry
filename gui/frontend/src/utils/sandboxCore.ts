/**
 * The code that runs user scripts. It is loaded inside the sandbox worker
 * (workers/sandbox.worker.ts), never on the page: a worker has no `window`, so
 * a script cannot reach the Go bindings, the DOM or the app's stores, and the
 * page can stop it if it never returns.
 *
 * Everything here is plain functions so it can be unit-tested without a worker.
 */
import { MAX_GENERATED_PAYLOADS } from './payloadGen'

export interface GeneratorResult {
  payloads: string[]
  error: string | null
}

export interface BambdaSource {
  id: string
  code: string
}

export interface BambdaMessage {
  request: { url: string; host: string; method: string; headers: Record<string, string[]>; body: string }
  response: { status: number; headers: Record<string, string[]>; body: string }
}

export type SandboxRequest =
  | { id: number; kind: 'generate'; script: string }
  | ({ id: number; kind: 'bambdas'; bambdas: BambdaSource[] } & BambdaMessage)

export type SandboxReply =
  | { id: number; kind: 'generate'; result: GeneratorResult }
  /** Sent before each bambda runs, so the page knows which one was running if the worker hangs. */
  | { id: number; kind: 'progress'; bambdaId: string }
  | { id: number; kind: 'bambdas'; matchId: string | null; errors: Record<string, string> }

/** Network, IPC, and storage entry points a worker would otherwise have. */
export const BLOCKED_GLOBALS = [
  'fetch', 'XMLHttpRequest', 'WebSocket', 'EventSource', 'importScripts',
  'indexedDB', 'caches', 'BroadcastChannel', 'Worker', 'SharedWorker',
  'WebTransport', 'RTCPeerConnection', 'Notification',
  'postMessage', 'close',
] as const

const DYNAMIC_IMPORT_RE = /\bimport\s*\(/

/**
 * Removes network, IPC, and storage APIs from the worker's global scope and its
 * prototype chain. Called once, before any user script runs.
 */
export function lockDown(scope: object): void {
  for (const name of BLOCKED_GLOBALS) {
    for (let target: object | null = scope; target; target = Object.getPrototypeOf(target)) {
      try {
        if (Object.prototype.hasOwnProperty.call(target, name)) {
          Object.defineProperty(target, name, { value: undefined, writable: false, configurable: false })
        }
      } catch {
        // Not configurable in this engine; shadowed below.
      }
    }
    try {
      if ((scope as Record<string, unknown>)[name] !== undefined) {
        Object.defineProperty(scope, name, { value: undefined, writable: false, configurable: false })
      }
    } catch {
      // Nothing more to do for this name.
    }
  }
  const nav = (scope as { navigator?: Record<string, unknown> }).navigator
  if (nav && typeof nav === 'object') {
    for (const prop of ['sendBeacon', 'storage', 'locks']) {
      try {
        Object.defineProperty(nav, prop, { value: undefined, writable: false, configurable: false })
      } catch {
        // ignore
      }
    }
  }
}

function message(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

/**
 * Runs a payload generator. The script defines generate(), which returns an
 * array (or any iterable) of payloads.
 */
export function runGenerator(script: string): GeneratorResult {
  if (!script.trim()) return { payloads: [], error: null }
  if (DYNAMIC_IMPORT_RE.test(script)) {
    return { payloads: [], error: 'Dynamic import() is not permitted in sandboxed scripts' }
  }
  try {
    const fn = Function(`${script}\n;return typeof generate === 'function' ? generate() : undefined;`)
    const out: unknown = fn()
    if (out == null) return { payloads: [], error: 'The script must define generate() and return an array of payloads' }
    if (typeof out === 'string' || typeof (out as Iterable<unknown>)[Symbol.iterator] !== 'function') {
      return { payloads: [], error: 'generate() must return an array of payloads' }
    }
    const payloads: string[] = []
    for (const item of out as Iterable<unknown>) {
      payloads.push(String(item))
      if (payloads.length >= MAX_GENERATED_PAYLOADS) break
    }
    return { payloads, error: null }
  } catch (e) {
    return { payloads: [], error: message(e) }
  }
}

type BambdaFn = (request: BambdaMessage['request'], response: BambdaMessage['response']) => unknown

/** Compiled bambdas, keyed by source so editing one recompiles only that one. */
const compiled = new Map<string, BambdaFn | Error>()
const COMPILED_LIMIT = 200

export function compileBambda(code: string): BambdaFn {
  let entry = compiled.get(code)
  if (!entry) {
    if (DYNAMIC_IMPORT_RE.test(code)) {
      entry = new Error('Dynamic import() is not permitted in sandboxed scripts')
    } else {
      try {
        entry = Function('request', 'response',
          `${code}\nreturn typeof bambda === 'function' ? bambda(request, response) : false;`) as BambdaFn
      } catch (e) {
        entry = e instanceof Error ? e : new Error(String(e))
      }
    }
    if (compiled.size >= COMPILED_LIMIT) compiled.clear()
    compiled.set(code, entry)
  }
  if (entry instanceof Error) throw entry
  return entry
}

/**
 * Runs bambdas in order against one message and returns the first that
 * answered exactly `true`. A bambda that throws is reported and skipped.
 */
export function runBambdas(
  bambdas: BambdaSource[], msg: BambdaMessage, onStart?: (bambdaId: string) => void,
): { matchId: string | null; errors: Record<string, string> } {
  const errors: Record<string, string> = {}
  for (const b of bambdas) {
    onStart?.(b.id)
    try {
      if (compileBambda(b.code)(msg.request, msg.response) === true) return { matchId: b.id, errors }
    } catch (e) {
      errors[b.id] = message(e)
    }
  }
  return { matchId: null, errors }
}

/** The worker's message handler. */
export function handleSandboxRequest(req: SandboxRequest, post: (reply: SandboxReply) => void): void {
  if (req.kind === 'generate') {
    post({ id: req.id, kind: 'generate', result: runGenerator(req.script) })
    return
  }
  const out = runBambdas(req.bambdas, { request: req.request, response: req.response },
    (bambdaId) => post({ id: req.id, kind: 'progress', bambdaId }))
  post({ id: req.id, kind: 'bambdas', ...out })
}
