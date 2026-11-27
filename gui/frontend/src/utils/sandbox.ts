/**
 * Page-side client for the script sandbox. User scripts run in a Web Worker
 * (see sandboxCore.ts); this file queues jobs, enforces a time limit and
 * restarts the worker when a script hangs.
 */
import type {
  BambdaMessage, BambdaSource, GeneratorResult, SandboxReply, SandboxRequest,
} from './sandboxCore'

export type { GeneratorResult, BambdaSource, BambdaMessage }

/** The subset of Worker the client uses; tests supply their own. */
export interface SandboxWorker {
  postMessage(message: SandboxRequest): void
  terminate(): void
  onmessage: ((e: { data: SandboxReply }) => void) | null
  onerror: ((e: unknown) => void) | null
}

export const GENERATOR_TIMEOUT_MS = 10_000
export const BAMBDA_TIMEOUT_MS = 1_000
/** History entries waiting for bambda evaluation beyond this are skipped. */
export const BAMBDA_QUEUE_LIMIT = 2_000

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never
type JobRequest = DistributiveOmit<SandboxRequest, 'id'>

interface Job {
  request: JobRequest
  timeoutMs: number
  lastProgress: string | null
  resolve: (outcome: JobOutcome) => void
}

type JobOutcome =
  | { status: 'done'; reply: SandboxReply }
  | { status: 'timeout'; lastProgress: string | null }
  | { status: 'unavailable'; reason: string }

const UNAVAILABLE = 'The script sandbox is not available in this environment'

let factory: (() => SandboxWorker) | null = () => {
  if (typeof Worker === 'undefined') throw new Error(UNAVAILABLE)
  return new Worker(new URL('../workers/sandbox.worker.ts', import.meta.url), { type: 'module' }) as unknown as SandboxWorker
}

/** Replaces how the worker is created (tests), or disables it with null. */
export function setSandboxWorkerFactory(f: (() => SandboxWorker) | null): void {
  stopWorker()
  factory = f
}

let worker: SandboxWorker | null = null
let nextId = 1
let current: { id: number; job: Job; timer: ReturnType<typeof setTimeout> } | null = null
const queue: Job[] = []

function stopWorker(): void {
  if (worker) {
    worker.onmessage = null
    worker.onerror = null
    try { worker.terminate() } catch { /* already gone */ }
  }
  worker = null
}

function finish(outcome: JobOutcome): void {
  if (!current) return
  clearTimeout(current.timer)
  const { job } = current
  current = null
  job.resolve(outcome)
  pump()
}

function ensureWorker(): SandboxWorker | string {
  if (worker) return worker
  if (!factory) return UNAVAILABLE
  try {
    const w = factory()
    w.onmessage = (e) => {
      const reply = e.data
      if (!current || reply.id !== current.id) return
      if (reply.kind === 'progress') {
        current.job.lastProgress = reply.bambdaId
        return
      }
      finish({ status: 'done', reply })
    }
    w.onerror = (e) => {
      stopWorker()
      const reason = (e as { message?: string } | null)?.message || 'The script sandbox failed to start'
      finish({ status: 'unavailable', reason })
    }
    worker = w
    return w
  } catch (e) {
    return e instanceof Error ? e.message : String(e)
  }
}

function pump(): void {
  if (current) return
  const job = queue.shift()
  if (!job) return
  const w = ensureWorker()
  if (typeof w === 'string') {
    job.resolve({ status: 'unavailable', reason: w })
    pump()
    return
  }
  const id = nextId++
  const timer = setTimeout(() => {
    // The script did not return: kill the worker. The next job starts a new one.
    stopWorker()
    finish({ status: 'timeout', lastProgress: job.lastProgress })
  }, job.timeoutMs)
  current = { id, job, timer }
  try {
    w.postMessage({ ...job.request, id } as SandboxRequest)
  } catch (e) {
    finish({ status: 'unavailable', reason: e instanceof Error ? e.message : String(e) })
  }
}

function submit(request: JobRequest, timeoutMs: number): Promise<JobOutcome> {
  return new Promise((resolve) => {
    queue.push({ request, timeoutMs, lastProgress: null, resolve })
    pump()
  })
}

// ── Payload generators ──

const generatorCache = new Map<string, GeneratorResult>()
const GENERATOR_CACHE_LIMIT = 8

/** The last result for this exact script, if it has been run. */
export function cachedGeneratorResult(script: string): GeneratorResult | undefined {
  return generatorCache.get(script)
}

/** Runs a payload generator script in the sandbox. Never rejects. */
export async function runGeneratorScript(script: string, timeoutMs = GENERATOR_TIMEOUT_MS): Promise<GeneratorResult> {
  if (!script.trim()) return { payloads: [], error: null }
  const cached = generatorCache.get(script)
  if (cached) return cached
  const outcome = await submit({ kind: 'generate', script }, timeoutMs)
  let result: GeneratorResult
  if (outcome.status === 'done' && outcome.reply.kind === 'generate') {
    result = outcome.reply.result
  } else if (outcome.status === 'timeout') {
    result = { payloads: [], error: `The script did not finish within ${Math.round(timeoutMs / 1000)} seconds and was stopped` }
  } else {
    // Not cached: the sandbox may be available next time.
    return { payloads: [], error: outcome.status === 'unavailable' ? outcome.reason : 'Unexpected sandbox reply' }
  }
  if (generatorCache.size >= GENERATOR_CACHE_LIMIT) {
    const oldest = generatorCache.keys().next().value
    if (oldest !== undefined) generatorCache.delete(oldest)
  }
  generatorCache.set(script, result)
  return result
}

// ── Bambdas ──

export interface BambdaOutcome {
  /** The first bambda that returned true. */
  matchId: string | null
  /** A bambda that did not return in time; the caller should disable it. */
  timedOutId: string | null
  /** Bambdas that threw, with the message. */
  errors: Record<string, string>
  /** Set when nothing was evaluated (queue full, sandbox unavailable). */
  skipped?: string
}

let pendingBambdaJobs = 0

/** Evaluates bambdas against one history entry in the sandbox. Never rejects. */
export async function evaluateBambdas(bambdas: BambdaSource[], msg: BambdaMessage): Promise<BambdaOutcome> {
  const none: BambdaOutcome = { matchId: null, timedOutId: null, errors: {} }
  if (bambdas.length === 0) return none
  if (pendingBambdaJobs >= BAMBDA_QUEUE_LIMIT) return { ...none, skipped: 'Too many entries are waiting for bambda evaluation' }
  pendingBambdaJobs++
  try {
    const outcome = await submit({ kind: 'bambdas', bambdas, ...msg }, BAMBDA_TIMEOUT_MS * bambdas.length)
    if (outcome.status === 'done' && outcome.reply.kind === 'bambdas') {
      return { matchId: outcome.reply.matchId, timedOutId: null, errors: outcome.reply.errors }
    }
    if (outcome.status === 'timeout') return { ...none, timedOutId: outcome.lastProgress ?? bambdas[0].id }
    return { ...none, skipped: outcome.status === 'unavailable' ? outcome.reason : 'Unexpected sandbox reply' }
  } finally {
    pendingBambdaJobs--
  }
}
