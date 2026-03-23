import { create } from 'zustand'
import { persist } from 'zustand/middleware'

export interface TurboResult {
  id: number
  status: number
  length: number
  duration: number
  payload: string
  error?: string
  interesting: boolean
}

export interface TurboStats {
  total: number
  interesting: number
  errors: number
  duration: number
}

export interface TurboIntruderStore {
  script: string
  rawRequest: string
  targetUrl: string
  payloads: string
  running: boolean
  results: TurboResult[]
  engine: 'http1_threaded' | 'http2_single_packet' | 'http1_last_byte'
  concurrentConnections: number
  requestsPerConnection: number
  gateEnabled: boolean
  gateName: string
  savedScripts: Record<string, string>

  setScript: (s: string) => void
  setRawRequest: (s: string) => void
  setTargetUrl: (u: string) => void
  setPayloads: (s: string) => void
  setEngine: (e: TurboIntruderStore['engine']) => void
  setConcurrentConnections: (n: number) => void
  setRequestsPerConnection: (n: number) => void
  setGateEnabled: (b: boolean) => void
  setGateName: (s: string) => void
  setRunning: (b: boolean) => void
  addResult: (r: TurboResult) => void
  clearResults: () => void
  saveScript: (name: string) => void
  loadScript: (name: string) => void
  deleteScript: (name: string) => void
}

const DEFAULT_SCRIPT = `// TurboIntruder Script — executed by Proteus Go engine
// Available objects:
//   target.url      — target URL string
//   target.request  — raw HTTP request string (from the Request editor above)
//   wordlists       — { fromPayloads(), fromFile(name) }
//   engine          — { queue(rawRequest, payload, gate?), openGate(name) }
//
// isInteresting(status, length, duration) → bool  (optional, marks results with ⭐)

function attack(target, wordlists, engine) {
  // Race condition test: send 20 identical requests simultaneously
  for (let i = 0; i < 20; i++) {
    engine.queue(target.request, "", "race1");
  }
  engine.openGate("race1");
}

function isInteresting(status, length, duration) {
  return status !== 404 && length > 0;
}`

const DEFAULT_RAW_REQUEST = `GET / HTTP/1.1
Host: example.com
User-Agent: Proteus/1.0
Accept: */*

`

const PREBUILT_SCRIPTS: Record<string, string> = {
  'Race Condition': `function attack(target, wordlists, engine) {\n  for (let i = 0; i < 20; i++) {\n    engine.queue(target.request, "", "race");\n  }\n  engine.openGate("race");\n}\n\nfunction isInteresting(status, length) {\n  return status === 200;\n}`,

  'Credential Stuffing': `function attack(target, wordlists, engine) {\n  const creds = wordlists.fromPayloads();\n  for (const line of creds) {\n    const [user, pass] = line.split(":");\n    const req = target.request\n      .replace("\\u00a7user\\u00a7", user)\n      .replace("\\u00a7pass\\u00a7", pass);\n    engine.queue(req, line);\n  }\n}\n\nfunction isInteresting(status, length) {\n  return status !== 401 && status !== 403;\n}`,

  'Token Brute Force': `function attack(target, wordlists, engine) {\n  for (let i = 0; i < 100000; i++) {\n    const token = i.toString().padStart(6, "0");\n    const req = target.request.replace("\\u00a7token\\u00a7", token);\n    engine.queue(req, token);\n  }\n}\n\nfunction isInteresting(status, length) {\n  return status === 200 && length > 100;\n}`,

  'Parameter Fuzzing': `function attack(target, wordlists, engine) {\n  const params = wordlists.fromFile("common-params");\n  for (const param of params) {\n    const req = target.request.replace("\\u00a7param\\u00a7", param);\n    engine.queue(req, param);\n  }\n}\n\nfunction isInteresting(status, length, duration) {\n  return status !== 404;\n}`,

  'Timing Attack': `function attack(target, wordlists, engine) {\n  const payloads = wordlists.fromPayloads();\n  for (const p of payloads) {\n    const req = target.request.replace("\\u00a7payload\\u00a7", p);\n    engine.queue(req, p);\n  }\n}\n\nfunction isInteresting(status, length, duration) {\n  return duration > 5000;\n}`,

  'Directory Brute Force': `function attack(target, wordlists, engine) {\n  const dirs = wordlists.fromFile("common-directories");\n  for (const dir of dirs) {\n    const req = target.request.replace("GET / ", "GET /" + dir + " ");\n    engine.queue(req, dir);\n  }\n}\n\nfunction isInteresting(status, length, duration) {\n  return status !== 404 && status !== 403;\n}`,
}

export const useTurboIntruderStore = create<TurboIntruderStore>()(
  persist(
    (set, get) => ({
      script: DEFAULT_SCRIPT,
      rawRequest: DEFAULT_RAW_REQUEST,
      targetUrl: '',
      payloads: '',
      running: false,
      results: [],
      engine: 'http2_single_packet',
      concurrentConnections: 10,
      requestsPerConnection: 100,
      gateEnabled: true,
      gateName: 'race1',
      savedScripts: { ...PREBUILT_SCRIPTS },

      setScript: (s) => set({ script: s }),
      setRawRequest: (s) => set({ rawRequest: s }),
      setTargetUrl: (u) => set({ targetUrl: u }),
      setPayloads: (s) => set({ payloads: s }),
      setEngine: (e) => set({ engine: e }),
      setConcurrentConnections: (n) => set({ concurrentConnections: n }),
      setRequestsPerConnection: (n) => set({ requestsPerConnection: n }),
      setGateEnabled: (b) => set({ gateEnabled: b }),
      setGateName: (s) => set({ gateName: s }),
      setRunning: (b) => set({ running: b }),
      addResult: (r) => set((state) => ({ results: [...state.results, r] })),
      clearResults: () => set({ results: [] }),

      saveScript: (name) => {
        const { script, savedScripts } = get()
        set({ savedScripts: { ...savedScripts, [name]: script } })
      },

      loadScript: (name) => {
        const { savedScripts } = get()
        const s = savedScripts[name]
        if (s !== undefined) {
          set({ script: s })
        }
      },

      deleteScript: (name) => {
        const { savedScripts } = get()
        const updated = { ...savedScripts }
        delete updated[name]
        set({ savedScripts: updated })
      },
    }),
    {
      name: 'proteus-turbo-intruder',
      partialize: (state) => ({
        script: state.script,
        rawRequest: state.rawRequest,
        targetUrl: state.targetUrl,
        payloads: state.payloads,
        engine: state.engine,
        concurrentConnections: state.concurrentConnections,
        requestsPerConnection: state.requestsPerConnection,
        gateEnabled: state.gateEnabled,
        gateName: state.gateName,
        savedScripts: state.savedScripts,
      }),
    }
  )
)
