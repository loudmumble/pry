import { create } from 'zustand'
import { persist } from 'zustand/middleware'

export interface TurboResult {
  id: number
  status: number
  length: number
  duration: number
  error?: string
  interesting: boolean
}

export interface TurboIntruderStore {
  script: string
  targetUrl: string
  running: boolean
  results: TurboResult[]
  engine: 'http1_threaded' | 'http2_single_packet' | 'http1_last_byte'
  concurrentConnections: number
  requestsPerConnection: number
  gateEnabled: boolean
  gateName: string
  savedScripts: Record<string, string>

  setScript: (s: string) => void
  setTargetUrl: (u: string) => void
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

const DEFAULT_SCRIPT = `// TurboIntruder Script — Go-style attack logic
// Available: target.url, target.request, wordlists, engine
//
// engine.queue(request, payload, gate?) — queue a request
// engine.openGate(name) — fire all requests in named gate simultaneously
// engine.setInteresting(condition) — mark responses as interesting

function attack(target, wordlists, engine) {
  // Race condition test: send 10 identical requests simultaneously
  for (let i = 0; i < 10; i++) {
    engine.queue(target.request, "", "race1");
  }
  engine.openGate("race1");
}

function isInteresting(status, length, duration) {
  return status !== 404 && length > 0;
}`

const PREBUILT_SCRIPTS: Record<string, string> = {
  'Race Condition': `function attack(target, wordlists, engine) {\n  for (let i = 0; i < 20; i++) {\n    engine.queue(target.request, "", "race");\n  }\n  engine.openGate("race");\n}\n\nfunction isInteresting(status, length) {\n  return status === 200;\n}`,

  'Credential Stuffing': `function attack(target, wordlists, engine) {\n  const creds = wordlists.fromPayloads();\n  for (const line of creds) {\n    const [user, pass] = line.split(":");\n    const req = target.request\n      .replace("§user§", user)\n      .replace("§pass§", pass);\n    engine.queue(req, line);\n  }\n}\n\nfunction isInteresting(status, length) {\n  return status !== 401 && status !== 403;\n}`,

  'Token Brute Force': `function attack(target, wordlists, engine) {\n  for (let i = 0; i < 100000; i++) {\n    const token = i.toString().padStart(6, "0");\n    const req = target.request.replace("§token§", token);\n    engine.queue(req, token);\n  }\n}\n\nfunction isInteresting(status, length) {\n  return status === 200 && length > 100;\n}`,

  'Parameter Fuzzing': `function attack(target, wordlists, engine) {\n  const params = wordlists.fromFile("params-common");\n  for (const param of params) {\n    const req = target.request.replace("§param§", param);\n    engine.queue(req, param);\n  }\n}\n\nfunction isInteresting(status, length, duration) {\n  return status !== 404;\n}`,

  'Timing Attack': `function attack(target, wordlists, engine) {\n  const payloads = wordlists.fromPayloads();\n  for (const p of payloads) {\n    const req = target.request.replace("§payload§", p);\n    engine.queue(req, p);\n  }\n}\n\nfunction isInteresting(status, length, duration) {\n  return duration > 5000;\n}`,
}

export const useTurboIntruderStore = create<TurboIntruderStore>()(
  persist(
    (set, get) => ({
      script: DEFAULT_SCRIPT,
      targetUrl: '',
      running: false,
      results: [],
      engine: 'http2_single_packet',
      concurrentConnections: 1,
      requestsPerConnection: 100,
      gateEnabled: true,
      gateName: 'race1',
      savedScripts: { ...PREBUILT_SCRIPTS },

      setScript: (s) => set({ script: s }),
      setTargetUrl: (u) => set({ targetUrl: u }),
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
        targetUrl: state.targetUrl,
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
