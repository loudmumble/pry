import { describe, it, expect, vi, beforeEach } from 'vitest'

// Mock the Wails bridge so the store can be exercised headlessly.
vi.mock('../../wailsjs/go/main/App', () => ({
  StartIntruderAttack: vi.fn(async () => 'atk-new'),
  StopIntruderAttack: vi.fn(async () => {}),
  GetIntruderResult: vi.fn(),
  CleanupIntruderResults: vi.fn(async () => {}),
}))
vi.mock('./wailsEnv', () => ({ isWailsReady: () => true }))

import { useIntruderStore, type IntruderResult } from './intruderStore'
import { GetIntruderResult } from '../../wailsjs/go/main/App'

const sampleResult = (id: number): IntruderResult => ({
  id,
  payload: `p${id}`,
  status: 200,
  error: '',
  length: 10,
  duration_ms: 5,
})

beforeEach(() => {
  vi.clearAllMocks()
  useIntruderStore.setState({ results: [], progress: 0, attackId: null, selectedResult: null, isRunning: false })
})

describe('intruderStore', () => {
  // Regression lock: completing an attack must NOT clear attackId, or result
  // rows become un-fetchable (the detail pane spins forever).
  it('retains attackId when the attack completes', () => {
    useIntruderStore.setState({ attackId: 'atk-123', isRunning: true })
    useIntruderStore.getState().setIsRunning(false)
    expect(useIntruderStore.getState().attackId).toBe('atk-123')
    expect(useIntruderStore.getState().isRunning).toBe(false)
  })

  it('addResult appends the row and advances progress', async () => {
    const s = useIntruderStore.getState()
    s.addResult(sampleResult(1))
    s.addResult(sampleResult(2))
    await new Promise((r) => setTimeout(r, 30))
    const after = useIntruderStore.getState()
    expect(after.results.map((r) => r.id)).toEqual([1, 2])
    expect(after.progress).toBe(2)
  })

  // Regression lock: when a row's detail was FIFO-evicted on a huge attack,
  // GetIntruderResult returns null — the store must still resolve to a defined
  // request on selectedResult so the detail pane shows a note instead of spinning forever.
  it('fetchResultDetail resolves a defined request even when detail was evicted', async () => {
    useIntruderStore.setState({ results: [sampleResult(7)], selectedResult: sampleResult(7) })
    ;(GetIntruderResult as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(null)

    await useIntruderStore.getState().fetchResultDetail('atk-1', 7)

    const selected = useIntruderStore.getState().selectedResult
    expect(selected?.id).toBe(7)
    expect(selected?.request).toBeDefined()
    expect(selected?.request).toContain('not kept')
  })

  it('fetchResultDetail populates request/response when detail exists', async () => {
    useIntruderStore.setState({ results: [sampleResult(8)], selectedResult: sampleResult(8) })
    ;(GetIntruderResult as unknown as ReturnType<typeof vi.fn>).mockResolvedValue({
      request: 'GET / HTTP/1.1',
      response: 'HTTP/1.1 200 OK',
    })

    await useIntruderStore.getState().fetchResultDetail('atk-1', 8)

    const selected = useIntruderStore.getState().selectedResult
    expect(selected?.id).toBe(8)
    expect(selected?.request).toBe('GET / HTTP/1.1')
    expect(selected?.response).toBe('HTTP/1.1 200 OK')
  })
})
