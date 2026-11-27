// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach } from 'vitest'

vi.mock('./wailsEnv', () => ({ isWailsReady: () => true }))

import { useBountyStore, type BountyHuntResult } from './bountyStore'

const richResult: BountyHuntResult = {
  available: true,
  status: 'completed',
  target_name: 'acme',
  duration: '2m30s',
  counts: {
    status: 'completed', duration: '2m30s', crawled_urls: 12,
    raw_findings: 5, validated_findings: 2, critiqued_findings: 1, reports: 1, submissions: 0,
  },
  critiqued_findings: [{
    check_name: 'sqli-error', severity: 'high', cvss: 8.2, confidence: 'firm',
    url: 'https://acme.test/item?id=1', parameter: 'id', evidence: 'SQL error',
    description: 'SQL injection', remediation: 'parameterize', raw_request: '', raw_response: '',
    validated: true, validator_id: 'sqli-time', validator_evidence: 'delayed 5s', validator_confidence: 0.95,
    reproduced: true, critique_evidence: 'reproduced via curl', critique_notes: '',
    poc: { curl_command: "curl 'https://acme.test/item?id=1'", steps: ['send payload'], impact: 'data exfil', remediation: 'parameterize', critique_verified: true },
  }],
  validated_findings: [],
  raw_findings: [],
  reports: [{
    program_id: 'acme', title: 'SQLi in item id', severity: 'high', vuln_type: 'CWE-89',
    description: 'desc', steps_to_reproduce: ['step 1'], impact: 'impact', poc: 'curl ...', has_validator_proof: true,
  }],
  submissions: [],
}

function setApp(app: Record<string, unknown>) {
  ;(window as unknown as { go: { main: { App: unknown } } }).go = { main: { App: app } }
}

beforeEach(() => {
  useBountyStore.setState({ huntResult: null, huntSummary: null, huntRunning: false })
})

describe('bountyStore.loadResult', () => {
  it('loads the full structured result when available', async () => {
    setApp({ GetBountyResult: vi.fn(async () => richResult) })
    await useBountyStore.getState().loadResult()
    const r = useBountyStore.getState().huntResult
    expect(r).not.toBeNull()
    expect(r?.critiqued_findings[0].poc?.curl_command).toContain('curl')
    expect(r?.reports[0].title).toBe('SQLi in item id')
  })

  it('ignores an unavailable result (no hunt run)', async () => {
    setApp({ GetBountyResult: vi.fn(async () => ({ available: false, status: 'idle' })) })
    await useBountyStore.getState().loadResult()
    expect(useBountyStore.getState().huntResult).toBeNull()
  })

  it('does not throw when the binding is missing', async () => {
    setApp({})
    await expect(useBountyStore.getState().loadResult()).resolves.toBeUndefined()
    expect(useBountyStore.getState().huntResult).toBeNull()
  })

  it('clearHunt resets the result', () => {
    useBountyStore.setState({ huntResult: richResult })
    useBountyStore.getState().clearHunt()
    expect(useBountyStore.getState().huntResult).toBeNull()
  })
})

describe('bountyStore hunt lifecycle', () => {
  beforeEach(() => {
    useBountyStore.setState({ huntRunning: false, huntStopping: false, huntError: null, huntSteps: [] })
  })

  it('reports why a hunt did not start instead of failing silently', async () => {
    setApp({ StartBountyHunt: vi.fn(async () => { throw new Error('a hunt is already running') }) })
    const started = await useBountyStore.getState().startHunt('t1', true, false, 'deep', 'm1', 'm2')
    expect(started).toBe(false)
    expect(useBountyStore.getState().huntRunning).toBe(false)
    expect(useBountyStore.getState().huntError).toContain('already running')
  })

  it('keeps the hunt marked as running until the backend confirms the stop', async () => {
    const stop = vi.fn(async () => {})
    setApp({ StartBountyHunt: vi.fn(async () => {}), StopBountyHunt: stop })
    expect(await useBountyStore.getState().startHunt('t1', true, false, 'deep', 'm1', 'm2')).toBe(true)
    useBountyStore.getState().stopHunt()
    expect(stop).toHaveBeenCalled()
    expect(useBountyStore.getState().huntRunning).toBe(true)
    expect(useBountyStore.getState().huntStopping).toBe(true)
  })

  it('recovers from a hunt that finished while no one was listening', async () => {
    useBountyStore.setState({ huntRunning: true })
    setApp({ GetBountyHuntStatus: vi.fn(async () => 'idle'), GetBountyResult: vi.fn(async () => richResult) })
    await useBountyStore.getState().syncHuntStatus()
    expect(useBountyStore.getState().huntRunning).toBe(false)
    expect(useBountyStore.getState().huntResult?.target_name).toBe('acme')
  })

  it('picks up a hunt that is already running in the backend', async () => {
    setApp({ GetBountyHuntStatus: vi.fn(async () => 'scan') })
    await useBountyStore.getState().syncHuntStatus()
    expect(useBountyStore.getState().huntRunning).toBe(true)
  })
})
