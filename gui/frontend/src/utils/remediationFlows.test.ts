// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { showConfirm, usePromptStore } from '../store/promptStore'
import { useReconStore } from '../store/reconStore'
import { useReportStore } from '../store/reportStore'

describe('Remediation & Wiring Flows', () => {
  beforeEach(() => {
    usePromptStore.setState({ current: null })
    useReconStore.setState({ running: false, domain: '', result: null, subdomains: [] })
    useReportStore.setState({ ciRunning: false, ciResult: null, ciError: null })
  })

  afterEach(() => {
    delete (window as unknown as Record<string, unknown>).go
  })

  it('showConfirm resolves true on confirm and false on cancel', async () => {
    const p1 = showConfirm('Regenerate CA', 'Proceed?', { danger: true })
    expect(usePromptStore.getState().current?.kind).toBe('confirm')
    usePromptStore.getState().confirm()
    expect(await p1).toBe(true)

    const p2 = showConfirm('Clear All', 'Are you sure?')
    usePromptStore.getState().cancel()
    expect(await p2).toBe(false)
  })

  it('stopRecon calls ReconStop and clears running state', async () => {
    const reconStop = vi.fn(async () => {})
    ;(window as unknown as Record<string, unknown>).go = { main: { App: { ReconStop: reconStop } } }
    useReconStore.setState({ running: true })

    await useReconStore.getState().stopRecon()

    expect(reconStop).toHaveBeenCalledTimes(1)
    expect(useReconStore.getState().running).toBe(false)
  })

  it('stopCI calls CIStop and clears ciRunning state', async () => {
    const ciStop = vi.fn(async () => {})
    ;(window as unknown as Record<string, unknown>).go = { main: { App: { CIStop: ciStop } } }
    useReportStore.setState({ ciRunning: true })

    await useReportStore.getState().stopCI()

    expect(ciStop).toHaveBeenCalledTimes(1)
    expect(useReportStore.getState().ciRunning).toBe(false)
  })
})
