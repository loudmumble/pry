// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react'
import { AiSecurityToolsDrawer } from './AiSecurityToolsDrawer'
import { useAiStore } from '../../store/aiStore'
import { useScannerStore } from '../../store/scannerStore'

describe('AiSecurityToolsDrawer payload wiring', () => {
  const mockApp = {
    AiAnalyzeTraffic: vi.fn().mockResolvedValue({ ok: true }),
    AiDiscoverChains: vi.fn().mockResolvedValue({ chains: [] }),
    AiTriageFinding: vi.fn().mockResolvedValue({ adjusted_severity: 'High' }),
    AiGeneratePayloads: vi.fn().mockResolvedValue(['p1']),
    AiGenerateWAFBypasses: vi.fn().mockResolvedValue({ bypasses: [] }),
    AiGenerateRemediation: vi.fn().mockResolvedValue({ summary: 'fix' }),
    AiListTraces: vi.fn().mockResolvedValue([]),
  }

  afterEach(() => {
    cleanup()
  })

  beforeEach(() => {
    vi.clearAllMocks()
    ;(window as unknown as { go?: unknown }).go = { main: { App: mockApp } }
    useAiStore.setState({ selectedProvider: 'openai' })
    useScannerStore.setState({ findings: [], selectedFinding: null })
  })

  it('sends target_url for AiGeneratePayloads and waf_product for AiGenerateWAFBypasses', async () => {
    render(<AiSecurityToolsDrawer onClose={() => {}} />)

    fireEvent.click(screen.getByText('Payloads'))
    fireEvent.change(screen.getByPlaceholderText('Target URL (optional)'), {
      target: { value: 'https://target.test/search' },
    })
    fireEvent.click(screen.getByText('Run'))

    await waitFor(() => expect(mockApp.AiGeneratePayloads).toHaveBeenCalledTimes(1))
    expect(mockApp.AiGeneratePayloads).toHaveBeenCalledWith('openai', {
      vuln_type: 'xss',
      target_url: 'https://target.test/search',
      parameter: 'q',
    })

    fireEvent.click(screen.getByText('WAF Bypass'))
    fireEvent.click(screen.getByText('Run'))

    await waitFor(() => expect(mockApp.AiGenerateWAFBypasses).toHaveBeenCalledTimes(1))
    expect(mockApp.AiGenerateWAFBypasses).toHaveBeenCalledWith(
      'openai',
      expect.objectContaining({
        waf_product: 'Cloudflare',
        target_url: 'https://target.test/search',
      }),
    )
  })

  it('sends nested finding object for AiGenerateRemediation and AiTriageFinding', async () => {
    render(<AiSecurityToolsDrawer onClose={() => {}} />)

    fireEvent.click(screen.getByText('Remediation'))
    fireEvent.click(screen.getByText('Run'))
    await waitFor(() => expect(mockApp.AiGenerateRemediation).toHaveBeenCalledTimes(1))
    expect(mockApp.AiGenerateRemediation).toHaveBeenCalledWith(
      'openai',
      expect.objectContaining({
        finding: expect.objectContaining({ check_name: 'xss' }),
      }),
    )

    fireEvent.click(screen.getByText('Triage'))
    fireEvent.click(screen.getByText('Run'))
    await waitFor(() => expect(mockApp.AiTriageFinding).toHaveBeenCalledTimes(1))
    expect(mockApp.AiTriageFinding).toHaveBeenCalledWith(
      'openai',
      expect.objectContaining({
        finding: expect.objectContaining({ check_name: 'xss' }),
      }),
    )
  })
})
