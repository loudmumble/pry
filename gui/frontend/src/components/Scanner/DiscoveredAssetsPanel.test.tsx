// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react'
import { DiscoveredAssetsPanel } from './DiscoveredAssetsPanel'
import { useIntruderStore } from '../../store/intruderStore'

describe('DiscoveredAssetsPanel', () => {
  beforeEach(() => {
    ;(window as unknown as Record<string, unknown>).go = {
      main: {
        App: {
          GetDiscoveredAssets: vi.fn(async () => ({
            host: 'api.example.com',
            endpoints: ['/api/v2/admin/export'],
            params: ['account_id', 'debug_mode', 'tenant_id'],
            secrets: [{ type: 'api-key', severity: 'high', url: 'https://api.example.com/app.js', evidence: 'AIza...', description: 'key' }],
          })),
          ClearDiscoveredAssets: vi.fn(async () => {}),
        },
      },
    }
  })

  afterEach(() => {
    cleanup()
    delete (window as unknown as Record<string, unknown>).go
  })

  it('loads discovered params/routes and sends params directly into Intruder payload set', async () => {
    render(<DiscoveredAssetsPanel />)

    await waitFor(() => {
      expect(screen.getByText('account_id')).toBeTruthy()
      expect(screen.getByText('/api/v2/admin/export')).toBeTruthy()
    })

    fireEvent.click(screen.getByRole('button', { name: /Params → Intruder/i }))
    const payloadText = useIntruderStore.getState().payloadSets[0].payloads
    expect(payloadText).toBe('account_id\ndebug_mode\ntenant_id')
  })
})
