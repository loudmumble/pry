// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { useComparerStore } from '../store/comparerStore'
import { useDecoderStore, createDecoderRow } from '../store/decoderStore'
import { useIntruderStore } from '../store/intruderStore'
import { useSequencerStore } from '../store/sequencerStore'
import { useAiStore } from '../store/aiStore'
import { showPrompt, usePromptStore } from '../store/promptStore'

describe('Send to X persistent store flows', () => {
  beforeEach(() => {
    useComparerStore.getState().clear()
    useDecoderStore.setState({ text: '', rows: [createDecoderRow()], smartInput: '', hashInput: '' })
    useSequencerStore.setState({
      mode: 'manual',
      manualInput: '',
      captureUrl: '',
      captureLocation: 'cookie',
      captureLocationName: 'session',
      pendingCapture: null,
    })
  })

  afterEach(() => {
    delete (window as unknown as Record<string, unknown>).go
  })

  it('Send to Comparer fills Pane A then Pane B then shifts B→A across tab unmounts', () => {
    useComparerStore.getState().send('REQ_1')
    expect(useComparerStore.getState().textA).toBe('REQ_1')
    expect(useComparerStore.getState().textB).toBe('')

    useComparerStore.getState().send('REQ_2')
    expect(useComparerStore.getState().textA).toBe('REQ_1')
    expect(useComparerStore.getState().textB).toBe('REQ_2')

    useComparerStore.getState().send('REQ_3')
    expect(useComparerStore.getState().textA).toBe('REQ_2')
    expect(useComparerStore.getState().textB).toBe('REQ_3')
  })

  it('Send to Decoder populates first empty row and prepends subsequent sends persistently', () => {
    useDecoderStore.getState().setText('YWJj')
    expect(useDecoderStore.getState().rows).toHaveLength(1)
    expect(useDecoderStore.getState().rows[0].input).toBe('YWJj')

    useDecoderStore.getState().setText('ZGVm')
    expect(useDecoderStore.getState().rows).toHaveLength(2)
    expect(useDecoderStore.getState().rows[0].input).toBe('ZGVm')
    expect(useDecoderStore.getState().rows[1].input).toBe('YWJj')
  })

  it('Send to Intruder auto-marks payload positions when none exist', () => {
    const raw = 'GET /search?q=hello HTTP/1.1\r\nHost: example.com\r\n\r\n'
    useIntruderStore.getState().setTemplateFromRequest(raw, 'https')
    const state = useIntruderStore.getState()
    expect(state.template).toContain('§hello§')
    expect(state.targetHost).toBe('example.com')
    expect(state.targetPort).toBe(443)
  })

  it('Send to Sequencer immediately persists capture target in store', () => {
    useSequencerStore.getState().setPendingCapture({
      url: 'https://app.example.com/login',
      location: 'cookie',
      name: 'JSESSIONID',
    })
    const state = useSequencerStore.getState()
    expect(state.mode).toBe('capture')
    expect(state.captureUrl).toBe('https://app.example.com/login')
    expect(state.captureLocation).toBe('cookie')
    expect(state.captureLocationName).toBe('JSESSIONID')
  })

  it('Send to AI loads saved provider config on cold start before invoking AiChat', async () => {
    const aiChat = vi.fn(async () => {})
    const aiGetConfig = vi.fn(async () => ({
      active_provider: 'anthropic',
      providers: {
        anthropic: { api_key: 'sk-test', model: 'claude-3-7-sonnet', base_url: '' },
      },
      auto_investigate: false,
      auto_investigate_min_sev: 'high',
    }))

    ;(window as unknown as Record<string, unknown>).go = {
      main: { App: { AiChat: aiChat, AiGetConfig: aiGetConfig } },
    }
    useAiStore.setState({
      config: null,
      selectedProvider: 'ollama',
      selectedModel: 'auto',
      messages: [],
      error: null,
    })

    await useAiStore.getState().sendWithContext('Analyze', 'GET / HTTP/1.1')

    expect(aiGetConfig).toHaveBeenCalledTimes(1)
    expect(aiChat).toHaveBeenCalledWith(
      'anthropic',
      'claude-3-7-sonnet',
      expect.stringContaining('GET / HTTP/1.1'),
      expect.any(Array),
    )
  })

  it('showPrompt resolves submitted value and null on cancel', async () => {
    const p1 = showPrompt('Title', 'Enter value', '30')
    const cur = usePromptStore.getState().current
    expect(cur?.kind === 'prompt' ? cur.defaultValue : undefined).toBe('30')
    usePromptStore.getState().submit('45')
    expect(await p1).toBe('45')

    const p2 = showPrompt('Title', 'Enter value', '30')
    usePromptStore.getState().cancel()
    expect(await p2).toBeNull()
  })
})
