import { describe, it, expect } from 'vitest'
import { isAutoModel, autoFor, describeModel, fetchModelChoices } from './aiModels'

describe('aiModels', () => {
  it('recognises automatic settings', () => {
    expect(isAutoModel('')).toBe(true)
    expect(isAutoModel('auto')).toBe(true)
    expect(isAutoModel('AUTO:coder')).toBe(true)
    expect(isAutoModel('qwen3:8b')).toBe(false)
    expect(isAutoModel(undefined)).toBe(true)
  })
  it('builds role values', () => {
    expect(autoFor('')).toBe('auto')
    expect(autoFor('critique')).toBe('auto:critique')
  })
  it('describes settings', () => {
    expect(describeModel('auto:coder', 'qwen3-coder:30b')).toBe('Auto (qwen3-coder:30b)')
    expect(describeModel('gpt-5')).toBe('gpt-5')
  })
  it('reports a missing backend instead of inventing models', async () => {
    const c = await fetchModelChoices('ollama', 'coder')
    expect(c.models).toEqual([])
    expect(c.error).toBeTruthy()
  })
})
