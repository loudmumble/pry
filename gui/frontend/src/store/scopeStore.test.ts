// @vitest-environment jsdom
import { describe, it, expect, beforeEach, vi } from 'vitest'
import { useScopeStore } from './scopeStore'

describe('scopeStore', () => {
  beforeEach(() => {
    useScopeStore.setState({
      includeRules: [],
      excludeRules: [],
      enforced: false,
      loading: false,
    })
  })

  it('fetchScope loads includeRules, excludeRules, and enforced from Wails backend', async () => {
    const mockApp = {
      GetScopePatterns: vi.fn().mockResolvedValue(['^https://api\\.example\\.com/']),
      GetScopeExcludePatterns: vi.fn().mockResolvedValue(['^https://static\\.example\\.com/']),
      GetScopeEnforced: vi.fn().mockResolvedValue(true),
    }
    ;(window as unknown as { go?: unknown }).go = { main: { App: mockApp } }

    await useScopeStore.getState().fetchScope()
    const state = useScopeStore.getState()
    expect(state.includeRules).toEqual(['^https://api\\.example\\.com/'])
    expect(state.excludeRules).toEqual(['^https://static\\.example\\.com/'])
    expect(state.enforced).toBe(true)
    expect(state.loading).toBe(false)
  })

  it('addToScope and excludeFromScope build escaped host regex rules', () => {
    const mockApp = {
      SetScopePatterns: vi.fn().mockResolvedValue(undefined),
      SetScopeExcludePatterns: vi.fn().mockResolvedValue(undefined),
    }
    ;(window as unknown as { go?: unknown }).go = { main: { App: mockApp } }

    useScopeStore.getState().addToScope('https://app.target.test/login')
    useScopeStore.getState().excludeFromScope('https://cdn.target.test/app.js')

    const state = useScopeStore.getState()
    expect(state.includeRules).toContain('^https?://app\\.target\\.test/')
    expect(state.excludeRules).toContain('^https?://cdn\\.target\\.test/')
  })
})
