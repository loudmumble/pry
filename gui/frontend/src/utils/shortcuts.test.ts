import { describe, it, expect } from 'vitest'
import { matchesCombo, parseCombo, SHORTCUTS } from './shortcuts'

const key = (k: string, mods: Partial<{ ctrlKey: boolean; metaKey: boolean; shiftKey: boolean; altKey: boolean }> = {}) =>
  ({ key: k, ctrlKey: false, metaKey: false, shiftKey: false, altKey: false, ...mods })

describe('shortcuts', () => {
  it('parses a combo', () => {
    expect(parseCombo('Ctrl+Shift+R')).toEqual({ ctrl: true, shift: true, alt: false, key: 'r' })
  })
  it('matches regardless of key case', () => {
    expect(matchesCombo(key('R', { ctrlKey: true, shiftKey: true }), 'Ctrl+Shift+R')).toBe(true)
  })
  it('treats Command as Ctrl', () => {
    expect(matchesCombo(key('k', { metaKey: true }), 'Ctrl+K')).toBe(true)
  })
  it('does not fire with extra or missing modifiers', () => {
    expect(matchesCombo(key('r', { ctrlKey: true, shiftKey: true }), 'Ctrl+R')).toBe(false)
    expect(matchesCombo(key('r'), 'Ctrl+R')).toBe(false)
    expect(matchesCombo(key('Enter', { ctrlKey: true, altKey: true }), 'Ctrl+Enter')).toBe(false)
  })
  it('has no two shortcuts on the same keys', () => {
    const combos = SHORTCUTS.map((s) => s.combo.toLowerCase())
    expect(new Set(combos).size).toBe(combos.length)
  })
})
