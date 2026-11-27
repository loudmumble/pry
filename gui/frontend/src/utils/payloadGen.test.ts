import { describe, it, expect } from 'vitest'
import { payloadLines, numberRange } from './payloadGen'

describe('payloadLines', () => {
  it('keeps leading and trailing spaces, drops line endings and blank lines', () => {
    expect(payloadLines("a \r\n' OR 1=1 -- \n\n b")).toEqual(['a ', "' OR 1=1 -- ", ' b'])
  })
})

describe('numberRange', () => {
  it('counts up and down', () => {
    expect(numberRange(1, 3, 1)).toEqual(['1', '2', '3'])
    expect(numberRange(3, 1, 1)).toEqual(['3', '2', '1'])
  })
  it('does not drift on fractional steps', () => {
    expect(numberRange(0, 0.3, 0.1)).toEqual(['0.0', '0.1', '0.2', '0.3'])
  })
  it('formats and pads', () => {
    expect(numberRange(254, 256, 1, 'hex', 4)).toEqual(['00fe', '00ff', '0100'])
  })
  it('returns nothing for a zero step', () => {
    expect(numberRange(1, 3, 0)).toEqual([])
  })
})
