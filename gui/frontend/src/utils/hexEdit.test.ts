import { describe, it, expect } from 'vitest'
import { bytesToText, textToBytes, setByte, setNibble, insertByte, deleteByte, hexDigit, printable } from './hexEdit'

describe('hexEdit', () => {
  it('round-trips text, including NUL and CRLF', () => {
    const text = 'GET /a\u0000b HTTP/1.1\r\nHost: x\r\n\r\n€'
    expect(bytesToText(textToBytes(text))).toBe(text)
  })
  it('rejects bytes that are not UTF-8', () => {
    expect(bytesToText(new Uint8Array([0x41, 0xff]))).toBe(null)
    expect(bytesToText(new Uint8Array([0xe2, 0x82]))).toBe(null)
  })
  it('writes nibbles', () => {
    const b = new Uint8Array([0x41])
    expect(Array.from(setNibble(b, 0, true, 0x2))).toEqual([0x21])
    expect(Array.from(setNibble(b, 0, false, 0xf))).toEqual([0x4f])
    expect(Array.from(b)).toEqual([0x41])
  })
  it('inserts and deletes without touching the original', () => {
    const b = new Uint8Array([1, 2, 3])
    expect(Array.from(insertByte(b, 1, 9))).toEqual([1, 9, 2, 3])
    expect(Array.from(insertByte(b, 99))).toEqual([1, 2, 3, 0])
    expect(Array.from(deleteByte(b, 0))).toEqual([2, 3])
    expect(Array.from(deleteByte(b, 5))).toEqual([1, 2, 3])
    expect(Array.from(setByte(b, 2, 0x1ff))).toEqual([1, 2, 0xff])
    expect(Array.from(b)).toEqual([1, 2, 3])
  })
  it('parses hex digits and printable characters', () => {
    expect(hexDigit('F')).toBe(15)
    expect(hexDigit('g')).toBe(-1)
    expect(hexDigit('Enter')).toBe(-1)
    expect(printable(0x41)).toBe('A')
    expect(printable(0)).toBe('.')
  })
})
