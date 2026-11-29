import { describe, it, expect } from 'vitest'
import { MATCH_REPLACE_TARGETS, matchReplaceError, targetLabel } from './matchReplace'

describe('match/replace targets', () => {
  it('only offers targets the backend applies', () => {
    const backend = ['request_header', 'request_body', 'request_url', 'response_header', 'response_body',
      'request_first_line', 'request_header_add', 'response_header_add', 'request_header_remove', 'response_header_remove']
    expect(MATCH_REPLACE_TARGETS.map((t) => t.value).sort()).toEqual(backend.sort())
  })
  it('validates per target', () => {
    expect(matchReplaceError({ target: 'request', match: 'a' })).toBe('Unknown target "request"')
    expect(matchReplaceError({ target: 'request_body', match: '' })).toBe('A rule needs something to match')
    expect(matchReplaceError({ target: 'request_body', match: '(', is_regex: true })?.startsWith('Match is not a valid')).toBe(true)
    expect(matchReplaceError({ target: 'request_header_add', replace: 'nocolon' })).toBe('Write the header to add as "Name: value"')
    expect(matchReplaceError({ target: 'request_header_add', replace: 'X-A: 1' })).toBe(null)
    expect(matchReplaceError({ target: 'response_header_remove', match: 'Server' })).toBe(null)
  })
  it('labels a rule saved with an unknown target as not applied', () => {
    expect(targetLabel('both')).toBe('both (not applied)')
  })
})
