import { describe, expect, it } from 'vitest'
import {
  formatBytes,
  isGitHubUrlValid,
  isPasswordValid,
  parseGitHubUrl,
} from './validation'

describe('password policy (SRS FR-02)', () => {
  it('accepts a password meeting all five rules', () => {
    expect(isPasswordValid('Str0ng!Pass')).toBe(true)
  })

  it('rejects passwords that are too short', () => {
    expect(isPasswordValid('Aa1!aaaa')).toBe(false)
  })

  it.each([
    ['nouppercase1!', 'missing uppercase'],
    ['NOLOWERCASE1!', 'missing lowercase'],
    ['NoDigitsHere!', 'missing digit'],
    ['NoSpecial123', 'missing special character'],
  ])('rejects %s (%s)', (pw) => {
    expect(isPasswordValid(pw)).toBe(false)
  })
})

describe('GitHub URL validation (SRS FR-08)', () => {
  it('accepts a plain public repo URL', () => {
    expect(parseGitHubUrl('https://github.com/facebook/react')).toEqual({
      owner: 'facebook',
      repo: 'react',
    })
  })

  it('accepts a trailing slash and .git suffix', () => {
    expect(parseGitHubUrl('https://github.com/facebook/react.git')).toEqual({
      owner: 'facebook',
      repo: 'react',
    })
    expect(parseGitHubUrl('https://github.com/facebook/react/')).toEqual({
      owner: 'facebook',
      repo: 'react',
    })
  })

  it.each([
    'http://github.com/facebook/react',
    'https://gitlab.com/facebook/react',
    'https://github.com/facebook',
    'https://github.com/',
    'github.com/facebook/react',
    'https://github.com/facebook/react/issues',
    '',
  ])('rejects %s', (url) => {
    expect(isGitHubUrlValid(url)).toBe(false)
    expect(parseGitHubUrl(url)).toBeNull()
  })
})

describe('formatBytes', () => {
  it('formats the 200 MB ZIP limit', () => {
    expect(formatBytes(200 * 1024 * 1024)).toBe('200.0 MB')
  })
  it('formats small files', () => {
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(2048)).toBe('2.0 KB')
  })
})
