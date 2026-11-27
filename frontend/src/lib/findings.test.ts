import { describe, expect, it } from 'vitest'
import { filterFindings, severityCounts, sortFindingsByRisk } from './findings'
import type { Finding } from '../types/findings'

function finding(partial: Partial<Finding> & { id: string }): Finding {
  return {
    scan_id: 'scan-1',
    repository_id: 'repo-1',
    organization_id: 'org-1',
    scanner: 'osv',
    rule_id: 'GHSA-x',
    title: 'Test finding',
    description: 'd',
    severity: 'high',
    status: 'open',
    category: 'dependency',
    fingerprint: `fp-${partial.id}`,
    risk_score: 5,
    risk_band: 'medium',
    ...partial,
  }
}

describe('filterFindings', () => {
  const items = [
    finding({ id: '1', severity: 'critical', scanner: 'osv', title: 'minimist prototype pollution', risk_score: 9.03, risk_band: 'critical' }),
    finding({ id: '2', severity: 'high', scanner: 'semgrep', rule_id: 'riskscope.eval', title: 'eval() use', file_path: 'src/index.js', risk_score: 7.5, risk_band: 'high' }),
    finding({ id: '3', severity: 'medium', scanner: 'gitleaks', status: 'false_positive', title: 'Slack token', risk_score: 6.1, risk_band: 'medium' }),
  ]

  it('filters Critical + reachable-style severity exactly', () => {
    expect(filterFindings(items, { severity: 'critical' })).toHaveLength(1)
    expect(filterFindings(items, { severity: 'critical' })[0].id).toBe('1')
  })

  it('filters by engine and status', () => {
    expect(filterFindings(items, { scanner: 'semgrep' })).toHaveLength(1)
    expect(filterFindings(items, { status: 'false_positive' })).toHaveLength(1)
  })

  it('searches title, file, and rule id', () => {
    expect(filterFindings(items, { search: 'minimist' })).toHaveLength(1)
    expect(filterFindings(items, { search: 'src/index.js' })).toHaveLength(1)
    expect(filterFindings(items, { search: 'riskscope.eval' })).toHaveLength(1)
    expect(filterFindings(items, { search: 'nothing-here' })).toHaveLength(0)
  })

  it('filters by risk band', () => {
    expect(filterFindings(items, { riskBand: 'critical' })).toHaveLength(1)
    expect(filterFindings(items, { riskBand: 'high' })[0].id).toBe('2')
  })
})

describe('sortFindingsByRisk', () => {
  it('sorts risk descending and puts unscored last', () => {
    const items = [
      finding({ id: 'a', risk_score: 4.2 }),
      finding({ id: 'b', risk_score: null }),
      finding({ id: 'c', risk_score: 9.1 }),
    ]
    expect(sortFindingsByRisk(items).map((f) => f.id)).toEqual(['c', 'a', 'b'])
  })
})

describe('severityCounts', () => {
  it('counts by severity', () => {
    const items = [
      finding({ id: 'a', severity: 'high' }),
      finding({ id: 'b', severity: 'high' }),
      finding({ id: 'c', severity: 'low' }),
    ]
    expect(severityCounts(items)).toEqual({ high: 2, low: 1 })
  })
})
