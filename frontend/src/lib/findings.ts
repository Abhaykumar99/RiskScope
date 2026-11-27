/** Client-side finding filtering/sorting (SRS FR-32, FR-29).
 *  The API already returns risk-ordered pages; these helpers power the
 *  in-page filters and are unit-tested (the API stays authoritative). */
import type { Finding } from '../types/findings'

export interface ExplorerFilters {
  severity?: string
  riskBand?: string
  scanner?: string
  status?: string
  reachability?: string
  search?: string
}

export function filterFindings(findings: Finding[], filters: ExplorerFilters): Finding[] {
  const q = (filters.search ?? '').trim().toLowerCase()
  return findings.filter((f) => {
    if (filters.severity && f.severity !== filters.severity) return false
    if (filters.riskBand && (f.risk_band ?? 'unscored') !== filters.riskBand) return false
    if (filters.scanner && f.scanner !== filters.scanner) return false
    if (filters.status && f.status !== filters.status) return false
    if (q) {
      const hay = `${f.title} ${f.file_path ?? ''} ${f.rule_id}`.toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })
}

export function sortFindingsByRisk(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => (b.risk_score ?? -1) - (a.risk_score ?? -1))
}

export function severityCounts(findings: Finding[]): Record<string, number> {
  const counts: Record<string, number> = {}
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1
  return counts
}
