/** Findings API (SRS FR-32–FR-34, FR-27). */
import { apiFetch } from './client'
import type { Paginated } from '../types'
import type { Finding, FindingDetail } from '../types/findings'

export interface FindingFilters {
  severity?: string
  scanner?: string
  status?: string
  search?: string
  page?: number
  size?: number
}

function query(params: Record<string, string | number | undefined>): string {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== '') q.set(k, String(v))
  }
  const s = q.toString()
  return s ? `?${s}` : ''
}

export async function listScanFindings(
  scanId: string,
  filters: FindingFilters = {},
): Promise<Paginated<Finding>> {
  return apiFetch<Paginated<Finding>>(
    `/scans/${encodeURIComponent(scanId)}/findings${query({
      page: filters.page ?? 1,
      size: filters.size ?? 50,
      severity: filters.severity,
      scanner: filters.scanner,
    })}`,
  )
}

export async function listOrgFindings(
  orgId: string,
  filters: FindingFilters = {},
): Promise<Paginated<Finding>> {
  return apiFetch<Paginated<Finding>>(
    `/organizations/${encodeURIComponent(orgId)}/findings${query({
      page: filters.page ?? 1,
      size: filters.size ?? 50,
      severity: filters.severity,
      scanner: filters.scanner,
      finding_status: filters.status,
      search: filters.search,
    })}`,
  )
}

export async function getFinding(id: string): Promise<FindingDetail> {
  return apiFetch<FindingDetail>(`/findings/${encodeURIComponent(id)}`)
}

export async function triageFinding(
  id: string,
  status: string,
  triageNote?: string,
): Promise<FindingDetail> {
  return apiFetch<FindingDetail>(`/findings/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: { status, triage_note: triageNote ?? undefined },
  })
}
