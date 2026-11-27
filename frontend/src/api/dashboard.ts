/** Dashboard + reports API (SRS FR-31, FR-37, FR-38). */
import { API_BASE, apiFetch } from './client'
import { getAccessToken } from './client'
import type { DashboardData, ReportInfo } from '../types/findings'

export async function listMyOrganizations(): Promise<{ id: string; name: string }[]> {
  const data = await apiFetch<{ id: string; name: string }[] | { items: { id: string; name: string }[] }>(
    '/organizations',
  )
  return Array.isArray(data) ? data : (data.items ?? [])
}

export async function getDashboard(orgId: string): Promise<DashboardData> {
  return apiFetch<DashboardData>(`/organizations/${encodeURIComponent(orgId)}/dashboard`)
}

export async function generateReport(
  scanId: string,
  format: 'pdf' | 'json',
): Promise<ReportInfo> {
  return apiFetch<ReportInfo>(`/scans/${encodeURIComponent(scanId)}/reports`, {
    method: 'POST',
    body: { format },
  })
}

export async function listReports(scanId: string): Promise<ReportInfo[]> {
  const data = await apiFetch<{ total: number; items: ReportInfo[] }>(
    `/scans/${encodeURIComponent(scanId)}/reports`,
  )
  return data.items ?? []
}

/** Download a report as a browser file (uses the bearer token directly —
 *  apiFetch returns JSON, so downloads go through fetch here). */
export async function downloadReport(report: ReportInfo): Promise<void> {
  const token = getAccessToken()
  const res = await fetch(`${API_BASE}/reports/${encodeURIComponent(report.id)}/download`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  })
  if (!res.ok) throw new Error(`Download failed (${res.status})`)
  const blob = await res.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `riskscope-report-${report.scan_id}.${report.format}`
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}
