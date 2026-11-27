/** Scan API (ARCHITECTURE.md §9.4, SRS FR-35/FR-36/FR-47). */
import { apiFetch, ApiError } from './client'
import type { Paginated, Scan } from '../types'
import { listRepositories, listScansForRepo } from './repos'

export async function getScan(id: string): Promise<Scan> {
  return apiFetch<Scan>(`/scans/${encodeURIComponent(id)}`)
}

export async function cancelScan(id: string): Promise<Scan> {
  return apiFetch<Scan>(`/scans/${encodeURIComponent(id)}/cancel`, {
    method: 'POST',
    body: {},
  })
}

/**
 * Scan list. ARCHITECTURE §9.4 lists scans per repository only, so this
 * first tries a global GET /scans (if the backend exposes it) and falls
 * back to aggregating each repository's scan history. Newest first.
 */
export async function listAllScans(): Promise<Scan[]> {
  try {
    const data = await apiFetch<Scan[] | Paginated<Scan>>('/scans')
    const items = Array.isArray(data) ? data : (data.items ?? [])
    return sortScans(items)
  } catch (err) {
    if (!(err instanceof ApiError) || err.status !== 404) throw err
  }
  const repos = await listRepositories()
  const perRepo = await Promise.all(
    repos.map((r) => listScansForRepo(r.id).catch(() => [] as Scan[])),
  )
  const all = perRepo.flat()
  return sortScans(all)
}

function sortScans(scans: Scan[]): Scan[] {
  return [...scans].sort((a, b) =>
    (b.created_at ?? '').localeCompare(a.created_at ?? ''),
  )
}
