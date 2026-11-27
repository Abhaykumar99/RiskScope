/** Repository + scan API (ARCHITECTURE.md §9.3–§9.4, SRS §3.2, FR-35/FR-36).
 *
 *  Repositories are org-scoped in ARCHITECTURE §9.3:
 *  GET/POST /organizations/{org_id}/repositories. If the current user has
 *  no organisation (or the backend exposes the shorter /repos routes from
 *  SRS §6.2), the client falls back to /repos.
 */
import { apiFetch, ApiError } from './client'
import type { Paginated, Repository, Scan } from '../types'

export interface SubmitUrlInput {
  url: string
  subdirectory?: string
}

export interface SubmitZipInput {
  file: File
  subdirectory?: string
}

function asList<T>(data: unknown): T[] {
  if (Array.isArray(data)) return data as T[]
  if (data && typeof data === 'object' && Array.isArray((data as Paginated<T>).items)) {
    return (data as Paginated<T>).items
  }
  return []
}

export async function listRepositories(orgId?: string): Promise<Repository[]> {
  if (orgId) {
    try {
      const data = await apiFetch<Repository[] | Paginated<Repository>>(
        `/organizations/${encodeURIComponent(orgId)}/repositories`,
      )
      return asList<Repository>(data)
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        // fall through to the short route
      } else {
        throw err
      }
    }
  }
  const data = await apiFetch<Repository[] | Paginated<Repository>>('/repos')
  return asList<Repository>(data)
}

export async function createRepositoryFromUrl(
  input: SubmitUrlInput,
  orgId?: string,
): Promise<Repository> {
  const body = {
    source_type: 'github_public',
    url: input.url,
    subdirectory: input.subdirectory || undefined,
  }
  const path = orgId
    ? `/organizations/${encodeURIComponent(orgId)}/repositories`
    : '/repos'
  return apiFetch<Repository>(path, { method: 'POST', body })
}

export async function createRepositoryFromZip(
  input: SubmitZipInput,
  orgId?: string,
): Promise<Repository> {
  const form = new FormData()
  form.append('file', input.file)
  form.append('source_type', 'zip')
  if (input.subdirectory) form.append('subdirectory', input.subdirectory)
  const path = orgId
    ? `/organizations/${encodeURIComponent(orgId)}/repositories`
    : '/repos'
  return apiFetch<Repository>(path, { method: 'POST', body: form })
}

/** Submit a private GitHub repo the user picked from the connected list. */
export async function createRepositoryFromGitHubRepo(
  fullName: string,
  orgId?: string,
): Promise<Repository> {
  const body = {
    source_type: 'github_private',
    url: `https://github.com/${fullName}`,
  }
  const path = orgId
    ? `/organizations/${encodeURIComponent(orgId)}/repositories`
    : '/repos'
  return apiFetch<Repository>(path, { method: 'POST', body })
}

export async function getRepository(id: string): Promise<Repository> {
  return apiFetch<Repository>(`/repositories/${encodeURIComponent(id)}`)
}

export async function deleteRepository(id: string): Promise<void> {
  await apiFetch<void>(`/repositories/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  })
}

export async function listScansForRepo(repoId: string): Promise<Scan[]> {
  const data = await apiFetch<Scan[] | Paginated<Scan>>(
    `/repositories/${encodeURIComponent(repoId)}/scans`,
  )
  return asList<Scan>(data)
}

export async function startScan(repoId: string): Promise<Scan> {
  return apiFetch<Scan>(`/repositories/${encodeURIComponent(repoId)}/scans`, {
    method: 'POST',
    body: {},
  })
}
