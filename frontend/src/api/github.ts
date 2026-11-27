/** GitHub connection API (SRS FR-09 / UC-04).
 *
 *  GET /github/repos is the assumed endpoint for "repositories this user
 *  can access" — it is not in ARCHITECTURE §9, so the caller treats a
 *  404/501 as "not available yet" and shows the Connect GitHub state
 *  instead of a fake list. Never fabricate repositories.
 */
import { apiFetch, ApiError } from './client'
import type { GitHubRepo } from '../types'

export async function listGitHubRepos(): Promise<GitHubRepo[] | null> {
  try {
    const data = await apiFetch<GitHubRepo[] | { items: GitHubRepo[] }>(
      '/github/repos',
    )
    return Array.isArray(data) ? data : (data.items ?? [])
  } catch (err) {
    if (err instanceof ApiError && (err.status === 404 || err.status === 501)) {
      return null
    }
    throw err
  }
}

export async function listSessions(): Promise<
  import('../types').Session[] | null
> {
  try {
    const data = await apiFetch<
      import('../types').Session[] | { items: import('../types').Session[] }
    >('/auth/sessions')
    return Array.isArray(data) ? data : (data.items ?? [])
  } catch (err) {
    if (err instanceof ApiError && (err.status === 404 || err.status === 501)) {
      return null
    }
    throw err
  }
}

export async function revokeSession(sessionId: string): Promise<void> {
  await apiFetch<void>(`/auth/sessions/${encodeURIComponent(sessionId)}`, {
    method: 'DELETE',
  })
}
