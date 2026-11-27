/** Client-side validation helpers (SRS FR-02, FR-08, FR-10).
 *  These mirror the server-side rules; the backend is authoritative. */

export interface PasswordCheck {
  label: string
  ok: boolean
}

export function passwordChecks(password: string): PasswordCheck[] {
  return [
    { label: 'At least 10 characters', ok: password.length >= 10 },
    { label: 'At least one uppercase letter (A–Z)', ok: /[A-Z]/.test(password) },
    { label: 'At least one lowercase letter (a–z)', ok: /[a-z]/.test(password) },
    { label: 'At least one digit (0–9)', ok: /\d/.test(password) },
    {
      label: 'At least one special character (e.g. ! @ # $ %)',
      ok: /[^A-Za-z0-9]/.test(password),
    },
  ]
}

export function isPasswordValid(password: string): boolean {
  return passwordChecks(password).every((c) => c.ok)
}

export function isEmailValid(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email.trim())
}

/** Parse `https://github.com/<owner>/<repo>` (optional trailing slash / .git). */
export function parseGitHubUrl(
  raw: string,
): { owner: string; repo: string } | null {
  const input = raw.trim()
  const match = /^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/.exec(
    input,
  )
  if (!match) return null
  const [, owner, repo] = match
  if (!owner || !repo || owner === '.' || repo === '.') return null
  return { owner, repo }
}

export function isGitHubUrlValid(raw: string): boolean {
  return parseGitHubUrl(raw) !== null
}

export const MAX_ZIP_BYTES = 200 * 1024 * 1024 // 200 MB (SRS FR-10 / D-02 proposal)

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString()
}

export function formatDuration(
  startedAt: string | null | undefined,
  finishedAt: string | null | undefined,
): string {
  if (!startedAt) return '—'
  const start = new Date(startedAt).getTime()
  const end = finishedAt ? new Date(finishedAt).getTime() : Date.now()
  if (Number.isNaN(start) || Number.isNaN(end) || end < start) return '—'
  const secs = Math.round((end - start) / 1000)
  if (secs < 60) return `${secs}s`
  const mins = Math.floor(secs / 60)
  return `${mins}m ${secs % 60}s`
}
