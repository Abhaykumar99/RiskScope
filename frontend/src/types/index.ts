/**
 * Types mirroring the backend OpenAPI contract (ARCHITECTURE.md §9).
 * The backend is built in parallel, so every field the UI does not
 * strictly need is optional — the client tolerates extra/missing fields
 * and never crashes on an unexpected shape.
 */

export type Role = 'admin' | 'analyst' | 'viewer'

export interface Organization {
  id: string
  name: string
  role?: Role
}

export interface User {
  id: string
  email: string
  full_name?: string | null
  name?: string | null
  role?: Role
  is_verified?: boolean
  email_verified?: boolean
  organizations?: Organization[]
}

export interface AuthTokens {
  access_token: string
  token_type?: string
}

export type RepositorySource = 'github_public' | 'github_private' | 'zip'

export interface Repository {
  id: string
  name?: string | null
  url?: string | null
  source_type?: RepositorySource | string
  status?: string
  owner?: string | null
  default_branch?: string | null
  created_at?: string
  updated_at?: string
  latest_scan?: Scan | null
  scan_count?: number
}

/** Scan lifecycle (SRS FR-47). */
export type ScanStatus =
  | 'queued'
  | 'cloning'
  | 'ingest'
  | 'running'
  | 'scanning'
  | 'correlating'
  | 'scoring'
  | 'complete'
  | 'completed'
  | 'failed'
  | 'timed-out'
  | 'timed_out'
  | 'partial'
  | 'cancelled'

export const ACTIVE_SCAN_STATUSES: ScanStatus[] = [
  'queued',
  'cloning',
  'ingest',
  'running',
  'scanning',
  'correlating',
  'scoring',
]

export function isScanActive(status: string | undefined | null): boolean {
  if (!status) return false
  return (ACTIVE_SCAN_STATUSES as string[]).includes(status)
}

export function normalizeScanStatus(status: string): ScanStatus {
  if (status === 'completed') return 'complete'
  if (status === 'timed_out') return 'timed-out'
  return status as ScanStatus
}

export interface Scan {
  id: string
  repository_id?: string
  repo_id?: string
  repository?: Repository | null
  repo_name?: string | null
  repo_url?: string | null
  status: ScanStatus | string
  commit_sha?: string | null
  archive_checksum?: string | null
  checksum?: string | null
  error?: string | null
  error_message?: string | null
  created_at?: string
  started_at?: string | null
  finished_at?: string | null
  completed_at?: string | null
  duration_seconds?: number | null
  findings_count?: number | null
  total_findings?: number | null
  /** Per-engine progress, when the backend reports it. */
  engines?: Record<string, { status?: string; findings?: number }> | null
}

export interface Paginated<T> {
  items: T[]
  total: number
  page: number
  size: number
}

export interface GitHubRepo {
  id: number | string
  full_name: string
  name: string
  private: boolean
  html_url: string
  description?: string | null
  default_branch?: string | null
}

export interface Session {
  id: string
  device?: string | null
  ip_address?: string | null
  user_agent?: string | null
  created_at?: string
  last_seen_at?: string | null
  current?: boolean
}

export interface ApiErrorBody {
  detail?: string | string[] | { msg?: string }[]
  code?: string
  message?: string
}
