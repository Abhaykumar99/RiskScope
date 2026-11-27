/** Finding types (SRS FR-27, FR-32–FR-34) — mirror the backend serializers. */
import type { Paginated } from './index'

export interface RiskBreakdown {
  formula_version: string
  formula: string
  weights: Record<string, number>
  inputs: {
    severity: number
    reachability: number
    exploitability: number
    exposure: number
    confidence: number
  }
  sources: Record<string, string>
  reachability_label?: string
  reachability_chain?: string[]
  computation: string
}

export interface ReachabilityInfo {
  label: 'reachable' | 'possibly-reachable' | 'unreachable'
  chain: string[]
  reason: string
}

export interface EvidenceItem {
  id: string
  evidence_type: string
  scanner: string
  file_path?: string | null
  line_start?: number | null
  line_end?: number | null
  snippet?: string | null
  raw_output?: Record<string, unknown> | null
}

export interface Finding {
  id: string
  scan_id: string
  repository_id: string
  organization_id: string
  scanner: 'semgrep' | 'gitleaks' | 'osv' | string
  rule_id: string
  title: string
  description: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  status: 'open' | 'confirmed' | 'false_positive' | 'suppressed' | 'resolved'
  category: string
  file_path?: string | null
  line_start?: number | null
  line_end?: number | null
  fingerprint: string
  triage_note?: string | null
  created_at?: string
  updated_at?: string
  risk_score?: number | null
  risk_band?: string | null
}

export interface FindingDetail extends Finding {
  evidences: EvidenceItem[]
  risk_breakdown?: RiskBreakdown | null
  reachability?: ReachabilityInfo | null
  fix_guidance?: string | null
}

export interface DashboardData {
  organization_id: string
  total_repositories: number
  total_scans: number
  total_findings: number
  findings_by_severity: Record<string, number>
  findings_by_risk_band: Record<string, number>
  top_10_riskiest: Finding[]
  scan_history: {
    id: string
    repository_id: string
    repository_name?: string | null
    status: string
    error_message?: string | null
    commit_sha?: string | null
    created_at: string
    started_at?: string | null
    finished_at?: string | null
  }[]
  latest_scan_per_repository: Record<string, { scan_id: string; status: string; finished_at?: string | null }>
  degraded: string[]
  scans_by_status: Record<string, number>
}

export interface ReportInfo {
  id: string
  scan_id: string
  format: 'pdf' | 'json'
  status: string
  error_message?: string | null
  created_at?: string
}

export type { Paginated }
