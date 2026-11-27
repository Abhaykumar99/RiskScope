import { normalizeScanStatus } from '../types'

const STYLES: Record<string, string> = {
  queued: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
  cloning: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  ingest: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  running: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  scanning: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  correlating: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  scoring: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  complete: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  partial: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  failed: 'bg-red-500/15 text-red-300 border-red-500/40',
  'timed-out': 'bg-red-500/15 text-red-300 border-red-500/40',
  cancelled: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
}

const LABELS: Record<string, string> = {
  queued: 'Queued',
  cloning: 'Cloning',
  ingest: 'Ingesting',
  running: 'Running',
  scanning: 'Scanning',
  correlating: 'Correlating',
  scoring: 'Scoring',
  complete: 'Complete',
  partial: 'Partial',
  failed: 'Failed',
  'timed-out': 'Timed out',
  cancelled: 'Cancelled',
}

/** Status badge for a scan (SRS FR-47 lifecycle). */
export function StatusBadge({ status }: { status: string }) {
  const normalized = normalizeScanStatus(status)
  const style = STYLES[normalized] ?? STYLES.queued
  const label = LABELS[normalized] ?? status
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold ${style}`}
    >
      {label}
    </span>
  )
}
