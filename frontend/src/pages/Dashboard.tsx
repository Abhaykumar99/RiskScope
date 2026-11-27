import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { getDashboard, listMyOrganizations } from '../api/dashboard'
import { ApiError } from '../api/client'
import { formatDateTime } from '../lib/validation'
import type { DashboardData } from '../types/findings'
import { StatusBadge } from '../components/StatusBadge'
import { Alert, EmptyState, Spinner } from '../components/ui'

/** Dashboard (SRS FR-31): counts, top 10 risks, scan history, degraded
 *  indicator when a recent scan is partial. */
export function DashboardPage() {
  const [data, setData] = useState<DashboardData | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    void (async () => {
      try {
        const orgs = await listMyOrganizations()
        if (orgs.length === 0) {
          setError('No organisation found for your account yet. Submit a repository first — an organisation is created with your account.')
          return
        }
        setData(await getDashboard(orgs[0].id))
      } catch (err) {
        setError(
          err instanceof ApiError
            ? err.message
            : 'Could not load the dashboard. Check that the backend is running and try again.',
        )
      }
    })()
  }, [])

  if (error && !data) {
    return (
      <Alert kind="error" title="Could not load the dashboard">
        {error}
      </Alert>
    )
  }
  if (!data) return <Spinner label="Loading dashboard…" />

  const sev = data.findings_by_severity
  const band = data.findings_by_risk_band
  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold">Dashboard</h1>
          <p className="mt-1 text-sm text-slate-400">
            {data.total_repositories} repositories · {data.total_scans} scans ·{' '}
            {data.total_findings} findings
          </p>
        </div>
        <Link
          to="/submit"
          className="inline-flex items-center rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500"
        >
          Submit a repository
        </Link>
      </div>

      {data.degraded.length > 0 ? (
        <div className="mt-6">
          <Alert kind="error" title="Degraded scan — some engines failed">
            Recent partial scans are missing results from: {data.degraded.join('; ')}. Findings
            from the engines that did run are still shown.
          </Alert>
        </div>
      ) : null}

      <div className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {([
          ['Critical', sev.critical ?? 0],
          ['High', sev.high ?? 0],
          ['Medium', sev.medium ?? 0],
          ['Low', sev.low ?? 0],
        ] as const).map(([label, count]) => (
          <div key={label} className="rounded-lg border border-slate-800 bg-slate-900 p-5">
            <p className="text-sm text-slate-400">{label} findings</p>
            <p className="mt-1 text-3xl font-bold">{count}</p>
          </div>
        ))}
      </div>

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <section aria-labelledby="top-heading" className="rounded-lg border border-slate-800 bg-slate-900 p-5">
          <h2 id="top-heading" className="text-base font-semibold">
            Top 10 riskiest findings
          </h2>
          {data.top_10_riskiest.length === 0 ? (
            <p className="mt-3 text-sm text-slate-400">
              No findings yet — submit a repository and run a scan.
            </p>
          ) : (
            <ol className="mt-3 space-y-2">
              {data.top_10_riskiest.map((f) => (
                <li key={f.id} className="flex items-start justify-between gap-3 text-sm">
                  <Link to={`/scans/${f.scan_id}`} className="min-w-0 flex-1">
                    <span className="font-semibold text-indigo-300">
                      {f.risk_score?.toFixed(2) ?? '—'}
                    </span>{' '}
                    <span className="text-slate-100">{f.title}</span>
                    <span className="block truncate text-xs text-slate-400">
                      {f.file_path ?? f.rule_id} · {f.scanner}
                    </span>
                  </Link>
                  <span className="shrink-0 rounded-full border border-slate-700 px-2 py-0.5 text-xs capitalize">
                    {f.severity}
                  </span>
                </li>
              ))}
            </ol>
          )}
          <p className="mt-3 text-xs text-slate-400">
            Risk bands — critical: {band.critical ?? 0}, high: {band.high ?? 0}, medium:{' '}
            {band.medium ?? 0}, low: {band.low ?? 0}.
          </p>
        </section>

        <section aria-labelledby="history-heading" className="rounded-lg border border-slate-800 bg-slate-900 p-5">
          <h2 id="history-heading" className="text-base font-semibold">
            Scan history
          </h2>
          {data.scan_history.length === 0 ? (
            <div className="mt-3">
              <EmptyState
                title="No scans yet"
                action={<Link to="/submit" className="font-semibold text-indigo-300 underline">Submit a repository</Link>}
              >
                Submit a repository to see its scan history here.
              </EmptyState>
            </div>
          ) : (
            <ul className="mt-3 space-y-2">
              {data.scan_history.map((s) => (
                <li key={s.id} className="flex items-center justify-between gap-3 text-sm">
                  <Link to={`/scans/${s.id}`} className="min-w-0 flex-1 truncate text-slate-100">
                    {s.repository_name ?? s.id.slice(0, 8)}
                  </Link>
                  <StatusBadge status={s.status} />
                  <span className="shrink-0 text-xs text-slate-400">
                    {formatDateTime(s.created_at)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  )
}
