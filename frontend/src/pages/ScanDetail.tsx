import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { getScan } from '../api/scans'
import { getFinding, listScanFindings, triageFinding } from '../api/findings'
import { downloadReport, generateReport, listReports } from '../api/dashboard'
import { ApiError } from '../api/client'
import { formatDateTime, formatDuration } from '../lib/validation'
import { filterFindings } from '../lib/findings'
import { isScanActive } from '../types'
import type { Scan } from '../types'
import type { Finding, FindingDetail, ReportInfo } from '../types/findings'
import { StatusBadge } from '../components/StatusBadge'
import { HackerStyles } from '../components/HackerStyles'
import { ScanTimeline } from '../components/ScanTimeline'
import { Alert, EmptyState, Spinner } from '../components/ui'
import { usePolling } from '../hooks/usePolling'

/** Scan detail (SRS FR-32–FR-35, FR-37/FR-38): status, prioritised
 *  findings explorer with filters, per-finding detail with the full
 *  risk breakdown, triage, and PDF/JSON report export. Polls every 5 s
 *  while the scan is active (FR-36). */
export function ScanDetailPage() {
  const { id } = useParams<{ id: string }>()
  const [scan, setScan] = useState<Scan | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [findings, setFindings] = useState<Finding[] | null>(null)
  const [findingsTotal, setFindingsTotal] = useState(0)
  const [selected, setSelected] = useState<FindingDetail | null>(null)
  const [reports, setReports] = useState<ReportInfo[]>([])
  const [reportBusy, setReportBusy] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [filters, setFilters] = useState({ severity: '', scanner: '', status: '', search: '' })

  const load = useCallback(async () => {
    if (!id) return
    try {
      const data = await getScan(id)
      setScan(data)
      setError(null)
      if (data.status === 'completed' || data.status === 'partial') {
        const page = await listScanFindings(id, { size: 100 })
        setFindings(page.items)
        setFindingsTotal(page.total)
        setReports(await listReports(id))
      }
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : 'Could not load this scan. Check that the backend is running and try again.',
      )
    }
  }, [id])

  useEffect(() => {
    void load()
  }, [load])

  const active = scan ? isScanActive(scan.status) : false
  usePolling(load, 5000, active)

  // Live elapsed-time counter while scan is active
  const [elapsed, setElapsed] = useState(0)
  const elapsedRef = useRef<ReturnType<typeof setInterval> | null>(null)
  useEffect(() => {
    if (!active || !scan) {
      if (elapsedRef.current) clearInterval(elapsedRef.current)
      setElapsed(0)
      return
    }
    const origin = scan.started_at ? new Date(scan.started_at).getTime() : Date.now()
    setElapsed(Math.floor((Date.now() - origin) / 1000))
    elapsedRef.current = setInterval(() => {
      setElapsed(Math.floor((Date.now() - origin) / 1000))
    }, 1000)
    return () => { if (elapsedRef.current) clearInterval(elapsedRef.current) }
  }, [active, scan?.started_at]) // eslint-disable-line react-hooks/exhaustive-deps

  async function openFinding(f: Finding) {
    try {
      setSelected(await getFinding(f.id))
    } catch (err) {
      setNotice(err instanceof ApiError ? err.message : 'Could not load the finding.')
    }
  }

  async function triage(status: string) {
    if (!selected) return
    try {
      const updated = await triageFinding(selected.id, status)
      setSelected(updated)
      setFindings((prev) =>
        prev ? prev.map((f) => (f.id === updated.id ? { ...f, status: updated.status } : f)) : prev,
      )
      setNotice(`Finding marked as ${status.replace('_', ' ')}.`)
    } catch (err) {
      setNotice(err instanceof ApiError ? err.message : 'Triage failed.')
    }
  }

  async function makeReport(format: 'pdf' | 'json') {
    if (!id) return
    setReportBusy(format)
    try {
      const report = await generateReport(id, format)
      setReports((prev) => [report, ...prev])
      setNotice(`Report generated (${format.toUpperCase()}).`)
    } catch (err) {
      setNotice(err instanceof ApiError ? err.message : 'Report generation failed.')
    } finally {
      setReportBusy(null)
    }
  }

  if (!id) {
    return (
      <Alert kind="error" title="No scan selected">
        Open a scan from the <Link to="/scans">scan list</Link>.
      </Alert>
    )
  }
  if (error && !scan) {
    return (
      <div>
        <Alert kind="error" title="Could not load this scan">
          {error}{' '}
          <button type="button" className="underline" onClick={() => void load()}>
            Try again
          </button>
        </Alert>
        <p className="mt-4 text-sm">
          <Link to="/scans">← Back to scans</Link>
        </p>
      </div>
    )
  }
  if (!scan) return <Spinner label="Loading scan…" />

  const errorMessage = scan.error ?? scan.error_message
  const visible = findings ? filterFindings(findings, filters) : []
  const done = scan.status === 'completed' || scan.status === 'partial'

  return (
    <div>
      {/* ── page header ── */}
      <p className="font-mono text-xs text-green-900">
        <Link to="/scans" className="text-green-800 transition-colors hover:text-green-600">
          ← /scans
        </Link>
      </p>
      <div className="mt-3 flex flex-wrap items-start gap-3">
        <div className="flex-1">
          <h1
            className="font-mono text-2xl font-extrabold tracking-tight text-green-400"
            style={{ textShadow: '0 0 20px rgba(74,222,128,0.4)' }}
          >
            {scan.repo_name ?? scan.repository?.name ?? scan.repo_url ?? `Scan ${scan.id}`}
          </h1>
          <div className="mt-2 flex flex-wrap items-center gap-3">
            <StatusBadge status={scan.status} />
            <code
              className="rounded-sm border border-green-900/40 bg-black px-2 py-0.5 font-mono text-[11px]"
              style={{ color: 'rgba(74,222,128,0.5)' }}
            >
              {scan.id}
            </code>
          </div>
        </div>
      </div>
      {notice ? (
        <div className="mt-4">
          <Alert kind="info" title="Note">
            {notice}
          </Alert>
        </div>
      ) : null}

      {/* ══════════════════════════════════════════════════════════════════
          ACTIVE SCAN ── full hacker terminal window
      ══════════════════════════════════════════════════════════════════ */}
      {active ? (
        <div
          className="relative mt-5 overflow-hidden rounded-sm font-mono text-xs"
          style={{
            background: '#050505',
            border: '1px solid rgba(74,222,128,0.3)',
            boxShadow: '0 0 30px rgba(74,222,128,0.08), 0 0 60px rgba(74,222,128,0.04)',
            animation: 'border-glow 3s ease-in-out infinite',
          }}
        >
          <HackerStyles />

          {/* ── CRT scanline texture overlay ── */}
          <div
            className="pointer-events-none absolute inset-0 z-10"
            style={{
              backgroundImage:
                'repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,255,65,0.018) 2px,rgba(0,255,65,0.018) 4px)',
            }}
          />

          {/* ── moving scanline sweep ── */}
          <div
            className="pointer-events-none absolute left-0 right-0 z-20 h-24 opacity-[0.04]"
            style={{
              background: 'linear-gradient(to bottom, transparent, rgba(0,255,65,0.8), transparent)',
              animation: 'scanline-sweep 4s linear infinite',
            }}
          />

          {/* ── terminal chrome bar ── */}
          <div
            className="relative z-30 flex items-center gap-2 border-b px-4 py-2"
            style={{ background: '#0d0d0d', borderColor: 'rgba(74,222,128,0.15)' }}
          >
            {/* macOS dots */}
            <div className="flex gap-1.5">
              <span className="h-3 w-3 rounded-full bg-red-600" style={{ boxShadow: '0 0 4px rgba(239,68,68,0.6)' }} />
              <span className="h-3 w-3 rounded-full bg-yellow-500" style={{ boxShadow: '0 0 4px rgba(234,179,8,0.6)' }} />
              <span className="h-3 w-3 rounded-full bg-green-500" style={{ boxShadow: '0 0 4px rgba(34,197,94,0.6)' }} />
            </div>
            <span
              className="ml-3 tracking-widest"
              style={{ color: 'rgba(74,222,128,0.4)', fontSize: '10px' }}
            >
              RISKSCOPE SECURITY ENGINE  v1.0.0
            </span>
            <div className="ml-auto flex items-center gap-2">
              <span
                className="tracking-widest"
                style={{ color: 'rgba(74,222,128,0.3)', fontSize: '10px' }}
              >
                {scan.repo_name ?? scan.repo_url ?? 'unknown-target'}
              </span>
              <span
                className="h-2 w-2 animate-pulse rounded-full bg-green-500"
                style={{ boxShadow: '0 0 6px #22c55e' }}
              />
            </div>
          </div>

          {/* ── terminal body ── */}
          <div className="relative z-30 p-5 text-green-400">

            {/* shell command line */}
            <div className="mb-4 leading-5">
              <span style={{ color: 'rgba(74,222,128,0.5)' }}>
                user@riskscope:~${'>'}{' '}
              </span>
              <span style={{ color: '#4ade80' }}>riskscope</span>
              <span style={{ color: 'rgba(74,222,128,0.6)' }}> scan </span>
              <span style={{ color: '#67e8f9' }}>
                {scan.repo_url ?? scan.repo_name ?? 'target'}
              </span>
              <span style={{ color: 'rgba(74,222,128,0.5)' }}>
                {' '}--engines semgrep,gitleaks,osv,config
              </span>
            </div>

            {/* log lines */}
            <div className="mb-4 space-y-1 leading-5" style={{ color: 'rgba(74,222,128,0.6)' }}>
              <p>
                <span style={{ color: 'rgba(74,222,128,0.35)' }}>[</span>
                <span style={{ color: '#67e8f9' }}>INFO</span>
                <span style={{ color: 'rgba(74,222,128,0.35)' }}>]</span>
                {'  '}Security pipeline initialized
              </p>
              <p>
                <span style={{ color: 'rgba(74,222,128,0.35)' }}>[</span>
                <span style={{ color: '#67e8f9' }}>INFO</span>
                <span style={{ color: 'rgba(74,222,128,0.35)' }}>]</span>
                {'  '}Repository cloned and indexed successfully
              </p>
              <p>
                <span style={{ color: 'rgba(74,222,128,0.35)' }}>[</span>
                <span style={{ color: '#facc15' }}>SCAN</span>
                <span style={{ color: 'rgba(74,222,128,0.35)' }}>]</span>
                {'  '}Launching 4 security engines in parallel...
              </p>
            </div>

            {/* ── engine progress rows ── */}
            <div className="mb-4 space-y-2 pl-2" style={{ borderLeft: '1px solid rgba(74,222,128,0.1)' }}>
              {(
                [
                  { name: 'SEMGREP',  desc: 'static-analysis',  color: '#fb923c', bar: 'bg-orange-500', delay: 0    },
                  { name: 'GITLEAKS', desc: 'secret-detect',    color: '#fb7185', bar: 'bg-rose-500',   delay: 700  },
                  { name: 'OSV',      desc: 'cve-database',     color: '#38bdf8', bar: 'bg-sky-500',    delay: 1400 },
                  { name: 'CONFIG',   desc: 'misconfig-audit',  color: '#a78bfa', bar: 'bg-violet-500', delay: 2100 },
                ] as const
              ).map((eng, i) => {
                const prefix = i === 3 ? '└──' : '├──'
                return (
                  <div key={eng.name} className="flex flex-wrap items-center gap-x-2 gap-y-0 leading-5">
                    <span style={{ color: 'rgba(74,222,128,0.15)' }} className="shrink-0 select-none">{prefix}</span>
                    <span className="shrink-0 font-bold" style={{ color: eng.color }}>[{eng.name}]</span>
                    <span className="shrink-0" style={{ color: 'rgba(255,255,255,0.2)' }}>{eng.desc}</span>
                    {/* progress bar */}
                    <span
                      className="relative inline-flex h-1.5 w-20 overflow-hidden align-middle"
                      style={{ background: 'rgba(255,255,255,0.05)', outline: '1px solid rgba(255,255,255,0.07)' }}
                    >
                      <span
                        className={`absolute left-0 top-0 h-full ${eng.bar} opacity-70`}
                        style={{ animation: `progress-fill 5s ease-in-out ${eng.delay}ms infinite alternate` }}
                      />
                    </span>
                    <span
                      className="shrink-0 font-semibold tracking-wider"
                      style={{ color: eng.color, animation: `text-flicker ${6 + i}s ${i * 1.2}s infinite` }}
                    >
                      RUNNING
                    </span>
                  </div>
                )
              })}
            </div>

            {/* ── status + timer line ── */}
            <div
              className="flex flex-wrap items-center justify-between gap-3 border-t pt-3"
              style={{ borderColor: 'rgba(74,222,128,0.1)' }}
            >
              <div className="flex items-center gap-2 leading-5">
                <span style={{ color: 'rgba(74,222,128,0.4)' }}>[</span>
                <span
                  className="font-bold tabular-nums"
                  style={{ color: '#67e8f9', letterSpacing: '0.05em' }}
                >
                  {String(Math.floor(elapsed / 60)).padStart(2, '0')}
                  <span style={{ animation: 'cursor-blink 1s step-end infinite' }}>:</span>
                  {String(elapsed % 60).padStart(2, '0')}
                </span>
                <span style={{ color: 'rgba(74,222,128,0.4)' }}>]</span>
                <span style={{ color: 'rgba(74,222,128,0.6)', letterSpacing: '0.12em' }}>
                  SCANNING IN PROGRESS
                </span>
                <span
                  style={{
                    color: '#4ade80',
                    animation: 'cursor-blink 1s step-end infinite',
                  }}
                >
                  ▮
                </span>
              </div>
              <span
                className="shrink-0 tracking-widest"
                style={{ color: 'rgba(74,222,128,0.2)', fontSize: '10px' }}
              >
                AUTO-REFRESH 5s
              </span>
            </div>
          </div>
        </div>
      ) : null}

      {/* ── two-column layout ── */}
      <div className="mt-6 grid gap-6 md:grid-cols-2">
        <section
          aria-labelledby="timeline-heading"
          className="overflow-hidden rounded-sm"
          style={{ border: '1px solid rgba(74,222,128,0.15)', background: '#080808' }}
        >
          <div
            className="flex items-center gap-2 border-b px-4 py-2 font-mono text-[11px]"
            style={{ borderColor: 'rgba(74,222,128,0.1)', background: '#0d0d0d', color: 'rgba(74,222,128,0.4)', letterSpacing: '0.15em' }}
          >
            <span style={{ color: '#4ade80' }}>■</span> SCAN PIPELINE
          </div>
          <div className="p-0">
            <ScanTimeline status={scan.status} />
          </div>
        </section>
        <section
          aria-labelledby="details-heading"
          className="overflow-hidden rounded-sm"
          style={{ border: '1px solid rgba(74,222,128,0.15)', background: '#080808' }}
        >
          <div
            className="flex items-center gap-2 border-b px-4 py-2 font-mono text-[11px]"
            style={{ borderColor: 'rgba(74,222,128,0.1)', background: '#0d0d0d', color: 'rgba(74,222,128,0.4)', letterSpacing: '0.15em' }}
          >
            <span style={{ color: '#4ade80' }}>■</span> SCAN METADATA
          </div>
          <dl
            className="space-y-0 font-mono text-xs"
            style={{ padding: '1rem' }}
          >
            {(
              [
                { label: 'TARGET', value: scan.repo_url ?? scan.repository?.url ?? '—' },
                { label: 'COMMIT', value: scan.commit_sha ?? '—' },
                { label: 'CREATED', value: formatDateTime(scan.created_at) },
                { label: 'DURATION', value: formatDuration(scan.started_at ?? scan.created_at, scan.finished_at ?? scan.completed_at) },
                { label: 'FINDINGS', value: done ? `${findingsTotal} findings` : 'scan still running…' },
              ] as const
            ).map(({ label, value }) => (
              <div
                key={label}
                className="flex gap-3 border-b py-2 leading-5 last:border-0"
                style={{ borderColor: 'rgba(74,222,128,0.07)' }}
              >
                <dt
                  className="w-20 shrink-0 font-bold tracking-widest"
                  style={{ color: 'rgba(74,222,128,0.4)' }}
                >
                  {label}
                </dt>
                <dd className="min-w-0 break-all" style={{ color: 'rgba(74,222,128,0.75)' }}>
                  {value}
                </dd>
              </div>
            ))}
          </dl>
          {errorMessage ? (
            <div className="mt-4 p-4">
              <Alert kind="error" title="This scan needs attention">
                {errorMessage}
              </Alert>
            </div>
          ) : null}
        </section>
      </div>

      {done ? (
        <section aria-labelledby="reports-heading" className="mt-6 rounded-xl border border-slate-800 bg-slate-900/80 p-5 backdrop-blur-sm">
          <h2 id="reports-heading" className="mb-1 text-sm font-semibold uppercase tracking-widest text-slate-400">
            Reports
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            PDF and JSON reports contain exactly the findings shown below — they are generated
            from the same data.
          </p>
          <div className="mt-3 flex flex-wrap gap-3">
            <button
              type="button"
              disabled={reportBusy !== null}
              onClick={() => void makeReport('pdf')}
              className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              {reportBusy === 'pdf' ? 'Generating…' : 'Generate PDF report'}
            </button>
            <button
              type="button"
              disabled={reportBusy !== null}
              onClick={() => void makeReport('json')}
              className="rounded-lg border border-slate-600 px-4 py-2 text-sm font-semibold text-slate-100 hover:bg-slate-800 disabled:opacity-50"
            >
              {reportBusy === 'json' ? 'Generating…' : 'Generate JSON report'}
            </button>
          </div>
          {reports.length > 0 ? (
            <ul className="mt-3 space-y-1 text-sm">
              {reports.map((r) => (
                <li key={r.id} className="flex items-center gap-3">
                  <span className="uppercase text-slate-400">{r.format}</span>
                  <span className="text-slate-400">{r.status}</span>
                  <span className="text-slate-400">{formatDateTime(r.created_at)}</span>
                  {r.status === 'ready' ? (
                    <button
                      type="button"
                      className="font-semibold text-indigo-300 underline"
                      onClick={() => void downloadReport(r).catch((e: unknown) => setNotice(String(e)))}
                    >
                      Download
                    </button>
                  ) : null}
                </li>
              ))}
            </ul>
          ) : null}
        </section>
      ) : null}

      <section aria-labelledby="findings-heading" className="mt-6">
        <div className="flex items-center gap-3">
          <h2 id="findings-heading" className="text-xl font-bold">
            Findings
          </h2>
          {done && (
            <span className="rounded-full bg-slate-800 px-3 py-0.5 text-sm font-semibold text-slate-300">
              {findingsTotal}
            </span>
          )}
        </div>
        {!done ? (
          <p className="mt-2 text-sm text-slate-400">
            Findings appear here when the scan finishes. The scan polls every 5 seconds.
          </p>
        ) : findingsTotal === 0 ? (
          <div className="mt-4">
            <EmptyState title="No findings">
              All three scanners finished and found nothing to report for this repository.
            </EmptyState>
          </div>
        ) : (
          <>
            <div className="mt-4 flex flex-wrap gap-3 text-sm">
              <label className="flex items-center gap-2">
                Severity
                <select
                  value={filters.severity}
                  onChange={(e) => setFilters({ ...filters, severity: e.target.value })}
                  className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1"
                >
                  <option value="">All</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </label>
              <label className="flex items-center gap-2">
                Engine
                <select
                  value={filters.scanner}
                  onChange={(e) => setFilters({ ...filters, scanner: e.target.value })}
                  className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1"
                >
                  <option value="">All</option>
                  <option value="semgrep">Semgrep</option>
                  <option value="gitleaks">Gitleaks</option>
                  <option value="osv">OSV</option>
                </select>
              </label>
              <label className="flex items-center gap-2">
                Status
                <select
                  value={filters.status}
                  onChange={(e) => setFilters({ ...filters, status: e.target.value })}
                  className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1"
                >
                  <option value="">All</option>
                  <option value="open">Open</option>
                  <option value="confirmed">Confirmed</option>
                  <option value="false_positive">False positive</option>
                  <option value="resolved">Resolved</option>
                </select>
              </label>
              <label className="flex items-center gap-2">
                Search
                <input
                  type="search"
                  value={filters.search}
                  onChange={(e) => setFilters({ ...filters, search: e.target.value })}
                  placeholder="title, file, or rule"
                  className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1"
                />
              </label>
            </div>
            <p className="mt-3 text-sm text-slate-400">
              Showing {visible.length} of {findingsTotal} findings, ordered by risk score (highest
              first).
            </p>
            <ul className="mt-3 space-y-2">
              {visible.map((f) => {
                const band = (f.risk_band ?? f.severity ?? '').toLowerCase()
                const scoreColor =
                  band === 'critical'
                    ? 'text-red-400'
                    : band === 'high'
                      ? 'text-orange-400'
                      : band === 'medium'
                        ? 'text-yellow-400'
                        : 'text-sky-400'
                const bandBg =
                  band === 'critical'
                    ? 'bg-red-500/10 border-red-500/30 text-red-400'
                    : band === 'high'
                      ? 'bg-orange-500/10 border-orange-500/30 text-orange-400'
                      : band === 'medium'
                        ? 'bg-yellow-500/10 border-yellow-500/30 text-yellow-400'
                        : 'bg-sky-500/10 border-sky-500/30 text-sky-400'
                return (
                  <li key={f.id}>
                    <button
                      type="button"
                      onClick={() => void openFinding(f)}
                      className="group w-full rounded-xl border border-slate-800 bg-slate-900/80 p-4 text-left transition-all duration-150 hover:border-indigo-500/60 hover:bg-slate-800/80 hover:shadow-lg hover:shadow-indigo-900/20"
                    >
                      <span className="flex flex-wrap items-center gap-2">
                        <span className={`text-xl font-extrabold tabular-nums ${scoreColor}`}>
                          {f.risk_score?.toFixed(1) ?? '—'}
                        </span>
                        <span
                          className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold capitalize ${bandBg}`}
                        >
                          {f.risk_band ?? f.severity}
                        </span>
                        <span className="font-semibold text-slate-100 group-hover:text-white">
                          {f.title}
                        </span>
                        <span className="ml-auto shrink-0 rounded-md bg-slate-800 px-2 py-0.5 text-[11px] font-medium text-slate-400">
                          {f.scanner}
                        </span>
                      </span>
                      <span className="mt-1.5 block font-mono text-xs text-slate-500">
                        {f.rule_id}
                        {f.file_path ? ` · ${f.file_path}${f.line_start ? `:${f.line_start}` : ''}` : ''}
                        {' · '}
                        <span className="capitalize">{f.status.replace('_', ' ')}</span>
                      </span>
                    </button>
                  </li>
                )
              })}
            </ul>
            {visible.length === 0 ? (
              <p className="mt-3 text-sm text-slate-400">No findings match these filters.</p>
            ) : null}
          </>
        )}
      </section>

      {selected ? (
        <section
          aria-labelledby="finding-detail-heading"
          className="mt-6 rounded-xl border border-indigo-500/60 bg-slate-900/90 p-5 shadow-xl shadow-indigo-900/30 ring-1 ring-inset ring-indigo-400/10 backdrop-blur-sm"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 id="finding-detail-heading" className="text-lg font-bold text-white">
                {selected.title}
              </h2>
              <div className="mt-1 flex flex-wrap items-center gap-2">
                <span className="text-2xl font-extrabold tabular-nums text-indigo-300">
                  {selected.risk_score?.toFixed(1) ?? '—'}
                </span>
                <span className="rounded-full border border-slate-600 px-2.5 py-0.5 text-xs font-semibold capitalize text-slate-300">
                  {selected.risk_band ?? selected.severity}
                </span>
                <span className="rounded-md bg-slate-800 px-2 py-0.5 text-xs text-slate-400">
                  {selected.scanner}
                </span>
              </div>
            </div>
          </div>
          <p className="mt-2 text-sm text-slate-300">{selected.description}</p>
          <dl className="mt-4 space-y-2 text-sm">
            <div className="flex gap-2">
              <dt className="w-32 shrink-0 text-slate-400">Location</dt>
              <dd className="font-mono text-xs">
                {selected.file_path ?? '—'}
                {selected.line_start ? `:${selected.line_start}` : ''}
              </dd>
            </div>
            <div className="flex gap-2">
              <dt className="w-32 shrink-0 text-slate-400">Engine / rule</dt>
              <dd>
                {selected.scanner} · {selected.rule_id}
              </dd>
            </div>
            <div className="flex gap-2">
              <dt className="w-32 shrink-0 text-slate-400">Status</dt>
              <dd className="capitalize">{selected.status.replace('_', ' ')}</dd>
            </div>
            {selected.reachability ? (
              <div className="flex gap-2">
                <dt className="w-32 shrink-0 text-slate-400">Reachability</dt>
                <dd>
                  <span className="font-semibold">{selected.reachability.label}</span> —{' '}
                  {selected.reachability.reason}
                  {selected.reachability.chain.length > 0 ? (
                    <span className="block font-mono text-xs text-slate-400">
                      {selected.reachability.chain.join(' → ')}
                    </span>
                  ) : null}
                </dd>
              </div>
            ) : null}
            {selected.fix_guidance ? (
              <div className="flex gap-2">
                <dt className="w-32 shrink-0 text-slate-400">Fix guidance</dt>
                <dd>{selected.fix_guidance}</dd>
              </div>
            ) : null}
          </dl>

          {selected.risk_breakdown ? (
            <div className="mt-4">
              <h3 className="font-semibold">How is this scored?</h3>
              <p className="mt-1 font-mono text-xs text-slate-300">
                {selected.risk_breakdown.computation}
              </p>
              <table className="mt-2 w-full text-sm">
                <thead>
                  <tr className="text-left text-slate-400">
                    <th className="py-1 pr-2">Input</th>
                    <th className="py-1 pr-2">Value</th>
                    <th className="py-1">Source</th>
                  </tr>
                </thead>
                <tbody>
                  {(
                    [
                      ['Severity', 'severity'],
                      ['Reachability', 'reachability'],
                      ['Exploitability', 'exploitability'],
                      ['Exposure', 'exposure'],
                      ['Confidence', 'confidence'],
                    ] as const
                  ).map(([label, key]) => (
                    <tr key={key} className="border-t border-slate-800">
                      <td className="py-1 pr-2">{label}</td>
                      <td className="py-1 pr-2 font-semibold">
                        {selected.risk_breakdown?.inputs[key]}
                      </td>
                      <td className="py-1 text-slate-300">
                        {selected.risk_breakdown?.sources[key]}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="mt-1 text-xs text-slate-400">
                Formula v{selected.risk_breakdown.formula_version}:{' '}
                {selected.risk_breakdown.formula}
              </p>
            </div>
          ) : null}

          <div className="mt-4">
            <h3 className="font-semibold">Evidence</h3>
            <ul className="mt-2 space-y-2 text-sm">
              {selected.evidences.map((e) => (
                <li key={e.id} className="rounded border border-slate-800 p-3">
                  <span className="text-slate-400">
                    {e.scanner} · {e.evidence_type} · {e.file_path ?? '—'}
                    {e.line_start ? `:${e.line_start}` : ''}
                  </span>
                  {e.snippet ? (
                    <code className="mt-1 block overflow-x-auto whitespace-pre-wrap break-words text-xs text-slate-200">
                      {e.snippet}
                    </code>
                  ) : null}
                </li>
              ))}
            </ul>
          </div>

          <div className="mt-4 flex flex-wrap gap-2">
            <span className="py-2 text-sm text-slate-400">Triage:</span>
            {(['confirmed', 'false_positive', 'resolved'] as const).map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => void triage(s)}
                className="rounded-lg border border-slate-600 px-3 py-1.5 text-sm font-semibold text-slate-100 hover:bg-slate-800"
              >
                Mark {s.replace('_', ' ')}
              </button>
            ))}
            <button
              type="button"
              onClick={() => setSelected(null)}
              className="rounded-lg px-3 py-1.5 text-sm text-slate-400 underline"
            >
              Close
            </button>
          </div>
        </section>
      ) : null}
    </div>
  )
}
