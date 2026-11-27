import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { listAllScans } from '../api/scans'
import { ApiError } from '../api/client'
import { formatDateTime, formatDuration } from '../lib/validation'
import { isScanActive } from '../types'
import type { Scan } from '../types'
import { StatusBadge } from '../components/StatusBadge'
import { Alert, EmptyState, Spinner } from '../components/ui'
import { usePolling } from '../hooks/usePolling'

/** Scan list (SRS FR-35/FR-36): repo, status, created, duration.
 *  Refreshes every 5 s while any scan is active. */
export function ScansPage() {
  const [scans, setScans] = useState<Scan[] | null>(null)
  const [error, setError] = useState<string | null>(null)

  async function load() {
    try {
      const data = await listAllScans()
      setScans(data)
      setError(null)
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : 'Could not load your scans. Check that the backend is running and try again.',
      )
    }
  }

  useEffect(() => {
    void load()
  }, [])

  const anyActive = scans?.some((s) => isScanActive(s.status)) ?? false
  usePolling(load, 5000, anyActive)

  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold">Scans</h1>
          <p className="mt-1 text-sm text-slate-400">
            Every scan you have started, newest first. Active scans refresh
            automatically every 5 seconds.
          </p>
        </div>
        <Link
          to="/submit"
          className="inline-flex items-center rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500"
        >
          Submit a repository
        </Link>
      </div>

      {error ? (
        <div className="mt-6">
          <Alert kind="error" title="Could not load scans">
            {error}{' '}
            <button
              type="button"
              className="underline"
              onClick={() => void load()}
            >
              Try again
            </button>
          </Alert>
        </div>
      ) : null}

      {scans === null && !error ? (
        <div className="mt-6">
          <Spinner label="Loading scans…" />
        </div>
      ) : null}

      {scans !== null && scans.length === 0 ? (
        <div className="mt-6">
          <EmptyState
            title="No scans yet"
            action={
              <Link
                to="/submit"
                className="inline-flex items-center rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500"
              >
                Submit your first repository
              </Link>
            }
          >
            <p>
              Submit a public GitHub repository or a ZIP upload and the scan
              will appear here with live status updates.
            </p>
          </EmptyState>
        </div>
      ) : null}

      {scans !== null && scans.length > 0 ? (
        <div className="mt-6 overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full min-w-[640px] text-left text-sm">
            <thead className="bg-slate-900 text-slate-300">
              <tr>
                <th scope="col" className="px-4 py-3 font-semibold">Repository</th>
                <th scope="col" className="px-4 py-3 font-semibold">Status</th>
                <th scope="col" className="px-4 py-3 font-semibold">Created</th>
                <th scope="col" className="px-4 py-3 font-semibold">Duration</th>
                <th scope="col" className="px-4 py-3 font-semibold">
                  <span className="sr-only">Open</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {scans.map((s) => (
                <tr key={s.id} className="border-t border-slate-800">
                  <td className="px-4 py-3">
                    <Link to={`/scans/${s.id}`} className="font-medium text-slate-100">
                      {s.repo_name ?? s.repository?.name ?? s.repo_url ?? s.id}
                    </Link>
                    <p className="text-xs text-slate-500">Scan {s.id}</p>
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge status={s.status} />
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {formatDateTime(s.created_at)}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {formatDuration(
                      s.started_at ?? s.created_at,
                      s.finished_at ?? s.completed_at,
                    )}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <Link to={`/scans/${s.id}`}>View</Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </div>
  )
}
