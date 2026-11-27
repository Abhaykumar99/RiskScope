import { useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { githubLoginUrl } from '../api/client'
import {
  createRepositoryFromGitHubRepo,
  createRepositoryFromUrl,
  createRepositoryFromZip,
  startScan,
} from '../api/repos'
import { listGitHubRepos } from '../api/github'
import { ApiError } from '../api/client'
import { useAuth } from '../store/auth'
import {
  MAX_ZIP_BYTES,
  formatBytes,
  isGitHubUrlValid,
  parseGitHubUrl,
} from '../lib/validation'
import type { GitHubRepo, Repository, Scan } from '../types'
import {
  Alert,
  EmptyState,
  Field,
  Spinner,
  buttonPrimaryClassName,
  buttonSecondaryClassName,
  inputClassName,
} from '../components/ui'

type Tab = 'url' | 'zip' | 'private'

/** Repository submission (SRS FR-08–FR-14, UC-03/UC-04/UC-05).
 *  Tab 1: public GitHub URL — client-side format check, backend confirms
 *  the repo exists / is public. Tab 2: ZIP upload (200 MB limit note).
 *  Tab 3: private repo picker via GET /github/repos when available;
 *  otherwise an honest "connect GitHub" state — never a fake list.
 *  On success a scan is started and the scan ID + detail link are shown. */
export function SubmitRepoPage() {
  const { user } = useAuth()
  const orgId = user?.organizations?.[0]?.id
  const [tab, setTab] = useState<Tab>('url')

  const [url, setUrl] = useState('')
  const [urlError, setUrlError] = useState<string | null>(null)
  const [subdirectory, setSubdirectory] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [fileError, setFileError] = useState<string | null>(null)

  const [githubState, setGithubState] = useState<
    | { kind: 'loading' }
    | { kind: 'list'; repos: GitHubRepo[] }
    | { kind: 'unavailable' }
    | { kind: 'error'; message: string }
  >({ kind: 'loading' })

  const [busy, setBusy] = useState(false)
  const [submitError, setSubmitError] = useState<string | null>(null)
  const [result, setResult] = useState<{ repo: Repository; scan: Scan | null } | null>(null)

  useEffect(() => {
    if (tab !== 'private') return
    let cancelled = false
    listGitHubRepos()
      .then((repos) => {
        if (cancelled) return
        setGithubState(
          repos === null ? { kind: 'unavailable' } : { kind: 'list', repos },
        )
      })
      .catch((err: unknown) => {
        if (cancelled) return
        setGithubState({
          kind: 'error',
          message:
            err instanceof ApiError
              ? err.message
              : 'Could not load your GitHub repositories.',
        })
      })
    return () => {
      cancelled = true
    }
  }, [tab])

  async function submitRepo(repo: Repository) {
    setBusy(true)
    setSubmitError(null)
    try {
      let scan: Scan | null = null
      try {
        scan = await startScan(repo.id)
      } catch (err) {
        // Repo exists but the scan could not start (e.g. concurrency limit
        // FR-14). Show the repo + the error, with a retry path on the
        // scan detail / scans list instead of hiding the failure.
        setSubmitError(
          err instanceof ApiError
            ? `Repository saved, but the scan could not start: ${err.message} You can start it later from the scan list.`
            : 'Repository saved, but the scan could not start. You can start it later from the scan list.',
        )
      }
      setResult({ repo, scan })
    } finally {
      setBusy(false)
    }
  }

  async function onUrlSubmit(e: FormEvent) {
    e.preventDefault()
    const parsed = parseGitHubUrl(url)
    if (!parsed) {
      setUrlError(
        'Enter a public GitHub repository URL, e.g. https://github.com/facebook/react — other hosts are not accepted.',
      )
      return
    }
    setUrlError(null)
    setBusy(true)
    setSubmitError(null)
    try {
      const repo = await createRepositoryFromUrl(
        { url: url.trim(), subdirectory: subdirectory.trim() || undefined },
        orgId,
      )
      await submitRepo(repo)
    } catch (err) {
      setSubmitError(
        err instanceof ApiError
          ? err.message
          : 'Could not submit this repository. Check the URL and try again.',
      )
      setBusy(false)
    }
  }

  function onFileChange(f: File | null) {
    setFile(f)
    if (!f) {
      setFileError(null)
      return
    }
    if (!/\.zip$/i.test(f.name)) {
      setFileError('Only .zip archives are accepted.')
      return
    }
    if (f.size > MAX_ZIP_BYTES) {
      setFileError(
        `This file is ${formatBytes(f.size)} — the limit is ${formatBytes(MAX_ZIP_BYTES)}. Split the project or submit it by GitHub URL instead.`,
      )
      return
    }
    setFileError(null)
  }

  async function onZipSubmit(e: FormEvent) {
    e.preventDefault()
    if (!file || fileError) return
    setBusy(true)
    setSubmitError(null)
    try {
      const repo = await createRepositoryFromZip(
        { file, subdirectory: subdirectory.trim() || undefined },
        orgId,
      )
      await submitRepo(repo)
    } catch (err) {
      setSubmitError(
        err instanceof ApiError
          ? err.message
          : 'Could not upload this archive. Check the file and try again.',
      )
      setBusy(false)
    }
  }

  async function onPrivatePick(fullName: string) {
    setBusy(true)
    setSubmitError(null)
    try {
      const repo = await createRepositoryFromGitHubRepo(fullName, orgId)
      await submitRepo(repo)
    } catch (err) {
      setSubmitError(
        err instanceof ApiError
          ? err.message
          : 'Could not submit this repository. Try again.',
      )
      setBusy(false)
    }
  }

  const tabs: { key: Tab; label: string }[] = [
    { key: 'url', label: 'Public GitHub URL' },
    { key: 'zip', label: 'ZIP upload' },
    { key: 'private', label: 'Private repository' },
  ]

  return (
    <div className="mx-auto max-w-2xl">
      <h1 className="text-2xl font-bold">Submit a repository</h1>
      <p className="mt-1 text-sm text-slate-400">
        Only Node.js / React projects are supported in v1.0 — the scan is
        rejected if no <code className="text-slate-200">package.json</code> is
        found at the root or in the subdirectory you name. Your code is never
        executed and is deleted after the scan.
      </p>

      {result ? (
        <div className="mt-6">
          <Alert
            kind="success"
            title={result.scan ? 'Scan started' : 'Repository saved'}
          >
            {result.scan ? (
              <>
                Scan <strong>{result.scan.id}</strong> is{' '}
                {String(result.scan.status)}. Track it on the{' '}
                <Link to={`/scans/${result.scan.id}`}>scan detail page</Link>{' '}
                or in the <Link to="/scans">scan list</Link>.
              </>
            ) : (
              <>
                Repository <strong>{result.repo.name ?? result.repo.id}</strong>{' '}
                was saved. Start its scan from the{' '}
                <Link to="/scans">scan list</Link>.
              </>
            )}
          </Alert>
          <button
            type="button"
            className={`${buttonSecondaryClassName} mt-4`}
            onClick={() => {
              setResult(null)
              setUrl('')
              setFile(null)
            }}
          >
            Submit another repository
          </button>
        </div>
      ) : (
        <>
          <div
            role="tablist"
            aria-label="Submission method"
            className="mt-6 flex gap-2 border-b border-slate-800"
          >
            {tabs.map((t) => (
              <button
                key={t.key}
                role="tab"
                aria-selected={tab === t.key}
                onClick={() => setTab(t.key)}
                className={`rounded-t-lg px-3 py-2 text-sm font-semibold ${
                  tab === t.key
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          {submitError ? (
            <div className="mt-4">
              <Alert kind="error" title="Submission failed">
                {submitError}
              </Alert>
            </div>
          ) : null}

          {tab === 'url' ? (
            <form onSubmit={onUrlSubmit} className="mt-6 space-y-4" noValidate>
              <Field
                label="Public GitHub repository URL"
                htmlFor="repo-url"
                hint="Format: https://github.com/<owner>/<repo>. The server checks that the repository exists and is public."
                error={urlError ?? undefined}
              >
                <input
                  id="repo-url"
                  type="url"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  className={inputClassName}
                  placeholder="https://github.com/facebook/react"
                  aria-invalid={urlError !== null}
                />
              </Field>
              <Field
                label="Subdirectory with package.json (optional)"
                htmlFor="subdir"
                hint="Leave empty if package.json is at the repository root."
              >
                <input
                  id="subdir"
                  type="text"
                  value={subdirectory}
                  onChange={(e) => setSubdirectory(e.target.value)}
                  className={inputClassName}
                  placeholder="packages/app"
                />
              </Field>
              <button
                type="submit"
                disabled={busy || !isGitHubUrlValid(url)}
                className={buttonPrimaryClassName}
              >
                {busy ? 'Submitting…' : 'Submit and start scan'}
              </button>
            </form>
          ) : null}

          {tab === 'zip' ? (
            <form onSubmit={onZipSubmit} className="mt-6 space-y-4">
              <Field
                label="ZIP archive of the repository"
                htmlFor="zip-file"
                hint={`Maximum ${formatBytes(MAX_ZIP_BYTES)}. Archives are validated before extraction: path traversal, symlinks and zip bombs are rejected.`}
                error={fileError ?? undefined}
              >
                <input
                  id="zip-file"
                  type="file"
                  accept=".zip"
                  onChange={(e) => onFileChange(e.target.files?.[0] ?? null)}
                  className="w-full text-sm text-slate-300 file:mr-3 file:rounded-lg file:border-0 file:bg-indigo-600 file:px-3 file:py-2 file:text-sm file:font-semibold file:text-white hover:file:bg-indigo-500"
                />
              </Field>
              {file && !fileError ? (
                <p className="text-sm text-slate-300">
                  Selected: <strong>{file.name}</strong> ({formatBytes(file.size)})
                </p>
              ) : null}
              <Field
                label="Subdirectory with package.json (optional)"
                htmlFor="zip-subdir"
                hint="Leave empty if package.json is at the archive root."
              >
                <input
                  id="zip-subdir"
                  type="text"
                  value={subdirectory}
                  onChange={(e) => setSubdirectory(e.target.value)}
                  className={inputClassName}
                  placeholder="packages/app"
                />
              </Field>
              <button
                type="submit"
                disabled={busy || !file || fileError !== null}
                className={buttonPrimaryClassName}
              >
                {busy ? 'Uploading…' : 'Upload and start scan'}
              </button>
            </form>
          ) : null}

          {tab === 'private' ? (
            <div className="mt-6">
              {githubState.kind === 'loading' ? (
                <Spinner label="Checking your GitHub connection…" />
              ) : null}
              {githubState.kind === 'unavailable' ? (
                <EmptyState title="GitHub connection pending setup">
                  <p>
                    The server does not expose a repository list yet, or your
                    GitHub account is not connected. Connect GitHub with the{' '}
                    <code className="text-slate-200">repo</code> scope to pick
                    a private repository — only repositories you can access
                    will be listed, and only the one you select is cloned.
                  </p>
                  <div className="mt-4">
                    <a href={githubLoginUrl()} className={buttonPrimaryClassName}>
                      Connect GitHub
                    </a>
                  </div>
                </EmptyState>
              ) : null}
              {githubState.kind === 'error' ? (
                <Alert kind="error" title="Could not load GitHub repositories">
                  {githubState.message} Try again, or use the public-URL or
                  ZIP tabs instead.
                </Alert>
              ) : null}
              {githubState.kind === 'list' ? (
                githubState.repos.length === 0 ? (
                  <EmptyState title="No accessible repositories found">
                    <p>
                      GitHub is connected, but no repositories were returned.
                      Check that the connection includes the{' '}
                      <code className="text-slate-200">repo</code> scope.
                    </p>
                  </EmptyState>
                ) : (
                  <ul className="space-y-2">
                    {githubState.repos.map((r) => (
                      <li
                        key={r.id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900 px-4 py-3"
                      >
                        <div>
                          <p className="font-semibold text-slate-100">
                            {r.full_name}
                          </p>
                          {r.description ? (
                            <p className="text-sm text-slate-400">{r.description}</p>
                          ) : null}
                        </div>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void onPrivatePick(r.full_name)}
                          className={buttonPrimaryClassName}
                        >
                          Scan this repository
                        </button>
                      </li>
                    ))}
                  </ul>
                )
              ) : null}
            </div>
          ) : null}
        </>
      )}
    </div>
  )
}
