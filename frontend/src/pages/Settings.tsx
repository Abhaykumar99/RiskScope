import { useEffect, useState, type FormEvent } from 'react'
import { changePassword } from '../api/auth'
import { listSessions, revokeSession } from '../api/github'
import { ApiError } from '../api/client'
import { useAuth } from '../store/auth'
import { isPasswordValid } from '../lib/validation'
import { formatDateTime } from '../lib/validation'
import type { Session } from '../types'
import {
  Alert,
  EmptyState,
  Field,
  PasswordPolicy,
  Spinner,
  buttonPrimaryClassName,
  buttonSecondaryClassName,
  inputClassName,
} from '../components/ui'

/** Account settings (SRS FR-06, FR-07): profile, change password,
 *  active sessions with revoke, and sign-out.
 *  Session listing depends on GET /auth/sessions; if the backend does not
 *  expose it yet, the page says so honestly instead of inventing sessions. */
export function SettingsPage() {
  const { user, signOut, refreshUser } = useAuth()
  const [sessions, setSessions] = useState<Session[] | 'unavailable' | null>(null)
  const [sessionsError, setSessionsError] = useState<string | null>(null)
  const [revoking, setRevoking] = useState<string | null>(null)

  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [pwError, setPwError] = useState<string | null>(null)
  const [pwDone, setPwDone] = useState(false)
  const [pwBusy, setPwBusy] = useState(false)
  const [signingOut, setSigningOut] = useState(false)

  useEffect(() => {
    let cancelled = false
    listSessions()
      .then((data) => {
        if (!cancelled) setSessions(data === null ? 'unavailable' : data)
      })
      .catch((err: unknown) => {
        if (cancelled) return
        setSessionsError(
          err instanceof ApiError
            ? err.message
            : 'Could not load your sessions.',
        )
      })
    return () => {
      cancelled = true
    }
  }, [])

  async function onRevoke(sessionId: string) {
    setRevoking(sessionId)
    try {
      await revokeSession(sessionId)
      setSessions((prev) =>
        Array.isArray(prev) ? prev.filter((s) => s.id !== sessionId) : prev,
      )
    } catch (err) {
      setSessionsError(
        err instanceof ApiError ? err.message : 'Could not revoke that session.',
      )
    } finally {
      setRevoking(null)
    }
  }

  async function onChangePassword(e: FormEvent) {
    e.preventDefault()
    if (!currentPassword) {
      setPwError('Enter your current password.')
      return
    }
    if (!isPasswordValid(newPassword)) {
      setPwError('Your new password does not meet all the requirements below.')
      return
    }
    setPwBusy(true)
    setPwError(null)
    try {
      await changePassword(currentPassword, newPassword)
      setPwDone(true)
      setCurrentPassword('')
      setNewPassword('')
    } catch (err) {
      setPwError(
        err instanceof ApiError
          ? err.message
          : 'Could not change your password. Please try again.',
      )
    } finally {
      setPwBusy(false)
    }
  }

  return (
    <div className="mx-auto max-w-2xl space-y-8">
      <h1 className="text-2xl font-bold">Settings</h1>

      <section
        aria-labelledby="profile-heading"
        className="rounded-lg border border-slate-800 bg-slate-900 p-5"
      >
        <h2 id="profile-heading" className="text-base font-semibold">Profile</h2>
        <dl className="mt-3 space-y-2 text-sm">
          <div className="flex justify-between gap-4">
            <dt className="text-slate-400">Email</dt>
            <dd className="text-slate-100">{user?.email ?? '—'}</dd>
          </div>
          <div className="flex justify-between gap-4">
            <dt className="text-slate-400">Name</dt>
            <dd className="text-slate-100">
              {user?.full_name ?? user?.name ?? '—'}
            </dd>
          </div>
          <div className="flex justify-between gap-4">
            <dt className="text-slate-400">Role</dt>
            <dd className="text-slate-100">{user?.role ?? '—'}</dd>
          </div>
          <div className="flex justify-between gap-4">
            <dt className="text-slate-400">Email verified</dt>
            <dd className="text-slate-100">
              {user?.is_verified ?? user?.email_verified
                ? 'Yes'
                : 'Not verified — check your inbox for the verification link.'}
            </dd>
          </div>
        </dl>
        <button
          type="button"
          className={`${buttonSecondaryClassName} mt-4`}
          onClick={() => void refreshUser()}
        >
          Refresh profile
        </button>
      </section>

      <section
        aria-labelledby="password-heading"
        className="rounded-lg border border-slate-800 bg-slate-900 p-5"
      >
        <h2 id="password-heading" className="text-base font-semibold">
          Change password
        </h2>
        {pwDone ? (
          <div className="mt-3">
            <Alert kind="success">Your password has been changed.</Alert>
          </div>
        ) : null}
        <form onSubmit={onChangePassword} className="mt-4 space-y-4" noValidate>
          {pwError ? <Alert kind="error">{pwError}</Alert> : null}
          <Field label="Current password" htmlFor="current-password">
            <input
              id="current-password"
              type="password"
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className={inputClassName}
            />
          </Field>
          <Field label="New password" htmlFor="new-password">
            <input
              id="new-password"
              type="password"
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className={inputClassName}
            />
            <PasswordPolicy password={newPassword} />
          </Field>
          <button type="submit" disabled={pwBusy} className={buttonPrimaryClassName}>
            {pwBusy ? 'Saving…' : 'Change password'}
          </button>
        </form>
      </section>

      <section
        aria-labelledby="sessions-heading"
        className="rounded-lg border border-slate-800 bg-slate-900 p-5"
      >
        <h2 id="sessions-heading" className="text-base font-semibold">
          Active sessions
        </h2>
        {sessions === null && !sessionsError ? (
          <div className="mt-3">
            <Spinner label="Loading sessions…" />
          </div>
        ) : null}
        {sessionsError ? (
          <div className="mt-3">
            <Alert kind="error">{sessionsError}</Alert>
          </div>
        ) : null}
        {sessions === 'unavailable' ? (
          <div className="mt-3">
            <EmptyState title="Session listing is not available yet">
              <p>
                The backend does not expose a session list in Phase 1. Signing
                out below revokes this session immediately.
              </p>
            </EmptyState>
          </div>
        ) : null}
        {Array.isArray(sessions) && sessions.length === 0 ? (
          <div className="mt-3">
            <EmptyState title="No other sessions">
              <p>Only this session is active.</p>
            </EmptyState>
          </div>
        ) : null}
        {Array.isArray(sessions) && sessions.length > 0 ? (
          <ul className="mt-3 space-y-2">
            {sessions.map((s) => (
              <li
                key={s.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 px-4 py-3 text-sm"
              >
                <div>
                  <p className="font-medium text-slate-100">
                    {s.device ?? s.user_agent ?? 'Unknown device'}
                    {s.current ? ' (this session)' : ''}
                  </p>
                  <p className="text-slate-400">
                    {s.ip_address ? `${s.ip_address} · ` : ''}
                    Last seen {formatDateTime(s.last_seen_at ?? s.created_at)}
                  </p>
                </div>
                {!s.current ? (
                  <button
                    type="button"
                    disabled={revoking === s.id}
                    onClick={() => void onRevoke(s.id)}
                    className={buttonSecondaryClassName}
                  >
                    {revoking === s.id ? 'Revoking…' : 'Revoke'}
                  </button>
                ) : null}
              </li>
            ))}
          </ul>
        ) : null}
      </section>

      <section className="rounded-lg border border-slate-800 bg-slate-900 p-5">
        <h2 className="text-base font-semibold">Sign out</h2>
        <p className="mt-1 text-sm text-slate-400">
          Signing out revokes your refresh token immediately.
        </p>
        <button
          type="button"
          disabled={signingOut}
          className={`${buttonSecondaryClassName} mt-3`}
          onClick={() => {
            setSigningOut(true)
            void signOut()
          }}
        >
          {signingOut ? 'Signing out…' : 'Sign out'}
        </button>
      </section>
    </div>
  )
}
