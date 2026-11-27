import { useState, type FormEvent } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { confirmPasswordReset, requestPasswordReset } from '../api/auth'
import { ApiError } from '../api/client'
import { isEmailValid, isPasswordValid } from '../lib/validation'
import {
  Alert,
  Field,
  PasswordPolicy,
  buttonPrimaryClassName,
  inputClassName,
} from '../components/ui'

/** Password reset (SRS FR-07): single-use, time-limited (1 hour) emailed
 *  token. Two modes on one route: no token -> request a reset link;
 *  `token` in the URL -> choose a new password. The request step always
 *  shows the same confirmation, whether or not the email is registered. */
export function ResetPasswordPage() {
  const [params] = useSearchParams()
  const token = params.get('token') ?? ''

  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  const [busy, setBusy] = useState(false)

  async function requestLink(e: FormEvent) {
    e.preventDefault()
    if (!isEmailValid(email)) {
      setError('Enter a valid email address.')
      return
    }
    setBusy(true)
    setError(null)
    try {
      await requestPasswordReset(email.trim())
      setDone(true)
    } catch (err) {
      // Generic: do not reveal whether the email is registered.
      if (err instanceof ApiError && err.status === 404) setDone(true)
      else
        setError(
          err instanceof ApiError
            ? err.message
            : 'Could not send the reset link. Please try again.',
        )
    } finally {
      setBusy(false)
    }
  }

  async function setNewPassword(e: FormEvent) {
    e.preventDefault()
    if (!isPasswordValid(password)) {
      setError('Your new password does not meet all the requirements below.')
      return
    }
    setBusy(true)
    setError(null)
    try {
      await confirmPasswordReset(token, password)
      setDone(true)
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : 'Could not reset your password. The link may have expired — request a new one.',
      )
    } finally {
      setBusy(false)
    }
  }

  if (token) {
    return (
      <div className="mx-auto max-w-md">
        <h1 className="text-2xl font-bold">Choose a new password</h1>
        {done ? (
          <Alert kind="success" title="Password reset">
            Your password has been changed.{' '}
            <Link to="/login">Sign in with your new password.</Link>
          </Alert>
        ) : (
          <form onSubmit={setNewPassword} className="mt-6 space-y-4" noValidate>
            {error ? <Alert kind="error">{error}</Alert> : null}
            <Field label="New password" htmlFor="new-password">
              <input
                id="new-password"
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className={inputClassName}
              />
              <PasswordPolicy password={password} />
            </Field>
            <button
              type="submit"
              disabled={busy}
              className={`${buttonPrimaryClassName} w-full`}
            >
              {busy ? 'Saving…' : 'Reset password'}
            </button>
          </form>
        )}
      </div>
    )
  }

  return (
    <div className="mx-auto max-w-md">
      <h1 className="text-2xl font-bold">Reset your password</h1>
      <p className="mt-1 text-sm text-slate-400">
        We will email you a reset link. The link is single-use and expires
        after 1 hour.
      </p>
      {done ? (
        <Alert kind="success" title="Check your email" >
          If an account exists for <strong>{email}</strong>, a password-reset
          link has been sent to it.
        </Alert>
      ) : (
        <form onSubmit={requestLink} className="mt-6 space-y-4" noValidate>
          {error ? <Alert kind="error">{error}</Alert> : null}
          <Field label="Email" htmlFor="email">
            <input
              id="email"
              type="email"
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className={inputClassName}
              placeholder="you@example.com"
            />
          </Field>
          <button
            type="submit"
            disabled={busy}
            className={`${buttonPrimaryClassName} w-full`}
          >
            {busy ? 'Sending…' : 'Send reset link'}
          </button>
        </form>
      )}
      <p className="mt-6 text-center text-sm text-slate-400">
        <Link to="/login">Back to sign-in</Link>
      </p>
    </div>
  )
}
