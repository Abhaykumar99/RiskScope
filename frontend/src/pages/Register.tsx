import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { register } from '../api/auth'
import { ApiError } from '../api/client'
import { isEmailValid, isPasswordValid } from '../lib/validation'
import {
  Alert,
  Field,
  PasswordPolicy,
  buttonPrimaryClassName,
  inputClassName,
} from '../components/ui'

/** Registration (SRS FR-01, FR-02, UC-01).
 *  On success the account is inactive until the email is verified, so the
 *  page switches to a "check your email" state. An already-registered
 *  email gets the same generic message as a new one — no account
 *  enumeration (UC-01 alternate flow 2a). */
export function RegisterPage() {
  const [fullName, setFullName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [errors, setErrors] = useState<{
    email?: string
    password?: string
    fullName?: string
  }>({})
  const [submitError, setSubmitError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  const [busy, setBusy] = useState(false)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    const next: typeof errors = {}
    if (!email.trim()) next.email = 'Enter your email address.'
    else if (!isEmailValid(email)) next.email = 'Enter a valid email address.'
    if (!isPasswordValid(password))
      next.password =
        'Your password does not meet all the requirements below.'
    setErrors(next)
    if (Object.keys(next).length > 0) return

    setBusy(true)
    setSubmitError(null)
    try {
      await register({
        email: email.trim(),
        password,
        full_name: fullName.trim() || undefined,
      })
      setDone(true)
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        // Already registered: same generic message, no enumeration.
        setDone(true)
        return
      }
      setSubmitError(
        err instanceof ApiError
          ? err.message
          : 'Registration failed. Please try again.',
      )
    } finally {
      setBusy(false)
    }
  }

  if (done) {
    return (
      <div className="mx-auto max-w-md">
        <h1 className="text-2xl font-bold">Check your email</h1>
        <Alert kind="success" title="Verification link sent">
          If this email is registered, a verification link has been sent to{' '}
          <strong>{email}</strong>. Click the link in that email to activate
          your account, then sign in. The link expires — if it does not
          arrive, check your spam folder and try registering again.
        </Alert>
        <p className="mt-4 text-sm text-slate-400">
          <Link to="/login">Back to sign-in</Link>
        </p>
      </div>
    )
  }

  return (
    <div className="mx-auto max-w-md">
      <h1 className="text-2xl font-bold">Create your RiskScope account</h1>
      <p className="mt-1 text-sm text-slate-400">
        You will receive a verification email before your account becomes
        active.
      </p>

      <form onSubmit={onSubmit} className="mt-6 space-y-4" noValidate>
        {submitError ? (
          <Alert kind="error" title="Could not create your account">
            {submitError}
          </Alert>
        ) : null}
        <Field label="Full name (optional)" htmlFor="full-name">
          <input
            id="full-name"
            type="text"
            autoComplete="name"
            value={fullName}
            onChange={(e) => setFullName(e.target.value)}
            className={inputClassName}
            placeholder="Abhay Kumar"
          />
        </Field>
        <Field label="Email" htmlFor="email" error={errors.email}>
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
        <Field label="Password" htmlFor="password" error={errors.password}>
          <input
            id="password"
            type="password"
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className={inputClassName}
            aria-describedby="password-policy"
          />
          <div id="password-policy">
            <PasswordPolicy password={password} />
          </div>
        </Field>
        <button type="submit" disabled={busy} className={`${buttonPrimaryClassName} w-full`}>
          {busy ? 'Creating account…' : 'Create account'}
        </button>
      </form>

      <p className="mt-6 text-center text-sm text-slate-400">
        Already have an account? <Link to="/login">Sign in</Link>
      </p>
    </div>
  )
}
