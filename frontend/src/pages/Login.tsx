import { useState, type FormEvent } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { githubLoginUrl } from '../api/client'
import { useAuth } from '../store/auth'
import { isEmailValid } from '../lib/validation'
import {
  Alert,
  Field,
  buttonPrimaryClassName,
  buttonSecondaryClassName,
  inputClassName,
} from '../components/ui'

/** Sign-in (SRS FR-03): generic error on failure — never reveals whether
 *  the email exists. GitHub sign-in is a full-page navigation to the
 *  backend OAuth start; the backend owns the whole OAuth flow. */
export function LoginPage() {
  const { signIn } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [errors, setErrors] = useState<{ email?: string; password?: string }>({})
  const [submitError, setSubmitError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const from = (location.state as { from?: string } | null)?.from ?? '/scans'

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    const next: typeof errors = {}
    if (!email.trim()) next.email = 'Enter your email address.'
    else if (!isEmailValid(email)) next.email = 'Enter a valid email address.'
    if (!password) next.password = 'Enter your password.'
    setErrors(next)
    if (Object.keys(next).length > 0) return

    setBusy(true)
    setSubmitError(null)
    try {
      await signIn(email.trim(), password)
      navigate(from, { replace: true })
    } catch {
      // Generic on purpose (FR-03): identical wording for bad email,
      // bad password, or a locked-out account.
      setSubmitError(
        'Sign-in failed. Check your email and password and try again. If you tried several times, your account may be temporarily locked — wait 15 minutes and try again.',
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="mx-auto max-w-md">
      <h1 className="text-2xl font-bold">Sign in to RiskScope</h1>
      <p className="mt-1 text-sm text-slate-400">
        Scan your Node.js / React repositories for vulnerabilities.
      </p>

      <form onSubmit={onSubmit} className="mt-6 space-y-4" noValidate>
        {submitError ? (
          <Alert kind="error" title="Could not sign you in">
            {submitError}
          </Alert>
        ) : null}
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
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className={inputClassName}
          />
        </Field>
        <button type="submit" disabled={busy} className={`${buttonPrimaryClassName} w-full`}>
          {busy ? 'Signing in…' : 'Sign in'}
        </button>
      </form>

      <div className="mt-4">
        <a href={githubLoginUrl()} className={buttonSecondaryClassName + ' w-full'}>
          Sign in with GitHub
        </a>
        <p className="mt-2 text-center text-xs text-slate-500">
          GitHub sign-in is handled by the RiskScope server — you will be
          redirected to GitHub to authorise.
        </p>
      </div>

      <p className="mt-6 text-center text-sm text-slate-400">
        No account yet? <Link to="/register">Create one</Link>
        {' · '}
        <Link to="/reset-password">Forgot password?</Link>
      </p>
    </div>
  )
}
