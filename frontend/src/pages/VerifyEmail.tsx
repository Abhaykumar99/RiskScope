import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { verifyEmail } from '../api/auth'
import { ApiError } from '../api/client'
import { Alert, Spinner } from '../components/ui'

/** Email verification (SRS FR-01, UC-01 step 4). Token comes from the
 *  verification link as a `token` query parameter. */
export function VerifyEmailPage() {
  const [params] = useSearchParams()
  const token = params.get('token') ?? ''
  const [state, setState] = useState<'loading' | 'ok' | 'error' | 'missing'>(
    token ? 'loading' : 'missing',
  )
  const [message, setMessage] = useState('')

  useEffect(() => {
    if (!token) return
    let cancelled = false
    verifyEmail(token)
      .then(() => {
        if (!cancelled) setState('ok')
      })
      .catch((err: unknown) => {
        if (cancelled) return
        setState('error')
        setMessage(
          err instanceof ApiError
            ? err.message
            : 'The verification link could not be used.',
        )
      })
    return () => {
      cancelled = true
    }
  }, [token])

  return (
    <div className="mx-auto max-w-md">
      <h1 className="text-2xl font-bold">Email verification</h1>
      <div className="mt-4">
        {state === 'loading' ? <Spinner label="Verifying your email…" /> : null}
        {state === 'ok' ? (
          <Alert kind="success" title="Your email is verified">
            Your account is now active.{' '}
            <Link to="/login">Sign in to start scanning.</Link>
          </Alert>
        ) : null}
        {state === 'error' ? (
          <Alert kind="error" title="This verification link did not work">
            {message} The link may have expired or already been used. Try
            registering again to receive a fresh link, or contact support if
            the problem continues.
          </Alert>
        ) : null}
        {state === 'missing' ? (
          <Alert kind="error" title="No verification token in this link">
            Open the verification link from your email — it should contain a
            token. If you arrived here by mistake,{' '}
            <Link to="/register">register again</Link> to receive a new link.
          </Alert>
        ) : null}
      </div>
    </div>
  )
}
