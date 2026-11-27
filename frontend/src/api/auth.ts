/** Auth API (ARCHITECTURE.md §9.1, SRS §3.1 FR-01–FR-07). */
import { apiFetch, ApiError } from './client'
import type { AuthTokens, User } from '../types'

export interface RegisterInput {
  email: string
  password: string
  full_name?: string
}

export interface LoginInput {
  email: string
  password: string
}

export async function register(input: RegisterInput): Promise<User> {
  return apiFetch<User>('/auth/register', { method: 'POST', body: input })
}

export async function login(input: LoginInput): Promise<AuthTokens> {
  // Login sets the refresh cookie; send credentials so the browser stores it.
  return apiFetch<AuthTokens>('/auth/login', {
    method: 'POST',
    body: input,
    withCredentials: true,
  })
}

export async function refresh(): Promise<AuthTokens> {
  return apiFetch<AuthTokens>('/auth/refresh', {
    method: 'POST',
    withCredentials: true,
    noRefreshRetry: true,
  })
}

export async function logout(): Promise<void> {
  await apiFetch<void>('/auth/logout', {
    method: 'POST',
    withCredentials: true,
    noRefreshRetry: true,
  })
}

export async function getMe(): Promise<User> {
  return apiFetch<User>('/auth/me')
}

/** Email verification. The link in the verification email carries `token`.
 *  The OpenAPI contract for this endpoint is not in ARCHITECTURE §9, so the
 *  client tries POST /auth/verify-email first and falls back to the GET
 *  variant; confirm the real shape against /openapi.json when the backend
 *  is live (see frontend README). */
export async function verifyEmail(token: string): Promise<void> {
  try {
    await apiFetch<void>('/auth/verify-email', {
      method: 'POST',
      body: { token },
      noRefreshRetry: true,
    })
  } catch (err) {
    if (err instanceof ApiError && (err.status === 404 || err.status === 405)) {
      await apiFetch<void>(
        `/auth/verify-email?token=${encodeURIComponent(token)}`,
        { noRefreshRetry: true },
      )
      return
    }
    throw err
  }
}

export async function requestPasswordReset(email: string): Promise<void> {
  await apiFetch<void>('/auth/password-reset', {
    method: 'POST',
    body: { email },
    noRefreshRetry: true,
  })
}

export async function confirmPasswordReset(
  token: string,
  newPassword: string,
): Promise<void> {
  await apiFetch<void>('/auth/password-reset/confirm', {
    method: 'POST',
    body: { token, new_password: newPassword },
    noRefreshRetry: true,
  })
}

export async function changePassword(
  currentPassword: string,
  newPassword: string,
): Promise<void> {
  await apiFetch<void>('/auth/change-password', {
    method: 'POST',
    body: { current_password: currentPassword, new_password: newPassword },
  })
}
