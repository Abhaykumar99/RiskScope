/**
 * Typed fetch client for the RiskScope API (ARCHITECTURE.md §9).
 * Base path: VITE_API_URL, default http://localhost:8000/api/v1.
 *
 * Auth: access token is held IN MEMORY ONLY (see src/store/auth.tsx) and
 * sent as `Authorization: Bearer <token>`. The refresh token lives in an
 * HttpOnly cookie set by the backend; refresh/logout calls use
 * `credentials: 'include'` so the browser sends it.
 *
 * Errors: the backend error envelope is `{ "detail": "...", "code": "..." }`
 * (SRS §6.2). `detail` is surfaced to the user verbatim; anything else
 * becomes a generic, actionable message.
 */
import type { ApiErrorBody } from '../types'

export const API_BASE =
  import.meta.env.VITE_API_URL ?? 'http://localhost:8000/api/v1'

export class ApiError extends Error {
  status: number
  code?: string
  constructor(status: number, message: string, code?: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
  }
}

export function extractDetail(body: unknown, fallback: string): string {
  if (body && typeof body === 'object') {
    const b = body as ApiErrorBody
    const d = b.detail
    if (typeof d === 'string' && d.trim()) return d
    if (Array.isArray(d) && d.length > 0) {
      const first = d[0]
      if (typeof first === 'string') return first
      if (first && typeof first === 'object' && first.msg) return first.msg
    }
    if (typeof b.message === 'string' && b.message.trim()) return b.message
  }
  return fallback
}

/** In-memory access token. Set/cleared by the auth store only. */
let accessToken: string | null = null
export function setAccessToken(token: string | null): void {
  accessToken = token
}
export function getAccessToken(): string | null {
  return accessToken
}

export interface RequestOptions extends Omit<RequestInit, 'body'> {
  body?: unknown
  /** Send cookies (needed for refresh/logout, which use the HttpOnly cookie). */
  withCredentials?: boolean
  /** Skip the automatic 401 -> refresh -> retry cycle (used by refresh itself). */
  noRefreshRetry?: boolean
}

let refreshPromise: Promise<string | null> | null = null

async function doRefresh(): Promise<string | null> {
  if (!refreshPromise) {
    refreshPromise = (async () => {
      try {
        const res = await fetch(`${API_BASE}/auth/refresh`, {
          method: 'POST',
          credentials: 'include',
        })
        if (!res.ok) return null
        const data = (await res.json().catch(() => null)) as {
          access_token?: string
        } | null
        const token = data?.access_token ?? null
        if (token) setAccessToken(token)
        return token
      } catch {
        return null
      } finally {
        refreshPromise = null
      }
    })()
  }
  return refreshPromise
}

export async function apiFetch<T>(
  path: string,
  options: RequestOptions = {},
): Promise<T> {
  const { body, withCredentials, noRefreshRetry, headers, ...rest } = options
  const isFormData =
    typeof FormData !== 'undefined' && body instanceof FormData

  const makeRequest = async (token: string | null): Promise<Response> => {
    const h = new Headers(headers)
    if (token) h.set('Authorization', `Bearer ${token}`)
    if (body !== undefined && !isFormData && !h.has('Content-Type')) {
      h.set('Content-Type', 'application/json')
    }
    return fetch(`${API_BASE}${path}`, {
      ...rest,
      headers: h,
      credentials: withCredentials ? 'include' : 'same-origin',
      body:
        body === undefined
          ? undefined
          : isFormData
            ? body
            : JSON.stringify(body),
    })
  }

  let res = await makeRequest(accessToken)

  // 401 -> try one silent refresh (unless this IS the refresh call), then retry once.
  if (res.status === 401 && !noRefreshRetry) {
    const newToken = await doRefresh()
    if (newToken) {
      res = await makeRequest(newToken)
    }
  }

  if (res.status === 204 || res.status === 205) {
    return undefined as T
  }

  const text = await res.text()
  const parsed: unknown = text ? safeJson(text) : null

  if (!res.ok) {
    const fallback =
      res.status === 401
        ? 'Your session has expired. Please sign in again.'
        : res.status === 403
          ? 'You do not have permission to do that.'
          : res.status === 404
            ? 'The requested item was not found.'
            : res.status === 429
              ? 'Too many requests. Please wait a moment and try again.'
              : res.status >= 500
                ? 'The server had a problem. Please try again in a moment.'
                : 'The request could not be completed.'
    const message = extractDetail(parsed, fallback)
    throw new ApiError(res.status, message, (parsed as ApiErrorBody | null)?.code)
  }

  return (parsed ?? undefined) as T
}

function safeJson(text: string): unknown {
  try {
    return JSON.parse(text) as unknown
  } catch {
    return null
  }
}

/** Base URL for full-page navigation flows (GitHub OAuth). */
export function githubLoginUrl(): string {
  return `${API_BASE}/auth/github`
}
