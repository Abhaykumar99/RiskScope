/**
 * Auth state (ARCHITECTURE.md §3.2 rule 3, §7).
 *
 * The access token lives IN MEMORY ONLY — a module variable in the API
 * client plus React state here. It is NEVER written to localStorage or
 * sessionStorage. The refresh token is an HttpOnly cookie owned by the
 * backend; this store only triggers POST /auth/refresh (with credentials)
 * and keeps the resulting access token in memory.
 */
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react'
import {
  getMe,
  login as apiLogin,
  logout as apiLogout,
  refresh as apiRefresh,
} from '../api/auth'
import { setAccessToken } from '../api/client'
import type { User } from '../types'

interface AuthState {
  user: User | null
  /** null = still checking the session; false/true once known. */
  ready: boolean
  isAuthenticated: boolean
  signIn: (email: string, password: string) => Promise<void>
  signOut: () => Promise<void>
  refreshUser: () => Promise<void>
}

const AuthContext = createContext<AuthState | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [ready, setReady] = useState(false)

  // On load: try a silent refresh (cookie) -> if it yields a token, load /me.
  useEffect(() => {
    let cancelled = false
    ;(async () => {
      try {
        const tokens = await apiRefresh().catch(() => null)
        if (!tokens || cancelled) return
        setAccessToken(tokens.access_token)
        const me = await getMe().catch(() => null)
        if (!cancelled) setUser(me)
      } finally {
        if (!cancelled) setReady(true)
      }
    })()
    return () => {
      cancelled = true
    }
  }, [])

  const signIn = useCallback(async (email: string, password: string) => {
    const tokens = await apiLogin({ email, password })
    setAccessToken(tokens.access_token)
    const me = await getMe()
    setUser(me)
  }, [])

  const signOut = useCallback(async () => {
    try {
      await apiLogout()
    } catch {
      // Even if the server call fails, clear the local session.
    }
    setAccessToken(null)
    setUser(null)
  }, [])

  const refreshUser = useCallback(async () => {
    const me = await getMe()
    setUser(me)
  }, [])

  const value = useMemo<AuthState>(
    () => ({
      user,
      ready,
      isAuthenticated: user !== null,
      signIn,
      signOut,
      refreshUser,
    }),
    [user, ready, signIn, signOut, refreshUser],
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used inside <AuthProvider>')
  return ctx
}
