import { Link, Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom'
import { AuthProvider, useAuth } from './store/auth'
import { LoginPage } from './pages/Login'
import { RegisterPage } from './pages/Register'
import { VerifyEmailPage } from './pages/VerifyEmail'
import { ResetPasswordPage } from './pages/ResetPassword'
import { SubmitRepoPage } from './pages/SubmitRepo'
import { DashboardPage } from './pages/Dashboard'
import { ScansPage } from './pages/Scans'
import { ScanDetailPage } from './pages/ScanDetail'
import { SettingsPage } from './pages/Settings'
import { Spinner } from './components/ui'
import type { ReactNode } from 'react'

function ProtectedRoute({ children }: { children: ReactNode }) {
  const { ready, isAuthenticated } = useAuth()
  const location = useLocation()
  if (!ready) {
    return (
      <div className="py-16">
        <Spinner label="Checking your session…" />
      </div>
    )
  }
  if (!isAuthenticated) {
    return <Navigate to="/login" state={{ from: location.pathname }} replace />
  }
  return <>{children}</>
}

function Layout() {
  const { isAuthenticated, user, signOut } = useAuth()
  return (
    <div className="min-h-screen">
      <header className="border-b border-slate-800 bg-slate-900">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3">
          <Link to="/" className="text-lg font-bold text-slate-100">
            RiskScope
          </Link>
          {isAuthenticated ? (
            <nav aria-label="Main" className="flex flex-wrap gap-4 text-sm">
              <Link to="/">Dashboard</Link>
              <Link to="/scans">Scans</Link>
              <Link to="/submit">Submit repository</Link>
              <Link to="/settings">Settings</Link>
            </nav>
          ) : null}
          <div className="ml-auto flex items-center gap-3 text-sm">
            {isAuthenticated ? (
              <>
                <span className="text-slate-400">{user?.email}</span>
                <button
                  type="button"
                  onClick={() => void signOut()}
                  className="rounded-lg border border-slate-600 px-3 py-1.5 font-semibold text-slate-100 hover:bg-slate-800"
                >
                  Sign out
                </button>
              </>
            ) : (
              <>
                <Link to="/login">Sign in</Link>
                <Link to="/register">Create account</Link>
              </>
            )}
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-4 py-8">
        <Outlet />
      </main>
      <footer className="border-t border-slate-800 py-4 text-center text-xs text-slate-500">
        RiskScope — findings, risk scores and reports are live; Docker and
        live GitHub OAuth are not verified in this build (see README).
      </footer>
    </div>
  )
}

export function App() {
  return (
    <AuthProvider>
      <Routes>
        <Route element={<Layout />}>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/verify-email" element={<VerifyEmailPage />} />
          <Route path="/reset-password" element={<ResetPasswordPage />} />
          <Route
            path="/submit"
            element={
              <ProtectedRoute>
                <SubmitRepoPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/scans"
            element={
              <ProtectedRoute>
                <ScansPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/scans/:id"
            element={
              <ProtectedRoute>
                <ScanDetailPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/settings"
            element={
              <ProtectedRoute>
                <SettingsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/"
            element={
              <ProtectedRoute>
                <DashboardPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="*"
            element={
              <div>
                <h1 className="text-2xl font-bold">Page not found</h1>
                <p className="mt-2 text-sm text-slate-400">
                  <Link to="/scans">Go to your scans</Link> or{' '}
                  <Link to="/login">sign in</Link>.
                </p>
              </div>
            }
          />
        </Route>
      </Routes>
    </AuthProvider>
  )
}
