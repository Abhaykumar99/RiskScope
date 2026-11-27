import type { ReactNode } from 'react'
import { passwordChecks } from '../lib/validation'

export function Spinner({ label = 'Loading…' }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 text-slate-400" role="status">
      <span
        aria-hidden="true"
        className="inline-block h-4 w-4 animate-spin rounded-full border-2 border-slate-600 border-t-indigo-400"
      />
      <span>{label}</span>
    </div>
  )
}

export function Alert({
  kind,
  title,
  children,
}: {
  kind: 'error' | 'info' | 'success'
  title?: string
  children: ReactNode
}) {
  const styles = {
    error: 'border-red-500/40 bg-red-500/10 text-red-200',
    info: 'border-sky-500/40 bg-sky-500/10 text-sky-200',
    success: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
  }[kind]
  return (
    <div role="alert" className={`rounded-lg border px-4 py-3 text-sm ${styles}`}>
      {title ? <p className="font-semibold">{title}</p> : null}
      <div>{children}</div>
    </div>
  )
}

export function EmptyState({
  title,
  children,
  action,
}: {
  title: string
  children?: ReactNode
  action?: ReactNode
}) {
  return (
    <div className="rounded-lg border border-dashed border-slate-700 px-6 py-10 text-center">
      <p className="text-base font-semibold text-slate-200">{title}</p>
      {children ? <div className="mt-2 text-sm text-slate-400">{children}</div> : null}
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  )
}

export function Field({
  label,
  hint,
  error,
  children,
  htmlFor,
}: {
  label: string
  hint?: string
  error?: string
  children: ReactNode
  htmlFor?: string
}) {
  return (
    <div>
      <label
        htmlFor={htmlFor}
        className="mb-1 block text-sm font-medium text-slate-200"
      >
        {label}
      </label>
      {children}
      {hint ? <p className="mt-1 text-xs text-slate-400">{hint}</p> : null}
      {error ? (
        <p role="alert" className="mt-1 text-sm text-red-300">
          {error}
        </p>
      ) : null}
    </div>
  )
}

export const inputClassName =
  'w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-slate-100 placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none'

export const buttonPrimaryClassName =
  'inline-flex items-center justify-center rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-50'

export const buttonSecondaryClassName =
  'inline-flex items-center justify-center rounded-lg border border-slate-600 bg-slate-800 px-4 py-2 text-sm font-semibold text-slate-100 hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50'

export function PasswordPolicy({ password }: { password: string }) {
  const checks = passwordChecks(password)
  return (
    <ul className="mt-2 space-y-1 text-xs" aria-label="Password requirements">
      {checks.map((c) => (
        <li key={c.label} className={c.ok ? 'text-emerald-300' : 'text-slate-400'}>
          <span aria-hidden="true">{c.ok ? '✓ ' : '○ '}</span>
          {c.label}
        </li>
      ))}
    </ul>
  )
}
