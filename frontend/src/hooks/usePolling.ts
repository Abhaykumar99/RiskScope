import { useEffect, useRef } from 'react'

/**
 * Poll `fn` every `intervalMs` while `active` is true (ARCHITECTURE §3.2
 * rule 4: scan status is polled every 5 s while a scan is active).
 * Runs immediately on mount / when `active` becomes true.
 */
export function usePolling(
  fn: () => void | Promise<void>,
  intervalMs: number,
  active: boolean,
): void {
  const fnRef = useRef(fn)
  fnRef.current = fn

  useEffect(() => {
    if (!active) return
    let cancelled = false
    void (async () => {
      if (!cancelled) await fnRef.current()
    })()
    const id = window.setInterval(() => {
      if (!cancelled) void fnRef.current()
    }, intervalMs)
    return () => {
      cancelled = true
      window.clearInterval(id)
    }
  }, [active, intervalMs])
}
