import { normalizeScanStatus } from '../types'
import { HackerStyles } from './HackerStyles'

/** Scan progress timeline — terminal / hacker aesthetic.
 *  Pipeline: queued → cloning → scanning → correlating → scoring → complete.
 *  During the SCANNING step each engine renders its own animated progress row.
 *  Terminal states render as a red/amber error line. */

// ─── order ───────────────────────────────────────────────────────────────────
const ORDER: Record<string, number> = {
  queued:      0,
  cloning:     1,
  ingest:      1,
  running:     2,
  scanning:    2,
  correlating: 3,
  scoring:     4,
  complete:    5,
  completed:   5,
}

const TERMINAL: Record<string, string> = {
  failed:      'ENGINE FAILURE — SCAN ABORTED',
  'timed-out': 'TIMEOUT — SCAN DID NOT COMPLETE',
  partial:     'PARTIAL — SOME ENGINES DID NOT FINISH',
  cancelled:   'SCAN CANCELLED BY USER',
}

// ─── step labels ─────────────────────────────────────────────────────────────
const STEPS = [
  { key: 'queued',       label: 'QUEUED',      hint: 'Waiting for available worker…' },
  { key: 'cloning',      label: 'CLONE',       hint: 'Fetching source code from GitHub…' },
  { key: 'scanning',     label: 'SCAN',        hint: 'All engines running in parallel…' },
  { key: 'correlating',  label: 'CORRELATE',   hint: 'Deduplicating & correlating findings…' },
  { key: 'scoring',      label: 'SCORE',       hint: 'Computing reachability & risk scores…' },
  { key: 'complete',     label: 'COMPLETE',    hint: 'All engines finished — results ready.' },
] as const

// ─── scanner engines shown during the SCANNING step ──────────────────────────
const ENGINES = [
  { id: 'semgrep',   name: 'SEMGREP',   desc: 'static-analysis',  textColor: 'text-orange-400', barColor: 'bg-orange-500', delay: 0    },
  { id: 'gitleaks',  name: 'GITLEAKS',  desc: 'secret-detect',    textColor: 'text-rose-400',   barColor: 'bg-rose-500',   delay: 700  },
  { id: 'osv',       name: 'OSV',       desc: 'cve-database',     textColor: 'text-sky-400',    barColor: 'bg-sky-500',    delay: 1400 },
  { id: 'config',    name: 'CONFIG',    desc: 'misconfig-audit',  textColor: 'text-violet-400', barColor: 'bg-violet-500', delay: 2100 },
] as const

// ─── sub-components ───────────────────────────────────────────────────────────
function BlinkCursor() {
  return (
    <span
      aria-hidden="true"
      className="text-green-400"
      style={{ animation: 'cursor-blink 1s step-end infinite' }}
    >
      ▮
    </span>
  )
}

/** Animated horizontal progress bar — simulates engine progress. */
function ProgressBar({ delay = 0, color = 'bg-green-500' }: { delay?: number; color?: string }) {
  return (
    <span
      className="relative inline-flex h-1.5 w-14 overflow-hidden rounded-none align-middle"
      style={{ background: 'rgba(255,255,255,0.05)', outline: '1px solid rgba(255,255,255,0.06)' }}
    >
      <span
        className={`absolute left-0 top-0 h-full ${color} opacity-70`}
        style={{ animation: `progress-fill 5s ease-in-out ${delay}ms infinite alternate` }}
      />
    </span>
  )
}

/** Tree-branch row for each engine while SCANNING is active. */
function EngineRow({
  eng,
  idx,
  isLast,
}: {
  eng: (typeof ENGINES)[number]
  idx: number
  isLast: boolean
}) {
  const prefix = isLast ? '└─' : '├─'
  return (
    <div className="flex flex-wrap items-center gap-x-2 gap-y-0 leading-5 text-[11px]">
      <span className="shrink-0 select-none" style={{ color: 'rgba(74,222,128,0.2)' }}>
        {prefix}
      </span>
      <span className={`shrink-0 font-bold ${eng.textColor}`}>[{eng.name}]</span>
      <span className="shrink-0 text-zinc-700">{eng.desc}</span>
      <ProgressBar delay={eng.delay} color={eng.barColor} />
      <span
        className={`shrink-0 tracking-wider ${eng.textColor}`}
        style={{ animation: `text-flicker ${6 + idx}s ${idx * 1.3}s infinite` }}
      >
        RUNNING
      </span>
    </div>
  )
}

// ─── main component ───────────────────────────────────────────────────────────
export function ScanTimeline({ status }: { status: string }) {
  const normalized = normalizeScanStatus(status)
  const terminalLabel = TERMINAL[normalized]
  const currentIndex = ORDER[normalized] ?? 0

  return (
    <div
      className="overflow-x-auto rounded-sm p-4 font-mono text-xs"
      style={{
        background: '#080808',
        boxShadow: 'inset 0 0 40px rgba(0,0,0,0.8)',
        // subtle scanline texture
        backgroundImage:
          'repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,255,65,0.012) 2px,rgba(0,255,65,0.012) 4px)',
      }}
    >
      <HackerStyles />

      {/* ── shell prompt ── */}
      <p className="mb-3 select-none text-green-800">
        <span style={{ color: '#4ade80' }}>$</span>
        {' riskscope pipeline '}
        <span className="text-green-900">--status --verbose</span>
      </p>

      {/* ── step list ── */}
      {STEPS.map((step, i) => {
        const done    = i < currentIndex
        const current = !terminalLabel && i === currentIndex
        const complete = (normalized === 'complete' || normalized === 'completed') && i === 5
        const future  = !done && !current && !complete

        return (
          <div key={step.key} className="mb-0.5">
            {/* main step row */}
            <div className="flex items-center gap-1.5 leading-6">
              {/* bracket indicator */}
              <span
                className={`shrink-0 select-none font-bold ${
                  done || complete ? 'text-green-500' :
                  current         ? 'text-cyan-400'  :
                                    'text-zinc-800'
                }`}
              >
                {done || complete ? '[✓]' : current ? '[►]' : '[ ]'}
              </span>

              {/* step number */}
              <span className="shrink-0 text-zinc-700">{String(i + 1).padStart(2, '0')}.</span>

              {/* step label */}
              <span
                className={`w-24 shrink-0 tracking-widest ${
                  done || complete ? 'text-green-600'           :
                  current         ? 'font-bold text-green-400' :
                  future          ? 'text-zinc-700'            :
                                    'text-zinc-700'
                }`}
                style={
                  current
                    ? { textShadow: '0 0 10px #4ade80, 0 0 20px rgba(74,222,128,0.35)', animation: 'glow-pulse 2s ease-in-out infinite' }
                    : undefined
                }
              >
                {step.label}
              </span>

              {/* filler dots */}
              <span className="flex-1 select-none overflow-hidden" style={{ color: '#1a1a1a' }}>
                {'·'.repeat(30)}
              </span>

              {/* status tag */}
              {done || complete ? (
                <span className="shrink-0 font-bold tracking-widest text-green-800">DONE</span>
              ) : current ? (
                <span className="shrink-0 font-bold tracking-widest text-cyan-400">
                  ACTIVE <BlinkCursor />
                </span>
              ) : (
                <span className="shrink-0 tracking-widest text-zinc-800">PENDING</span>
              )}
            </div>

            {/* ── engine sub-tree for active SCANNING step ── */}
            {current && step.key === 'scanning' && (
              <div
                className="ml-16 mt-1 space-y-0.5 pl-2"
                style={{ borderLeft: '1px solid rgba(74,222,128,0.12)' }}
              >
                {ENGINES.map((eng, j) => (
                  <EngineRow
                    key={eng.id}
                    eng={eng}
                    idx={j}
                    isLast={j === ENGINES.length - 1}
                  />
                ))}
              </div>
            )}
          </div>
        )
      })}

      {/* ── terminal error line ── */}
      {terminalLabel ? (
        <div className="mt-2 flex items-center gap-2 font-bold tracking-widest">
          <span className={normalized === 'partial' ? 'text-yellow-500' : 'text-red-500'}>
            [✗]
          </span>
          <span className={normalized === 'partial' ? 'text-yellow-600' : 'text-red-600'}>
            {terminalLabel}
          </span>
        </div>
      ) : null}
    </div>
  )
}
