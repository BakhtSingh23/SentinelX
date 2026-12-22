import type { ReactNode } from 'react'
import clsx from 'clsx'
import type { Severity } from '../lib/types'

const SEVERITY_STYLE: Record<string, { text: string; dot: string; bg: string; border: string }> = {
  critical: { text: 'text-sev-critical', dot: 'bg-sev-critical', bg: 'bg-sev-critical/10', border: 'border-sev-critical/30' },
  high: { text: 'text-sev-high', dot: 'bg-sev-high', bg: 'bg-sev-high/10', border: 'border-sev-high/30' },
  medium: { text: 'text-sev-medium', dot: 'bg-sev-medium', bg: 'bg-sev-medium/10', border: 'border-sev-medium/30' },
  low: { text: 'text-sev-low', dot: 'bg-sev-low', bg: 'bg-sev-low/10', border: 'border-sev-low/30' },
  info: { text: 'text-sev-info', dot: 'bg-sev-info', bg: 'bg-sev-info/10', border: 'border-sev-info/30' },
}

export function SeverityBadge({ severity, compact }: { severity: Severity | string; compact?: boolean }) {
  const style = SEVERITY_STYLE[severity] ?? SEVERITY_STYLE.info
  return (
    <span
      className={clsx(
        'chip',
        style.bg,
        style.border,
        style.text,
        compact && 'px-1.5 py-0 text-[10px] uppercase tracking-wide',
      )}
    >
      <span className={clsx('h-1.5 w-1.5 rounded-full', style.dot)} />
      {compact ? severity : severity.toUpperCase()}
    </span>
  )
}

const STAGE_COLOR: Record<string, string> = {
  recon: 'text-stage-recon border-stage-recon/30 bg-stage-recon/10',
  access: 'text-stage-access border-stage-access/30 bg-stage-access/10',
  dos: 'text-stage-dos border-stage-dos/30 bg-stage-dos/10',
  c2: 'text-stage-c2 border-stage-c2/30 bg-stage-c2/10',
  exfil: 'text-stage-exfil border-stage-exfil/30 bg-stage-exfil/10',
  anomaly: 'text-stage-anomaly border-stage-anomaly/30 bg-stage-anomaly/10',
}

export function StageChip({ stage, labels }: { stage: string; labels?: Record<string, string> }) {
  const label = labels?.[stage] ?? stage
  return <span className={clsx('chip', STAGE_COLOR[stage] ?? STAGE_COLOR.anomaly)}>{label}</span>
}

export function StatusPill({ status }: { status: string }) {
  const tone =
    status === 'resolved'
      ? 'text-emerald-300 border-emerald-500/30 bg-emerald-500/10'
      : status === 'false_positive'
        ? 'text-slate-400 border-line bg-ink-800'
        : status === 'contained'
          ? 'text-cyan-300 border-cyan-500/30 bg-cyan-500/10'
          : status === 'investigating'
            ? 'text-violet-300 border-violet-500/30 bg-violet-500/10'
            : status === 'triaged'
              ? 'text-sky-300 border-sky-500/30 bg-sky-500/10'
              : 'text-amber-300 border-amber-500/30 bg-amber-500/10'
  return <span className={clsx('chip capitalize', tone)}>{status.replace('_', ' ')}</span>
}

export function RiskRing({ score, size = 92 }: { score: number; size?: number }) {
  const radius = size / 2 - 6
  const circumference = 2 * Math.PI * radius
  const pct = Math.max(0, Math.min(100, score)) / 100
  const color = score >= 75 ? '#fb7185' : score >= 55 ? '#fb923c' : score >= 35 ? '#fbbf24' : '#38bdf8'
  return (
    <div className="relative" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={radius} fill="none" stroke="#16233a" strokeWidth={6} />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth={6}
          strokeLinecap="round"
          strokeDasharray={`${circumference * pct} ${circumference}`}
          style={{ transition: 'stroke-dasharray 600ms ease' }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="mono text-xl font-semibold text-white">{score.toFixed(1)}</span>
        <span className="text-[9px] uppercase tracking-[0.16em] text-slate-500">risk</span>
      </div>
    </div>
  )
}

export function RiskBar({ score }: { score: number }) {
  const color = score >= 75 ? 'bg-sev-critical' : score >= 55 ? 'bg-sev-high' : score >= 35 ? 'bg-sev-medium' : 'bg-sev-low'
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-20 overflow-hidden rounded-full bg-ink-700">
        <div className={clsx('h-full rounded-full', color)} style={{ width: `${Math.max(2, Math.min(100, score))}%` }} />
      </div>
      <span className="mono w-10 text-right text-xs text-slate-300">{score.toFixed(1)}</span>
    </div>
  )
}

export function StatCard({
  label,
  value,
  hint,
  accent,
  icon,
}: {
  label: string
  value: ReactNode
  hint?: ReactNode
  accent?: 'critical' | 'high' | 'medium' | 'low' | 'accent'
  icon?: ReactNode
}) {
  const accentColor =
    accent === 'critical'
      ? 'text-sev-critical'
      : accent === 'high'
        ? 'text-sev-high'
        : accent === 'medium'
          ? 'text-sev-medium'
          : accent === 'low'
            ? 'text-sev-low'
            : 'text-accent'
  return (
    <div className="panel relative overflow-hidden p-4">
      <div className="flex items-start justify-between">
        <span className="label">{label}</span>
        {icon ? <span className={clsx('opacity-70', accentColor)}>{icon}</span> : null}
      </div>
      <div className={clsx('mono mt-2 text-2xl font-semibold text-white')}>{value}</div>
      {hint ? <div className="mt-1 text-xs text-slate-500">{hint}</div> : null}
      <div className={clsx('absolute inset-x-0 bottom-0 h-px', accentColor, 'opacity-30')} />
    </div>
  )
}

export function EmptyState({
  title,
  hint,
  icon,
  action,
}: {
  title: string
  hint?: string
  icon?: ReactNode
  action?: ReactNode
}) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
      <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-line bg-ink-800 text-slate-500">
        {icon ?? <IconRadar className="h-5 w-5" />}
      </div>
      <div>
        <p className="text-sm font-medium text-slate-300">{title}</p>
        {hint ? <p className="mt-1 max-w-sm text-xs leading-relaxed text-slate-500">{hint}</p> : null}
      </div>
      {action}
    </div>
  )
}

export function ErrorState({
  title = 'Could not load this view',
  detail,
  onRetry,
}: {
  title?: string
  detail?: string
  onRetry?: () => void
}) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
      <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-sev-critical/30 bg-sev-critical/10 text-sev-critical">
        <IconAlert className="h-5 w-5" />
      </div>
      <div>
        <p className="text-sm font-medium text-slate-200">{title}</p>
        {detail ? <p className="mt-1 max-w-md text-xs leading-relaxed text-slate-500">{detail}</p> : null}
      </div>
      {onRetry ? (
        <button className="btn btn-primary" onClick={onRetry}>
          <IconRefresh className="h-4 w-4" /> Retry
        </button>
      ) : null}
    </div>
  )
}

export function Skeleton({ className }: { className?: string }) {
  return (
    <div className={clsx('relative overflow-hidden rounded-md bg-ink-800', className)}>
      <div className="absolute inset-0 animate-sweep bg-gradient-to-r from-transparent via-white/5 to-transparent" />
    </div>
  )
}

export function TableSkeleton({ rows = 6, cols = 5 }: { rows?: number; cols?: number }) {
  return (
    <div className="space-y-2 p-4">
      {Array.from({ length: rows }).map((_, r) => (
        <div key={r} className="grid gap-3" style={{ gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` }}>
          {Array.from({ length: cols }).map((__, c) => (
            <Skeleton key={c} className={clsx('h-4', c === 0 && 'w-4/5')} />
          ))}
        </div>
      ))}
    </div>
  )
}

/* ----------------------------- icons -------------------------------------- */
type IconProps = { className?: string }
const base = 'h-4 w-4'

export function IconShield({ className = base }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" className={className}>
      <path d="M12 3l7 3v5.5c0 4.4-3 7.6-7 9.5-4-1.9-7-5.1-7-9.5V6l7-3z" strokeLinejoin="round" />
      <path d="M9.2 12.2l2 2 3.6-3.8" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}
export function IconRadar({ className = base }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" className={className}>
      <circle cx="12" cy="12" r="8.5" />
      <circle cx="12" cy="12" r="4" />
      <path d="M12 12l5.5-5" strokeLinecap="round" />
      <circle cx="12" cy="12" r="1.2" fill="currentColor" stroke="none" />
    </svg>
  )
}
export function IconAlert({ className = base }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" className={className}>
      <path d="M12 4l8.5 15H3.5L12 4z" strokeLinejoin="round" />
      <path d="M12 10v4" strokeLinecap="round" />
      <circle cx="12" cy="16.6" r=".9" fill="currentColor" stroke="none" />
    </svg>
  )
}
export function IconLayers({ className = base }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" className={className}>
      <path d="M12 3.5l8 4.2-8 4.2-8-4.2 8-4.2z" strokeLinejoin="round" />
      <path d="M4 12.2l8 4.2 8-4.2" strokeLinejoin="round" />
      <path d="M4 16.4l8 4.2 8-4.2" strokeLinejoin="round" />
    </svg>
  )
}
export function IconCrosshair({ className = base }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" className={className}>
      <circle cx="12" cy="12" r="7.5" />
      <path d="M12 2.5v4M12 17.5v4M2.5 12h4M17.5 12h4" strokeLinecap="round" />
    </svg>
  )
}
export function IconActivity({ className = base }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" className={className}>
      <path d="M2.5 12h4l2.5-6 4 12 2.5-6h6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}
export function IconGlobe({ className = base }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" className={className}>
      <circle cx="12" cy="12" r="8.5" />
      <path d="M3.5 12h17M12 3.5c2.4 2.3 3.6 5.3 3.6 8.5S14.4 18.2 12 20.5c-2.4-2.3-3.6-5.3-3.6-8.5S9.6 5.8 12 3.5z" />
    </svg>
  )
}
export function IconRefresh({ className = base }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" className={className}>
      <path d="M20 12a8 8 0 10-2.6 5.9" strokeLinecap="round" />
      <path d="M20 5.5V12h-6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}
export function IconCube({ className = base }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" className={className}>
      <path d="M12 3l7.5 4.2v9.6L12 21l-7.5-4.2V7.2L12 3z" strokeLinejoin="round" />
      <path d="M12 12l7.5-4.2M12 12v9M12 12L4.5 7.8" />
    </svg>
  )
}
export function IconGrid({ className = base }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" className={className}>
      <rect x="3.5" y="3.5" width="7" height="7" rx="1.4" />
      <rect x="13.5" y="3.5" width="7" height="7" rx="1.4" />
      <rect x="3.5" y="13.5" width="7" height="7" rx="1.4" />
      <rect x="13.5" y="13.5" width="7" height="7" rx="1.4" />
    </svg>
  )
}
export function IconCheck({ className = base }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className={className}>
      <path d="M5 12.5l4.5 4.5L19 7" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}
export function IconArrowRight({ className = base }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" className={className}>
      <path d="M4 12h15M13.5 6.5L20 12l-6.5 5.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}
export function IconLogout({ className = base }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" className={className}>
      <path d="M14 4.5H6.5v15H14" strokeLinecap="round" />
      <path d="M11.5 12h9M17.5 8.5L21 12l-3.5 3.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}
export function IconLock({ className = base }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" className={className}>
      <rect x="4.5" y="10.5" width="15" height="9.5" rx="2" />
      <path d="M8 10.5V7.8a4 4 0 018 0v2.7" strokeLinecap="round" />
    </svg>
  )
}
