import { useEffect, useState } from 'react'
import { NavLink, Outlet, useLocation } from 'react-router-dom'
import clsx from 'clsx'
import { api } from '../lib/api'
import { useAuth } from '../state/auth'
import { useStream } from '../state/stream'
import { DEMO_MODE } from '../demo'
import {
  IconActivity,
  IconAlert,
  IconCrosshair,
  IconGlobe,
  IconGrid,
  IconLayers,
  IconLogout,
  IconRadar,
  IconShield,
} from './ui'

const NAV = [
  { to: '/', label: 'Overview', icon: IconGrid, end: true },
  { to: '/alerts', label: DEMO_MODE ? 'Alerts' : 'Live alerts', icon: IconAlert },
  { to: '/incidents', label: 'Incidents', icon: IconLayers },
  { to: '/attack', label: "ATT&CK", icon: IconCrosshair },
  { to: '/intel', label: 'Threat intel', icon: IconGlobe },
  { to: '/detection', label: 'Detection', icon: IconActivity },
]

const TITLES: Record<string, { title: string; subtitle: string }> = {
  '/': {
    title: 'Operations overview',
    subtitle: DEMO_MODE ? 'Pipeline state at the moment this session was recorded' : 'Live pipeline state across the lab',
  },
  '/alerts': {
    title: DEMO_MODE ? 'Alerts' : 'Live alerts',
    subtitle: DEMO_MODE
      ? 'Recorded detections from the rule and ML engines'
      : 'Streaming detections from the rule and ML engines',
  },
  '/incidents': { title: 'Incidents', subtitle: 'Correlated cases, ranked by risk' },
  '/attack': { title: 'ATT&CK coverage', subtitle: 'Techniques the rules map to, and what has fired' },
  '/intel': { title: 'Threat intelligence', subtitle: 'Indicator enrichment for external addresses' },
  '/detection': { title: 'Detection performance', subtitle: 'Rule hit counts and model metrics' },
}

function LiveIndicator() {
  if (DEMO_MODE) {
    // A recording has no stream. Saying LIVE here would be a lie on the first screen a
    // reviewer opens.
    return (
      <div className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1">
        <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
        <span className="text-[10px] font-semibold tracking-[0.14em] text-amber-300">RECORDED</span>
        <span className="text-[10px] text-amber-200/70">static snapshot</span>
      </div>
    )
  }
  return <StreamIndicator />
}

function StreamIndicator() {
  const { status, lastEventAt } = useStream()
  const [tick, setTick] = useState(0)
  useEffect(() => {
    const id = window.setInterval(() => setTick((t) => t + 1), 5000)
    return () => window.clearInterval(id)
  }, [])
  void tick

  const map = {
    live: { dot: 'bg-emerald-400 animate-pulseDot', text: 'LIVE', tone: 'text-emerald-300' },
    connecting: { dot: 'bg-amber-400 animate-pulseDot', text: 'CONNECTING', tone: 'text-amber-300' },
    error: { dot: 'bg-sev-critical', text: 'STREAM LOST', tone: 'text-sev-critical' },
    closed: { dot: 'bg-slate-500', text: 'CLOSED', tone: 'text-slate-400' },
    idle: { dot: 'bg-slate-500', text: 'IDLE', tone: 'text-slate-400' },
  }[status]

  const seconds = lastEventAt ? Math.round((Date.now() - lastEventAt) / 1000) : null

  return (
    <div className="flex items-center gap-2 rounded-lg border border-line bg-ink-850 px-2.5 py-1">
      <span className={clsx('h-1.5 w-1.5 rounded-full', map.dot)} />
      <span className={clsx('text-[10px] font-semibold tracking-[0.14em]', map.tone)}>{map.text}</span>
      <span className="text-[10px] text-slate-500">
        {status === 'live' ? (seconds === null ? 'awaiting traffic' : `last ${seconds}s`) : 'reconnecting'}
      </span>
    </div>
  )
}

function PipelineHealth() {
  const [health, setHealth] = useState<{ status: string; checks: Record<string, string> } | null>(null)

  useEffect(() => {
    let cancelled = false
    const load = () =>
      api
        .health()
        .then((h) => !cancelled && setHealth(h))
        .catch(() => !cancelled && setHealth(null))
    void load()
    // The first probe can race the reverse proxy on a cold start, so retry once.
    const retry = window.setTimeout(load, 2500)
    const id = window.setInterval(load, 20000)
    return () => {
      cancelled = true
      window.clearTimeout(retry)
      window.clearInterval(id)
    }
  }, [])

  const ok = health?.status === 'ok'
  return (
    <div className="space-y-2 border-t border-line/70 px-4 py-3">
      <div className="flex items-center justify-between">
        <span className="label">Pipeline</span>
        <span
          className={clsx(
            'text-[10px] font-semibold tracking-[0.12em]',
            health === null ? 'text-slate-500' : ok ? 'text-emerald-300' : 'text-sev-high',
          )}
        >
          {health === null ? 'UNKNOWN' : ok ? 'HEALTHY' : 'DEGRADED'}
        </span>
      </div>
      {health
        ? Object.entries(health.checks).map(([name, value]) => (
            <div key={name} className="flex items-center justify-between text-[11px]">
              <span className="capitalize text-slate-500">{name}</span>
              <span className={value === 'ok' ? 'text-emerald-400/90' : 'text-sev-critical'}>{value}</span>
            </div>
          ))
        : null}
    </div>
  )
}

export default function Layout() {
  const { user, logout } = useAuth()
  const location = useLocation()
  const meta = TITLES[location.pathname] ?? {
    title: location.pathname.startsWith('/incidents/') ? 'Incident workspace' : 'SentinelX',
    subtitle: 'Network intrusion detection and incident response',
  }

  return (
    <div className="flex min-h-screen bg-ink-950">
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r border-line/80 bg-ink-900/70 lg:flex">
        <div className="flex items-center gap-2.5 px-4 py-4">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-accent/30 bg-accent/10 text-accent">
            <IconShield className="h-4.5 w-4.5" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-white">SentinelX</div>
            <div className="text-[10px] uppercase tracking-[0.18em] text-slate-500">SOC console</div>
          </div>
        </div>

        <nav className="flex-1 space-y-0.5 px-2 py-2">
          {NAV.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                clsx(
                  'group flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm transition-colors',
                  isActive
                    ? 'bg-accent/10 text-accent'
                    : 'text-slate-400 hover:bg-ink-800/80 hover:text-slate-200',
                )
              }
            >
              {({ isActive }) => (
                <>
                  <item.icon className={clsx('h-4 w-4', isActive ? 'text-accent' : 'text-slate-500 group-hover:text-slate-400')} />
                  <span className="font-medium">{item.label}</span>
                </>
              )}
            </NavLink>
          ))}
        </nav>

        <PipelineHealth />

        <div className="border-t border-line/70 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <div className="min-w-0">
              <div className="truncate text-xs font-medium text-slate-300">{user?.username}</div>
              <div className="text-[10px] uppercase tracking-[0.14em] text-slate-500">{user?.role}</div>
            </div>
            <button className="btn btn-ghost px-2" onClick={logout} title="Sign out" aria-label="Sign out">
              <IconLogout className="h-4 w-4" />
            </button>
          </div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-10 flex items-center justify-between gap-4 border-b border-line/80 bg-ink-950/85 px-5 py-3 backdrop-blur">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-accent/30 bg-accent/10 text-accent lg:hidden">
              <IconShield className="h-4 w-4" />
            </div>
            <div>
              <h1 className="text-sm font-semibold tracking-tight text-white">{meta.title}</h1>
              <p className="text-[11px] text-slate-500">{meta.subtitle}</p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <LiveIndicator />
            <div className="hidden items-center gap-2 rounded-lg border border-line bg-ink-850 px-2.5 py-1 sm:flex">
              <IconRadar className="h-3.5 w-3.5 text-slate-500" />
              <span className="text-[10px] uppercase tracking-[0.14em] text-slate-500">lab</span>
            </div>
          </div>
        </header>

        <main className="min-w-0 flex-1 px-5 py-5">
          <Outlet />
        </main>

        <footer className="border-t border-line/60 px-5 py-3 text-[10px] uppercase tracking-[0.14em] text-slate-600">
          SentinelX · every figure on this page is an aggregate over stored pipeline rows
        </footer>
      </div>
    </div>
  )
}
