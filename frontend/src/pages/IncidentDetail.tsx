import { Suspense, lazy, useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import clsx from 'clsx'
import { api } from '../lib/api'
import { formatDateTime, formatTime, relativeTime, stageLabel } from '../lib/format'
import type {
  GraphEdge,
  IncidentDetail as Detail,
  IncidentGraph,
  IncidentStatus,
  TimelineEntry,
} from '../lib/types'
import AttackGraph2D, { EdgeSummary } from '../components/AttackGraph2D'
import CaseWorkbench from '../components/CaseWorkbench'
import { DEMO_MODE } from '../demo'
import {
  EmptyState,
  ErrorState,
  IconActivity,
  IconCheck,
  IconCube,
  IconGrid,
  IconLayers,
  RiskRing,
  SeverityBadge,
  Skeleton,
  StageChip,
  StatusPill,
} from '../components/ui'

const AttackGraph3D = lazy(() => import('../components/AttackGraph3D'))

const TABS = [
  { id: 'path', label: 'Attack path', icon: IconCube },
  { id: 'timeline', label: 'Timeline', icon: IconActivity },
  { id: 'playbook', label: 'Playbook', icon: IconCheck },
  { id: 'alerts', label: 'Alerts', icon: IconLayers },
] as const

type TabId = (typeof TABS)[number]['id']

function webglAvailable(): boolean {
  try {
    const canvas = document.createElement('canvas')
    return Boolean(window.WebGLRenderingContext && (canvas.getContext('webgl2') || canvas.getContext('webgl')))
  } catch {
    return false
  }
}

function RiskBreakdown({ detail }: { detail: Detail }) {
  const breakdown = detail.risk_breakdown ?? {}
  const components = breakdown.components ?? {}
  const order = ['severity', 'confidence', 'asset_criticality', 'threat_intel', 'progression']
  return (
    <section className="panel">
      <div className="panel-header">
        <span className="panel-title">Risk score</span>
        <span className="mono text-[10px] text-slate-600">formula v{breakdown.formula_version ?? '?'}</span>
      </div>
      <div className="space-y-3 p-4">
        {Object.keys(components).length === 0 ? (
          <p className="text-xs text-slate-500">No breakdown stored for this case.</p>
        ) : (
          <>
            {order
              .filter((key) => components[key])
              .map((key) => {
                const component = components[key]
                return (
                  <div key={key}>
                    <div className="mb-1 flex items-baseline justify-between text-[11px]">
                      <span className="capitalize text-slate-400">{key.replace(/_/g, ' ')}</span>
                      <span className="mono text-slate-500">
                        {component.raw.toFixed(0)} × {component.weight} ={' '}
                        <span className="text-slate-200">{component.contribution.toFixed(1)}</span>
                      </span>
                    </div>
                    <div className="h-1.5 overflow-hidden rounded-full bg-ink-700">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-accent-dim to-accent"
                        style={{ width: `${Math.min(100, component.raw)}%` }}
                      />
                    </div>
                  </div>
                )
              })}
            <div className="flex items-center justify-between border-t border-line/70 pt-2 text-xs">
              <span className="text-slate-400">Total</span>
              <span className="mono font-semibold text-white">{(breakdown.total ?? detail.risk_score).toFixed(1)} / 100</span>
            </div>
            <p className="text-[10px] leading-relaxed text-slate-600">
              A weighted sum of severity, confidence, asset criticality, threat intel and kill-chain progression. It
              ranks work; it is not a probability.
            </p>
          </>
        )}
      </div>
    </section>
  )
}

function TimelineView({ entries }: { entries: TimelineEntry[] }) {
  if (entries.length === 0) {
    return <EmptyState title="Nothing on the timeline yet" hint="Alerts, notes and status changes appear here." />
  }
  return (
    <ol className="relative space-y-0 p-4">
      <span className="absolute bottom-4 left-[19px] top-4 w-px bg-line/80" aria-hidden />
      {entries.map((entry, index) => {
        const tone =
          entry.kind === 'alert'
            ? 'border-sev-high/40 bg-sev-high/10 text-sev-high'
            : entry.kind === 'note'
              ? 'border-accent/40 bg-accent/10 text-accent'
              : 'border-line bg-ink-800 text-slate-400'
        return (
          <li key={`${entry.kind}-${entry.ref ?? index}`} className="relative flex gap-3 pb-4">
            <span className={clsx('z-[1] mt-0.5 flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full border', tone)}>
              <span className="h-1 w-1 rounded-full bg-current" />
            </span>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-baseline gap-x-2">
                <span className="text-xs font-medium text-slate-200">{entry.title}</span>
                {entry.severity ? <SeverityBadge severity={entry.severity} compact /> : null}
                {entry.attack_stage ? <StageChip stage={entry.attack_stage} /> : null}
                <span className="mono ml-auto text-[10px] text-slate-600">{formatTime(entry.ts)}</span>
              </div>
              {typeof entry.detail === 'string' && entry.detail ? (
                <p className="mt-0.5 text-[11px] leading-relaxed text-slate-500">{entry.detail}</p>
              ) : null}
              {entry.author ? <p className="mt-0.5 text-[10px] text-slate-600">by {entry.author}</p> : null}
            </div>
          </li>
        )
      })}
    </ol>
  )
}

export default function IncidentDetail() {
  const { incidentId = '' } = useParams()
  const [detail, setDetail] = useState<Detail | null>(null)
  const [graph, setGraph] = useState<IncidentGraph | null>(null)
  const [timeline, setTimeline] = useState<TimelineEntry[]>([])
  const [tab, setTab] = useState<TabId>('path')
  const [mode3d, setMode3d] = useState(() => webglAvailable())
  const [cursor, setCursor] = useState<number>(0)
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const [nextStatus, setNextStatus] = useState<IncidentStatus | ''>('')

  const load = useCallback(async () => {
    if (!incidentId) return
    try {
      const [d, g, t] = await Promise.all([
        api.incident(incidentId),
        api.incidentGraph(incidentId),
        api.incidentTimeline(incidentId),
      ])
      setDetail(d)
      setGraph(g)
      setTimeline(t)
      setCursor(new Date(g.window.last_seen).getTime())
      setError(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load the incident')
    } finally {
      setLoading(false)
    }
  }, [incidentId])

  useEffect(() => {
    void load()
  }, [load])

  const applyStatus = async () => {
    if (!nextStatus || !detail) return
    setBusy(true)
    try {
      await api.setIncidentStatus(detail.id, nextStatus)
      setNextStatus('')
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Status change failed')
    } finally {
      setBusy(false)
    }
  }

  const submitNote = async (event: React.FormEvent) => {
    event.preventDefault()
    if (!note.trim() || !detail) return
    setBusy(true)
    try {
      await api.addNote(detail.id, note.trim())
      setNote('')
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not add the note')
    } finally {
      setBusy(false)
    }
  }

  const togglePlaybook = async (itemId: string, completed: boolean) => {
    if (!detail) return
    setBusy(true)
    try {
      await api.togglePlaybook(detail.id, itemId, completed)
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not update the step')
    } finally {
      setBusy(false)
    }
  }

  const cursorRange = useMemo(() => {
    if (!graph) return { min: 0, max: 0 }
    return {
      min: new Date(graph.window.first_seen).getTime(),
      max: new Date(graph.window.last_seen).getTime(),
    }
  }, [graph])

  if (loading && !detail) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-28" />
        <div className="grid gap-4 lg:grid-cols-3">
          <Skeleton className="h-96 lg:col-span-2" />
          <Skeleton className="h-96" />
        </div>
      </div>
    )
  }

  if (error && !detail) {
    return (
      <div className="panel">
        <ErrorState detail={error} onRetry={load} />
      </div>
    )
  }

  if (!detail) return null

  const completedSteps = detail.playbook.filter((item) => item.completed).length

  return (
    <div className="space-y-4">
      <section className="panel p-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <Link to="/incidents" className="text-[11px] text-slate-500 hover:text-accent">
                Incidents
              </Link>
              <span className="text-slate-700">/</span>
              <span className="mono text-[11px] text-slate-500">{detail.id.slice(0, 8)}</span>
            </div>
            <h2 className="mt-1 text-base font-semibold text-white">{detail.title}</h2>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <SeverityBadge severity={detail.severity} />
              <StatusPill status={detail.status} />
              {detail.attack_stages.map((stage) => (
                <StageChip key={stage} stage={stage} labels={detail.stage_labels} />
              ))}
            </div>
            <div className="mono mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-500">
              <span>{detail.primary_src_ip ?? 'unknown'} → {detail.primary_dst_ip ?? 'unknown'}</span>
              <span>{detail.alert_count} alerts</span>
              <span>{detail.mitre_techniques.join(', ') || 'no techniques'}</span>
              <span>first seen {formatDateTime(detail.first_seen)}</span>
            </div>
          </div>
          <div className="flex items-center gap-4">
            <RiskRing score={detail.risk_score} />
            <div className="space-y-2">
              <div className="flex items-center gap-2">
                <select
                  className="rounded-lg border border-line bg-ink-850 px-2 py-1.5 text-[11px] text-slate-300"
                  value={nextStatus}
                  onChange={(e) => setNextStatus(e.target.value as IncidentStatus | '')}
                >
                  <option value="">Move to…</option>
                  {detail.allowed_transitions.map((status) => (
                    <option key={status} value={status}>
                      {status.replace('_', ' ')}
                    </option>
                  ))}
                </select>
                <button className="btn btn-primary px-2 py-1.5 text-[11px]" disabled={!nextStatus || busy} onClick={applyStatus}>
                  Apply
                </button>
              </div>
              {detail.allowed_transitions.length === 0 ? (
                <p className="text-[10px] text-slate-600">Closed cases are terminal.</p>
              ) : null}
              <p className="text-[10px] text-slate-600">
                {completedSteps}/{detail.playbook.length} playbook steps done
              </p>
            </div>
          </div>
        </div>
      </section>

      {error ? (
        <p className="rounded-lg border border-sev-critical/30 bg-sev-critical/10 px-3 py-2 text-xs text-sev-critical">
          {error}
        </p>
      ) : null}

      <div className="grid gap-4 xl:grid-cols-3">
        <section className="panel overflow-hidden xl:col-span-2">
          <div className="flex items-center justify-between gap-2 border-b border-line/70 px-3 py-2">
            <div className="flex items-center gap-1">
              {TABS.map((item) => (
                <button
                  key={item.id}
                  onClick={() => setTab(item.id)}
                  className={clsx(
                    'flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-[11px] font-medium transition-colors',
                    tab === item.id ? 'bg-ink-700 text-white' : 'text-slate-400 hover:text-slate-200',
                  )}
                >
                  <item.icon className="h-3.5 w-3.5" />
                  {item.label}
                </button>
              ))}
            </div>
            {tab === 'path' ? (
              <button className="btn px-2 py-1 text-[10px]" onClick={() => setMode3d((v) => !v)}>
                {mode3d ? <IconGrid className="h-3 w-3" /> : <IconCube className="h-3 w-3" />}
                {mode3d ? '2D' : '3D'}
              </button>
            ) : null}
          </div>

          {tab === 'path' ? (
            graph && graph.nodes.length > 0 ? (
              <div>
                <div className="relative h-[420px] bg-ink-950">
                  {mode3d ? (
                    <Suspense
                      fallback={
                        <div className="flex h-full items-center justify-center text-[11px] text-slate-500">
                          Preparing the scene…
                        </div>
                      }
                    >
                      <AttackGraph3D
                        graph={graph}
                        cursor={cursor}
                        selected={selectedEdge?.id ?? null}
                        onSelect={setSelectedEdge}
                      />
                    </Suspense>
                  ) : (
                    <AttackGraph2D graph={graph} cursor={cursor} selected={selectedEdge?.id ?? null} onSelect={setSelectedEdge} />
                  )}
                  <div className="pointer-events-none absolute left-3 top-3 flex flex-wrap gap-1.5">
                    {['recon', 'access', 'dos', 'c2', 'exfil'].map((stage) => (
                      <span
                        key={stage}
                        className="chip border-line/80 bg-ink-900/80 text-[10px]"
                        style={{ color: { recon: '#38bdf8', access: '#a78bfa', dos: '#fb7185', c2: '#fb923c', exfil: '#f43f5e' }[stage] }}
                      >
                        {stageLabel(stage, detail.stage_labels)}
                      </span>
                    ))}
                  </div>
                  {selectedEdge ? (
                    <div className="absolute bottom-3 left-3 right-3 rounded-lg border border-line bg-ink-900/95 p-2.5">
                      <EdgeSummary edge={selectedEdge} />
                    </div>
                  ) : null}
                </div>
                <div className="flex items-center gap-3 border-t border-line/70 px-4 py-3">
                  <span className="label shrink-0">Replay</span>
                  <input
                    type="range"
                    className="h-1 w-full cursor-pointer appearance-none rounded-full bg-ink-700 accent-cyan-400"
                    min={cursorRange.min}
                    max={cursorRange.max}
                    value={cursor}
                    onChange={(e) => setCursor(Number(e.target.value))}
                  />
                  <span className="mono shrink-0 text-[10px] text-slate-500">{formatTime(new Date(cursor).toISOString())}</span>
                  <button
                    className="btn px-2 py-1 text-[10px]"
                    onClick={() => setCursor(cursorRange.max)}
                    title="Jump to the end of the incident"
                  >
                    {DEMO_MODE ? 'End' : 'Live'}
                  </button>
                </div>
              </div>
            ) : (
              <EmptyState
                title="No host relationships to draw"
                hint="The attack path is built from the incident's alerts. A case with no attributed addresses has nothing to plot."
                icon={<IconCube />}
              />
            )
          ) : null}

          {tab === 'timeline' ? <TimelineView entries={timeline} /> : null}

          {tab === 'playbook' ? (
            detail.playbook.length === 0 ? (
              <EmptyState title="No playbook for this case" hint="Steps are created from the attack stages the incident reached." />
            ) : (
              <ul className="divide-y divide-line/60">
                {detail.playbook.map((item) => (
                  <li key={item.id} className="flex items-start gap-3 px-4 py-3">
                    <button
                      className={clsx(
                        'mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded border transition-colors',
                        item.completed ? 'border-emerald-500/50 bg-emerald-500/20 text-emerald-300' : 'border-line bg-ink-800 text-transparent hover:border-accent/50',
                      )}
                      onClick={() => togglePlaybook(item.id, !item.completed)}
                      aria-label={item.completed ? 'Mark step incomplete' : 'Mark step complete'}
                      disabled={busy}
                    >
                      <IconCheck className="h-3 w-3" />
                    </button>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={clsx('text-xs font-medium', item.completed ? 'text-slate-500 line-through' : 'text-slate-200')}>
                          {item.title}
                        </span>
                        <StageChip stage={item.category} labels={detail.stage_labels} />
                      </div>
                      <p className="mt-0.5 text-[11px] leading-relaxed text-slate-500">{item.guidance}</p>
                      {item.completed_at ? (
                        <p className="mt-0.5 text-[10px] text-slate-600">completed {relativeTime(item.completed_at)}</p>
                      ) : null}
                    </div>
                  </li>
                ))}
              </ul>
            )
          ) : null}

          {tab === 'alerts' ? (
            <ul className="divide-y divide-line/60">
              {detail.alerts.map((alert) => (
                <li key={alert.id} className="px-4 py-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={alert.severity} compact />
                    <span className="text-xs font-medium text-slate-100">{alert.rule_name}</span>
                    <span className="mono text-[10px] text-slate-500">{alert.mitre_technique}</span>
                    <span className="mono ml-auto text-[10px] text-slate-600">{formatTime(alert.first_seen)}</span>
                  </div>
                  <div className="mono mt-1 text-[11px] text-slate-500">
                    {alert.src_ip ?? '*'} → {alert.dst_ip ?? '*'}
                    {alert.dst_port ? `:${alert.dst_port}` : ''} · {alert.hit_count} hits ·{' '}
                    {(alert.confidence * 100).toFixed(0)}% confidence
                  </div>
                  {typeof alert.explanation?.summary === 'string' ? (
                    <p className="mt-1 text-[11px] text-slate-400">{alert.explanation.summary as string}</p>
                  ) : null}
                </li>
              ))}
            </ul>
          ) : null}
        </section>

        <div className="space-y-4">
          <RiskBreakdown detail={detail} />

          <section className="panel">
            <div className="panel-header">
              <span className="panel-title">Case facts</span>
            </div>
            <dl className="grid grid-cols-2 gap-x-3 gap-y-3 p-4 text-[11px]">
              <div>
                <dt className="label">Status</dt>
                <dd className="mt-0.5">
                  <StatusPill status={detail.status} />
                </dd>
              </div>
              <div>
                <dt className="label">Assigned</dt>
                <dd className="mt-0.5 text-slate-300">{detail.assigned_to ? detail.assigned_to.slice(0, 8) : 'unassigned'}</dd>
              </div>
              <div>
                <dt className="label">First seen</dt>
                <dd className="mt-0.5 text-slate-300">{formatDateTime(detail.first_seen)}</dd>
              </div>
              <div>
                <dt className="label">Last seen</dt>
                <dd className="mt-0.5 text-slate-300">{formatDateTime(detail.last_seen)}</dd>
              </div>
              <div className="col-span-2">
                <dt className="label">Techniques</dt>
                <dd className="mono mt-0.5 flex flex-wrap gap-1 text-slate-300">
                  {detail.mitre_techniques.length === 0
                    ? 'none mapped'
                    : detail.mitre_techniques.map((technique) => (
                        <span key={technique} className="chip border-line bg-ink-800">
                          {technique}
                        </span>
                      ))}
                </dd>
              </div>
              <div className="col-span-2">
                <dt className="label">Evidence retained</dt>
                <dd className="mt-0.5 text-slate-300">
                  {detail.alerts.reduce((total, alert) => total + (alert.related_event_ids?.length ?? 0), 0)} Zeek records across{' '}
                  {detail.alerts.length} alerts
                </dd>
              </div>
            </dl>
          </section>

          <CaseWorkbench incident={detail} onChanged={load} />

          <section className="panel">
            <div className="panel-header">
              <span className="panel-title">Analyst notes</span>
              <span className="mono text-[10px] text-slate-600">{detail.notes.length}</span>
            </div>
            <div className="space-y-3 p-4">
              {detail.notes.length === 0 ? (
                <p className="text-[11px] text-slate-500">No notes yet. Anything you record here is written to the audit log.</p>
              ) : (
                <ul className="space-y-2">
                  {detail.notes.map((entry) => (
                    <li key={entry.id} className="rounded-lg border border-line bg-ink-900/60 p-2.5">
                      <p className="text-[11px] leading-relaxed text-slate-300">{entry.body}</p>
                      <p className="mt-1 text-[10px] text-slate-600">
                        {entry.author ?? 'system'} · {relativeTime(entry.created_at)}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
              <form onSubmit={submitNote} className="space-y-2">
                <textarea
                  className="input h-20 resize-none text-[11px]"
                  placeholder="What did you check? What did you decide?"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                />
                <button type="submit" className="btn btn-primary w-full py-1.5 text-[11px]" disabled={!note.trim() || busy}>
                  Add note
                </button>
              </form>
            </div>
          </section>
        </div>
      </div>
    </div>
  )
}
