import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { Bar, BarChart, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis } from 'recharts'
import { api } from '../lib/api'
import { formatBytes, formatCount, relativeTime } from '../lib/format'
import type { Overview as OverviewPayload } from '../lib/types'
import { useStream } from '../state/stream'
import {
  EmptyState,
  ErrorState,
  IconActivity,
  IconAlert,
  IconArrowRight,
  IconLayers,
  IconRadar,
  SeverityBadge,
  Skeleton,
  StatCard,
} from '../components/ui'

const SEV_COLORS: Record<string, string> = {
  critical: '#fb7185',
  high: '#fb923c',
  medium: '#fbbf24',
  low: '#38bdf8',
}

function PipelineStrip({ data }: { data: OverviewPayload }) {
  const stages = [
    { label: 'Zeek events', value: formatCount(data.events.total), sub: `${data.events.per_minute}/min` },
    { label: 'Alerts', value: formatCount(data.alerts.total), sub: `${data.alerts.in_window} in window` },
    { label: 'Incidents', value: formatCount(data.incidents.open), sub: 'open cases' },
    {
      label: 'Highest risk',
      value: data.incidents.highest_risk !== null ? data.incidents.highest_risk.toFixed(1) : '—',
      sub: 'weighted 0-100',
    },
  ]
  return (
    <div className="panel flex flex-wrap items-stretch divide-line/70 md:flex-nowrap md:divide-x">
      {stages.map((stage, index) => (
        <div key={stage.label} className="flex flex-1 items-center gap-3 px-4 py-3">
          <div className="min-w-0 flex-1">
            <div className="label">{stage.label}</div>
            <div className="mono text-lg font-semibold text-white">{stage.value}</div>
            <div className="text-[10px] text-slate-500">{stage.sub}</div>
          </div>
          {index < stages.length - 1 ? (
            <IconArrowRight className="hidden h-3.5 w-3.5 shrink-0 text-slate-600 md:block" />
          ) : null}
        </div>
      ))}
    </div>
  )
}

export default function Overview() {
  const [data, setData] = useState<OverviewPayload | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const { liveAlerts, version, status } = useStream()

  const load = useCallback(async () => {
    try {
      const payload = await api.overview(5)
      setData(payload)
      setError(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load the overview')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load, version])

  useEffect(() => {
    const id = window.setInterval(load, 15000)
    return () => window.clearInterval(id)
  }, [load])

  const severityData = useMemo(() => {
    if (!data) return []
    return ['critical', 'high', 'medium', 'low']
      .map((key) => ({ name: key, value: data.alerts.by_severity[key] ?? 0 }))
      .filter((item) => item.value > 0)
  }, [data])

  const logTypeData = useMemo(() => {
    if (!data) return []
    return Object.entries(data.events.by_log_type)
      .map(([name, value]) => ({ name, value }))
      .sort((a, b) => b.value - a.value)
  }, [data])

  const streamAlerts = useMemo(() => {
    const seen = new Set<string>()
    const merged = [...liveAlerts, ...(data?.recent_alerts ?? [])].filter((alert) => {
      if (seen.has(alert.id)) return false
      seen.add(alert.id)
      return true
    })
    return merged.sort((a, b) => new Date(b.first_seen).getTime() - new Date(a.first_seen).getTime()).slice(0, 7)
  }, [liveAlerts, data])

  if (loading && !data) {
    return (
      <div className="space-y-4">
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {Array.from({ length: 4 }).map((_, i) => (
            <Skeleton key={i} className="h-24" />
          ))}
        </div>
        <Skeleton className="h-20" />
        <div className="grid gap-4 lg:grid-cols-3">
          <Skeleton className="h-72 lg:col-span-2" />
          <Skeleton className="h-72" />
        </div>
      </div>
    )
  }

  if (error && !data) return <ErrorState detail={error} onRetry={load} />
  if (!data) return null

  const noTraffic = data.events.total === 0

  return (
    <div className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Event rate"
          value={`${data.events.per_minute}`}
          hint={`per minute · ${formatCount(data.events.in_window)} in ${data.window_minutes}m`}
          accent="low"
          icon={<IconActivity />}
        />
        <StatCard
          label="Open incidents"
          value={formatCount(data.incidents.open)}
          hint={
            data.incidents.mean_risk !== null
              ? `mean risk ${data.incidents.mean_risk} · highest ${data.incidents.highest_risk}`
              : 'no cases yet'
          }
          accent="medium"
          icon={<IconLayers />}
        />
        <StatCard
          label="Alerts in window"
          value={formatCount(data.alerts.in_window)}
          hint={`${formatCount(data.alerts.total)} total · ${data.alerts.suppressed} suppressed`}
          accent="high"
          icon={<IconAlert />}
        />
        <StatCard
          label="Highest risk"
          value={data.incidents.highest_risk !== null ? data.incidents.highest_risk.toFixed(1) : '—'}
          hint="0-100 weighted score, see the breakdown on the case"
          accent="critical"
          icon={<IconRadar />}
        />
      </div>

      <PipelineStrip data={data} />

      <div className="grid gap-4 lg:grid-cols-3">
        <section className="panel lg:col-span-2">
          <div className="panel-header">
            <div className="flex items-center gap-2">
              <span className="panel-title">Detection stream</span>
              {status === 'live' ? (
                <span className="chip border-emerald-500/30 bg-emerald-500/10 text-emerald-300">streaming</span>
              ) : null}
            </div>
            <Link to="/alerts" className="text-[11px] text-accent hover:underline">
              All alerts
            </Link>
          </div>
          {streamAlerts.length === 0 ? (
            <EmptyState
              title="No detections yet"
              hint="Start the lab with make demo. Alerts appear here the moment the rule engine fires."
              icon={<IconRadar />}
            />
          ) : (
            <ul className="divide-y divide-line/60">
              {streamAlerts.map((alert) => (
                <li key={alert.id} className="flex items-start gap-3 px-4 py-3 transition-colors hover:bg-ink-800/40">
                  <SeverityBadge severity={alert.severity} compact />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-baseline gap-x-2">
                      <span className="text-sm font-medium text-slate-100">{alert.rule_name}</span>
                      {alert.mitre_technique ? (
                        <span className="mono text-[10px] text-slate-500">{alert.mitre_technique}</span>
                      ) : null}
                    </div>
                    <div className="mono mt-0.5 truncate text-[11px] text-slate-500">
                      {alert.src_ip ?? 'multiple'} → {alert.dst_ip ?? 'multiple'}
                      {alert.dst_port ? `:${alert.dst_port}` : ''} · {alert.hit_count} hit
                      {alert.hit_count === 1 ? '' : 's'}
                    </div>
                  </div>
                  <span className="shrink-0 text-[10px] uppercase tracking-[0.1em] text-slate-600">
                    {relativeTime(alert.first_seen)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>

        <div className="space-y-4">
          <section className="panel">
            <div className="panel-header">
              <span className="panel-title">Severity split</span>
              <span className="mono text-[11px] text-slate-500">{formatCount(data.alerts.total)}</span>
            </div>
            {severityData.length === 0 ? (
              <EmptyState title="Nothing to plot" hint="No alerts recorded yet." />
            ) : (
              <div className="flex items-center gap-4 px-4 py-4">
                <div className="h-32 w-32 shrink-0">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={severityData}
                        dataKey="value"
                        nameKey="name"
                        innerRadius={38}
                        outerRadius={58}
                        paddingAngle={2}
                        stroke="none"
                      >
                        {severityData.map((entry) => (
                          <Cell key={entry.name} fill={SEV_COLORS[entry.name]} />
                        ))}
                      </Pie>
                      <Tooltip
                        contentStyle={{
                          background: '#0d1626',
                          border: '1px solid #1a2740',
                          borderRadius: 8,
                          fontSize: 11,
                        }}
                        itemStyle={{ color: '#e2e8f0' }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                <ul className="flex-1 space-y-1.5">
                  {severityData.map((entry) => (
                    <li key={entry.name} className="flex items-center justify-between text-xs">
                      <span className="flex items-center gap-2 capitalize text-slate-400">
                        <span className="h-1.5 w-1.5 rounded-full" style={{ background: SEV_COLORS[entry.name] }} />
                        {entry.name}
                      </span>
                      <span className="mono text-slate-200">{entry.value}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </section>

          <section className="panel">
            <div className="panel-header">
              <span className="panel-title">Telemetry by log</span>
            </div>
            {logTypeData.length === 0 ? (
              <EmptyState title="No events" hint="Zeek has not delivered any records yet." />
            ) : (
              <div className="h-36 px-2 py-3">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={logTypeData} margin={{ top: 4, right: 8, left: 8, bottom: 0 }}>
                    <XAxis
                      dataKey="name"
                      tick={{ fill: '#64748b', fontSize: 10 }}
                      axisLine={{ stroke: '#1a2740' }}
                      tickLine={false}
                    />
                    <Tooltip
                      cursor={{ fill: 'rgba(34,211,238,0.06)' }}
                      contentStyle={{
                        background: '#0d1626',
                        border: '1px solid #1a2740',
                        borderRadius: 8,
                        fontSize: 11,
                      }}
                      itemStyle={{ color: '#e2e8f0' }}
                    />
                    <Bar dataKey="value" fill="#22d3ee" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </section>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <section className="panel">
          <div className="panel-header">
            <span className="panel-title">Top talkers</span>
            <span className="text-[10px] uppercase tracking-[0.12em] text-slate-600">by flow count</span>
          </div>
          {data.top_talkers.length === 0 ? (
            <EmptyState title="No flows recorded" hint="Top talkers are counted from conn.log only." />
          ) : (
            <ul className="space-y-3 px-4 py-4">
              {data.top_talkers.map((talker) => {
                const max = data.top_talkers[0]?.flows || 1
                return (
                  <li key={talker.ip}>
                    <div className="mb-1 flex items-center justify-between text-xs">
                      <span className="mono text-slate-300">{talker.ip}</span>
                      <span className="mono text-slate-500">
                        {formatCount(talker.flows)} flows · {formatBytes(talker.total_bytes)}
                      </span>
                    </div>
                    <div className="h-1.5 overflow-hidden rounded-full bg-ink-700">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-accent-dim to-accent"
                        style={{ width: `${Math.max(3, (talker.flows / max) * 100)}%` }}
                      />
                    </div>
                  </li>
                )
              })}
            </ul>
          )}
        </section>

        <section className="panel">
          <div className="panel-header">
            <span className="panel-title">Pipeline state</span>
          </div>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-3 px-4 py-4 text-xs">
            <div>
              <dt className="label">Last event</dt>
              <dd className="mt-0.5 text-slate-300">{relativeTime(data.events.last_event_at)}</dd>
            </div>
            <div>
              <dt className="label">Last alert</dt>
              <dd className="mt-0.5 text-slate-300">{relativeTime(data.alerts.last_alert_at)}</dd>
            </div>
            <div>
              <dt className="label">Engines</dt>
              <dd className="mt-0.5 flex flex-wrap gap-1.5">
                {Object.entries(data.alerts.by_engine).length === 0 ? (
                  <span className="text-slate-500">none fired</span>
                ) : (
                  Object.entries(data.alerts.by_engine).map(([engine, count]) => (
                    <span key={engine} className="chip border-line bg-ink-800 text-slate-300">
                      {engine} · {count}
                    </span>
                  ))
                )}
              </dd>
            </div>
            <div>
              <dt className="label">Suppressed</dt>
              <dd className="mt-0.5 text-slate-300">
                {data.alerts.suppressed} {data.alerts.suppressed === 1 ? 'alert' : 'alerts'} matched the allowlist
              </dd>
            </div>
          </dl>
          {noTraffic ? (
            <p className="mx-4 mb-4 rounded-lg border border-line bg-ink-800/60 px-3 py-2 text-[11px] leading-relaxed text-slate-500">
              No telemetry has arrived. Bring the stack up with <span className="mono text-slate-300">make demo</span> and
              the pipeline will populate within a few seconds.
            </p>
          ) : null}
        </section>
      </div>
    </div>
  )
}
