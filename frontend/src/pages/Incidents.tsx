import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import clsx from 'clsx'
import { api } from '../lib/api'
import { relativeTime } from '../lib/format'
import type { IncidentSummary } from '../lib/types'
import { useStream } from '../state/stream'
import {
  EmptyState,
  ErrorState,
  IconArrowRight,
  IconLayers,
  RiskBar,
  SeverityBadge,
  Skeleton,
  StageChip,
  StatusPill,
} from '../components/ui'

const STATUS_FILTERS = [
  { value: '', label: 'Open' },
  { value: 'new', label: 'New' },
  { value: 'triaged', label: 'Triaged' },
  { value: 'investigating', label: 'Investigating' },
  { value: 'contained', label: 'Contained' },
  { value: 'resolved', label: 'Resolved' },
  { value: 'false_positive', label: 'False positive' },
]

export default function Incidents() {
  const [incidents, setIncidents] = useState<IncidentSummary[]>([])
  const [statusFilter, setStatusFilter] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const { version } = useStream()

  const load = useCallback(async () => {
    try {
      const data = await api.incidents({ limit: 100 })
      setIncidents(data)
      setError(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load incidents')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load, version])

  const filtered = statusFilter ? incidents.filter((i) => i.status === statusFilter) : incidents

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex items-center gap-1 rounded-lg border border-line bg-ink-850 p-1">
          {STATUS_FILTERS.map((filter) => (
            <button
              key={filter.value}
              onClick={() => setStatusFilter(filter.value)}
              className={clsx(
                'rounded-md px-2 py-1 text-[11px] font-medium transition-colors',
                statusFilter === filter.value ? 'bg-ink-700 text-white' : 'text-slate-400 hover:text-slate-200',
              )}
            >
              {filter.label}
            </button>
          ))}
        </div>
        <span className="ml-auto text-[11px] text-slate-500">
          {filtered.length} case{filtered.length === 1 ? '' : 's'} · ranked by risk
        </span>
      </div>

      {loading && incidents.length === 0 ? (
        <div className="space-y-2">
          {Array.from({ length: 4 }).map((_, i) => (
            <Skeleton key={i} className="h-24" />
          ))}
        </div>
      ) : error ? (
        <div className="panel">
          <ErrorState detail={error} onRetry={load} />
        </div>
      ) : filtered.length === 0 ? (
        <div className="panel">
          <EmptyState
            title={statusFilter ? 'No cases in this state' : 'No incidents yet'}
            hint="Alerts are grouped into incidents by shared actor and time window. Run make demo to produce one."
            icon={<IconLayers />}
          />
        </div>
      ) : (
        <ul className="space-y-2">
          {filtered.map((incident) => (
            <li key={incident.id}>
              <Link
                to={`/incidents/${incident.id}`}
                className="panel group block p-4 transition-colors hover:border-ink-600 hover:bg-ink-800/50"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={incident.severity} compact />
                      <StatusPill status={incident.status} />
                      {incident.attack_stages.map((stage) => (
                        <StageChip key={stage} stage={stage} />
                      ))}
                      {incident.is_demo ? (
                        <span className="chip border-line bg-ink-800 text-slate-400">demo</span>
                      ) : null}
                    </div>
                    <h3 className="mt-2 truncate text-sm font-medium text-slate-100">{incident.title}</h3>
                    <div className="mono mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-500">
                      <span>{incident.primary_src_ip ?? 'unknown'} → {incident.primary_dst_ip ?? 'unknown'}</span>
                      <span>{incident.alert_count} alert{incident.alert_count === 1 ? '' : 's'}</span>
                      <span>{incident.mitre_techniques.length} technique{incident.mitre_techniques.length === 1 ? '' : 's'}</span>
                      <span>last activity {relativeTime(incident.last_seen)}</span>
                    </div>
                  </div>
                  <div className="flex items-center gap-4">
                    <RiskBar score={incident.risk_score} />
                    <IconArrowRight className="h-4 w-4 text-slate-600 transition-transform group-hover:translate-x-0.5 group-hover:text-accent" />
                  </div>
                </div>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
