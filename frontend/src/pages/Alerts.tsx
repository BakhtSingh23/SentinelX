import { useCallback, useEffect, useMemo, useState } from 'react'
import clsx from 'clsx'
import { api } from '../lib/api'
import { formatDateTime, relativeTime, shortId } from '../lib/format'
import type { Alert } from '../lib/types'
import { useStream } from '../state/stream'
import {
  EmptyState,
  ErrorState,
  IconAlert,
  IconCrosshair,
  SeverityBadge,
  StageChip,
  TableSkeleton,
} from '../components/ui'

const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const
const STAGES = ['recon', 'access', 'dos', 'c2', 'exfil'] as const

function ExplanationPanel({ alert }: { alert: Alert }) {
  const entries = Object.entries(alert.explanation ?? {})
  return (
    <div className="space-y-4">
      <div>
        <div className="label">Detection</div>
        <div className="mt-1 flex flex-wrap items-center gap-2">
          <SeverityBadge severity={alert.severity} />
          <StageChip stage={alert.attack_stage} />
          {alert.mitre_technique ? (
            <span className="chip border-line bg-ink-800 text-slate-300">
              {alert.mitre_tactic} · {alert.mitre_technique}
            </span>
          ) : null}
          <span className="chip border-line bg-ink-800 text-slate-400">engine {alert.engine}</span>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3 text-xs">
        <div>
          <div className="label">Source</div>
          <div className="mono mt-0.5 text-slate-200">{alert.src_ip ?? 'multiple'}</div>
        </div>
        <div>
          <div className="label">Destination</div>
          <div className="mono mt-0.5 text-slate-200">
            {alert.dst_ip ?? 'multiple'}
            {alert.dst_port ? `:${alert.dst_port}` : ''}
          </div>
        </div>
        <div>
          <div className="label">First seen</div>
          <div className="mt-0.5 text-slate-300">{formatDateTime(alert.first_seen)}</div>
        </div>
        <div>
          <div className="label">Last seen</div>
          <div className="mt-0.5 text-slate-300">{formatDateTime(alert.last_seen)}</div>
        </div>
        <div>
          <div className="label">Confidence</div>
          <div className="mono mt-0.5 text-slate-200">{(alert.confidence * 100).toFixed(0)}%</div>
        </div>
        <div>
          <div className="label">Hits</div>
          <div className="mono mt-0.5 text-slate-200">{alert.hit_count}</div>
        </div>
      </div>

      <div>
        <div className="label mb-1">Why this fired</div>
        {entries.length === 0 ? (
          <p className="text-xs text-slate-500">The engine stored no explanation for this alert.</p>
        ) : (
          <dl className="space-y-1.5 rounded-lg border border-line bg-ink-900/70 p-3">
            {entries.map(([key, value]) => (
              <div key={key} className="flex items-start justify-between gap-3 text-[11px]">
                <dt className="shrink-0 text-slate-500">{key.replace(/_/g, ' ')}</dt>
                <dd className="mono max-w-[62%] break-words text-right text-slate-300">
                  {typeof value === 'object' ? JSON.stringify(value) : String(value)}
                </dd>
              </div>
            ))}
          </dl>
        )}
      </div>

      {alert.suppressed ? (
        <p className="rounded-lg border border-sev-medium/30 bg-sev-medium/10 px-3 py-2 text-[11px] text-sev-medium">
          Suppressed by an allowlist entry. The alert is retained for the audit trail but never opens an incident.
        </p>
      ) : null}

      <div>
        <div className="label mb-1">Related events</div>
        <p className="mono text-[11px] text-slate-500">
          {(alert.related_event_ids ?? []).length} Zeek record{(alert.related_event_ids ?? []).length === 1 ? '' : 's'} retained with this
          alert
        </p>
      </div>
    </div>
  )
}

export default function Alerts() {
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [selected, setSelected] = useState<string | null>(null)
  const [severity, setSeverity] = useState<string>('')
  const [stage, setStage] = useState<string>('')
  const [includeSuppressed, setIncludeSuppressed] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const { liveAlerts, version, status } = useStream()

  const load = useCallback(async () => {
    try {
      const data = await api.alerts({
        severity: severity || undefined,
        attack_stage: stage || undefined,
        suppressed: includeSuppressed ? undefined : false,
        limit: 200,
      })
      setAlerts(data)
      setError(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load alerts')
    } finally {
      setLoading(false)
    }
  }, [severity, stage, includeSuppressed])

  useEffect(() => {
    setLoading(true)
    void load()
  }, [load, version])

  const rows = useMemo(() => {
    // Live rows the API has not been asked for again yet still belong at the top.
    const seen = new Set(alerts.map((a) => a.id))
    const extra = liveAlerts.filter((a) => {
      if (seen.has(a.id)) return false
      if (severity && a.severity !== severity) return false
      if (stage && a.attack_stage !== stage) return false
      if (!includeSuppressed && a.suppressed) return false
      return true
    })
    return [...extra, ...alerts]
  }, [alerts, liveAlerts, severity, stage, includeSuppressed])

  const active = rows.find((row) => row.id === selected) ?? rows[0] ?? null

  return (
    <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_360px]">
      <div className="min-w-0 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1 rounded-lg border border-line bg-ink-850 p-1">
            <button
              className={clsx(
                'rounded-md px-2 py-1 text-[11px] font-medium transition-colors',
                severity === '' ? 'bg-ink-700 text-white' : 'text-slate-400 hover:text-slate-200',
              )}
              onClick={() => setSeverity('')}
            >
              All
            </button>
            {SEVERITIES.map((sev) => (
              <button
                key={sev}
                className={clsx(
                  'rounded-md px-2 py-1 text-[11px] font-medium capitalize transition-colors',
                  severity === sev ? 'bg-ink-700 text-white' : 'text-slate-400 hover:text-slate-200',
                )}
                onClick={() => setSeverity(sev)}
              >
                {sev}
              </button>
            ))}
          </div>

          <select
            className="rounded-lg border border-line bg-ink-850 px-2 py-1.5 text-[11px] text-slate-300"
            value={stage}
            onChange={(e) => setStage(e.target.value)}
          >
            <option value="">Any stage</option>
            {STAGES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>

          <label className="flex cursor-pointer items-center gap-2 rounded-lg border border-line bg-ink-850 px-2.5 py-1.5 text-[11px] text-slate-400">
            <input
              type="checkbox"
              className="h-3 w-3 accent-cyan-400"
              checked={includeSuppressed}
              onChange={(e) => setIncludeSuppressed(e.target.checked)}
            />
            Include suppressed
          </label>

          <span className="ml-auto text-[11px] text-slate-500">
            {rows.length} alert{rows.length === 1 ? '' : 's'}
            {status === 'live' ? ' · streaming' : ''}
          </span>
        </div>

        <div className="panel overflow-hidden">
          {loading && rows.length === 0 ? (
            <TableSkeleton rows={8} cols={6} />
          ) : error ? (
            <ErrorState detail={error} onRetry={load} />
          ) : rows.length === 0 ? (
            <EmptyState
              title="No alerts match these filters"
              hint="Clear the filters, or start the lab attack with make demo to generate detections."
              icon={<IconAlert />}
            />
          ) : (
            <div className="max-h-[calc(100vh-14rem)] overflow-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="sticky top-0 z-[1] bg-ink-850/95 backdrop-blur">
                  <tr className="text-[10px] uppercase tracking-[0.12em] text-slate-500">
                    <th className="px-3 py-2 font-medium">Sev</th>
                    <th className="px-3 py-2 font-medium">Rule</th>
                    <th className="px-3 py-2 font-medium">Stage</th>
                    <th className="px-3 py-2 font-medium">Path</th>
                    <th className="px-3 py-2 font-medium">ATT&CK</th>
                    <th className="px-3 py-2 text-right font-medium">Conf</th>
                    <th className="px-3 py-2 text-right font-medium">Hits</th>
                    <th className="px-3 py-2 text-right font-medium">Last seen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line/60">
                  {rows.map((alert) => (
                    <tr
                      key={alert.id}
                      onClick={() => setSelected(alert.id)}
                      className={clsx(
                        'cursor-pointer transition-colors',
                        active?.id === alert.id ? 'bg-accent/[0.07]' : 'hover:bg-ink-800/50',
                        alert.suppressed && 'opacity-60',
                      )}
                    >
                      <td className="px-3 py-2">
                        <SeverityBadge severity={alert.severity} compact />
                      </td>
                      <td className="px-3 py-2">
                        <div className="font-medium text-slate-100">{alert.rule_name}</div>
                        <div className="mono text-[10px] text-slate-500">{alert.rule_id ?? alert.engine}</div>
                      </td>
                      <td className="px-3 py-2">
                        <StageChip stage={alert.attack_stage} />
                      </td>
                      <td className="mono px-3 py-2 text-[11px] text-slate-400">
                        {alert.src_ip ?? '*'}
                        <span className="text-slate-600"> → </span>
                        {alert.dst_ip ?? '*'}
                        {alert.dst_port ? <span className="text-accent/80">:{alert.dst_port}</span> : null}
                      </td>
                      <td className="mono px-3 py-2 text-[11px] text-slate-500">{alert.mitre_technique ?? '—'}</td>
                      <td className="mono px-3 py-2 text-right text-slate-400">
                        {(alert.confidence * 100).toFixed(0)}%
                      </td>
                      <td className="mono px-3 py-2 text-right text-slate-400">{alert.hit_count}</td>
                      <td className="px-3 py-2 text-right text-[11px] text-slate-500">
                        {relativeTime(alert.last_seen)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <aside className="panel h-fit xl:sticky xl:top-20">
        <div className="panel-header">
          <span className="panel-title">Alert evidence</span>
          {active ? <span className="mono text-[10px] text-slate-600">{shortId(active.id)}</span> : null}
        </div>
        <div className="p-4">
          {active ? (
            <ExplanationPanel alert={active} />
          ) : (
            <EmptyState
              title="Select an alert"
              hint="Pick a row to see the evidence the engine recorded when it fired."
              icon={<IconCrosshair />}
            />
          )}
        </div>
      </aside>
    </div>
  )
}
