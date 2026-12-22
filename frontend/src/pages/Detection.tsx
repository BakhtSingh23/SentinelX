import { useCallback, useEffect, useMemo, useState } from 'react'
import { api } from '../lib/api'
import { formatCount } from '../lib/format'
import type { Overview, Rule } from '../lib/types'
import { EmptyState, ErrorState, IconActivity, SeverityBadge, Skeleton, StageChip } from '../components/ui'

export default function Detection() {
  const [rules, setRules] = useState<Rule[]>([])
  const [overview, setOverview] = useState<Overview | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      const [ruleList, overviewData] = await Promise.all([api.rules(), api.overview(60)])
      setRules(ruleList)
      setOverview(overviewData)
      setError(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load detection data')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const sorted = useMemo(
    () => [...rules].sort((a, b) => b.total_hits - a.total_hits || a.id.localeCompare(b.id)),
    [rules],
  )

  const totalHits = sorted.reduce((total, rule) => total + rule.total_hits, 0)
  const firedRules = sorted.filter((rule) => rule.total_hits > 0).length

  if (loading) {
    return (
      <div className="space-y-4">
        <div className="grid gap-4 sm:grid-cols-3">
          {Array.from({ length: 3 }).map((_, i) => (
            <Skeleton key={i} className="h-20" />
          ))}
        </div>
        <Skeleton className="h-80" />
      </div>
    )
  }

  if (error) {
    return (
      <div className="panel">
        <ErrorState detail={error} onRetry={load} />
      </div>
    )
  }

  return (
    <div className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-3">
        <div className="panel p-4">
          <div className="label">Rules loaded</div>
          <div className="mono mt-1 text-2xl font-semibold text-white">{sorted.length}</div>
          <div className="mt-1 text-xs text-slate-500">{firedRules} have fired</div>
        </div>
        <div className="panel p-4">
          <div className="label">Rule alerts</div>
          <div className="mono mt-1 text-2xl font-semibold text-white">{formatCount(overview?.alerts.total ?? 0)}</div>
          <div className="mt-1 text-xs text-slate-500">
            {formatCount(totalHits)} total hits · {overview?.alerts.suppressed ?? 0} suppressed
          </div>
        </div>
        <div className="panel p-4">
          <div className="label">Engines</div>
          <div className="mt-1 flex flex-wrap gap-1.5">
            {Object.entries(overview?.alerts.by_engine ?? {}).length === 0 ? (
              <span className="text-xs text-slate-500">nothing fired yet</span>
            ) : (
              Object.entries(overview?.alerts.by_engine ?? {}).map(([engine, count]) => (
                <span key={engine} className="chip border-line bg-ink-800 text-slate-300">
                  {engine} · {count}
                </span>
              ))
            )}
          </div>
          <div className="mt-1 text-xs text-slate-500">rule engine only until a model is trained</div>
        </div>
      </div>

      <section className="panel overflow-hidden">
        <div className="panel-header">
          <span className="panel-title">Rule hit counts</span>
          <span className="text-[10px] uppercase tracking-[0.12em] text-slate-600">from the YAML rule set</span>
        </div>
        {sorted.length === 0 ? (
          <EmptyState title="No rules loaded" hint="Check that RULES_DIR is mounted into the API container." />
        ) : (
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="text-[10px] uppercase tracking-[0.12em] text-slate-500">
                <th className="px-4 py-2 font-medium">Rule</th>
                <th className="px-4 py-2 font-medium">Severity</th>
                <th className="px-4 py-2 font-medium">Stage</th>
                <th className="px-4 py-2 font-medium">ATT&CK</th>
                <th className="px-4 py-2 text-right font-medium">Window</th>
                <th className="px-4 py-2 text-right font-medium">Confidence</th>
                <th className="px-4 py-2 text-right font-medium">Alerts</th>
                <th className="px-4 py-2 text-right font-medium">Hits</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {sorted.map((rule) => (
                <tr key={rule.id} className="hover:bg-ink-800/40">
                  <td className="px-4 py-2">
                    <div className="font-medium text-slate-100">{rule.name}</div>
                    <div className="mono text-[10px] text-slate-500">{rule.id}</div>
                  </td>
                  <td className="px-4 py-2">
                    <SeverityBadge severity={rule.severity} compact />
                  </td>
                  <td className="px-4 py-2">
                    <StageChip stage={rule.attack_stage} />
                  </td>
                  <td className="mono px-4 py-2 text-[11px] text-slate-500">{rule.mitre.technique}</td>
                  <td className="mono px-4 py-2 text-right text-slate-400">{rule.window_seconds}s</td>
                  <td className="mono px-4 py-2 text-right text-slate-400">{(rule.confidence * 100).toFixed(0)}%</td>
                  <td className="mono px-4 py-2 text-right text-slate-300">{rule.alert_count}</td>
                  <td className="mono px-4 py-2 text-right text-slate-300">{rule.total_hits}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="panel">
        <div className="panel-header">
          <span className="panel-title">Model performance</span>
          <span className="chip border-sev-medium/30 bg-sev-medium/10 text-sev-medium">not trained</span>
        </div>
        <div className="p-4">
          <EmptyState
            title="No model metrics to show"
            hint="The console renders model metrics only from a metrics file produced by the training script. Until a model is trained and evaluated, this panel stays empty rather than showing placeholder numbers."
            icon={<IconActivity />}
          />
          <div className="mx-auto max-w-md rounded-lg border border-line bg-ink-900/60 p-3">
            <p className="label mb-1">Once the models exist, this panel reads</p>
            <pre className="mono overflow-x-auto text-[11px] leading-relaxed text-slate-400">
{`ml/artifacts/metrics.json   precision, recall, F1,
                            PR-AUC, FPR per class,
                            confusion matrix,
                            split strategy and dataset hash`}
            </pre>
          </div>
        </div>
      </section>
    </div>
  )
}
