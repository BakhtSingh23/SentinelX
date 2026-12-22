import { useCallback, useEffect, useMemo, useState } from 'react'
import { api } from '../lib/api'
import { formatCount } from '../lib/format'
import type { ModelVersion } from '../lib/api'
import type { Overview, Rule } from '../lib/types'
import { EmptyState, ErrorState, IconActivity, SeverityBadge, Skeleton, StageChip } from '../components/ui'


function pct(value: number | undefined): string {
  return value === undefined ? '—' : `${(value * 100).toFixed(1)}%`
}

function ModelPanel({ models }: { models: ModelVersion[] }) {
  const active = models[0]
  if (!active) {
    return (
      <section className="panel">
        <div className="panel-header">
          <span className="panel-title">Model performance</span>
          <span className="chip border-sev-medium/30 bg-sev-medium/10 text-sev-medium">no model registered</span>
        </div>
        <div className="p-4">
          <EmptyState
            title="No model has been registered yet"
            hint="This panel renders only metrics produced by the training script. Run make ml-train and start the ML worker, and the measured per-class numbers appear here."
            icon={<IconActivity />}
          />
        </div>
      </section>
    )
  }

  const rf = active.metrics.models?.random_forest?.per_class ?? {}
  const hgb = active.metrics.models?.hist_gradient_boosting?.per_class ?? {}
  const iso = active.metrics.models?.isolation_forest
  const matrix = active.metrics.models?.random_forest?.confusion_matrix
  const classes = Object.keys(rf)

  return (
    <section className="panel overflow-hidden">
      <div className="panel-header">
        <div className="flex items-center gap-2">
          <span className="panel-title">Model performance</span>
          <span className="chip border-accent/30 bg-accent/10 text-accent">{active.version}</span>
        </div>
        <span className="mono text-[10px] text-slate-600">sha {active.artifact_sha256.slice(0, 12)}</span>
      </div>

      <div className="grid gap-4 border-b border-line/70 px-4 py-3 text-[11px] sm:grid-cols-4">
        <div>
          <div className="label">Flows</div>
          <div className="mono mt-0.5 text-slate-200">{formatCount(active.metrics.dataset?.flows ?? 0)}</div>
        </div>
        <div>
          <div className="label">Sessions</div>
          <div className="mono mt-0.5 text-slate-200">{formatCount(active.metrics.dataset?.sessions ?? 0)}</div>
        </div>
        <div>
          <div className="label">Features</div>
          <div className="mono mt-0.5 text-slate-200">{active.feature_count}</div>
        </div>
        <div>
          <div className="label">Split</div>
          <div className="mt-0.5 text-slate-300">
            {active.metrics.split?.train_flows ?? 0} train / {active.metrics.split?.test_flows ?? 0} test
          </div>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="text-[10px] uppercase tracking-[0.12em] text-slate-500">
              <th className="px-4 py-2 font-medium">Class</th>
              <th className="px-4 py-2 text-right font-medium">Precision</th>
              <th className="px-4 py-2 text-right font-medium">Recall</th>
              <th className="px-4 py-2 text-right font-medium">F1</th>
              <th className="px-4 py-2 text-right font-medium">PR-AUC</th>
              <th className="px-4 py-2 text-right font-medium">FPR</th>
              <th className="px-4 py-2 text-right font-medium">Support</th>
              <th className="px-4 py-2 text-right font-medium">HGB F1</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line/60">
            {classes.map((name) => (
              <tr key={name} className="hover:bg-ink-800/40">
                <td className="mono px-4 py-2 text-slate-200">{name}</td>
                <td className="mono px-4 py-2 text-right text-slate-300">{rf[name].precision.toFixed(3)}</td>
                <td className="mono px-4 py-2 text-right text-slate-300">{rf[name].recall.toFixed(3)}</td>
                <td className="mono px-4 py-2 text-right text-slate-200">{rf[name].f1.toFixed(3)}</td>
                <td className="mono px-4 py-2 text-right text-slate-300">{rf[name].pr_auc.toFixed(3)}</td>
                <td className="mono px-4 py-2 text-right text-slate-400">{rf[name].false_positive_rate.toFixed(3)}</td>
                <td className="mono px-4 py-2 text-right text-slate-400">{rf[name].support}</td>
                <td className="mono px-4 py-2 text-right text-slate-400">{hgb[name]?.f1.toFixed(3) ?? '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {iso ? (
        <div className="grid gap-4 border-t border-line/70 px-4 py-3 text-[11px] sm:grid-cols-3">
          <div>
            <div className="label">Isolation Forest fitted on</div>
            <div className="mono mt-0.5 text-slate-200">{formatCount(iso.trained_on ?? 0)} benign flows</div>
          </div>
          <div>
            <div className="label">Benign flagged anomalous</div>
            <div className="mono mt-0.5 text-slate-200">{pct(iso.benign_flagged_as_anomaly_rate)}</div>
          </div>
          <div>
            <div className="label">Attacks flagged anomalous</div>
            <div className="mono mt-0.5 text-slate-200">{pct(iso.attack_flagged_as_anomaly_rate)}</div>
          </div>
        </div>
      ) : null}

      {matrix ? (
        <div className="border-t border-line/70 px-4 py-3">
          <div className="label mb-2">Confusion matrix (Random Forest, held-out sessions)</div>
          <div className="overflow-x-auto">
            <table className="text-[10px]">
              <thead>
                <tr>
                  <th />
                  {matrix.labels.map((label) => (
                    <th key={label} className="px-2 py-1 text-slate-500">
                      {label.slice(0, 6)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {matrix.matrix.map((row, rowIndex) => (
                  <tr key={matrix.labels[rowIndex]}>
                    <td className="mono pr-2 text-slate-500">{matrix.labels[rowIndex].slice(0, 10)}</td>
                    {row.map((value, columnIndex) => (
                      <td
                        key={columnIndex}
                        className={`mono px-2 py-1 text-center ${
                          rowIndex === columnIndex ? 'bg-accent/10 text-accent' : 'text-slate-500'
                        }`}
                      >
                        {value}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}

      {active.metrics.caveats?.length ? (
        <ul className="space-y-1 border-t border-line/70 px-4 py-3 text-[10px] leading-relaxed text-slate-500">
          {active.metrics.caveats.map((caveat) => (
            <li key={caveat}>· {caveat}</li>
          ))}
        </ul>
      ) : null}
    </section>
  )
}

export default function Detection() {
  const [rules, setRules] = useState<Rule[]>([])
  const [overview, setOverview] = useState<Overview | null>(null)
  const [models, setModels] = useState<ModelVersion[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      const [ruleList, overviewData, modelList] = await Promise.all([
        api.rules(),
        api.overview(60),
        api.mlModels(),
      ])
      setRules(ruleList)
      setOverview(overviewData)
      setModels(modelList)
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
          <div className="label">Alerts</div>
          <div className="mono mt-1 text-2xl font-semibold text-white">{formatCount(overview?.alerts.total ?? 0)}</div>
          <div className="mt-1 text-xs text-slate-500">
            {formatCount(totalHits)} rule hits · {overview?.alerts.suppressed ?? 0} suppressed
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
          <div className="mt-1 text-xs text-slate-500">
            {overview?.alerts.by_engine?.ml_clf || overview?.alerts.by_engine?.ml_if
              ? 'rule engine plus the model'
              : 'rule engine only until a model is registered'}
          </div>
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

      <ModelPanel models={models} />
    </div>
  )
}
