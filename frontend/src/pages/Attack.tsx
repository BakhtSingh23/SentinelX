import { useCallback, useEffect, useMemo, useState } from 'react'
import clsx from 'clsx'
import { api } from '../lib/api'
import type { Rule } from '../lib/types'
import { EmptyState, ErrorState, IconCrosshair, Skeleton } from '../components/ui'

const TECHNIQUE_NAMES: Record<string, string> = {
  T1046: 'Network Service Discovery',
  'T1110.001': 'Password Guessing',
  T1498: 'Network Denial of Service',
  'T1498.001': 'Direct Network Flood',
  T1499: 'Endpoint Denial of Service',
  'T1071.001': 'Web Protocols',
  'T1071.004': 'DNS',
  T1041: 'Exfiltration Over C2 Channel',
}

const TACTIC_ORDER = [
  'Reconnaissance',
  'Credential Access',
  'Initial Access',
  'Execution',
  'Command and Control',
  'Impact',
  'Exfiltration',
]

interface TechniqueCell {
  technique: string
  name: string
  tactic: string
  rules: Rule[]
  hits: number
}

export default function Attack() {
  const [rules, setRules] = useState<Rule[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      setRules(await api.rules())
      setError(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load the rule set')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const byTactic = useMemo(() => {
    const techniques = new Map<string, TechniqueCell>()
    for (const rule of rules) {
      const key = rule.mitre.technique
      const cell = techniques.get(key) ?? {
        technique: key,
        name: TECHNIQUE_NAMES[key] ?? 'Unmapped technique',
        tactic: rule.mitre.tactic,
        rules: [],
        hits: 0,
      }
      cell.rules.push(rule)
      cell.hits += rule.total_hits
      techniques.set(key, cell)
    }

    const groups = new Map<string, TechniqueCell[]>()
    for (const cell of techniques.values()) {
      const list = groups.get(cell.tactic) ?? []
      list.push(cell)
      groups.set(cell.tactic, list)
    }
    return [...groups.entries()]
      .sort((a, b) => {
        const ai = TACTIC_ORDER.indexOf(a[0])
        const bi = TACTIC_ORDER.indexOf(b[0])
        return (ai === -1 ? 99 : ai) - (bi === -1 ? 99 : bi)
      })
      .map(([tactic, cells]) => ({
        tactic,
        cells: cells.sort((a, b) => a.technique.localeCompare(b.technique)),
      }))
  }, [rules])

  const observed = byTactic.reduce((total, group) => total + group.cells.filter((c) => c.hits > 0).length, 0)
  const covered = byTactic.reduce((total, group) => total + group.cells.length, 0)

  if (loading) {
    return (
      <div className="grid gap-3 md:grid-cols-3">
        {Array.from({ length: 6 }).map((_, i) => (
          <Skeleton key={i} className="h-40" />
        ))}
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

  if (covered === 0) {
    return (
      <div className="panel">
        <EmptyState
          title="No rule mapping available"
          hint="The API returned no detection rules, so there is no ATT&CK coverage to show."
          icon={<IconCrosshair />}
        />
      </div>
    )
  }

  return (
    <div className="space-y-4">
      <div className="panel flex flex-wrap items-center justify-between gap-3 px-4 py-3">
        <div>
          <span className="panel-title">Coverage</span>
          <p className="mt-1 text-xs text-slate-400">
            {covered} technique{covered === 1 ? '' : 's'} mapped across {byTactic.length} tactic
            {byTactic.length === 1 ? '' : 's'}. {observed} observed in this deployment.
          </p>
        </div>
        <div className="flex items-center gap-3 text-[10px] uppercase tracking-[0.12em] text-slate-500">
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-sm bg-accent" /> observed
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-sm bg-ink-600" /> mapped, no hits
          </span>
        </div>
      </div>

      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {byTactic.map((group) => (
          <section key={group.tactic} className="panel">
            <div className="panel-header">
              <span className="panel-title">{group.tactic}</span>
              <span className="mono text-[10px] text-slate-600">{group.cells.length}</span>
            </div>
            <ul className="space-y-2 p-3">
              {group.cells.map((cell) => {
                const active = cell.hits > 0
                return (
                  <li
                    key={cell.technique}
                    className={clsx(
                      'rounded-lg border p-2.5 transition-colors',
                      active ? 'border-accent/30 bg-accent/[0.06]' : 'border-line bg-ink-900/50',
                    )}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="mono text-[11px] text-slate-400">{cell.technique}</div>
                        <div className={clsx('text-xs font-medium', active ? 'text-slate-100' : 'text-slate-400')}>
                          {cell.name}
                        </div>
                      </div>
                      {active ? (
                        <span className="chip shrink-0 border-accent/30 bg-accent/10 text-accent">
                          {cell.hits} hit{cell.hits === 1 ? '' : 's'}
                        </span>
                      ) : (
                        <span className="chip shrink-0 border-line bg-ink-800 text-slate-500">quiet</span>
                      )}
                    </div>
                    <ul className="mt-1.5 space-y-0.5">
                      {cell.rules.map((rule) => (
                        <li key={rule.id} className="flex items-center justify-between gap-2 text-[10px]">
                          <span className="truncate text-slate-500">{rule.name}</span>
                          <span className="mono shrink-0 text-slate-600">{rule.total_hits}</span>
                        </li>
                      ))}
                    </ul>
                  </li>
                )
              })}
            </ul>
          </section>
        ))}
      </div>

      <p className="px-1 text-[10px] leading-relaxed text-slate-600">
        Coverage is derived from the MITRE mapping declared in each YAML rule, and hits are the stored alert counts for
        that rule. A technique shown as quiet has a rule for it but has not fired in this deployment; it is not evidence
        that the behaviour is impossible to detect.
      </p>
    </div>
  )
}
