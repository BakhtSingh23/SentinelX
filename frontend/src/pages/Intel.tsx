import { useCallback, useEffect, useMemo, useState } from 'react'
import { api } from '../lib/api'
import { formatDateTime } from '../lib/format'
import type { Alert } from '../lib/types'
import { EmptyState, ErrorState, IconGlobe, Skeleton } from '../components/ui'

function isPublicIp(ip: string | null): boolean {
  if (!ip) return false
  const parts = ip.split('.').map(Number)
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) return false
  const [a, b] = parts
  if (a === 10 || a === 127 || a === 0) return false
  if (a === 172 && b >= 16 && b <= 31) return false
  if (a === 192 && b === 168) return false
  if (a === 169 && b === 254) return false
  if (a >= 224) return false
  return true
}

export default function Intel() {
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      setAlerts(await api.alerts({ limit: 200 }))
      setError(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load indicators')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const indicators = useMemo(() => {
    const seen = new Map<string, { ip: string; alerts: number; lastSeen: string; enriched: boolean }>()
    for (const alert of alerts) {
      for (const ip of [alert.src_ip, alert.dst_ip]) {
        if (!isPublicIp(ip)) continue
        const key = ip as string
        const entry = seen.get(key) ?? { ip: key, alerts: 0, lastSeen: alert.last_seen, enriched: false }
        entry.alerts += 1
        if (new Date(alert.last_seen) > new Date(entry.lastSeen)) entry.lastSeen = alert.last_seen
        if (Object.keys(alert.ti_enrichment ?? {}).length > 0) entry.enriched = true
        seen.set(key, entry)
      }
    }
    return [...seen.values()].sort((a, b) => b.alerts - a.alerts)
  }, [alerts])

  const withheld = useMemo(() => {
    const set = new Set<string>()
    for (const alert of alerts) {
      for (const ip of [alert.src_ip, alert.dst_ip]) {
        if (ip && !isPublicIp(ip)) set.add(ip)
      }
    }
    return set.size
  }, [alerts])

  return (
    <div className="grid gap-4 lg:grid-cols-3">
      <section className="panel lg:col-span-2">
        <div className="panel-header">
          <span className="panel-title">External indicators seen</span>
          <span className="mono text-[11px] text-slate-500">{indicators.length}</span>
        </div>
        {loading ? (
          <div className="space-y-2 p-4">
            {Array.from({ length: 4 }).map((_, i) => (
              <Skeleton key={i} className="h-8" />
            ))}
          </div>
        ) : error ? (
          <ErrorState detail={error} onRetry={load} />
        ) : indicators.length === 0 ? (
          <EmptyState
            title="No public indicators in the alert set"
            hint="Every address in this deployment is inside the lab subnets, so nothing qualifies for an external lookup. That is the privacy guard working as intended."
            icon={<IconGlobe />}
          />
        ) : (
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="text-[10px] uppercase tracking-[0.12em] text-slate-500">
                <th className="px-4 py-2 font-medium">Indicator</th>
                <th className="px-4 py-2 font-medium">Type</th>
                <th className="px-4 py-2 text-right font-medium">Alerts</th>
                <th className="px-4 py-2 font-medium">Last seen</th>
                <th className="px-4 py-2 font-medium">Enrichment</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {indicators.map((indicator) => (
                <tr key={indicator.ip}>
                  <td className="mono px-4 py-2 text-slate-200">{indicator.ip}</td>
                  <td className="px-4 py-2 text-slate-500">ipv4</td>
                  <td className="mono px-4 py-2 text-right text-slate-400">{indicator.alerts}</td>
                  <td className="px-4 py-2 text-[11px] text-slate-500">{formatDateTime(indicator.lastSeen)}</td>
                  <td className="px-4 py-2">
                    <span className="chip border-line bg-ink-800 text-slate-500">
                      {indicator.enriched ? 'cached' : 'not looked up'}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <div className="space-y-4">
        <section className="panel">
          <div className="panel-header">
            <span className="panel-title">Privacy guard</span>
          </div>
          <div className="space-y-3 p-4 text-[11px] leading-relaxed text-slate-400">
            <p>
              Private, loopback, link-local and multicast addresses are never sent to an external provider. They are
              filtered before a request is built, not after a response comes back.
            </p>
            <div className="flex items-center justify-between rounded-lg border border-line bg-ink-900/60 px-3 py-2">
              <span className="text-slate-500">Addresses withheld in this deployment</span>
              <span className="mono text-slate-200">{withheld}</span>
            </div>
            <p className="text-slate-500">
              The guard is enforced in <span className="mono text-slate-300">shared/sentinelx_shared/ip_guards.py</span>{' '}
              and covered by unit tests, including the case where a lab CIDR itself contains a public range.
            </p>
          </div>
        </section>

        <section className="panel">
          <div className="panel-header">
            <span className="panel-title">Provider state</span>
          </div>
          <div className="space-y-2 p-4 text-[11px]">
            {[
              { name: 'Local indicator feed', state: 'offline list' },
              { name: 'AbuseIPDB', state: 'key required' },
              { name: 'AlienVault OTX', state: 'key required' },
              { name: 'abuse.ch', state: 'key required' },
            ].map((provider) => (
              <div key={provider.name} className="flex items-center justify-between rounded-lg border border-line bg-ink-900/60 px-3 py-2">
                <span className="text-slate-300">{provider.name}</span>
                <span className="text-[10px] uppercase tracking-[0.1em] text-slate-500">{provider.state}</span>
              </div>
            ))}
            <p className="pt-1 text-[10px] leading-relaxed text-slate-600">
              Results are cached with a TTL and the pipeline works with no network access at all. Until a provider is
              configured, alerts carry an empty enrichment object and the threat-intel component of the risk score is
              zero rather than guessed.
            </p>
          </div>
        </section>
      </div>
    </div>
  )
}
