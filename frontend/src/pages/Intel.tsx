import { useCallback, useEffect, useMemo, useState } from 'react'
import clsx from 'clsx'
import { api } from '../lib/api'
import { formatDateTime, relativeTime } from '../lib/format'
import type { Alert, IntelFeedStatus, IntelResult } from '../lib/types'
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

function VerdictRow({ result }: { result: IntelResult }) {
  return (
    <div className="rounded-lg border border-line bg-ink-900/60 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="mono text-xs text-slate-100">{result.indicator}</span>
        <span className="chip border-line bg-ink-800 text-[9px] uppercase tracking-[0.08em] text-slate-500">
          {result.indicator_type}
        </span>
        <span
          className={clsx(
            'chip border text-[9px] uppercase tracking-[0.08em]',
            result.is_malicious
              ? 'border-rose-500/40 bg-rose-500/10 text-rose-300'
              : 'border-line bg-ink-800 text-slate-400',
          )}
        >
          {result.is_malicious ? `malicious · score ${result.score.toFixed(0)}` : 'not listed'}
        </span>
        {result.cached ? <span className="text-[10px] text-slate-600">cached</span> : null}
        <span className="ml-auto text-[10px] text-slate-600">{relativeTime(result.checked_at)}</span>
      </div>
      <ul className="mt-2 space-y-1 text-[11px]">
        {result.verdicts.map((verdict) => (
          <li key={verdict.provider} className="flex flex-wrap items-baseline gap-2">
            <span className="mono text-slate-400">{verdict.provider}</span>
            {verdict.error ? (
              <span className="text-rose-300">{verdict.error}</span>
            ) : (
              <span className="text-slate-500">
                {verdict.is_malicious ? 'listed' : 'no record'} · score {verdict.score.toFixed(0)}
                {typeof verdict.summary.category === 'string' && verdict.summary.category
                  ? ` · ${verdict.summary.category}`
                  : ''}
                {typeof verdict.summary.description === 'string' && verdict.summary.description
                  ? ` · ${verdict.summary.description}`
                  : ''}
              </span>
            )}
          </li>
        ))}
      </ul>
      {result.skipped.length > 0 ? (
        <p className="mt-1 text-[10px] text-amber-400/80">
          Not sent to {result.skipped.join(', ')}: the address is not public, so it stays on this host.
        </p>
      ) : null}
    </div>
  )
}

export default function Intel() {
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [feed, setFeed] = useState<IntelFeedStatus | null>(null)
  const [lookups, setLookups] = useState<IntelResult[]>([])
  const [query, setQuery] = useState('')
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [lookupError, setLookupError] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      const [alertRows, feedStatus] = await Promise.all([api.alerts({ limit: 200 }), api.intelFeed()])
      setAlerts(alertRows)
      setFeed(feedStatus)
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

  const lookup = async (indicator: string) => {
    const value = indicator.trim()
    if (!value) return
    setBusy(true)
    setLookupError(null)
    try {
      const result = await api.intelLookup(value)
      setLookups((current) => [result, ...current.filter((row) => row.indicator !== result.indicator)])
    } catch (err) {
      setLookupError(err instanceof Error ? err.message : 'Lookup failed')
    } finally {
      setBusy(false)
    }
  }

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
      <div className="space-y-4 lg:col-span-2">
        <section className="panel">
          <div className="panel-header">
            <span className="panel-title">Look up an indicator</span>
            <span className="mono text-[11px] text-slate-500">
              {feed ? `${feed.local_feed_entries} feed entries` : ''}
            </span>
          </div>
          <div className="space-y-3 p-4">
            <form
              className="flex gap-2"
              onSubmit={(event) => {
                event.preventDefault()
                void lookup(query)
              }}
            >
              <input
                className="input flex-1 text-xs"
                placeholder="IP address or domain"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
              />
              <button type="submit" className="btn btn-primary px-3 py-1.5 text-[11px]" disabled={busy || !query.trim()}>
                {busy ? 'Looking up…' : 'Look up'}
              </button>
            </form>
            {lookupError ? <p className="text-[11px] text-rose-300">{lookupError}</p> : null}
            {lookups.length === 0 ? (
              <p className="text-[11px] text-slate-500">
                Nothing looked up yet. Results are cached for {feed?.cache_ttl_hours ?? 24} hours so a repeated question
                does not spend a provider's rate limit twice.
              </p>
            ) : (
              <div className="space-y-2">
                {lookups.map((result) => (
                  <VerdictRow key={result.indicator} result={result} />
                ))}
              </div>
            )}
          </div>
        </section>

        <section className="panel">
          <div className="panel-header">
            <span className="panel-title">External indicators in the alert set</span>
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
                  <th className="px-4 py-2 text-right font-medium">Alerts</th>
                  <th className="px-4 py-2 font-medium">Last seen</th>
                  <th className="px-4 py-2 font-medium">Enrichment</th>
                  <th className="px-4 py-2 font-medium" />
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {indicators.map((indicator) => (
                  <tr key={indicator.ip}>
                    <td className="mono px-4 py-2 text-slate-200">{indicator.ip}</td>
                    <td className="mono px-4 py-2 text-right text-slate-400">{indicator.alerts}</td>
                    <td className="px-4 py-2 text-[11px] text-slate-500">{formatDateTime(indicator.lastSeen)}</td>
                    <td className="px-4 py-2">
                      <span className="chip border-line bg-ink-800 text-slate-500">
                        {indicator.enriched ? 'stored on alerts' : 'not looked up'}
                      </span>
                    </td>
                    <td className="px-4 py-2 text-right">
                      <button className="btn px-2 py-0.5 text-[10px]" onClick={() => void lookup(indicator.ip)} disabled={busy}>
                        Look up
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      </div>

      <div className="space-y-4">
        <section className="panel">
          <div className="panel-header">
            <span className="panel-title">Providers</span>
          </div>
          <div className="space-y-2 p-4 text-[11px]">
            {(feed?.providers ?? []).map((provider) => (
              <div key={provider} className="flex items-center justify-between rounded-lg border border-line bg-ink-900/60 px-3 py-2">
                <span className="text-slate-300">{provider}</span>
                <span className="text-[10px] uppercase tracking-[0.1em] text-emerald-300">configured</span>
              </div>
            ))}
            {['abuseipdb', 'otx']
              .filter((name) => !(feed?.providers ?? []).includes(name))
              .map((name) => (
                <div key={name} className="flex items-center justify-between rounded-lg border border-line bg-ink-900/60 px-3 py-2">
                  <span className="text-slate-400">{name}</span>
                  <span className="text-[10px] uppercase tracking-[0.1em] text-slate-600">no key</span>
                </div>
              ))}
            <p className="pt-1 text-[10px] leading-relaxed text-slate-500">{feed?.note}</p>
            {feed ? (
              <p className="mono break-all text-[10px] text-slate-600">{feed.local_feed_path}</p>
            ) : null}
          </div>
        </section>

        <section className="panel">
          <div className="panel-header">
            <span className="panel-title">Privacy guard</span>
          </div>
          <div className="space-y-3 p-4 text-[11px] leading-relaxed text-slate-400">
            <p>
              Private, loopback, link-local and multicast addresses are never sent to an external provider. The check
              runs before a request is built, not after a response comes back.
            </p>
            <div className="flex items-center justify-between rounded-lg border border-line bg-ink-900/60 px-3 py-2">
              <span className="text-slate-500">Internal addresses in this deployment</span>
              <span className="mono text-slate-200">{withheld}</span>
            </div>
            <p className="text-slate-500">
              The offline feed still answers for them, so an operator's own indicator list works with no network at all.
              The guard lives in{' '}
              <span className="mono text-slate-300">shared/sentinelx_shared/ip_guards.py</span> and is covered by unit
              tests, including a lab CIDR that contains a public range.
            </p>
          </div>
        </section>
      </div>
    </div>
  )
}
