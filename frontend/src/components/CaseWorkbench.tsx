import { useCallback, useEffect, useState } from 'react'
import clsx from 'clsx'
import { api, downloadArtifact, tokenStore } from '../lib/api'
import { formatDateTime, relativeTime } from '../lib/format'
import type { EvidenceArtifact, IncidentDetail, IntelResult, ResponseAction } from '../lib/types'
import { EmptyState, IconCheck } from './ui'

const ACTION_TONE: Record<string, string> = {
  pending_approval: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
  approved: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
  executed: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  rejected: 'border-line bg-ink-800 text-slate-400',
  failed: 'border-rose-500/40 bg-rose-500/10 text-rose-300',
}

function bytes(value: number): string {
  if (value < 1024) return `${value} B`
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`
  return `${(value / (1024 * 1024)).toFixed(1)} MB`
}

function baseName(path: string): string {
  return path.split('/').pop() ?? 'artifact'
}

export default function CaseWorkbench({
  incident,
  onChanged,
}: {
  incident: IncidentDetail
  onChanged: () => Promise<void> | void
}) {
  const [artifacts, setArtifacts] = useState<EvidenceArtifact[]>([])
  const [warnings, setWarnings] = useState<string[]>([])
  const [actions, setActions] = useState<ResponseAction[]>([])
  const [intel, setIntel] = useState<IntelResult[] | null>(null)
  const [targetIp, setTargetIp] = useState(incident.primary_src_ip ?? '')
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const isAdmin = tokenStore.user?.role === 'admin'

  const load = useCallback(async () => {
    try {
      const [evidence, responses] = await Promise.all([
        api.evidence(incident.id),
        api.responseActions(incident.id),
      ])
      setArtifacts(evidence)
      setActions(responses)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load the case workbench')
    }
  }, [incident.id])

  useEffect(() => {
    void load()
  }, [load])

  const run = async (label: string, fn: () => Promise<void>) => {
    setBusy(label)
    setError(null)
    setNotice(null)
    try {
      await fn()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'That did not work')
    } finally {
      setBusy(null)
    }
  }

  const collect = () =>
    run('collect', async () => {
      const result = await api.collectEvidence(incident.id)
      setWarnings(result.warnings ?? [])
      setNotice(
        result.artifacts.length === 0
          ? 'Nothing collectable yet: see the warning below.'
          : `Collected ${result.artifacts.length} artifact(s).`,
      )
      await load()
    })

  const generateReport = () =>
    run('report', async () => {
      const report = await api.generateReport(incident.id)
      await downloadArtifact(`/api/v1/incidents/${incident.id}/report/download`, report.filename)
      setNotice(`Report downloaded (${bytes(report.size_bytes)}, sha256 ${report.sha256.slice(0, 16)}…).`)
      await load()
    })

  const propose = () =>
    run('propose', async () => {
      await api.proposeResponse(incident.id, { target_ip: targetIp.trim(), reason: reason.trim() })
      setReason('')
      setNotice('Block proposed. It needs a second user with the admin role to approve it.')
      await load()
    })

  const decide = (action: ResponseAction, approve: boolean) =>
    run(`${approve ? 'approve' : 'reject'}-${action.id}`, async () => {
      const updated = approve ? await api.approveResponse(action.id) : await api.rejectResponse(action.id, 'rejected from console')
      setNotice(
        updated.status === 'executed'
          ? `Block applied to ${updated.target_ip}.`
          : updated.status === 'failed'
            ? `Execution failed: ${String((updated.execution_result as { error?: string }).error ?? 'unknown error')}`
            : `Action ${updated.status}.`,
      )
      await load()
      await onChanged()
    })

  const lookupIntel = () =>
    run('intel', async () => {
      const result = await api.intelIncident(incident.id)
      setIntel(result.results)
      setNotice(`Looked up ${result.indicator_count} indicator(s) for this case.`)
    })

  return (
    <>
      <section className="panel">
        <div className="panel-header">
          <span className="panel-title">Evidence</span>
          <span className="mono text-[10px] text-slate-600">{artifacts.length}</span>
        </div>
        <div className="space-y-3 p-4">
          <div className="flex flex-wrap gap-2">
            <button className="btn px-2 py-1 text-[10px]" onClick={collect} disabled={busy !== null}>
              {busy === 'collect' ? 'Collecting…' : 'Collect PCAP + Zeek'}
            </button>
            <button className="btn btn-primary px-2 py-1 text-[10px]" onClick={generateReport} disabled={busy !== null}>
              {busy === 'report' ? 'Rendering…' : 'PDF report'}
            </button>
          </div>
          {artifacts.length === 0 ? (
            <p className="text-[11px] text-slate-500">
              No artifacts yet. Collection slices the retained capture to this case's host pairs and exports the Zeek
              records behind each alert, recording a SHA-256 for every file.
            </p>
          ) : (
            <ul className="space-y-2">
              {artifacts.map((artifact) => (
                <li key={artifact.id} className="rounded-lg border border-line bg-ink-900/60 p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="mono text-[11px] text-slate-200">{artifact.artifact_type}</span>
                    <button
                      className="btn px-2 py-0.5 text-[10px]"
                      onClick={() =>
                        void run(`download-${artifact.id}`, async () => {
                          await downloadArtifact(
                            `/api/v1/incidents/${incident.id}/evidence/${artifact.id}/download`,
                            baseName(artifact.file_path),
                          )
                        })
                      }
                      disabled={busy !== null}
                    >
                      Download
                    </button>
                  </div>
                  <p className="mt-1 text-[10px] text-slate-500">
                    {bytes(artifact.size_bytes)} · {relativeTime(artifact.created_at)}
                  </p>
                  <p className="mono mt-0.5 break-all text-[10px] text-slate-600">sha256 {artifact.sha256}</p>
                </li>
              ))}
            </ul>
          )}
          {warnings.length > 0 ? (
            <ul className="space-y-1">
              {warnings.map((warning) => (
                <li key={warning} className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1 text-[10px] text-amber-300">
                  {warning}
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      </section>

      <section className="panel">
        <div className="panel-header">
          <span className="panel-title">Containment</span>
          <span className="mono text-[10px] text-slate-600">{actions.length}</span>
        </div>
        <div className="space-y-3 p-4">
          <p className="text-[10px] leading-relaxed text-slate-500">
            A block is a proposal until someone else approves it. Targets outside the lab subnets are refused before the
            request is stored.
          </p>
          <div className="space-y-2">
            <input
              className="input text-[11px]"
              placeholder="target IP inside the lab"
              value={targetIp}
              onChange={(event) => setTargetIp(event.target.value)}
            />
            <input
              className="input text-[11px]"
              placeholder="reason (shown in the audit log)"
              value={reason}
              onChange={(event) => setReason(event.target.value)}
            />
            <button
              className="btn w-full py-1.5 text-[11px]"
              onClick={propose}
              disabled={busy !== null || !targetIp.trim()}
            >
              {busy === 'propose' ? 'Proposing…' : 'Propose block'}
            </button>
          </div>
          {actions.length === 0 ? (
            <p className="text-[11px] text-slate-500">No response actions on this case.</p>
          ) : (
            <ul className="space-y-2">
              {actions.map((action) => (
                <li key={action.id} className="rounded-lg border border-line bg-ink-900/60 p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="mono text-[11px] text-slate-200">
                      {action.action_type} {action.target_ip}
                    </span>
                    <span
                      className={clsx(
                        'chip border text-[9px] uppercase tracking-[0.08em]',
                        ACTION_TONE[action.status] ?? 'border-line bg-ink-800 text-slate-400',
                      )}
                    >
                      {action.status.replace(/_/g, ' ')}
                    </span>
                  </div>
                  {action.reason ? <p className="mt-1 text-[10px] text-slate-500">{action.reason}</p> : null}
                  {typeof action.execution_result?.path === 'string' ? (
                    <p className="mono mt-0.5 break-all text-[10px] text-slate-600">{action.execution_result.path as string}</p>
                  ) : null}
                  {action.status === 'pending_approval' && isAdmin ? (
                    <div className="mt-2 flex gap-2">
                      <button
                        className="btn btn-primary flex-1 py-1 text-[10px]"
                        onClick={() => decide(action, true)}
                        disabled={busy !== null}
                      >
                        <IconCheck className="h-3 w-3" /> Approve &amp; apply
                      </button>
                      <button className="btn flex-1 py-1 text-[10px]" onClick={() => decide(action, false)} disabled={busy !== null}>
                        Reject
                      </button>
                    </div>
                  ) : null}
                  {action.status === 'pending_approval' && !isAdmin ? (
                    <p className="mt-1 text-[10px] text-amber-400/80">Waiting for an admin to approve.</p>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>

      <section className="panel">
        <div className="panel-header">
          <span className="panel-title">Threat intel</span>
          <button className="btn px-2 py-0.5 text-[10px]" onClick={lookupIntel} disabled={busy !== null}>
            {busy === 'intel' ? 'Looking up…' : 'Look up indicators'}
          </button>
        </div>
        <div className="p-4">
          {intel === null ? (
            <p className="text-[11px] text-slate-500">
              Look up every address this case names. Internal addresses are answered by the offline feed only.
            </p>
          ) : intel.length === 0 ? (
            <EmptyState title="No indicators" hint="This case has no attributed addresses to look up." />
          ) : (
            <ul className="space-y-2">
              {intel.map((result) => (
                <li key={result.indicator} className="rounded-lg border border-line bg-ink-900/60 p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="mono text-[11px] text-slate-200">{result.indicator}</span>
                    <span
                      className={clsx(
                        'chip border text-[9px] uppercase tracking-[0.08em]',
                        result.is_malicious
                          ? 'border-rose-500/40 bg-rose-500/10 text-rose-300'
                          : 'border-line bg-ink-800 text-slate-400',
                      )}
                    >
                      {result.is_malicious ? `malicious ${result.score.toFixed(0)}` : 'not listed'}
                    </span>
                  </div>
                  <p className="mt-1 text-[10px] text-slate-500">
                    {result.providers.join(', ') || 'no provider answered'}
                    {result.skipped.length > 0 ? ` · withheld from ${result.skipped.join(', ')}` : ''}
                    {result.cached ? ' · cached' : ''}
                  </p>
                  <p className="mt-0.5 text-[10px] text-slate-600">checked {formatDateTime(result.checked_at)}</p>
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>

      {error ? (
        <p className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-[11px] text-rose-300">{error}</p>
      ) : null}
      {notice ? (
        <p className="rounded-lg border border-line bg-ink-900/60 px-3 py-2 text-[11px] text-slate-300">{notice}</p>
      ) : null}
    </>
  )
}
