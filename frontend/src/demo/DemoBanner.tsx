export default function DemoBanner() {
  return (
    <div className="sticky top-0 z-50 flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-amber-500/30 bg-amber-500/10 px-4 py-2 text-[11px] leading-tight text-amber-200 backdrop-blur">
      <span className="rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-[0.12em]">
        Recorded demo
      </span>
      <span className="text-amber-100/90">
        A static recording of a real SentinelX session, replayed from stored responses. No backend is
        running, nothing is live, and actions that would change state are disabled.
      </span>
    </div>
  )
}
