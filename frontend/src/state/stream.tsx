import { createContext, useContext, useEffect, useMemo, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { useAlertStream } from '../lib/ws'
import type { StreamStatus } from '../lib/ws'
import type { Alert } from '../lib/types'

interface StreamState {
  status: StreamStatus
  liveAlerts: Alert[]
  lastEventAt: number | null
  reconnect: () => void
  /** Bumped on every alert, so views can refetch without polling. */
  version: number
}

const StreamContext = createContext<StreamState | null>(null)

export function StreamProvider({ children, enabled }: { children: ReactNode; enabled: boolean }) {
  const [version, setVersion] = useState(0)
  const pending = useRef<number | null>(null)

  const { status, alerts, lastEventAt, reconnect } = useAlertStream(enabled, () => {
    // Coalesce bursts: a scan produces several alerts in the same second.
    if (pending.current) return
    pending.current = window.setTimeout(() => {
      pending.current = null
      setVersion((v) => v + 1)
    }, 400)
  })

  useEffect(() => () => {
    if (pending.current) window.clearTimeout(pending.current)
  }, [])

  const value = useMemo<StreamState>(
    () => ({ status, liveAlerts: alerts, lastEventAt, reconnect, version }),
    [status, alerts, lastEventAt, reconnect, version],
  )

  return <StreamContext.Provider value={value}>{children}</StreamContext.Provider>
}

export function useStream(): StreamState {
  const ctx = useContext(StreamContext)
  if (!ctx) throw new Error('useStream must be used inside StreamProvider')
  return ctx
}
