import { useCallback, useEffect, useRef, useState } from 'react'
import { tokenStore, wsUrl } from './api'
import type { Alert, StreamMessage } from './types'

export type StreamStatus = 'idle' | 'connecting' | 'live' | 'error' | 'closed'

interface AlertStream {
  status: StreamStatus
  alerts: Alert[]
  lastEventAt: number | null
  reconnect: () => void
}

/**
 * Subscribes to /ws/alerts. Alerts arrive already persisted, so the console shows
 * exactly what the API would return; nothing is synthesised on the client.
 */
export function useAlertStream(enabled: boolean, onAlert?: (alert: Alert) => void): AlertStream {
  const [status, setStatus] = useState<StreamStatus>('idle')
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [lastEventAt, setLastEventAt] = useState<number | null>(null)
  const socketRef = useRef<WebSocket | null>(null)
  const retryRef = useRef(0)
  const timerRef = useRef<number | null>(null)
  const closedByUs = useRef(false)
  const alertHandler = useRef(onAlert)
  alertHandler.current = onAlert

  const connect = useCallback(() => {
    if (!enabled || !tokenStore.access) return
    closedByUs.current = false
    setStatus('connecting')

    const socket = new WebSocket(wsUrl())
    socketRef.current = socket

    socket.onopen = () => {
      retryRef.current = 0
    }

    socket.onmessage = (event) => {
      let message: StreamMessage
      try {
        message = JSON.parse(event.data as string) as StreamMessage
      } catch {
        return
      }
      if (message.type === 'ready') {
        setStatus('live')
        return
      }
      if (message.type === 'heartbeat') return
      if (message.type === 'error') {
        setStatus('error')
        return
      }
      if (message.type === 'alert.created' || message.type === 'alert.updated') {
        const alert = message.alert
        setLastEventAt(Date.now())
        setAlerts((prev) => {
          const without = prev.filter((item) => item.id !== alert.id)
          return [alert, ...without].slice(0, 60)
        })
        alertHandler.current?.(alert)
      }
    }

    socket.onerror = () => setStatus('error')

    socket.onclose = () => {
      socketRef.current = null
      if (closedByUs.current) {
        setStatus('closed')
        return
      }
      setStatus('error')
      const attempt = retryRef.current++
      const delay = Math.min(15000, 1000 * Math.pow(1.7, attempt))
      timerRef.current = window.setTimeout(connect, delay)
    }
  }, [enabled])

  useEffect(() => {
    if (!enabled) return
    connect()
    return () => {
      closedByUs.current = true
      if (timerRef.current) window.clearTimeout(timerRef.current)
      socketRef.current?.close()
      socketRef.current = null
    }
  }, [enabled, connect])

  const reconnect = useCallback(() => {
    if (timerRef.current) window.clearTimeout(timerRef.current)
    socketRef.current?.close()
    retryRef.current = 0
    connect()
  }, [connect])

  return { status, alerts, lastEventAt, reconnect }
}
