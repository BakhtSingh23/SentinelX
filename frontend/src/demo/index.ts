/**
 * Recorded-demo backend.
 *
 * The GitHub Pages build is a static recording: every API response below was captured from
 * the real backend running against PostgreSQL, and this module answers the console from that
 * file instead of the network. Two rules make it honest rather than a mockup:
 *
 *   1. Nothing that changes state pretends to succeed. A write that has no recording returns
 *      403 with a message saying so, so a reviewer never sees a "block applied" toast for a
 *      block that never happened.
 *   2. There is no live socket. The stream is replaced by a stub that stays silent, and the
 *      console's live indicator is replaced by a "RECORDED" badge.
 */
import fixtures from './fixtures.json'

export const DEMO_MODE = import.meta.env.VITE_DEMO === '1'

type Recorded = { status: number; body: unknown }

const table = fixtures as unknown as Record<string, Recorded>

const MUTATING = /^(POST|PATCH|PUT|DELETE)$/i

function keyFor(url: string): string {
  const parsed = new URL(url, window.location.origin)
  const params = [...parsed.searchParams.entries()].sort(([a], [b]) => a.localeCompare(b))
  const query = params.length
    ? `?${params.map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join('&')}`
    : ''
  return `${parsed.pathname}${query}`
}

function find(url: string): Recorded | null {
  const key = keyFor(url)
  if (table[key]) return table[key]
  const path = key.split('?')[0]
  const candidates = Object.keys(table).filter((k) => k.split('?')[0] === path)
  if (candidates.length === 1) return table[candidates[0]]
  return null
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

const MISSES: string[] = []

export function installDemoBackend(): void {
  if (!DEMO_MODE) return

  const recorded = table['/api/v1/auth/me']?.body as
    | { id: string; username: string; email: string; role: string; is_active: boolean }
    | undefined
  if (recorded) {
    const demoUser = { ...recorded, username: 'demo', role: 'admin' }
    if (!localStorage.getItem('sentinelx.access')) {
      localStorage.setItem('sentinelx.access', 'recorded-demo-token')
      localStorage.setItem('sentinelx.refresh', 'recorded-demo-refresh')
      localStorage.setItem('sentinelx.user', JSON.stringify(demoUser))
    }
  }

  document.documentElement.classList.add('demo-mode')

  const realFetch = window.fetch.bind(window)
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
    const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase()
    const target = new URL(url, window.location.origin)
    const isApi = target.pathname.startsWith('/api/') || target.pathname === '/health'
    if (!isApi) return realFetch(input as RequestInfo, init)

    if (target.pathname.endsWith('/download')) {
      return json(
        {
          detail:
            'This is a recorded demo: artifact downloads are disabled because there is no backend behind this page.',
        },
        403,
      )
    }

    const hit = find(url)
    if (hit) {
      // A tiny delay so the interface behaves like a request is happening.
      await new Promise((resolve) => setTimeout(resolve, 30))
      return json(hit.body, hit.status)
    }

    if (MUTATING.test(method)) {
      return json(
        {
          detail:
            'This is a recorded demo. Actions that would change state are disabled, and nothing here is live.',
        },
        403,
      )
    }

    MISSES.push(keyFor(url))
    console.warn('[demo] no recording for', keyFor(url))
    return json({ detail: `This recording has no data for ${target.pathname}` }, 404)
  }

  // No live socket in a recording. A stub keeps the console's connection logic quiet.
  class SilentSocket extends EventTarget {
    static readonly CONNECTING = 0
    static readonly OPEN = 1
    static readonly CLOSING = 2
    static readonly CLOSED = 3
    readonly CONNECTING = 0
    readonly OPEN = 1
    readonly CLOSING = 2
    readonly CLOSED = 3
    readyState = SilentSocket.OPEN
    binaryType = 'blob'
    bufferedAmount = 0
    extensions = ''
    protocol = ''
    onopen: ((event: Event) => void) | null = null
    onclose: ((event: Event) => void) | null = null
    onerror: ((event: Event) => void) | null = null
    onmessage: ((event: MessageEvent) => void) | null = null
    constructor(readonly url: string) {
      super()
    }
    send(): void {}
    close(): void {
      this.readyState = SilentSocket.CLOSED
    }
    addEventListener(): void {}
    removeEventListener(): void {}
  }
  window.WebSocket = SilentSocket as unknown as typeof WebSocket

  Object.defineProperty(window, '__demoMisses', { value: MISSES, writable: false })
}
