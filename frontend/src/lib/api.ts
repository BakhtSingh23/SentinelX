import type {
  Alert,
  AlertSummary,
  HealthResponse,
  IncidentDetail,
  IncidentGraph,
  IncidentStatus,
  IncidentSummary,
  Note,
  Overview,
  PlaybookItem,
  Rule,
  TimelineEntry,
  TokenPair,
  User,
} from './types'

const ACCESS_KEY = 'sentinelx.access'
const REFRESH_KEY = 'sentinelx.refresh'
const USER_KEY = 'sentinelx.user'

export class ApiError extends Error {
  status: number
  detail: string
  constructor(status: number, detail: string) {
    super(detail)
    this.status = status
    this.detail = detail
  }
}

export const tokenStore = {
  get access() {
    return localStorage.getItem(ACCESS_KEY)
  },
  get refresh() {
    return localStorage.getItem(REFRESH_KEY)
  },
  get user(): User | null {
    const raw = localStorage.getItem(USER_KEY)
    if (!raw) return null
    try {
      return JSON.parse(raw) as User
    } catch {
      return null
    }
  },
  set(pair: TokenPair) {
    localStorage.setItem(ACCESS_KEY, pair.access_token)
    localStorage.setItem(REFRESH_KEY, pair.refresh_token)
    localStorage.setItem(USER_KEY, JSON.stringify(pair.user))
  },
  clear() {
    localStorage.removeItem(ACCESS_KEY)
    localStorage.removeItem(REFRESH_KEY)
    localStorage.removeItem(USER_KEY)
  },
}

let onUnauthorized: (() => void) | null = null
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn
}

async function refreshAccessToken(): Promise<boolean> {
  const refresh = tokenStore.refresh
  if (!refresh) return false
  const res = await fetch('/api/v1/auth/refresh', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ refresh_token: refresh }),
  })
  if (!res.ok) return false
  const data = (await res.json()) as { access_token: string; expires_in: number }
  const current = tokenStore.user
  if (current) {
    tokenStore.set({
      access_token: data.access_token,
      refresh_token: refresh,
      token_type: 'bearer',
      expires_in: data.expires_in,
      user: current,
    })
  }
  return true
}

async function request<T>(path: string, init: RequestInit = {}, retry = true): Promise<T> {
  const headers = new Headers(init.headers)
  if (!headers.has('Content-Type') && init.body) headers.set('Content-Type', 'application/json')
  const token = tokenStore.access
  if (token) headers.set('Authorization', `Bearer ${token}`)

  const res = await fetch(path, { ...init, headers })

  if (res.status === 401 && retry && tokenStore.refresh) {
    if (await refreshAccessToken()) return request<T>(path, init, false)
    tokenStore.clear()
    onUnauthorized?.()
    throw new ApiError(401, 'Session expired')
  }

  if (!res.ok) {
    let detail = `Request failed (${res.status})`
    try {
      const body = (await res.json()) as { detail?: string }
      if (body?.detail) detail = body.detail
    } catch {
      /* non-JSON error body */
    }
    if (res.status === 401) {
      tokenStore.clear()
      onUnauthorized?.()
    }
    throw new ApiError(res.status, detail)
  }

  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

export const api = {
  health: () => request<HealthResponse>('/health'),

  login: async (username: string, password: string) => {
    const pair = await request<TokenPair>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    })
    tokenStore.set(pair)
    return pair
  },
  me: () => request<User>('/api/v1/auth/me'),
  users: () => request<User[]>('/api/v1/auth/users'),

  overview: (windowMinutes = 5) =>
    request<Overview>(`/api/v1/overview?window_minutes=${windowMinutes}`),

  alerts: (params: {
    severity?: string
    engine?: string
    attack_stage?: string
    suppressed?: boolean
    limit?: number
    offset?: number
  } = {}) => {
    const q = new URLSearchParams()
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') q.set(k, String(v))
    })
    return request<Alert[]>(`/api/v1/alerts?${q.toString()}`)
  },
  alertSummary: () => request<AlertSummary>('/api/v1/alerts/summary'),

  rules: () => request<Rule[]>('/api/v1/rules'),

  incidents: (params: { status?: string; severity?: string; min_risk?: number; limit?: number } = {}) => {
    const q = new URLSearchParams()
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') q.set(k, String(v))
    })
    return request<IncidentSummary[]>(`/api/v1/incidents?${q.toString()}`)
  },
  incident: (id: string) => request<IncidentDetail>(`/api/v1/incidents/${id}`),
  incidentTimeline: (id: string) => request<TimelineEntry[]>(`/api/v1/incidents/${id}/timeline`),
  incidentGraph: (id: string) => request<IncidentGraph>(`/api/v1/incidents/${id}/graph`),
  setIncidentStatus: (id: string, status: IncidentStatus, reason = '') =>
    request<IncidentSummary>(`/api/v1/incidents/${id}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status, reason }),
    }),
  assignIncident: (id: string, username: string) =>
    request<IncidentSummary>(`/api/v1/incidents/${id}/assign`, {
      method: 'POST',
      body: JSON.stringify({ username }),
    }),
  addNote: (id: string, body: string) =>
    request<Note>(`/api/v1/incidents/${id}/notes`, {
      method: 'POST',
      body: JSON.stringify({ body }),
    }),
  togglePlaybook: (incidentId: string, itemId: string, completed: boolean) =>
    request<PlaybookItem>(`/api/v1/incidents/${incidentId}/playbook/${itemId}`, {
      method: 'PATCH',
      body: JSON.stringify({ completed }),
    }),

  events: (params: { log_type?: string; src_ip?: string; dst_ip?: string; limit?: number } = {}) => {
    const q = new URLSearchParams()
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') q.set(k, String(v))
    })
    return request<EventRow[]>(`/api/v1/events?${q.toString()}`)
  },
  eventSummary: () => request<{ total: number; by_log_type: Record<string, number> }>('/api/v1/events/summary'),
}

export interface EventRow {
  id: string
  event_id: string
  source_type: string
  log_type: string
  ts: string
  uid: string
  src_ip: string | null
  src_port: number | null
  dst_ip: string | null
  dst_port: number | null
  proto: string | null
  service: string | null
  duration: number | null
  orig_bytes: number | null
  resp_bytes: number | null
  conn_state: string | null
  details: Record<string, unknown>
}

export function wsUrl(since = '$'): string {
  const token = tokenStore.access ?? ''
  const scheme = window.location.protocol === 'https:' ? 'wss' : 'ws'
  return `${scheme}://${window.location.host}/ws/alerts?token=${encodeURIComponent(token)}&since=${encodeURIComponent(since)}`
}
