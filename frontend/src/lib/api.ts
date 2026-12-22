import type {
  Alert,
  EvidenceArtifact,
  EvidenceCollection,
  IntelFeedStatus,
  IntelResult,
  ReportResult,
  ResponseAction,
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
  mlModels: () => request<ModelVersion[]>('/api/v1/ml/models'),

  intelFeed: () => request<IntelFeedStatus>('/api/v1/intel/feed'),
  intelLookup: (indicator: string) =>
    request<IntelResult>(`/api/v1/intel/lookup?indicator=${encodeURIComponent(indicator)}`),
  intelIncident: (id: string) =>
    request<{ incident_id: string; indicator_count: number; results: IntelResult[] }>(
      `/api/v1/intel/incidents/${id}`,
    ),
  enrichIncident: (id: string) =>
    request<{ alerts_updated: number; indicator_count: number; malicious_indicators: string[]; results: IntelResult[] }>(
      `/api/v1/intel/incidents/${id}/enrich`,
      { method: 'POST' },
    ),

  evidence: (id: string) => request<EvidenceArtifact[]>(`/api/v1/incidents/${id}/evidence`),
  collectEvidence: (id: string) =>
    request<EvidenceCollection>(`/api/v1/incidents/${id}/evidence`, { method: 'POST' }),
  generateReport: (id: string) =>
    request<ReportResult>(`/api/v1/incidents/${id}/report`, { method: 'POST' }),

  responseActions: (id: string) => request<ResponseAction[]>(`/api/v1/incidents/${id}/response`),
  proposeResponse: (id: string, body: { target_ip: string; reason: string; action_type?: string }) =>
    request<ResponseAction>(`/api/v1/incidents/${id}/response`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  approveResponse: (id: string, note = '') =>
    request<ResponseAction>(`/api/v1/response/${id}/approve`, {
      method: 'POST',
      body: JSON.stringify({ note }),
    }),
  rejectResponse: (id: string, note = '') =>
    request<ResponseAction>(`/api/v1/response/${id}/reject`, {
      method: 'POST',
      body: JSON.stringify({ note }),
    }),
}

/**
 * Download a protected artifact. The token lives in localStorage, not a cookie, so a
 * plain <a href> would arrive unauthenticated; fetch it with the bearer header and hand
 * the bytes to the browser as a blob instead.
 */
export async function downloadArtifact(path: string, filename: string): Promise<void> {
  const token = tokenStore.access
  const res = await fetch(path, { headers: token ? { Authorization: `Bearer ${token}` } : {} })
  if (!res.ok) {
    let detail = `Download failed (${res.status})`
    try {
      const body = (await res.json()) as { detail?: string }
      if (body?.detail) detail = body.detail
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, detail)
  }
  const blob = await res.blob()
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}

export interface ModelVersion {
  id: string
  name: string
  version: string
  dataset_name: string
  split_strategy: string
  artifact_sha256: string
  feature_count: number
  is_active: boolean
  trained_at: string | null
  metrics: {
    dataset?: { flows?: number; sessions?: number; features?: number; digest?: string; by_label?: Record<string, number> }
    split?: { strategy?: string; train_flows?: number; test_flows?: number; train_sessions?: number; test_sessions?: number }
    classes?: string[]
    models?: {
      isolation_forest?: {
        trained_on?: number
        benign_flagged_as_anomaly_rate?: number
        attack_flagged_as_anomaly_rate?: number
      }
      random_forest?: {
        per_class?: Record<string, { precision: number; recall: number; f1: number; pr_auc: number; false_positive_rate: number; support: number }>
        confusion_matrix?: { labels: string[]; matrix: number[][] }
      }
      hist_gradient_boosting?: {
        per_class?: Record<string, { precision: number; recall: number; f1: number; pr_auc: number; false_positive_rate: number; support: number }>
      }
    }
    caveats?: string[]
  }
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
