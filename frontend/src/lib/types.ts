export type Severity = 'low' | 'medium' | 'high' | 'critical'
export type IncidentStatus =
  | 'new'
  | 'triaged'
  | 'investigating'
  | 'contained'
  | 'resolved'
  | 'false_positive'
export type AttackStage = 'recon' | 'access' | 'dos' | 'c2' | 'exfil' | 'anomaly'

export interface User {
  id: string
  username: string
  email: string
  role: 'admin' | 'analyst'
}

export interface TokenPair {
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
  user: User
}

export interface Alert {
  id: string
  dedup_key: string
  engine: 'rule' | 'ml_if' | 'ml_clf'
  rule_id: string | null
  rule_name: string
  severity: Severity
  confidence: number
  attack_stage: AttackStage | string
  mitre_tactic: string | null
  mitre_technique: string | null
  src_ip: string | null
  dst_ip: string | null
  dst_port: number | null
  first_seen: string
  last_seen: string
  hit_count: number
  suppressed: boolean
  explanation: Record<string, unknown>
  ti_enrichment: Record<string, unknown>
  related_event_ids: string[]
  created_at: string
}

export interface AlertSummary {
  total: number
  by_severity: Record<string, number>
  by_rule_hits: Record<string, number>
}

export interface Rule {
  id: string
  name: string
  enabled: boolean
  severity: Severity
  attack_stage: string
  mitre: { tactic: string; technique: string }
  log_types: string[]
  window_seconds: number
  cooldown_seconds: number
  confidence: number
  detection: Record<string, unknown>
  description: string
  alert_count: number
  total_hits: number
}

export interface IncidentSummary {
  id: string
  title: string
  status: IncidentStatus
  severity: Severity
  risk_score: number
  attack_stages: string[]
  mitre_techniques: string[]
  primary_src_ip: string | null
  primary_dst_ip: string | null
  alert_count: number
  first_seen: string
  last_seen: string
  assigned_to: string | null
  is_demo: boolean
}

export interface RiskComponent {
  raw: number
  weight: number
  contribution: number
}

export interface RiskBreakdown {
  formula_version?: string
  total?: number
  components?: Record<string, RiskComponent>
  inputs?: Record<string, unknown>
}

export interface PlaybookItem {
  id: string
  category: string
  step_order: number
  title: string
  guidance: string
  completed: boolean
  completed_at: string | null
}

export interface Note {
  id: string
  body: string
  author: string | null
  created_at: string
}

export interface IncidentDetail extends IncidentSummary {
  risk_breakdown: RiskBreakdown
  stage_labels: Record<string, string>
  alerts: Alert[]
  notes: Note[]
  playbook: PlaybookItem[]
  allowed_transitions: IncidentStatus[]
}

export interface TimelineEntry {
  ts: string
  kind: 'alert' | 'note' | 'audit'
  title: string
  detail: unknown
  severity?: string | null
  attack_stage?: string | null
  mitre_technique?: string | null
  author?: string | null
  ref?: string | null
}

export interface GraphNode {
  id: string
  ip: string
  hostname: string | null
  criticality: number
  zone: string
  role: 'attacker' | 'victim' | 'infrastructure'
  alert_count: number
  stages: string[]
  techniques: string[]
  first_seen: string | null
  last_seen: string | null
}

export interface GraphEdge {
  id: string
  src: string
  dst: string
  dst_port: number | null
  alert_count: number
  stages: string[]
  techniques: string[]
  first_seen: string | null
  last_seen: string | null
  flows: number
  orig_bytes: number
  resp_bytes: number
  sampled: boolean
}

export interface IncidentGraph {
  incident_id: string
  title: string
  attack_stages: string[]
  nodes: GraphNode[]
  edges: GraphEdge[]
  window: { first_seen: string; last_seen: string }
}

export interface Overview {
  generated_at: string
  window_minutes: number
  events: {
    total: number
    in_window: number
    per_minute: number
    by_log_type: Record<string, number>
    last_event_at: string | null
  }
  alerts: {
    total: number
    in_window: number
    suppressed: number
    by_severity: Record<string, number>
    by_engine: Record<string, number>
    last_alert_at: string | null
  }
  incidents: {
    open: number
    by_status: Record<string, number>
    highest_risk: number | null
    mean_risk: number | null
  }
  top_talkers: Array<{
    ip: string
    flows: number
    orig_bytes: number
    resp_bytes: number
    total_bytes: number
  }>
  recent_alerts: Alert[]
}

export interface HealthResponse {
  status: string
  checks: Record<string, string>
}

export type StreamMessage =
  | { type: 'ready'; stream: string; since: string; user: string; role: string }
  | { type: 'heartbeat' }
  | { type: 'error'; detail: string }
  | { type: 'alert.created' | 'alert.updated'; stream_id: string; alert: Alert }

export interface EvidenceArtifact {
  id: string
  artifact_type: 'pcap_slice' | 'zeek_json' | 'pdf_report'
  file_path: string
  sha256: string
  size_bytes: number
  metadata_json: Record<string, unknown>
  created_at: string
}

export interface EvidenceCollection {
  incident_id: string
  artifacts: EvidenceArtifact[]
  warnings: string[]
}

export interface ReportResult {
  incident_id: string
  filename: string
  sha256: string
  size_bytes: number
  download_path: string
}

export type ResponseActionStatus = 'pending_approval' | 'approved' | 'rejected' | 'executed' | 'failed'

export interface ResponseAction {
  id: string
  incident_id: string
  action_type: 'block_ip' | 'unblock_ip'
  target_ip: string
  status: ResponseActionStatus
  reason: string
  requested_by: string | null
  approved_by: string | null
  execution_result: Record<string, unknown>
  created_at: string
  updated_at: string
}

export interface IntelVerdict {
  provider: string
  is_malicious: boolean
  score: number
  summary: Record<string, unknown>
  error: string | null
}

export interface IntelResult {
  indicator: string
  indicator_type: 'ip' | 'domain'
  is_malicious: boolean
  score: number
  cached: boolean
  providers: string[]
  skipped: string[]
  errors: Record<string, string>
  checked_at: string
  verdicts: IntelVerdict[]
}

export interface IntelFeedStatus {
  local_feed_path: string
  local_feed_entries: number
  providers: string[]
  remote_enabled: boolean
  cache_ttl_hours: number
  note: string
}
