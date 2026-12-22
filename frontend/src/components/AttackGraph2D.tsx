import { useMemo } from 'react'
import type { GraphEdge, GraphNode, IncidentGraph } from '../lib/types'
import { formatBytes, formatCount } from '../lib/format'

const NODE_COLOR: Record<string, string> = {
  attacker: '#fb7185',
  victim: '#22d3ee',
  infrastructure: '#64748b',
}

const STAGE_STROKE: Record<string, string> = {
  recon: '#38bdf8',
  access: '#a78bfa',
  dos: '#fb7185',
  c2: '#fb923c',
  exfil: '#f43f5e',
  anomaly: '#94a3b8',
}

interface Positioned {
  node: GraphNode
  x: number
  y: number
  r: number
}

/**
 * Two-dimensional fallback for the attack-path view. Same data as the 3D scene,
 * used when WebGL is unavailable and as the explicit 2D toggle.
 */
export default function AttackGraph2D({
  graph,
  cursor,
  onSelect,
  selected,
}: {
  graph: IncidentGraph
  cursor: number
  onSelect?: (edge: GraphEdge | null) => void
  selected?: string | null
}) {
  const width = 860
  const height = 420

  const positions = useMemo(() => {
    const map = new Map<string, Positioned>()
    const attacker = graph.nodes.find((n) => n.role === 'attacker')
    const victim = graph.nodes.find((n) => n.role === 'victim')
    const others = graph.nodes.filter((n) => n.role === 'infrastructure')

    if (attacker) {
      map.set(attacker.id, { node: attacker, x: 120, y: height / 2, r: 20 })
    }
    if (victim) {
      map.set(victim.id, { node: victim, x: width - 150, y: height / 2, r: 24 })
    }
    others.forEach((node, index) => {
      const spread = Math.max(others.length - 1, 1)
      const t = others.length === 1 ? 0.5 : index / spread
      const angle = -Math.PI / 3 + t * (Math.PI * 1.15)
      map.set(node.id, {
        node,
        x: width - 150 + Math.cos(angle) * 165,
        y: height / 2 + Math.sin(angle) * 150,
        r: 12,
      })
    })
    return map
  }, [graph, height, width])

  const edges = graph.edges.filter((edge) => {
    if (!edge.first_seen) return true
    return new Date(edge.first_seen).getTime() <= cursor
  })

  const maxBytes = Math.max(1, ...graph.edges.map((e) => e.orig_bytes + e.resp_bytes))

  return (
    <svg viewBox={`0 0 ${width} ${height}`} className="h-full w-full">
      <defs>
        {Object.entries(STAGE_STROKE).map(([stage, color]) => (
          <marker
            key={stage}
            id={`arrow-${stage}`}
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="5"
            markerHeight="5"
            orient="auto-start-reverse"
          >
            <path d="M 0 0 L 10 5 L 0 10 z" fill={color} />
          </marker>
        ))}
        <radialGradient id="victimGlow">
          <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.35" />
          <stop offset="100%" stopColor="#22d3ee" stopOpacity="0" />
        </radialGradient>
      </defs>

      {edges.map((edge) => {
        const from = positions.get(edge.src)
        const to = positions.get(edge.dst)
        if (!from || !to) return null
        const stage = edge.stages[0] ?? 'anomaly'
        const color = STAGE_STROKE[stage] ?? '#94a3b8'
        const weight = 1 + 3 * ((edge.orig_bytes + edge.resp_bytes) / maxBytes)
        const midX = (from.x + to.x) / 2
        const midY = (from.y + to.y) / 2 - 60
        const isSelected = selected === edge.id
        return (
          <g key={edge.id} onClick={() => onSelect?.(edge)} className="cursor-pointer">
            <path
              d={`M ${from.x} ${from.y} Q ${midX} ${midY} ${to.x} ${to.y}`}
              fill="none"
              stroke={color}
              strokeWidth={isSelected ? weight + 1.5 : weight}
              strokeOpacity={edge.sampled ? 0.32 : isSelected ? 0.95 : 0.7}
              strokeDasharray={edge.sampled ? '4 5' : undefined}
              markerEnd={`url(#arrow-${stage})`}
            />
            <text
              x={midX}
              y={midY - 6}
              textAnchor="middle"
              fill={color}
              fontSize="9"
              fontFamily="ui-monospace, monospace"
              opacity={0.85}
            >
              :{edge.dst_port ?? 'any'}
            </text>
          </g>
        )
      })}

      {Array.from(positions.values()).map(({ node, x, y, r }) => (
        <g key={node.id}>
          {node.role === 'victim' ? <circle cx={x} cy={y} r={r * 3.2} fill="url(#victimGlow)" /> : null}
          <circle
            cx={x}
            cy={y}
            r={r}
            fill={`${NODE_COLOR[node.role]}1f`}
            stroke={NODE_COLOR[node.role]}
            strokeWidth={node.role === 'infrastructure' ? 1.2 : 2}
          />
          <text
            x={x}
            y={y + r + 14}
            textAnchor="middle"
            fill="#cbd5e1"
            fontSize="10"
            fontFamily="ui-monospace, monospace"
          >
            {node.ip}
          </text>
          <text x={x} y={y + r + 26} textAnchor="middle" fill="#64748b" fontSize="9">
            {node.hostname ?? node.role}
          </text>
          {node.alert_count > 0 ? (
            <text x={x} y={y + 3.5} textAnchor="middle" fill="#e2e8f0" fontSize="9" fontWeight="600">
              {node.alert_count}
            </text>
          ) : null}
        </g>
      ))}
    </svg>
  )
}

export function EdgeSummary({ edge }: { edge: GraphEdge }) {
  return (
    <div className="space-y-1 text-[11px]">
      <div className="mono text-slate-200">
        {edge.src} → {edge.dst}:{edge.dst_port ?? 'any'}
      </div>
      <div className="text-slate-500">
        {formatCount(edge.flows)} flows · {formatBytes(edge.orig_bytes + edge.resp_bytes)} ·{' '}
        {edge.alert_count} alert{edge.alert_count === 1 ? '' : 's'}
        {edge.sampled ? ' · sampled from a scan alert' : ''}
      </div>
      <div className="flex flex-wrap gap-1 pt-1">
        {edge.stages.map((stage) => (
          <span
            key={stage}
            className="chip border-line bg-ink-800"
            style={{ color: STAGE_STROKE[stage] ?? '#94a3b8' }}
          >
            {stage}
          </span>
        ))}
      </div>
    </div>
  )
}
