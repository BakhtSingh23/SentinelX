import { useMemo, useRef, useState } from 'react'
import { Canvas, useFrame } from '@react-three/fiber'
import { Grid, Html, OrbitControls, QuadraticBezierLine } from '@react-three/drei'
import { QuadraticBezierCurve3, Vector3 } from 'three'
import type { Mesh } from 'three'
import type { GraphEdge, IncidentGraph } from '../lib/types'

const STAGE_COLOR: Record<string, string> = {
  recon: '#38bdf8',
  access: '#a78bfa',
  dos: '#fb7185',
  c2: '#fb923c',
  exfil: '#f43f5e',
  anomaly: '#94a3b8',
}

const ROLE_COLOR: Record<string, string> = {
  attacker: '#fb7185',
  victim: '#22d3ee',
  infrastructure: '#64748b',
}

interface Placement {
  id: string
  position: Vector3
  role: string
  ip: string
  hostname: string | null
  criticality: number
  alertCount: number
}

function layout(graph: IncidentGraph): Placement[] {
  const attacker = graph.nodes.find((n) => n.role === 'attacker')
  const victim = graph.nodes.find((n) => n.role === 'victim')
  const others = graph.nodes.filter((n) => n.role === 'infrastructure')
  const placements: Placement[] = []

  if (attacker) {
    placements.push({
      id: attacker.id,
      position: new Vector3(-6.2, 0, 0),
      role: 'attacker',
      ip: attacker.ip,
      hostname: attacker.hostname,
      criticality: attacker.criticality,
      alertCount: attacker.alert_count,
    })
  }
  if (victim) {
    placements.push({
      id: victim.id,
      position: new Vector3(6.2, 0, 0),
      role: 'victim',
      ip: victim.ip,
      hostname: victim.hostname,
      criticality: victim.criticality,
      alertCount: victim.alert_count,
    })
  }
  const count = Math.max(others.length, 1)
  others.forEach((node, index) => {
    const t = others.length === 1 ? 0.5 : index / (count - 1)
    const angle = -Math.PI * 0.85 + t * Math.PI * 1.7
    placements.push({
      id: node.id,
      position: new Vector3(
        4.4 + Math.cos(angle) * 3.1,
        -1.5 + t * 3.0,
        -1.2 + Math.sin(angle) * 3.1,
      ),
      role: 'infrastructure',
      ip: node.ip,
      hostname: node.hostname,
      criticality: node.criticality,
      alertCount: node.alert_count,
    })
  })
  return placements
}

function NodeMesh({
  placement,
  selected,
  onSelect,
}: {
  placement: Placement
  selected: boolean
  onSelect: () => void
}) {
  const ref = useRef<Mesh>(null)
  const color = ROLE_COLOR[placement.role] ?? '#64748b'
  const scale = placement.role === 'infrastructure' ? 0.42 : 0.62 + placement.criticality * 0.045

  useFrame((state) => {
    if (!ref.current) return
    const pulse = placement.role === 'victim' ? 1 + Math.sin(state.clock.elapsedTime * 1.6) * 0.03 : 1
    ref.current.rotation.y += 0.0025
    ref.current.scale.setScalar(scale * pulse)
  })

  return (
    <group position={placement.position}>
      <mesh ref={ref} onClick={onSelect} onPointerOver={() => (document.body.style.cursor = 'pointer')} onPointerOut={() => (document.body.style.cursor = 'default')}>
        {placement.role === 'attacker' ? (
          <octahedronGeometry args={[1, 0]} />
        ) : placement.role === 'victim' ? (
          <icosahedronGeometry args={[1, 1]} />
        ) : (
          <dodecahedronGeometry args={[1, 0]} />
        )}
        <meshStandardMaterial
          color={color}
          emissive={color}
          emissiveIntensity={selected ? 0.9 : placement.role === 'infrastructure' ? 0.25 : 0.5}
          metalness={0.35}
          roughness={0.35}
          transparent
          opacity={placement.role === 'infrastructure' ? 0.72 : 0.92}
        />
      </mesh>
      <mesh rotation={[-Math.PI / 2, 0, 0]} position={[0, -0.9, 0]}>
        <ringGeometry args={[0.85, 1.05, 48]} />
        <meshBasicMaterial color={color} transparent opacity={selected ? 0.4 : 0.14} side={2} />
      </mesh>
      {placement.alertCount > 0 || placement.role !== 'infrastructure' ? (
        <Html center distanceFactor={16} position={[0, 1.2, 0]} style={{ pointerEvents: 'none' }}>
          <div className="whitespace-nowrap text-center">
            <div className="mono text-[11px] font-medium text-slate-100">{placement.ip}</div>
            <div className="text-[9px] uppercase tracking-[0.14em] text-slate-500">
              {placement.hostname ?? placement.role}
            </div>
          </div>
        </Html>
      ) : null}
    </group>
  )
}

function FlowParticle({ curve, color, speed }: { curve: QuadraticBezierCurve3; color: string; speed: number }) {
  const ref = useRef<Mesh>(null)
  const offset = useMemo(() => Math.random(), [])
  useFrame((state) => {
    if (!ref.current) return
    const t = (state.clock.elapsedTime * speed + offset) % 1
    const point = curve.getPoint(t)
    ref.current.position.copy(point)
  })
  return (
    <mesh ref={ref}>
      <sphereGeometry args={[0.07, 8, 8]} />
      <meshBasicMaterial color={color} transparent opacity={0.95} />
    </mesh>
  )
}

function EdgeLine({
  edge,
  from,
  to,
  index,
  selected,
  onSelect,
}: {
  edge: GraphEdge
  from: Vector3
  to: Vector3
  index: number
  selected: boolean
  onSelect: () => void
}) {
  const stage = edge.stages[0] ?? 'anomaly'
  const color = STAGE_COLOR[stage] ?? '#94a3b8'
  const lift = 1.0 + (index % 5) * 0.55
  const lateral = (index % 2 === 0 ? 1 : -1) * (0.9 + (index % 4) * 0.7)
  const mid = useMemo(() => {
    const midpoint = from.clone().add(to).multiplyScalar(0.5)
    return midpoint.add(new Vector3(0, lift, lateral))
  }, [from, to, lift, lateral])

  const curve = useMemo(() => new QuadraticBezierCurve3(from.clone(), mid, to.clone()), [from, mid, to])
  const weight = Math.min(4.2, 0.9 + (edge.orig_bytes + edge.resp_bytes) / 260_000)
  const particleCount = edge.flows > 0 ? Math.min(3, 1 + Math.floor(edge.flows / 6)) : 0

  return (
    <group onClick={onSelect}>
      <QuadraticBezierLine
        start={from}
        end={to}
        mid={mid}
        color={color}
        lineWidth={selected ? weight + 1.4 : weight}
        dashed={edge.sampled}
        dashSize={0.25}
        gapSize={0.18}
        transparent
        opacity={edge.sampled ? 0.4 : selected ? 1 : 0.75}
      />
      {Array.from({ length: particleCount }).map((_, i) => (
        <FlowParticle
          key={`${edge.id}-p${i}`}
          curve={curve}
          color={color}
          speed={0.08 + Math.min(0.25, edge.flows / 90) + i * 0.02}
        />
      ))}
    </group>
  )
}

export default function AttackGraph3D({
  graph,
  cursor,
  selected,
  onSelect,
  onSelectNode,
}: {
  graph: IncidentGraph
  cursor: number
  selected?: string | null
  onSelect?: (edge: GraphEdge | null) => void
  onSelectNode?: (ip: string) => void
}) {
  const placements = useMemo(() => layout(graph), [graph])
  const byId = useMemo(() => new Map(placements.map((p) => [p.id, p])), [placements])
  const [hoveredNode, setHoveredNode] = useState<string | null>(null)

  const visibleEdges = graph.edges.filter((edge) => {
    if (!edge.first_seen) return true
    return new Date(edge.first_seen).getTime() <= cursor
  })

  return (
    <Canvas
      camera={{ position: [-0.5, 4.6, 13.5], fov: 45 }}
      dpr={[1, 2]}
      gl={{ antialias: true, alpha: true }}
      onPointerMissed={() => onSelect?.(null)}
    >
      <color attach="background" args={['#070c16']} />
      <fog attach="fog" args={['#070c16', 18, 34]} />
      <ambientLight intensity={0.55} />
      <pointLight position={[-10, 8, 8]} intensity={45} color="#22d3ee" />
      <pointLight position={[10, 6, -6]} intensity={35} color="#fb7185" />
      <directionalLight position={[0, 12, 4]} intensity={0.6} />

      <Grid
        position={[0, -2.6, 0]}
        args={[40, 40]}
        cellSize={1}
        cellThickness={0.5}
        cellColor="#16233a"
        sectionSize={5}
        sectionThickness={0.9}
        sectionColor="#1d2d47"
        fadeDistance={34}
        fadeStrength={1.4}
        infiniteGrid
      />

      {visibleEdges.map((edge, index) => {
        const from = byId.get(edge.src)
        const to = byId.get(edge.dst)
        if (!from || !to) return null
        return (
          <EdgeLine
            key={edge.id}
            edge={edge}
            from={from.position}
            to={to.position}
            index={index}
            selected={selected === edge.id}
            onSelect={() => onSelect?.(edge)}
          />
        )
      })}

      {placements.map((placement) => (
        <group
          key={placement.id}
          onPointerOver={() => setHoveredNode(placement.id)}
          onPointerOut={() => setHoveredNode(null)}
        >
          <NodeMesh
            placement={placement}
            selected={hoveredNode === placement.id}
            onSelect={() => onSelectNode?.(placement.ip)}
          />
        </group>
      ))}

      <OrbitControls
        enablePan={false}
        enableDamping
        dampingFactor={0.08}
        minDistance={9}
        maxDistance={32}
        minPolarAngle={0.35}
        maxPolarAngle={Math.PI / 2.05}
        target={[0, 0, 0]}
      />
    </Canvas>
  )
}
