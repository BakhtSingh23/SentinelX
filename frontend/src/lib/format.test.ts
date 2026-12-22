import { describe, expect, it } from 'vitest'
import {
  formatBytes,
  formatCount,
  formatDuration,
  formatTime,
  relativeTime,
  riskTone,
  severityRank,
  shortId,
  stageLabel,
} from './format'

describe('formatBytes', () => {
  it('renders nothing for a missing value instead of NaN', () => {
    expect(formatBytes(null)).toBe('-')
    expect(formatBytes(undefined)).toBe('-')
  })

  it('keeps bytes whole and scales the rest', () => {
    expect(formatBytes(0)).toBe('0 B')
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(1024)).toBe('1.0 KB')
    expect(formatBytes(57_279)).toBe('55.9 KB')
    expect(formatBytes(1024 * 1024 * 3.5)).toBe('3.5 MB')
  })
})

describe('time formatting', () => {
  it('treats an unparseable timestamp as missing rather than Invalid Date', () => {
    expect(formatTime(null)).toBe('-')
    expect(formatTime('not-a-date')).toBe('-')
    expect(relativeTime('not-a-date')).toBe('never')
    expect(relativeTime(null)).toBe('never')
  })

  it('describes recent times in the unit that fits', () => {
    const now = Date.now()
    expect(relativeTime(new Date(now - 1_000).toISOString())).toBe('just now')
    expect(relativeTime(new Date(now - 5 * 60_000).toISOString())).toBe('5m ago')
    expect(relativeTime(new Date(now - 3 * 3_600_000).toISOString())).toBe('3h ago')
    expect(relativeTime(new Date(now - 2 * 86_400_000).toISOString())).toBe('2d ago')
  })
})

describe('formatDuration', () => {
  it('switches unit at a second', () => {
    expect(formatDuration(0.004)).toBe('4 ms')
    expect(formatDuration(1.5)).toBe('1.50 s')
    expect(formatDuration(125)).toBe('2m 5s')
    expect(formatDuration(null)).toBe('-')
  })
})

describe('severity and risk', () => {
  it('orders severities and ranks an unknown one last', () => {
    expect(severityRank('critical')).toBeGreaterThan(severityRank('high'))
    expect(severityRank('high')).toBeGreaterThan(severityRank('medium'))
    expect(severityRank('nonsense')).toBe(0)
  })

  it('bands a risk score at the documented thresholds', () => {
    expect(riskTone(0)).toBe('low')
    expect(riskTone(34.9)).toBe('low')
    expect(riskTone(35)).toBe('medium')
    expect(riskTone(55)).toBe('high')
    expect(riskTone(75)).toBe('critical')
  })
})

describe('labels', () => {
  it('prefers the server-supplied label and falls back to the built-in map', () => {
    expect(stageLabel('c2', { c2: 'Beaconing' })).toBe('Beaconing')
    expect(stageLabel('c2')).toBe('Command and Control')
    expect(stageLabel('unknown-stage')).toBe('unknown-stage')
  })

  it('shortens an id for display without losing the whole value', () => {
    expect(shortId('8b09baab-292c-41db-957b-e5d370549620')).toBe('8b09baab')
  })
})

describe('formatCount', () => {
  it('groups thousands and passes a missing value through', () => {
    expect(formatCount(1234)).toBe('1,234')
    expect(formatCount(null)).toBe('-')
  })
})
