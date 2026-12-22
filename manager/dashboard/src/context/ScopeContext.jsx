import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'

const STORAGE_KEY = 'melissae.scope'

export const RANGES = [
  { value: '24h', label: '24h' },
  { value: '7d', label: '7 days' },
  { value: '30d', label: '30 days' },
  { value: 'all', label: 'All time' },
]
const RANGE_VALUES = new Set(RANGES.map(r => r.value))
const DEFAULT_SCOPE = { sensor: '', range: 'all' }

// Pages whose data follows the sensor / period scope. Everywhere else the
// scope stays remembered but is kept out of the URL.
const SCOPED_PATHS = [/^\/$/, /^\/alerts\/?$/, /^\/attackers(\/(map|insights))?\/?$/, /^\/campaigns\/?$/, /^\/search\/?$/]

export function isScopedPath(pathname) {
  return SCOPED_PATHS.some(rx => rx.test(pathname))
}

function loadStored() {
  try {
    const raw = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}')
    return {
      sensor: typeof raw.sensor === 'string' ? raw.sensor.slice(0, 64) : DEFAULT_SCOPE.sensor,
      range: RANGE_VALUES.has(raw.range) ? raw.range : DEFAULT_SCOPE.range,
    }
  } catch {
    return DEFAULT_SCOPE
  }
}

function fromUrl(search, stored) {
  const p = new URLSearchParams(search)
  const sensor = p.get('sensor')
  const range = p.get('range')
  const hasRange = RANGE_VALUES.has(range)
  return {
    sensor: sensor != null ? sensor.slice(0, 64) : hasRange ? '' : stored.sensor,
    range: hasRange ? range : stored.range,
  }
}

function withScope(search, { sensor, range }) {
  const p = new URLSearchParams(search)
  if (sensor) p.set('sensor', sensor)
  else p.delete('sensor')
  p.set('range', range)
  return p.toString()
}

const ScopeContext = createContext(null)

// eslint-disable-next-line react-refresh/only-export-components
export function useScope() {
  const ctx = useContext(ScopeContext)
  if (!ctx) throw new Error('useScope must be used within <ScopeProvider>')
  return ctx
}

export function ScopeProvider({ children }) {
  const location = useLocation()
  const navigate = useNavigate()
  const [stored, setStored] = useState(loadStored)
  const { pathname, search, hash } = location
  const scoped = isScopedPath(pathname)
  const { sensor, range } = scoped ? fromUrl(search, stored) : stored

  const locationRef = useRef(location)
  useEffect(() => { locationRef.current = location }, [location])

  useEffect(() => {
    setStored(prev => (prev.sensor === sensor && prev.range === range ? prev : { sensor, range }))
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify({ sensor, range }))
    } catch {
      /* storage unavailable */
    }
  }, [sensor, range])

  useEffect(() => {
    if (!scoped) return
    const next = withScope(search, { sensor, range })
    if (next !== new URLSearchParams(search).toString()) {
      navigate({ pathname, search: `?${next}`, hash }, { replace: true })
    }
  }, [scoped, pathname, search, hash, sensor, range, navigate])

  const setScope = useCallback(patch => {
    const loc = locationRef.current
    const next = { sensor, range, ...patch }
    if (!RANGE_VALUES.has(next.range)) next.range = range
    if (next.sensor === sensor && next.range === range) return
    if (!isScopedPath(loc.pathname)) {
      setStored(next)
      return
    }
    const p = new URLSearchParams(withScope(loc.search, next))
    p.delete('page')
    navigate({ pathname: loc.pathname, search: `?${p}`, hash: loc.hash }, { replace: true })
  }, [sensor, range, navigate])

  const value = useMemo(() => ({
    sensor,
    range,
    setScope,
    params: { sensor_id: sensor || undefined, range },
  }), [sensor, range, setScope])

  return <ScopeContext.Provider value={value}>{children}</ScopeContext.Provider>
}
