import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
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

function fromUrl(search, prev) {
  const p = new URLSearchParams(search)
  const sensor = p.get('sensor')
  const range = p.get('range')
  return {
    sensor: sensor != null ? sensor.slice(0, 64) : prev.sensor,
    range: RANGE_VALUES.has(range) ? range : prev.range,
  }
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
  const [scope, setScopeState] = useState(() => fromUrl(location.search, loadStored()))

  useEffect(() => {
    setScopeState(prev => {
      const next = fromUrl(location.search, prev)
      return next.sensor === prev.sensor && next.range === prev.range ? prev : next
    })
  }, [location.search])

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(scope))
    } catch {
      /* storage unavailable */
    }
    if (!isScopedPath(location.pathname)) return
    const p = new URLSearchParams(location.search)
    const before = p.toString()
    if (scope.sensor) p.set('sensor', scope.sensor)
    else p.delete('sensor')
    p.set('range', scope.range)
    if (p.toString() !== before) {
      navigate({ pathname: location.pathname, search: `?${p}`, hash: location.hash }, { replace: true })
    }
  }, [scope, location.pathname, location.search, location.hash, navigate])

  const setScope = useCallback(patch => {
    setScopeState(prev => {
      const next = { ...prev, ...patch }
      if (!RANGE_VALUES.has(next.range)) next.range = prev.range
      return next.sensor === prev.sensor && next.range === prev.range ? prev : next
    })
  }, [])

  const value = useMemo(() => ({
    ...scope,
    setScope,
    params: { sensor_id: scope.sensor || undefined, range: scope.range },
  }), [scope, setScope])

  return <ScopeContext.Provider value={value}>{children}</ScopeContext.Provider>
}
