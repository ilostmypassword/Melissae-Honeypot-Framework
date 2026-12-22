import { useMemo, useState, memo } from 'react'
import {
  ComposableMap,
  Geographies,
  Geography,
  Marker,
  ZoomableGroup,
} from 'react-simple-maps'

import { IS_MAC } from '../utils'

const GEO_URL = '/countries-110m.json'

const VERDICT_COLORS = {
  malicious: '#c07d7d',
  suspicious: '#c4a36a',
  benign: '#7aa889',
}
const VERDICT_RANK = { malicious: 3, suspicious: 2, benign: 1 }

const verdictColor = v => VERDICT_COLORS[v?.toLowerCase()] || '#7f8ea3'

// One marker per location: colored by the worst verdict seen there, sized by attacker count.
function groupByLocation(threats) {
  const byKey = new Map()
  for (const t of threats) {
    if (t.geo?.lat == null || t.geo?.lon == null) continue
    const key = `${t.geo.lat.toFixed(2)},${t.geo.lon.toFixed(2)}`
    let m = byKey.get(key)
    if (!m) {
      m = { key, coordinates: [t.geo.lon, t.geo.lat], country: t.geo.country, city: t.geo.city, ips: [], counts: {} }
      byKey.set(key, m)
    }
    const verdict = t.verdict?.toLowerCase() || 'unknown'
    m.ips.push({ ip: t.ip, verdict, score: t['protocol-score'] ?? 0 })
    m.counts[verdict] = (m.counts[verdict] || 0) + 1
  }
  return [...byKey.values()].map(m => {
    m.ips.sort((a, b) => (VERDICT_RANK[b.verdict] || 0) - (VERDICT_RANK[a.verdict] || 0) || b.score - a.score)
    m.verdict = m.ips[0].verdict
    return m
  }).sort((a, b) => (VERDICT_RANK[a.verdict] || 0) - (VERDICT_RANK[b.verdict] || 0) || a.ips.length - b.ips.length)
}

const CountryShapes = memo(function CountryShapes() {
  return (
    <Geographies geography={GEO_URL}>
      {({ geographies }) =>
        geographies.map(geo => (
          <Geography
            key={geo.rsmKey}
            geography={geo}
            fill="#171f2b"
            stroke="#1e2d3d"
            strokeWidth={0.4}
            style={{
              default: { outline: 'none' },
              hover: { fill: '#1e2a3a', outline: 'none' },
              pressed: { outline: 'none' },
            }}
          />
        ))
      }
    </Geographies>
  )
})


const HOME = { zoom: 1, coordinates: [20, 20] }
const MAX_ZOOM = 12

const filterZoomEvent = e => (e.type === 'wheel' ? e.ctrlKey || e.metaKey : !e.button)

export default function WorldMap({ threats, onOpen }) {
  const [tooltip, setTooltip] = useState(null)
  const [position, setPosition] = useState(HOME)
  const zoomBy = factor => setPosition(p => ({ ...p, zoom: Math.min(MAX_ZOOM, Math.max(1, p.zoom * factor)) }))

  const markers = useMemo(() => groupByLocation(threats), [threats])

  if (markers.length === 0) {
    return (
      <div className="text-center text-text-muted py-10">
        <div className="text-3xl mb-2 opacity-40">🌍</div>
        <p className="text-sm">No geolocation data available yet.</p>
        <p className="text-xs mt-1 opacity-60">
          GeoIP enrichment runs automatically during threat analysis.
        </p>
      </div>
    )
  }

  return (
    <div className="relative h-full overflow-hidden">
      <ComposableMap
        projection="geoMercator"
        projectionConfig={{ scale: 140, center: [20, 20] }}
        style={{ width: '100%', height: '100%' }}
      >
        <ZoomableGroup
          zoom={position.zoom}
          center={position.coordinates}
          maxZoom={MAX_ZOOM}
          onMoveEnd={setPosition}
          filterZoomEvent={filterZoomEvent}
        >
          <CountryShapes />
          {markers.map(m => {
            const r = Math.min(14, 4 + Math.sqrt(m.ips.length) * 2.2) / position.zoom
            const place = [m.city, m.country].filter(Boolean).join(', ') || 'Unknown location'
            return (
              <Marker
                key={m.key}
                coordinates={m.coordinates}
                onMouseEnter={() => setTooltip(m)}
                onMouseLeave={() => setTooltip(null)}
                onFocus={() => setTooltip(m)}
                onBlur={() => setTooltip(null)}
                onClick={() => onOpen?.(m)}
                onKeyDown={e => { if (e.key === 'Enter') onOpen?.(m) }}
                tabIndex={0}
                role="link"
                aria-label={`${place}: ${m.ips.length} attacker${m.ips.length > 1 ? 's' : ''}`}
                className="map-marker"
                style={{ cursor: 'pointer' }}
              >
                <circle r={r} fill={verdictColor(m.verdict)} fillOpacity={0.75} stroke={verdictColor(m.verdict)} strokeOpacity={0.9} strokeWidth={1 / position.zoom} />
              </Marker>
            )
          })}
        </ZoomableGroup>
      </ComposableMap>


      {tooltip && (
        <div className="absolute top-3 right-3 bg-surface-tertiary border border-border rounded-lg p-3 shadow-xl pointer-events-none z-10 min-w-[200px]">
          <p className="text-text-primary text-sm font-medium">
            {[tooltip.city, tooltip.country].filter(Boolean).join(', ') || 'Unknown location'}
          </p>
          <p className="text-text-muted text-xs mt-0.5">
            {tooltip.ips.length} attacker{tooltip.ips.length > 1 ? 's' : ''}
            {['malicious', 'suspicious', 'benign'].filter(v => tooltip.counts[v]).map(v => ` · ${tooltip.counts[v]} ${v}`).join('')}
          </p>
          <ul className="mt-2 space-y-1">
            {tooltip.ips.slice(0, 4).map(x => (
              <li key={x.ip} className="flex items-center gap-2 text-xs">
                <span className="w-1.5 h-1.5 rounded-full shrink-0" style={{ backgroundColor: verdictColor(x.verdict) }} />
                <span className="font-mono text-text-secondary">{x.ip}</span>
                <span className="ml-auto text-text-muted tabular-nums">{x.score}</span>
              </li>
            ))}
            {tooltip.ips.length > 4 && <li className="text-[11px] text-text-muted">+{tooltip.ips.length - 4} more</li>}
          </ul>
          <p className="mt-2 text-[11px] text-text-muted">{tooltip.ips.length > 1 ? 'Click to list them' : 'Click to open the profile'}</p>
        </div>
      )}


      <div className="absolute top-3 left-3 flex flex-col gap-1" title={`Drag to pan · ${IS_MAC ? '⌘' : 'Ctrl'} + scroll to zoom`}>
        <button className="btn !px-2 !py-1" onClick={() => zoomBy(1.6)} aria-label="Zoom in">+</button>
        <button className="btn !px-2 !py-1" onClick={() => zoomBy(1 / 1.6)} disabled={position.zoom <= 1} aria-label="Zoom out">−</button>
        <button className="btn !px-2 !py-1" onClick={() => setPosition(HOME)} aria-label="Reset the view">⟲</button>
      </div>

      <div className="absolute bottom-3 left-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-text-muted">
        <span className="text-text-muted/70">Worst verdict per location</span>
        {[
          { label: 'Malicious', color: VERDICT_COLORS.malicious },
          { label: 'Suspicious', color: VERDICT_COLORS.suspicious },
          { label: 'Benign', color: VERDICT_COLORS.benign },
        ].map(({ label, color }) => (
          <span key={label} className="flex items-center gap-1.5">
            <span
              className="w-2 h-2 rounded-full inline-block"
              style={{ backgroundColor: color }}
            />
            {label}
          </span>
        ))}
      </div>
    </div>
  )
}

