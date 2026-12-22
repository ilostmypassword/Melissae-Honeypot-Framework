import { formatNumber } from '../utils'

export default function RankedList({ items, onSelect, renderLabel, accent = '#7f8ea3', empty = 'No data', limit, scaleMax }) {
  const rows = limit ? (items || []).slice(0, limit) : (items || [])
  if (rows.length === 0) return <div className="text-text-muted text-sm italic py-4 text-center">{empty}</div>
  const max = Math.max(...rows.map(r => r.count), scaleMax || 1)
  return (
    <div className="space-y-1">
      {rows.map(r => {
        const content = (
          <>
            <span className="flex-1 min-w-0 text-left truncate text-xs font-mono text-text-primary">
              {renderLabel ? renderLabel(r) : String(r.value)}
            </span>
            <span className="w-20 bg-surface-tertiary rounded-full h-1.5 overflow-hidden shrink-0">
              <span className="block h-full rounded-full" style={{ width: `${(r.count / max) * 100}%`, backgroundColor: `${accent}aa` }} />
            </span>
            <span className="text-xs font-mono text-text-secondary w-12 text-right shrink-0">{formatNumber(r.count)}</span>
          </>
        )
        const key = r.key ?? String(r.value)
        return onSelect && r.searchable !== false ? (
          <button
            key={key}
            onClick={() => onSelect(r)}
            className="w-full flex items-center gap-3 rounded-lg px-2 py-1.5 hover:bg-surface-hover/50 transition-colors"
          >
            {content}
          </button>
        ) : (
          <div key={key} className="flex items-center gap-3 px-2 py-1.5">{content}</div>
        )
      })}
    </div>
  )
}
