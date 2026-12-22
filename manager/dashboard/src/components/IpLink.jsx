import { Link } from 'react-router-dom'
import { TrustedTag } from './Tags'

export default function IpLink({ ip, note, trusted, className = '' }) {
  if (!ip) return <span className="text-xs text-text-muted">—</span>
  return (
    <span className="inline-flex items-center gap-1 min-w-0">
      <Link
        to={`/attackers/${encodeURIComponent(ip)}`}
        onClick={e => e.stopPropagation()}
        className={`font-mono text-xs text-accent hover:text-accent-hover hover:underline truncate ${className}`}
        title="Open attacker profile"
      >
        {ip}
      </Link>
      {trusted && <TrustedTag />}
      {note && (
        <span title={`Analyst note: ${note}`} className="text-[10px] text-verdict-suspicious shrink-0" aria-label="Has analyst note">✎</span>
      )}
    </span>
  )
}
