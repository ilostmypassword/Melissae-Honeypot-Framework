const protocolStyles = {
  ssh:    'bg-protocol-ssh/10 text-protocol-label-ssh',
  ftp:    'bg-protocol-ftp/10 text-protocol-label-ftp',
  http:   'bg-protocol-http/10 text-protocol-label-http',
  modbus: 'bg-protocol-modbus/10 text-protocol-label-modbus',
  mqtt:   'bg-protocol-mqtt/10 text-protocol-label-mqtt',
  telnet: 'bg-protocol-telnet/10 text-protocol-label-telnet',
  mcp:    'bg-protocol-mcp/10 text-protocol-label-mcp',
  mysql:  'bg-protocol-mysql/10 text-protocol-label-mysql',
  redis:  'bg-protocol-redis/10 text-protocol-label-redis',
}

const capitalize = s => (s ? s.charAt(0).toUpperCase() + s.slice(1).toLowerCase() : s)


export function ProtocolTag({ protocol }) {
  const key = protocol?.toLowerCase() || 'unknown'
  return (
    <span
      className={`inline-block px-2 py-0.5 rounded-md text-[11px] font-medium ${
        protocolStyles[key] || 'bg-surface-tertiary text-text-secondary'
      }`}
    >
      {protocol?.toUpperCase() || 'N/A'}
    </span>
  )
}

// A CVE decoy takes the colour of the protocol it speaks
const decoyProtocols = { 'cve-2026-24061': 'telnet', 'cve-2021-41773': 'http', 'cve-2025-55182': 'http' }

// The decoys that a rule watches: beyond max, the others are counted and named on hover
export function DecoyTags({ decoys, first, max = Infinity }) {
  const list = Array.isArray(decoys) ? decoys : []
  const all = list.includes(first) ? [first, ...list.filter(d => d !== first)] : list
  if (all.length === 0) return <span className="text-[11px] text-text-muted">—</span>
  const names = all.map(d => d.toUpperCase())
  const hidden = all.length - max
  return (
    <span className="flex flex-wrap items-center gap-1 min-w-0" title={names.join(', ')}>
      {all.slice(0, max).map((d, i) => (
        <span
          key={d}
          className={`max-w-full truncate px-2 py-0.5 rounded-md text-[11px] font-medium ${
            protocolStyles[decoyProtocols[d] || d] || 'bg-surface-tertiary text-text-secondary'
          }`}
        >
          {names[i]}
        </span>
      ))}
      {hidden > 0 && (
        <span className="text-[11px] text-text-muted" aria-label={`and ${names.slice(max).join(', ')}`}>+{hidden}</span>
      )}
    </span>
  )
}

const verdictStyles = {
  benign:     'bg-verdict-benign/10 text-verdict-benign',
  suspicious: 'bg-verdict-suspicious/10 text-verdict-suspicious',
  malicious:  'bg-verdict-malicious/10 text-verdict-malicious',
}


export function VerdictTag({ verdict }) {
  const key = verdict?.toLowerCase() || 'unknown'
  return (
    <span
      className={`inline-block px-2 py-0.5 rounded-md text-[11px] font-medium ${
        verdictStyles[key] || 'bg-surface-tertiary text-text-secondary'
      }`}
    >
      {capitalize(verdict || 'unknown')}
    </span>
  )
}

export function TrustedTag({ entry }) {
  const detail = entry ? `: ${entry.entry}${entry.comment ? ` · ${entry.comment}` : ''}` : ''
  return (
    <span
      className="inline-block px-1.5 py-0.5 rounded-md text-[10px] font-medium font-sans leading-none bg-verdict-benign/10 text-verdict-benign shrink-0"
      title={`On your trusted list${detail}. This address raises no alert and has no score.`}
    >
      Trusted
    </span>
  )
}

const severityDots = {
  low:      'bg-text-muted',
  medium:   'bg-verdict-suspicious',
  high:     'bg-severity-high',
  critical: 'bg-verdict-malicious',
}

const severityText = {
  low:      'text-text-secondary',
  medium:   'text-verdict-suspicious',
  high:     'text-severity-high',
  critical: 'text-verdict-malicious',
}


export function SeverityDot({ severity }) {
  return <span className={`shrink-0 w-1.5 h-1.5 rounded-full ${severityDots[severity?.toLowerCase()] || 'bg-text-muted'}`} aria-hidden="true" />
}


export function SeverityTag({ severity }) {
  const key = severity?.toLowerCase() || 'medium'
  return (
    <span className={`inline-flex align-middle items-center gap-1.5 text-xs font-medium whitespace-nowrap ${severityText[key] || 'text-text-secondary'}`}>
      <SeverityDot severity={key} />
      {capitalize(severity || 'unknown')}
    </span>
  )
}

const alertStatusStyles = {
  new:          'text-text-primary',
  acknowledged: 'text-text-secondary',
  resolved:     'text-text-muted',
}

const alertStatusDots = {
  new:          'bg-verdict-malicious',
  acknowledged: 'bg-verdict-suspicious',
  resolved:     'bg-verdict-benign',
}


export function AlertStatusTag({ status }) {
  const key = status?.toLowerCase() || 'new'
  return (
    <span className={`inline-flex align-middle items-center gap-1.5 text-xs whitespace-nowrap ${alertStatusStyles[key] || 'text-text-secondary'}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${alertStatusDots[key] || 'bg-text-muted'}`} aria-hidden="true" />
      {capitalize(status || 'new')}
    </span>
  )
}
