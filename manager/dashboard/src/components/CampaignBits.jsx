import { formatNumber } from '../utils'

export const STAGES = {
  payload: { label: 'Payload delivery', tone: 'bg-verdict-malicious/10 text-verdict-malicious' },
  execution: { label: 'Command execution', tone: 'bg-verdict-malicious/10 text-verdict-malicious' },
  access: { label: 'Initial access', tone: 'bg-verdict-suspicious/10 text-verdict-suspicious' },
  recon: { label: 'Reconnaissance', tone: 'bg-surface-tertiary text-text-secondary' },
}

const STRENGTH = {
  strong: { label: 'Strong link', tone: 'text-verdict-malicious', dot: 'bg-verdict-malicious' },
  medium: { label: 'Supporting', tone: 'text-verdict-suspicious', dot: 'bg-verdict-suspicious' },
  weak: { label: 'Weak', tone: 'text-text-muted', dot: 'bg-text-muted' },
}

// eslint-disable-next-line react-refresh/only-export-components
export function campaignTitle(campaign) {
  const t = campaign?.title
  if (t && typeof t.kind === 'string' && t.kind) return { kind: t.kind, focus: typeof t.focus === 'string' ? t.focus : '' }
  const name = String(campaign?.name || 'Linked activity')
  const at = name.indexOf(' · ')
  return at < 0 ? { kind: name, focus: '' } : { kind: name.slice(0, at), focus: name.slice(at + 3) }
}

export function CampaignTitle({ campaign, as: Tag = 'span', className = '', kindClass = 'font-semibold text-text-primary', focusClass = 'font-mono text-text-secondary' }) {
  const { kind, focus } = campaignTitle(campaign)
  return (
    <Tag className={`flex items-baseline gap-2 min-w-0 ${className}`} title={focus ? `${kind} · ${focus}` : kind}>
      <span className={`shrink-0 ${kindClass}`}>{kind}</span>
      {focus && <span className={`truncate min-w-0 ${focusClass}`}>{focus}</span>}
    </Tag>
  )
}

export function StageTag({ stage }) {
  const s = STAGES[stage] || STAGES.recon
  return <span className={`inline-block px-2 py-0.5 rounded-md text-[11px] font-medium whitespace-nowrap ${s.tone}`}>{s.label}</span>
}

export function StrengthTag({ strength }) {
  const s = STRENGTH[strength] || STRENGTH.weak
  return (
    <span className={`inline-flex items-center gap-1.5 text-[11px] font-medium whitespace-nowrap ${s.tone}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${s.dot}`} aria-hidden="true" />
      {s.label}
    </span>
  )
}

export function VerdictBar({ verdicts = {}, total, className = 'w-24' }) {
  const m = verdicts.malicious || 0
  const s = verdicts.suspicious || 0
  const b = verdicts.benign || 0
  const sum = Math.max(total || 0, m + s + b, 1)
  const title = `${formatNumber(m)} malicious · ${formatNumber(s)} suspicious · ${formatNumber(b)} benign`
  return (
    <div className={`flex h-1.5 rounded-full overflow-hidden bg-surface-tertiary ${className}`} title={title} aria-label={title}>
      <span className="bg-verdict-malicious" style={{ width: `${(m / sum) * 100}%` }} />
      <span className="bg-verdict-suspicious" style={{ width: `${(s / sum) * 100}%` }} />
      <span className="bg-verdict-benign" style={{ width: `${(b / sum) * 100}%` }} />
    </div>
  )
}
