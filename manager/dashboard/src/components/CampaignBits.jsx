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
    <div className={`flex h-1.5 rounded-full overflow-hidden bg-surface-tertiary ${className}`} role="img" title={title} aria-label={title}>
      <span className="bg-verdict-malicious" style={{ width: `${(m / sum) * 100}%` }} />
      <span className="bg-verdict-suspicious" style={{ width: `${(s / sum) * 100}%` }} />
      <span className="bg-verdict-benign" style={{ width: `${(b / sum) * 100}%` }} />
    </div>
  )
}

const STATUS = {
  new: { label: 'New', tone: 'bg-accent/15 text-accent-hover', hint: 'First linked in the last 24 hours' },
  active: { label: 'Active', tone: 'bg-verdict-malicious/10 text-verdict-malicious', hint: 'Members active in the last 24 hours' },
  quiet: { label: 'Quiet', tone: 'bg-surface-tertiary text-text-secondary', hint: 'No member activity in the last 24 hours' },
  dormant: { label: 'Dormant', tone: 'bg-surface-tertiary text-text-muted', hint: 'No member activity for more than 7 days' },
}

const CONFIDENCE = {
  high: { label: 'Tight links', tone: 'text-verdict-benign', hint: 'Most members share strong evidence or several links' },
  medium: { label: 'Mixed links', tone: 'text-verdict-suspicious', hint: 'Part of the members hang on a single supporting link' },
  low: { label: 'Loose links', tone: 'text-text-muted', hint: 'Most members hang on a single supporting link: treat the grouping as tentative. No score boost is applied.' },
}

export const PACE = {
  scripted: { label: 'Scripted', hint: 'Commands sent in a burst, under a second apart' },
  paced: { label: 'Machine-paced', hint: 'Steady gaps of a few seconds between commands, as a program waiting for each output' },
  irregular: { label: 'Irregular', hint: 'Uneven pauses between commands' },
}

export function StatusTag({ status, className = '' }) {
  const s = STATUS[status]
  if (!s) return null
  return <span className={`inline-block px-2 py-0.5 rounded-md text-[11px] font-medium whitespace-nowrap ${s.tone} ${className}`} title={s.hint}>{s.label}</span>
}

export function ConfidenceTag({ level, className = '' }) {
  const c = CONFIDENCE[level]
  if (!c) return null
  return <span className={`text-[11px] font-medium whitespace-nowrap ${c.tone} ${className}`} title={c.hint}>{c.label}</span>
}

// eslint-disable-next-line react-refresh/only-export-components
export function confidenceHint(level) {
  return CONFIDENCE[level]?.hint || ''
}

export function AttributionTag({ attribution, className = '' }) {
  if (!attribution?.name) return null
  const framework = attribution.basis === 'framework'
  const tone = framework
    ? 'bg-verdict-malicious/15 text-verdict-malicious border-verdict-malicious/30'
    : 'bg-verdict-suspicious/10 text-verdict-suspicious border-verdict-suspicious/30'
  const hint = framework
    ? `${attribution.members} member${attribution.members === 1 ? '' : 's'} triggered ${(attribution.rules || []).join(', ')}`
    : `Techniques documented for agentic frameworks (${(attribution.rules || []).join(', ')}): not proof of a framework`
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[11px] font-semibold whitespace-nowrap ${tone} ${className}`} title={hint}>
      {attribution.name}
    </span>
  )
}
