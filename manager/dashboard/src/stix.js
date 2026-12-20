
function sanitizeIP(ip) {
  const str = String(ip || '').trim()
  if (/^[0-9a-fA-F.:]+$/.test(str)) return str
  return 'invalid-ip'
}


const INDICATOR_TYPES = {
  malicious: 'malicious-activity',
  suspicious: 'anomalous-activity',
  benign: 'benign',
  unknown: 'unknown',
}

function sanitizeVerdict(verdict) {
  const allowed = ['benign', 'suspicious', 'malicious', 'unknown']
  const v = String(verdict || 'unknown').toLowerCase()
  return allowed.includes(v) ? v : 'unknown'
}


function sanitizeText(value, maxLength = 160) {
  return String(value || '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLength)
}


function formatList(values, maxItems = 4) {
  const items = [...new Set((values || []).map(v => sanitizeText(v)).filter(Boolean))]
  if (items.length === 0) return null
  const visible = items.slice(0, maxItems).join(', ')
  const remaining = items.length - maxItems
  return remaining > 0 ? `${visible}, +${remaining} more` : visible
}


function buildIndicatorDescription(threat, ip, verdict, scoreText) {
  const parts = [
    `Attacker IP ${ip} was observed by Melissae-Honeypot-Framework and classified as ${verdict} ${scoreText}.`,
  ]

  if (Number.isFinite(threat.alert_count)) {
    parts.push(`${threat.alert_count} alert${threat.alert_count === 1 ? '' : 's'} contributed to this assessment.`)
  }

  const ruleNames = formatList((threat.rules || []).map(rule => rule?.name || rule?.id))
  if (ruleNames) parts.push(`Matched detection context: ${ruleNames}.`)

  const reasons = formatList(threat.reasons)
  if (!ruleNames && reasons) parts.push(`Observed activity context: ${reasons}.`)

  const tags = formatList(threat.tags)
  if (tags) parts.push(`Related tags: ${tags}.`)

  if (threat.first_seen || threat.last_seen) {
    const firstSeen = sanitizeText(threat.first_seen || 'unknown')
    const lastSeen = sanitizeText(threat.last_seen || 'unknown')
    parts.push(`Activity window: first seen ${firstSeen}, last seen ${lastSeen}.`)
  }

  return parts.join(' ')
}


function uuidv4() {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
    const r = crypto.getRandomValues(new Uint8Array(1))[0] & 15
    const v = c === 'x' ? r : (r & 0x3) | 0x8
    return v.toString(16)
  })
}


export function buildStixBundle(threats) {
  const now = new Date().toISOString()
  const identityId = `identity--${uuidv4()}`

  const identity = {
    type: 'identity',
    spec_version: '2.1',
    id: identityId,
    created: now,
    modified: now,
    name: 'Melissae-Honeypot-Framework',
    identity_class: 'organization',
  }

  const indicators = threats.map(threat => {
    const ip = sanitizeIP(threat.ip)
    const verdict = sanitizeVerdict(threat.verdict)
    const score = threat['protocol-score']
    const scoreText = Number.isFinite(score)
      ? `with a threat score of ${score}/100`
      : 'with no score available'

    return {
      type: 'indicator',
      spec_version: '2.1',
      id: `indicator--${uuidv4()}`,
      created: now,
      modified: now,
      name: 'Melissae-Honeypot-Framework IOC',
      description: buildIndicatorDescription(threat, ip, verdict, scoreText),
      indicator_types: [INDICATOR_TYPES[verdict]],
      labels: [verdict],
      pattern_type: 'stix',
      pattern: `[${ip.includes(':') ? 'ipv6-addr' : 'ipv4-addr'}:value = '${ip}']`,
      valid_from: now,
      created_by_ref: identityId,
      x_melissae_verdict: verdict,
      x_melissae_score: score,
    }
  })

  return {
    type: 'bundle',
    id: `bundle--${uuidv4()}`,
    objects: [identity, ...indicators],
  }
}


export function downloadJson(data, filename) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

