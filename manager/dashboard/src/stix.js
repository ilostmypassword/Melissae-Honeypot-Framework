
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


function makeIdentity(now) {
  return {
    type: 'identity',
    spec_version: '2.1',
    id: `identity--${uuidv4()}`,
    created: now,
    modified: now,
    name: 'Melissae-Honeypot-Framework',
    identity_class: 'organization',
  }
}


function ipIndicator(threat, now, identityId) {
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
}


export function buildStixBundle(threats) {
  const now = new Date().toISOString()
  const identity = makeIdentity(now)
  return {
    type: 'bundle',
    id: `bundle--${uuidv4()}`,
    objects: [identity, ...threats.map(threat => ipIndicator(threat, now, identity.id))],
  }
}


function stixString(value) {
  return String(value).replace(/\\/g, '\\\\').replace(/'/g, "\\'")
}

function stixTimestamp(value) {
  const ms = Date.parse(String(value || '').replace(/(\.\d{3})\d+/, '$1'))
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null
}


export function buildCampaignStixBundle(campaign) {
  const now = new Date().toISOString()
  const identity = makeIdentity(now)
  const firstSeen = stixTimestamp(campaign.first_seen)
  const lastSeen = stixTimestamp(campaign.last_seen)
  const evidence = formatList((campaign.evidence || []).map(e => `${e.label}: ${e.display || e.value}`), 5)
  const campaignObject = {
    type: 'campaign',
    spec_version: '2.1',
    id: `campaign--${uuidv4()}`,
    created: now,
    modified: now,
    created_by_ref: identity.id,
    name: sanitizeText(`Melissae campaign #${campaign.id}: ${campaign.name || 'linked activity'}`, 200),
    description: [
      `${campaign.size} attacker IPs linked by Melissae-Honeypot-Framework from shared behaviour.`,
      evidence ? `Shared evidence: ${evidence}.` : '',
    ].filter(Boolean).join(' '),
    ...(firstSeen ? { first_seen: firstSeen } : {}),
    ...(lastSeen ? { last_seen: lastSeen } : {}),
  }

  const indicators = (campaign.members || []).map(m => ipIndicator({
    ip: m.ip,
    verdict: m.verdict,
    'protocol-score': m.score,
    first_seen: m.first_seen,
    last_seen: m.last_seen,
  }, now, identity.id))

  const iocs = campaign.iocs || {}
  const network = [
    ...(iocs.urls || []).map(i => ['url', i.value, 'Payload URL']),
    ...(iocs.domains || []).map(i => ['domain-name', i.value, 'Contacted domain']),
    ...(iocs.ips || []).map(i => [String(i.value).includes(':') ? 'ipv6-addr' : 'ipv4-addr', i.value, 'Referenced IP']),
  ].filter(([, value]) => value)
  for (const [kind, value, label] of network) {
    indicators.push({
      type: 'indicator',
      spec_version: '2.1',
      id: `indicator--${uuidv4()}`,
      created: now,
      modified: now,
      name: `${label} used by Melissae campaign #${campaign.id}`,
      indicator_types: ['malicious-activity'],
      pattern_type: 'stix',
      pattern: `[${kind}:value = '${stixString(sanitizeText(value, 2048))}']`,
      valid_from: now,
      created_by_ref: identity.id,
    })
  }

  const relationships = indicators.map(indicator => ({
    type: 'relationship',
    spec_version: '2.1',
    id: `relationship--${uuidv4()}`,
    created: now,
    modified: now,
    relationship_type: 'indicates',
    source_ref: indicator.id,
    target_ref: campaignObject.id,
    created_by_ref: identity.id,
  }))

  const extra = []
  const attribution = campaign.attribution
  if (attribution?.basis === 'framework' && attribution.name) {
    const tool = {
      type: 'tool',
      spec_version: '2.1',
      id: `tool--${uuidv4()}`,
      created: now,
      modified: now,
      created_by_ref: identity.id,
      name: sanitizeText(attribution.name, 100),
      description: sanitizeText(`Offensive framework identified by Melissae rules ${(attribution.rules || []).join(', ')} on ${attribution.members} member(s).`, 500),
      tool_types: ['exploitation'],
    }
    extra.push(tool, {
      type: 'relationship',
      spec_version: '2.1',
      id: `relationship--${uuidv4()}`,
      created: now,
      modified: now,
      relationship_type: 'uses',
      source_ref: campaignObject.id,
      target_ref: tool.id,
      created_by_ref: identity.id,
    })
  }
  const techniques = (campaign.techniques || []).filter(t => /^T\d{4}(\.\d{3})?$/.test(t.value || ''))
  for (const t of techniques) {
    const pattern = {
      type: 'attack-pattern',
      spec_version: '2.1',
      id: `attack-pattern--${uuidv4()}`,
      created: now,
      modified: now,
      created_by_ref: identity.id,
      name: t.value,
      external_references: [{ source_name: 'mitre-attack', external_id: t.value, url: `https://attack.mitre.org/techniques/${t.value.replace('.', '/')}/` }],
    }
    extra.push(pattern, {
      type: 'relationship',
      spec_version: '2.1',
      id: `relationship--${uuidv4()}`,
      created: now,
      modified: now,
      relationship_type: 'uses',
      source_ref: campaignObject.id,
      target_ref: pattern.id,
      created_by_ref: identity.id,
    })
  }

  return {
    type: 'bundle',
    id: `bundle--${uuidv4()}`,
    objects: [identity, campaignObject, ...indicators, ...relationships, ...extra],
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

