
function sanitizeIP(ip) {
  const str = String(ip || '').trim()
  if (/^[0-9a-fA-F.:]+$/.test(str)) return str
  return null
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


const NAMESPACE = '85b6c48c-5aab-4405-a85f-56a15685cbf6'
const SHARED_SINCE = '2025-05-21T00:00:00.000Z'
const VALID_DAYS = 30
const DAY_MS = 86400000
const TECHNIQUE_RE = /^T\d{4}(\.\d{3})?$/
const UNREADABLE_EVIDENCE = new Set(['cmdseq', 'userset', 'pathset', 'tempo'])


async function uuidv5(name) {
  const namespace = NAMESPACE.replace(/-/g, '').match(/../g).map(byte => parseInt(byte, 16))
  const input = Uint8Array.from([...namespace, ...new TextEncoder().encode(name)])
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-1', input)).slice(0, 16)
  hash[6] = (hash[6] & 0x0f) | 0x50
  hash[8] = (hash[8] & 0x3f) | 0x80
  const hex = [...hash].map(byte => byte.toString(16).padStart(2, '0')).join('')
  return hex.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5')
}


function stixTimestamp(value) {
  const ms = Date.parse(String(value || '').replace(/(\.\d{3})\d+/, '$1'))
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null
}


function versionOf(source) {
  const created = stixTimestamp(source.created_at) || stixTimestamp(source.first_seen) || SHARED_SINCE
  const modified = stixTimestamp(source.updated_at) || stixTimestamp(source.last_seen) || created
  return { created, modified: modified > created ? modified : created }
}


function validity(source, created) {
  const lastSeen = stixTimestamp(source.last_seen)
  const from = stixTimestamp(source.first_seen) || lastSeen || created
  const until = lastSeen && new Date(Date.parse(lastSeen) + VALID_DAYS * DAY_MS).toISOString()
  return { valid_from: from, ...(until > from ? { valid_until: until } : {}) }
}


async function stixObject(type, key, { created, modified = created }, properties) {
  return {
    type,
    spec_version: '2.1',
    id: `${type}--${await uuidv5(`${type}:${key}`)}`,
    created,
    modified,
    ...properties,
  }
}


function makeIdentity() {
  return stixObject('identity', 'melissae', { created: SHARED_SINCE }, {
    name: 'Melissae-Honeypot-Framework',
    identity_class: 'organization',
  })
}


function makeRelationship(type, source, target, version, identityId, properties = {}) {
  return stixObject('relationship', `${type}:${source.id}:${target.id}`, version, {
    created_by_ref: identityId,
    relationship_type: type,
    source_ref: source.id,
    target_ref: target.id,
    ...properties,
  })
}


async function makeTechniques(values, identityId) {
  const ids = [...new Set(values)].filter(value => TECHNIQUE_RE.test(value || '')).sort()
  const objects = await Promise.all(ids.map(value => stixObject('attack-pattern', value, { created: SHARED_SINCE }, {
    created_by_ref: identityId,
    name: value,
    external_references: [{ source_name: 'mitre-attack', external_id: value, url: `https://attack.mitre.org/techniques/${value.replace('.', '/')}/` }],
  })))
  return new Map(ids.map((value, i) => [value, objects[i]]))
}


async function makeBundle(objects) {
  const unique = [...new Map(objects.map(object => [object.id, object])).values()]
  const content = unique.map(object => `${object.id}:${object.modified}`).join()
  return { type: 'bundle', id: `bundle--${await uuidv5(`bundle:${content}`)}`, objects: unique }
}


function ipIndicator(threat, identityId) {
  const ip = sanitizeIP(threat.ip)
  const verdict = sanitizeVerdict(threat.verdict)
  const score = threat['protocol-score']
  const scoreText = Number.isFinite(score)
    ? `with a threat score of ${score}/100`
    : 'with no score available'
  const pattern = `[${ip.includes(':') ? 'ipv6-addr' : 'ipv4-addr'}:value = '${ip}']`
  const version = versionOf(threat)

  return stixObject('indicator', pattern, version, {
    created_by_ref: identityId,
    name: `Attacker IP ${ip}`,
    description: buildIndicatorDescription(threat, ip, verdict, scoreText),
    indicator_types: [INDICATOR_TYPES[verdict]],
    labels: [verdict],
    pattern_type: 'stix',
    pattern,
    ...validity(threat, version.created),
    x_melissae_verdict: verdict,
    x_melissae_score: score,
  })
}


const SHA256_RE = /^[0-9a-f]{64}$/
const PLAIN_TYPES = new Set(['text', 'data'])

// A text or an unknown content says little on another network: only programs,
// scripts, archives and documents are exported
async function fileIndicators(files, owner, description, version, seen, identityId) {
  const kept = (files || []).filter(f => SHA256_RE.test(f.sha256 || '') && f.type && !PLAIN_TYPES.has(f.type))
  return Promise.all(kept.map(f => {
    const pattern = `[file:hashes.'SHA-256' = '${f.sha256}']`
    return stixObject('indicator', `${owner}:${pattern}`, version, {
      created_by_ref: identityId,
      name: `Dropped file ${sanitizeText(f.name, 100)}`,
      description: `${sanitizeText(f.type, 40)} file. ${description}`,
      indicator_types: ['malicious-activity'],
      pattern_type: 'stix',
      pattern,
      ...validity(seen, version.created),
    })
  }))
}


export async function buildStixBundle(threats) {
  const identity = await makeIdentity()
  const attackers = threats.filter(threat => sanitizeIP(threat.ip))
  const indicators = await Promise.all(attackers.map(threat => ipIndicator(threat, identity.id)))
  const techniques = await makeTechniques(attackers.flatMap(threat => threat.mitre || []), identity.id)
  const relationships = await Promise.all(attackers.flatMap((threat, i) => (threat.mitre || [])
    .filter(value => techniques.has(value))
    .map(value => makeRelationship('indicates', indicators[i], techniques.get(value), { created: indicators[i].created }, identity.id))))
  const drops = (await Promise.all(attackers.map(async (threat, i) => {
    const files = await fileIndicators((threat.files || []).map(f => ({ ...f, name: (f.paths || [])[0]?.split('/').pop() || f.sha256.slice(0, 12) })),
      indicators[i].id, `Dropped on a Melissae honeypot by ${sanitizeIP(threat.ip)}.`, versionOf(threat), threat, identity.id)
    const links = await Promise.all(files.map(file => makeRelationship('related-to', file, indicators[i], { created: file.created }, identity.id)))
    return [...files, ...links]
  }))).flat()
  return makeBundle([identity, ...indicators, ...techniques.values(), ...relationships, ...drops])
}


function stixString(value) {
  return String(value).replace(/\\/g, '\\\\').replace(/'/g, "\\'")
}


function evidenceText(evidence) {
  const order = (a, b) => (a < b ? -1 : a > b ? 1 : 0)
  const strengths = ['strong', 'medium', 'weak']
  const sorted = [...(evidence || [])].sort((a, b) => strengths.indexOf(a.strength) - strengths.indexOf(b.strength)
    || b.members - a.members || order(a.kind, b.kind) || order(a.value, b.value))
  return formatList(sorted.map(e => (UNREADABLE_EVIDENCE.has(e.kind) ? e.label : `${e.label}: ${e.value}`)), 5)
}


export async function buildCampaignStixBundle(campaign, threats) {
  const identity = await makeIdentity()
  const version = versionOf(campaign)
  const once = { created: version.created }
  const firstSeen = stixTimestamp(campaign.first_seen)
  const lastSeen = stixTimestamp(campaign.last_seen)
  const evidence = evidenceText(campaign.evidence)
  const campaignObject = await stixObject('campaign', `${campaign.id}:${campaign.created_at || ''}`, version, {
    created_by_ref: identity.id,
    name: sanitizeText(`Melissae campaign #${campaign.id}: ${campaign.name || 'linked activity'}`, 200),
    description: [
      `${campaign.size} attacker IPs linked by Melissae-Honeypot-Framework from shared behaviour.`,
      evidence ? `Shared evidence: ${evidence}.` : '',
    ].filter(Boolean).join(' '),
    ...(firstSeen ? { first_seen: firstSeen } : {}),
    ...(lastSeen ? { last_seen: lastSeen } : {}),
  })

  const attackers = await Promise.all(threats.filter(threat => sanitizeIP(threat.ip))
    .map(threat => ipIndicator(threat, identity.id)))

  const iocs = campaign.iocs || {}
  const network = await Promise.all([
    ...(iocs.urls || []).map(i => ['url', i.value, 'Payload URL']),
    ...(iocs.domains || []).map(i => ['domain-name', i.value, 'Contacted domain']),
    ...(iocs.ips || []).map(i => [String(i.value).includes(':') ? 'ipv6-addr' : 'ipv4-addr', i.value, 'Referenced IP']),
  ].filter(([, value]) => value).map(([kind, value, label]) => {
    const pattern = `[${kind}:value = '${stixString(sanitizeText(value, 2048))}']`
    return stixObject('indicator', `${campaignObject.id}:${pattern}`, version, {
      created_by_ref: identity.id,
      name: `${label} ${sanitizeText(value, 200)}`,
      description: `Used by Melissae campaign #${campaign.id}.`,
      indicator_types: ['malicious-activity'],
      pattern_type: 'stix',
      pattern,
      ...validity(campaign, version.created),
    })
  }))

  const files = await fileIndicators((iocs.files || []).map(f => ({ ...f, sha256: f.value })), campaignObject.id,
    `Used by Melissae campaign #${campaign.id}.`, version, campaign, identity.id)

  const indicators = [...attackers, ...network, ...files]
  const relationships = await Promise.all(indicators
    .map(indicator => makeRelationship('indicates', indicator, campaignObject, once, identity.id)))

  const extra = []
  const attribution = campaign.attribution
  if (attribution?.basis === 'framework' && attribution.name) {
    const name = sanitizeText(attribution.name, 100)
    const tool = await stixObject('tool', name, { created: SHARED_SINCE }, {
      created_by_ref: identity.id,
      name,
      description: 'Offensive framework identified by Melissae rules.',
      tool_types: ['exploitation'],
    })
    extra.push(tool, await makeRelationship('uses', campaignObject, tool, version, identity.id, {
      description: sanitizeText(`Identified by Melissae rules ${(attribution.rules || []).join(', ')} on ${attribution.members} member(s).`, 500),
    }))
  }
  const techniques = await makeTechniques((campaign.techniques || []).map(t => t.value), identity.id)
  for (const technique of techniques.values()) {
    extra.push(technique, await makeRelationship('uses', campaignObject, technique, once, identity.id))
  }

  return makeBundle([identity, campaignObject, ...indicators, ...relationships, ...extra])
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

