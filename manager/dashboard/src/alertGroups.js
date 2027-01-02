import { timestampToMs } from './utils.js'

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 }
const severityRank = row => SEVERITY_ORDER[row.severity] ?? 9

export function compareTimeAsc(a, b) {
  const ta = timestampToMs(a)
  const tb = timestampToMs(b)
  if (Number.isFinite(ta) && Number.isFinite(tb)) return ta - tb
  if (Number.isFinite(ta)) return -1
  if (Number.isFinite(tb)) return 1
  return String(a || '').localeCompare(String(b || ''))
}

export const lastSeen = row => row.last_seen ?? row.created_at

const compareLastSeen = (a, b) => compareTimeAsc(lastSeen(b), lastSeen(a))

// Sorts alerts, groups or attackers. What is new always comes first, then the most
// severe (`priority`) or directly the latest (`recent`)
export function sortRows(rows, order) {
  return [...rows].sort((a, b) =>
    (a.status === 'new' ? 0 : 1) - (b.status === 'new' ? 0 : 1)
    || (order === 'recent' ? 0 : severityRank(a) - severityRank(b))
    || compareLastSeen(a, b))
}

// The alerts that an action changes: acknowledging leaves the resolved ones alone
export function idsToChange(alerts, status) {
  return alerts
    .filter(a => (status === 'acknowledged' ? a.status === 'new' : a.status !== status))
    .map(a => a._id)
}

// What a row says of the alerts behind it: any new one makes it new, and it is
// resolved once they all are
function summarize(members) {
  const counts = { new: 0, acknowledged: 0, resolved: 0 }
  let first = members[0].created_at
  let last = first
  for (const m of members) {
    counts[m.status] = (counts[m.status] || 0) + 1
    if (compareTimeAsc(m.created_at, first) < 0) first = m.created_at
    if (compareTimeAsc(m.created_at, last) > 0) last = m.created_at
  }
  return {
    members,
    ids: members.map(m => m._id),
    status_counts: counts,
    status: counts.new > 0 ? 'new' : counts.acknowledged > 0 ? 'acknowledged' : 'resolved',
    severity: members.reduce((a, b) => (severityRank(b) < severityRank(a) ? b : a)).severity,
    first_seen: first,
    last_seen: last,
  }
}

function groupBy(list, keyOf) {
  const map = new Map()
  for (const item of list) {
    const key = keyOf(item)
    if (map.has(key)) map.get(key).push(item)
    else map.set(key, [item])
  }
  return [...map]
}

// One row per rule and source
export function buildGroups(alerts) {
  return groupBy(alerts, a => `${a.rule_id || '_'}|${a.ip || '_'}`).map(([key, list]) => {
    const [a] = list
    return {
      key,
      rule_id: a.rule_id,
      rule_name: a.rule_name || a.rule_id,
      rule_mql: a.rule_mql || '',
      ip: a.ip || null,
      score: a.score || 0,
      protocol: list.every(m => m.protocol === a.protocol) ? a.protocol || null : null,
      ...summarize([...list].sort(compareLastSeen)),
    }
  })
}

// One row per source, with its rules from the most to the least severe
export function buildAttackers(groups) {
  return groupBy(groups, g => g.ip || '_').map(([key, list]) => {
    const rules = [...list].sort((a, b) => severityRank(a) - severityRank(b) || compareLastSeen(a, b))
    return { key, ip: list[0].ip, groups: rules, ...summarize(rules.flatMap(g => g.members)) }
  })
}
