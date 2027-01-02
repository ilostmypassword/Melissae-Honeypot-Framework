import assert from 'node:assert/strict'
import { test } from 'node:test'

import { buildAttackers, buildGroups, idsToChange, sortRows } from '../manager/dashboard/src/alertGroups.js'

const alert = (id, ip, rule, severity, status, hour, protocol = 'ssh') => ({
  _id: id, ip, rule_id: rule, rule_name: `Rule ${rule}`, severity, status, protocol,
  created_at: `2026-11-10T${String(hour).padStart(2, '0')}:00:00.000000Z`,
})

const A = '203.0.113.1'
const B = '203.0.113.2'
const C = '203.0.113.3'
const D = '203.0.113.4'
const ALERTS = [
  alert('a1', A, 'MLS1', 'low', 'new', 1),
  alert('a2', A, 'MLS2', 'critical', 'resolved', 3, 'http'),
  alert('a3', A, 'MLS1', 'low', 'acknowledged', 9),
  alert('b1', B, 'MLS3', 'medium', 'new', 12),
  alert('c1', C, 'MLS2', 'critical', 'acknowledged', 14),
  alert('d1', D, 'MLS4', 'high', 'new', 2),
]
const attackers = buildAttackers(buildGroups(ALERTS))
const ips = rows => rows.map(r => r.ip)

test('an attacker gathers its rules, the most severe first', () => {
  assert.equal(attackers.length, 4)
  const a = attackers.find(r => r.ip === A)
  assert.deepEqual(a.groups.map(g => [g.rule_id, g.ids.length]), [['MLS2', 1], ['MLS1', 2]])
  assert.deepEqual([...a.ids].sort(), ['a1', 'a2', 'a3'])
  assert.deepEqual(a.status_counts, { new: 1, acknowledged: 1, resolved: 1 })
  assert.deepEqual([a.severity, a.status], ['critical', 'new'])
  assert.deepEqual([a.first_seen, a.last_seen], [ALERTS[0].created_at, ALERTS[2].created_at])
})

test('a group lists its alerts from the latest, with the protocol they share', () => {
  const group = buildGroups([...ALERTS, alert('d2', D, 'MLS4', 'high', 'new', 5, 'http')])
  assert.deepEqual(group.find(g => g.ip === D).ids, ['d2', 'd1'])
  assert.equal(group.find(g => g.ip === D).protocol, null)
  assert.equal(group.find(g => g.ip === B).protocol, 'ssh')
})

test('priority puts severity before date, and what is new before the rest', () => {
  assert.deepEqual(ips(sortRows(attackers, 'priority')), [A, D, B, C])
  assert.deepEqual(ips(sortRows(attackers, 'recent')), [B, A, D, C])
  assert.deepEqual(sortRows(ALERTS, 'priority').map(a => a._id), ['d1', 'b1', 'a1', 'c1', 'a2', 'a3'])
})

test('an action only changes the alerts that need it', () => {
  const { members } = attackers.find(r => r.ip === A)
  assert.deepEqual(idsToChange(members, 'acknowledged'), ['a1'])
  assert.deepEqual(idsToChange(members, 'resolved').sort(), ['a1', 'a3'])
  assert.deepEqual(idsToChange(members, 'new').sort(), ['a2', 'a3'])
})

test('alerts without a source or a severity still get a row', () => {
  const [row] = buildAttackers(buildGroups([{ _id: 'x', status: 'new', created_at: null }]))
  assert.deepEqual([row.key, row.ip, row.status, row.ids], ['_', null, 'new', ['x']])
  assert.deepEqual(buildAttackers([]), [])
})
