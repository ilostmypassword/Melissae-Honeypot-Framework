import assert from 'node:assert/strict'
import { test } from 'node:test'

import { buildCampaignStixBundle, buildStixBundle } from '../manager/dashboard/src/stix.js'

const IDS = {
  identity: 'identity--539cf0a2-3cc7-5219-9085-6dc32265efe4',
  attacker: 'indicator--fa40c7de-582d-5250-b0d4-95ed3bf6a33a',
  attackerV6: 'indicator--3c6613d5-be53-5276-b983-5f3062c2eb69',
  technique: 'attack-pattern--4b0d98ec-dfdc-5172-98fd-afbb8b692846',
  relationship: 'relationship--d61a148f-269e-5f69-9d41-73f8cbcf259c',
  campaign: 'campaign--e21d8cf6-444b-5f6b-8bc5-2a57859b9f24',
}

const THREAT = {
  ip: '45.33.32.1',
  verdict: 'malicious',
  'protocol-score': 90,
  alert_count: 4,
  rules: [{ id: 'MLS008', name: 'SSH brute-force attempt' }],
  tags: ['ssh'],
  mitre: ['T1059', 'T1110', 'not a technique'],
  first_seen: '2026-11-03T10:00:00.123456Z',
  last_seen: '2026-11-10T10:00:00.654321Z',
  created_at: '2026-11-01T09:00:00.000000Z',
  updated_at: '2026-11-10T10:01:00.500000Z',
}
const V6 = { ...THREAT, ip: '2001:db8::1', mitre: [] }
const EVIDENCE = [
  { kind: 'cmd', label: 'Command', strength: 'medium', value: 'uname -a', members: 2, display: 'uname  -a' },
  { kind: 'dl_host', label: 'Payload host', strength: 'strong', value: 'bad.example.net', members: 2 },
  { kind: 'cmdseq', label: 'Identical shell script', strength: 'strong', value: 'a1b2c3', members: 2, display: 'Same: x' },
]
const CAMPAIGN = {
  id: 3,
  name: "Shell dropper",
  size: 2,
  created_at: '2026-11-02T08:00:00.000000Z',
  updated_at: '2026-11-11T08:00:00.000000Z',
  first_seen: '2026-11-01T09:00:00.000000Z',
  last_seen: '2026-11-10T10:00:00.000000Z',
  evidence: EVIDENCE,
  iocs: {
    urls: [{ value: "http://bad.example.net/it's\\x.sh" }],
    domains: [{ value: 'bad.example.net' }],
    ips: [{ value: '45.33.32.1' }, { value: '2001:db8::9' }],
  },
  techniques: [{ value: 'T1059' }, { value: 'bad' }],
  attribution: { basis: 'framework', name: 'ARTEX', rules: ['MLS020'], members: 2 },
}

const byType = (bundle, type) => bundle.objects.filter(object => object.type === type)
const byId = (bundle, id) => bundle.objects.find(object => object.id === id)
const campaignBundle = (changes = {}, threats = [THREAT, V6]) => buildCampaignStixBundle({ ...CAMPAIGN, ...changes }, threats)

function check(bundle) {
  const ids = bundle.objects.map(object => object.id)
  assert.equal(new Set(ids).size, ids.length)
  for (const object of bundle.objects) {
    assert.match(object.id, new RegExp(`^${object.type}--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`))
    assert.match(object.created, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/)
    assert.ok(object.modified >= object.created)
    for (const [key, value] of Object.entries(object)) {
      if (key.endsWith('_ref')) assert.ok(ids.includes(value), `${key} of ${object.id}`)
    }
    if (object.valid_until) assert.ok(object.valid_until > object.valid_from)
  }
}

test('IDs never change', async () => {
  const bundle = await buildStixBundle([THREAT, V6])
  check(bundle)
  assert.equal(byType(bundle, 'identity')[0].id, IDS.identity)
  assert.deepEqual(byType(bundle, 'indicator').map(object => object.id), [IDS.attacker, IDS.attackerV6])
  assert.ok(byId(bundle, IDS.technique))
  assert.equal(byId(bundle, IDS.relationship).target_ref, IDS.technique)
  assert.ok(byId(await campaignBundle(), IDS.campaign))
})

test('exporting twice gives the same file', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: new Date('2026-12-01T00:00:00Z') })
  const first = [await buildStixBundle([THREAT, V6]), await campaignBundle()]
  t.mock.timers.setTime(new Date('2027-02-01T00:00:00Z').getTime())
  assert.deepEqual([await buildStixBundle([THREAT, V6]), await campaignBundle()], first)
})

test('dates come from the activity', async () => {
  const indicator = byId(await buildStixBundle([THREAT]), IDS.attacker)
  assert.equal(indicator.created, '2026-11-01T09:00:00.000Z')
  assert.equal(indicator.modified, '2026-11-10T10:01:00.500Z')
  assert.equal(indicator.valid_from, '2026-11-03T10:00:00.123Z')
  assert.equal(indicator.valid_until, '2026-12-10T10:00:00.654Z')
})

test('new activity only moves the version of the attacker', async () => {
  const before = await buildStixBundle([THREAT])
  const after = await buildStixBundle([{ ...THREAT, last_seen: '2026-11-20T10:00:00Z', updated_at: '2026-11-20T10:01:00Z' }])
  assert.deepEqual(after.objects.map(object => object.id), before.objects.map(object => object.id))
  assert.notEqual(after.id, before.id)
  for (const object of before.objects) {
    const next = byId(after, object.id)
    assert.equal(next.created, object.created)
    if (object.id === IDS.attacker) assert.equal(next.modified, '2026-11-20T10:01:00.000Z')
    else assert.deepEqual(next, object)
  }
})

test('an attacker is the same object in both exports', async () => {
  const list = await buildStixBundle([THREAT, V6])
  const campaign = await campaignBundle()
  for (const id of [IDS.identity, IDS.attacker, IDS.attackerV6, IDS.technique]) assert.deepEqual(byId(campaign, id), byId(list, id))
})

test('names contain the IP, URL or domain', async () => {
  const names = byType(await campaignBundle(), 'indicator').map(object => object.name)
  assert.deepEqual(names, ['Attacker IP 45.33.32.1', 'Attacker IP 2001:db8::1', "Payload URL http://bad.example.net/it's\\x.sh",
    'Contacted domain bad.example.net', 'Referenced IP 45.33.32.1', 'Referenced IP 2001:db8::9'])
})

test('attacker export includes the techniques', async () => {
  const bundle = await buildStixBundle([THREAT, { ...V6, mitre: ['T1059'] }])
  assert.deepEqual(byType(bundle, 'attack-pattern').map(object => object.name), ['T1059', 'T1110'])
  assert.equal(byType(bundle, 'relationship').length, 3)
})

test('campaign export', async () => {
  const bundle = await campaignBundle()
  check(bundle)
  const [campaign] = byType(bundle, 'campaign')
  assert.match(campaign.description, /Identical shell script, Payload host: bad\.example\.net, Command: uname -a\.$/)
  assert.equal(byType(bundle, 'relationship').length, 6 + 1 + 1)
  assert.ok(byType(bundle, 'indicator').some(object => object.pattern === "[url:value = 'http://bad.example.net/it\\'s\\\\x.sh']"))
  const reordered = await campaignBundle({ evidence: [...EVIDENCE].reverse().map(e => ({ ...e, display: 'other' })) })
  assert.deepEqual(reordered, bundle)
})

test('passwords stay out of the exports', async () => {
  const login = { kind: 'login', label: 'Username and password pair', strength: 'medium', value: 'root', members: 2,
    display: 'root', password: 'S3cr3t-ZZ' }
  const bundles = [await campaignBundle({ evidence: [login] }), await buildStixBundle([{ ...THREAT, password: 'S3cr3t-ZZ',
    logins: [login], passwords: [{ value: 'S3cr3t-ZZ', count: 2 }] }])]
  assert.match(byType(bundles[0], 'campaign')[0].description, /Username and password pair: root\.$/)
  assert.ok(!JSON.stringify(bundles).includes('S3cr3t-ZZ'))
})

test('campaigns of two managers are not mixed up', async () => {
  const [mine, other] = [await campaignBundle(), await campaignBundle({ created_at: '2026-10-01T00:00:00.000000Z', id: 4,
    attribution: { ...CAMPAIGN.attribution, members: 9 } })]
  assert.notEqual(byType(other, 'campaign')[0].id, IDS.campaign)
  const shared = mine.objects.filter(object => byId(other, object.id))
  assert.ok(shared.some(object => object.type === 'tool'))
  assert.deepEqual(shared, shared.map(object => byId(other, object.id)))
})

test('missing or unreadable values', async () => {
  const bundle = await buildStixBundle([{ ip: '10.0.0.1' }, { ip: "1.1.1.1' OR", ...{ mitre: ['T1110'] } }, { ip: '10.0.0.2', last_seen: 'x', mitre: null },
    { ip: '10.0.0.3', first_seen: '2026-11-05T00:00:00Z' }, { ...THREAT, updated_at: undefined, created_at: undefined }])
  check(bundle)
  assert.equal(byType(bundle, 'indicator').length, 4)
  assert.equal(byType(bundle, 'indicator')[0].valid_until, undefined)
  check(await buildStixBundle([]))
  check(await buildStixBundle([THREAT, THREAT, { ...V6, updated_at: '2026-10-01T00:00:00Z' }]))
  check(await buildCampaignStixBundle({ id: 1 }, []))
})

const HASH = 'ab'.repeat(32)
const FILES = [
  { sha256: HASH, type: 'elf-arm', paths: ['/tmp/bot'] },
  { sha256: 'cd'.repeat(32), type: 'text', paths: ['/tmp/note'] },
  { sha256: "x' OR 1", type: 'script', paths: ['/tmp/bad'] },
]

test('dropped programs are exported, texts and invalid hashes are not', async () => {
  const bundle = await buildStixBundle([{ ...THREAT, files: FILES }])
  check(bundle)
  const files = byType(bundle, 'indicator').filter(object => object.pattern.startsWith('[file:'))
  assert.deepEqual(files.map(object => [object.name, object.pattern]), [['Dropped file bot', `[file:hashes.'SHA-256' = '${HASH}']`]])
  assert.ok(byType(bundle, 'relationship').some(link => link.source_ref === files[0].id && link.target_ref === IDS.attacker))
  const again = await buildStixBundle([{ ...THREAT, files: FILES }])
  assert.equal(again.id, bundle.id)
})

test('files of a campaign are exported', async () => {
  const iocs = { ...CAMPAIGN.iocs, files: [{ value: HASH, name: 'bot', type: 'elf-arm', members: 2 }] }
  const bundle = await campaignBundle({ iocs })
  check(bundle)
  assert.equal(byType(bundle, 'indicator').filter(object => object.pattern.startsWith('[file:')).length, 1)
})
