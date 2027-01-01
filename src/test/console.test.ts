/** The console protocol, client and rules. Every refusal sits beside the thing it would otherwise allow. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';
import { createMemorySeenStore } from '@provian/agent-sdk';
import { authorizeRequest } from '../challenge-response.js';
import { consoleUrl, disconnectConsole } from '../console.js';
import { CONSOLE_TYP, signConsoleMessage, verifyDocument, verifyEnrol, verifyEnrolled, verifyEvent, verifySync, type ConsoleJwk } from '../console-protocol.js';
import { generateGateKey } from '../gate.js';
import { applyCommand, haltCommand } from '../operator.js';
import { isTarget, localRules, parseRules, tighten, type EffectiveRules } from '../rules.js';
import { generateRequestKey } from '../http-signature.js';
import { createMemoryGateStateStore } from '../state-store.js';
import { bot, catalogPolicy, DOMAIN, HANDLE, rig, signed, unsigned, wire } from './console-rig.js';
import { ExampleConsole } from '../examples/console.js';

/** Re-sign the console's answer with changes, as the console itself or as someone else. */
const resign = (key: ReturnType<typeof generateGateKey>, change: object) => (jws: string) =>
  signConsoleMessage(CONSOLE_TYP.document, { ...JSON.parse(Buffer.from(jws.split('.')[1]!, 'base64url').toString()), ...change },
    { kid: key.kid, privateKey: key.privateKeyPem });

test('the worked example in docs/console.md verifies exactly as printed', () => {
  const doc = readFileSync(new URL('../../docs/console.md', import.meta.url), 'utf8');
  const [enrol, enrolled, sync, document] = [...doc.matchAll(/^eyJ[\w-]+\.[\w-]+\.[\w-]+$/gm)].map(m => m[0]);
  const at = 1_800_000_000;
  const e = verifyEnrol(enrol!, at)!;
  assert.equal(e.gate, 'gate.example.com');
  const a = verifyEnrolled(enrolled!, e.nonce)!;
  assert.equal(a.gate_id, 'gate_1');
  const s = verifySync(sync!, e.jwk, at)!;
  const d = verifyDocument(document!, a.console_jwk, a.gate_id, s.nonce);
  assert.ok(typeof d !== 'string' && d.version === 4 && d.halts.length === 1);
  // RED: another key, another time, another message type.
  assert.equal(verifySync(sync!, a.console_jwk, at), null);
  assert.equal(verifySync(sync!, e.jwk, at + 301), null);
  assert.equal(verifyEnrol(sync!, at), null);
});

test('a code enrols one gate key, again for the same key, and never another', async () => {
  const app = new ExampleConsole();
  const code = app.newCode();
  const first = await rig({ app, code });
  await first.client.sync();
  assert.equal(app.gates.size, 1);
  assert.equal(first.row().seen?.version_applied, 0);
  const replica = await rig({ app, code, key: first.key });
  await replica.client.sync();
  assert.equal(app.gates.size, 1);
  assert.equal(replica.row().seen?.gate_id, first.row().id);
  const thief = await rig({ app, code });
  await thief.client.sync();
  assert.equal(app.gates.size, 1);
  assert.equal(thief.net.calls.filter(c => c === '/sync').length, 0);
  // A restart needs no code, and a store shared with a replica is enough.
  const again = await rig({ app, code: null, state: first.state, key: first.key });
  await again.client.sync();
  assert.deepEqual(again.net.calls, ['/sync']);
});

test('only a fresh, newer document from the pinned key for this gate is applied; the rest is reported and changes nothing', async () => {
  const g = await rig({ watch: true });
  await g.client.sync();
  await g.tell({ rules: { limits: { signed_per_day: 5 } } });
  await g.tell({ rules: { limits: { signed_per_day: 4 } } });
  assert.equal(g.client.rules.limits.signed_per_day, 4);
  const loose = { rules: { limits: { signed_per_day: 9 } } };
  const key = g.app.key;
  const other = generateGateKey();
  let old = '';
  g.net.tamper = jws => old = jws;
  await g.client.sync();
  const cases: [string, (jws: string) => string][] = [
    ['wrong_nonce', () => old],
    ['wrong_gate', resign(key, { ...loose, version: 99, gate_id: 'gate_other' })],
    ['older_version', resign(key, { ...loose, version: 2 })],
    ['version_reused', resign(key, { ...loose })],
    ['jws_unknown_kid', resign(other, { ...loose, version: 99 })],
    ['jws_bad_signature', resign({ ...other, kid: key.kid }, { ...loose, version: 99 })],
    ['document_malformed', resign(key, { ...loose, version: 99, extra: 1 })],
    ['rules_malformed', resign(key, { rules: { ...loose.rules, later: true }, version: 99 })],
    ['halts_malformed', resign(key, { ...loose, version: 99, halts: [{ target: '0x' + 'a'.repeat(40), halted: true, version: 1 }] })],
  ];
  for (const [why, tamper] of cases) {
    g.net.tamper = tamper;
    await g.client.sync();
    assert.equal(g.client.rules.limits.signed_per_day, 4, why);
    await g.client.sync();
    assert.equal(g.row().seen?.problem, why);
    assert.equal(g.row().seen?.version_applied, 3);
  }
  // The same change, properly signed and newer, is applied and clears the report.
  g.net.tamper = resign(key, { ...loose, version: 99 });
  await g.client.sync();
  assert.equal(g.client.rules.limits.signed_per_day, 9);
  await g.client.sync();
  assert.equal(g.row().seen?.problem, undefined);
});

test('a console that is down, and a restart, keep the last rules and halts', async () => {
  const g = await rig({ watch: true });
  await g.client.sync();
  await g.tell({ rules: { mode: 'enforce', blocked: [HANDLE] }, halts: [{ target: bot.thumbprint, halted: true }] });
  g.net.state = 'down';
  await g.client.sync();
  assert.equal((await g.catalog.read(signed())).body.reason, 'console_halted');
  const restarted = await rig({ watch: true, app: g.app, state: g.state, key: g.key, code: null });
  restarted.net.state = 'down';
  await restarted.client.start();
  restarted.client.stop();
  assert.equal(restarted.gate.modeOf(catalogPolicy), 'enforce');
  assert.deepEqual(restarted.client.rules.blocked, [HANDLE]);
  assert.equal((await restarted.catalog.read(signed())).status, 403);
  assert.equal((await restarted.catalog.read(unsigned())).status, 401);
  // Control: without that store the same gate only watches.
  const fresh = await rig({ watch: true, app: g.app, key: g.key, code: null });
  fresh.net.state = 'down';
  await fresh.client.sync();
  assert.equal((await fresh.catalog.read(signed())).status, 200);
});

test('a console halt blocks a gate that only watches, on every route; a local opt-out records it instead', async () => {
  for (const haltsWatch of [false, true]) {
    for (const target of [bot.thumbprint, HANDLE]) {
      const g = await rig({ watch: true, haltsWatch });
      await g.client.sync();
      assert.equal(g.row().seen?.halts, haltsWatch ? 'watch' : 'enforce');
      assert.equal((await g.catalog.read(signed())).status, 200);
      const proof = await g.token();
      await g.tell({ halts: [{ target, halted: true }] });
      const r = await g.catalog.read(signed());
      assert.deepEqual([r.status, r.body.would_have, r.body.reason], haltsWatch ? [200, 'block', 'console_halted_watch'] : [403, 'block', 'console_halted']);
      assert.equal('items' in r.body, haltsWatch);
      const decision = await g.gate.decide(g.catalog.policy, proof, { requestKeyThumbprint: bot.thumbprint });
      assert.equal(decision.decision, haltsWatch ? 'allow' : 'block');
      // The signed resource, for a caller that had a window and for one that never did.
      const resource = async (r: typeof g) => (await authorizeRequest(r.gate, r.catalog.policy, signed('/gates/catalog/resource'), { nonceStore: createMemorySeenStore() })).outcome;
      assert.equal(await resource(g), haltsWatch ? 'admit' : 'respond');
      // Without a window the gate has only the key to go by.
      if (target === HANDLE) continue;
      const stranger = await rig({ watch: true, haltsWatch });
      await stranger.client.sync();
      assert.equal(await resource(stranger), 'admit');
      await stranger.tell({ halts: [{ target, halted: true }] });
      assert.equal(await resource(stranger), haltsWatch ? 'admit' : 'respond');
    }
  }
});

test('a lift clears only its own source, absence is no lift, and an ended window stays ended', async () => {
  const g = await rig();
  await g.client.sync();
  assert.equal((await g.catalog.read(signed())).body.session, 'open');
  const t = Math.floor(Date.now() / 1000);
  await g.sessions.operatorHalt(bot.thumbprint, true, 1, t);
  await g.sessions.apply({ kind: 'owner_halted', handle: HANDLE, seq: 1 }, t);
  await g.tell({ halts: [{ target: bot.thumbprint, halted: true }] });
  const reasons = async () => (await g.sessions.refusalsFor(HANDLE, null, t, bot.thumbprint)).sort();
  assert.deepEqual(await reasons(), ['console_halted', 'operator_halted', 'presenter_halted']);
  g.row().halts.clear();
  await g.tell({});
  assert.deepEqual(await reasons(), ['console_halted', 'operator_halted', 'presenter_halted']);
  await g.tell({ halts: [{ target: bot.thumbprint, halted: false }] });
  assert.deepEqual(await reasons(), ['operator_halted', 'presenter_halted']);
  await g.sessions.operatorHalt(bot.thumbprint, false, 2, t);
  await g.sessions.apply({ kind: 'owner_lifted', handle: HANDLE, seq: 2 }, t);
  assert.deepEqual(await reasons(), []);
  assert.equal((await g.catalog.session(bot.thumbprint)).ok, false);
  // And the other way: a local lift leaves the console's halt.
  await g.tell({ halts: [{ target: bot.thumbprint, halted: true }] });
  await g.sessions.operatorHalt(bot.thumbprint, false, 3, t);
  assert.deepEqual(await reasons(), ['console_halted']);
  // A halt version may not say two things.
  g.net.tamper = resign(g.app.key, { version: 99, halts: [{ ...g.row().halts.get(bot.thumbprint)!, halted: false }] });
  await g.client.sync();
  await g.client.sync();
  assert.equal(g.row().seen?.problem, 'halt_version_reused');
  assert.deepEqual(await reasons(), ['console_halted']);
});

test('a target that names no caller is refused: wallet addresses by shape, device references once seen', async () => {
  const device = 'D'.repeat(43);
  assert.equal(isTarget('0x' + 'aB'.repeat(20)), false);
  assert.equal(isTarget(bot.thumbprint) && isTarget(HANDLE) && isTarget(device), true);
  const g = await rig({ watch: true });
  await g.client.sync();
  const op = generateRequestKey();
  const halt = (target: string) => applyCommand(g.gate, g.catalog, op.publicJwk, haltCommand(DOMAIN, target, true, op.privateKey));
  assert.ok(await halt(device));
  await g.gate.decide(catalogPolicy, await g.token({}, { device: { bound: true, scheme: 'tpm2_quote', non_exportability: 'attested',
    device_ref: device, continuity_days: 1, witnessed_share_bps: 1, bound_via: 'registration' } }));
  assert.equal(await halt(device), null);
  assert.equal(await halt('0x' + 'aB'.repeat(20)), null);
  assert.ok(await halt(HANDLE));
  for (const change of [{ halts: [{ target: device, halted: true }] }, { rules: { blocked: [device] } }]) {
    g.row().halts.clear();
    await g.tell({});
    await g.client.sync();
    assert.equal(g.row().seen?.problem, undefined);
    await g.tell(change);
    await g.client.sync();
    assert.equal(g.row().seen?.problem, 'target_is_a_device');
  }
});

test('the local rules are a floor on every field', () => {
  const floor: EffectiveRules = { ...localRules('{"limits":{"signed_per_day":50},"blocked":["blocked_locally_1"],"allowed":["caller_number_one","caller_number_two"]}', 'enforce') };
  const loose = tighten(floor, { mode: 'watch', require_signature: false, limits: { signed_per_day: 999, record_per_day: 999 },
    record: { min_acts: 1, min_active_days: 1 }, blocked: [], allowed: ['caller_number_two', 'caller_number_six'] });
  assert.deepEqual(loose, { ...floor, allowed: ['caller_number_two'] });
  const strict = tighten(floor, { limits: { signed_per_day: 1 }, record: { min_acts: 26 }, blocked: ['blocked_remotely'] });
  assert.deepEqual(strict, { ...floor, limits: { signed_per_day: 1, record_per_day: 100 }, record: { min_acts: 26, min_active_days: 30 },
    blocked: ['blocked_locally_1', 'blocked_remotely'] });
  const watching = localRules(undefined, 'watch');
  assert.equal(tighten(watching, { mode: 'enforce' }).mode, 'enforce');
  assert.equal(tighten(watching, { mode: 'enforce', require_signature: false }).require_signature, false);
  assert.equal(tighten(watching, {}).mode, 'watch');
  for (const bad of [null, [], { mode: 'off' }, { limits: { signed_per_day: -1 } }, { limits: { signed_per_day: 1.5 } }, { limits: { other: 1 } },
    { record: { max_acts: 1 } }, { blocked: ['short'] }, { blocked: Array.from({ length: 1001 }, (_, i) => 'x'.repeat(16) + i) }, { require_signature: 1 }])
    assert.equal(parseRules(bad), null, JSON.stringify(bad)?.slice(0, 80));
  assert.throws(() => localRules('{"mode":"watch"}', 'watch'), /GATE_RULES/);
  assert.throws(() => localRules('{', 'watch'), /GATE_RULES/);
});

test('rules from the console reach decisions: mode, limits, thresholds, lists and unsigned callers', async () => {
  const g = await rig({ watch: true, rules: '{"limits":{"signed_per_day":1000,"record_per_day":2000}}' });
  await g.client.sync();
  assert.equal((await g.catalog.read(unsigned())).status, 200);
  await g.tell({ rules: { mode: 'enforce', limits: { signed_per_day: 2, record_per_day: 3 }, record: { min_acts: 40 } } });
  assert.equal((await g.catalog.read(unsigned())).status, 401);
  assert.equal(g.row().seen?.mode, 'watch');
  assert.deepEqual([(await g.catalog.read(signed())).status, (await g.catalog.read(signed())).status, (await g.catalog.read(signed())).status], [200, 200, 429]);
  const withToken = async (facts: Record<string, number>) => g.catalog.read(signed('/catalog', { headers: { 'provian-presentation': await g.token(facts) } }));
  assert.equal((await withToken({ 'money.witnessed_financial': 39 })).status, 403);
  const upgraded = await withToken({ 'money.witnessed_financial': 40 });
  assert.deepEqual([upgraded.status, upgraded.body.limit, upgraded.body.used], [200, 3, 3]);
  await g.tell({ rules: { mode: 'enforce', blocked: [bot.thumbprint] } });
  assert.equal((await g.catalog.read(signed())).body.reason, 'blocked');
  await g.tell({ rules: { mode: 'enforce', allowed: ['somebody_else_entirely'] } });
  assert.equal((await g.catalog.read(signed())).body.reason, 'not_allowed');
  await g.tell({ rules: { mode: 'enforce', allowed: [HANDLE] } });
  assert.equal((await g.catalog.read(signed())).status, 200);
  await g.tell({ rules: { mode: 'enforce', require_signature: false } });
  assert.equal((await g.catalog.read(unsigned())).body.reason, 'unsigned');
  assert.equal((await g.catalog.read({ ...unsigned(), headers: { signature: 'sig1=:AAAA:' } })).status, 401);
  await g.tell({ rules: {} });
  assert.equal(g.gate.modeOf(catalogPolicy), 'monitor');
});

test('receipts and halts reach the console once; a console that hangs never delays a decision, and drops are counted', async () => {
  const g = await rig();
  await g.client.sync();
  const read = await g.catalog.read(signed());
  await g.tell({ halts: [{ target: HANDLE, halted: true }] });
  while (g.row().events.size < 2) await sleep(20);
  const events = [...g.row().events.values()];
  assert.ok(events.some(e => 'https://' + DOMAIN + '/receipts/' + e.id === read.body.receipt_url && e.decision === 'allow'));
  assert.ok(events.some(e => e.source === 'console' && e.target === HANDLE && e.halted === true && e.gate === DOMAIN));
  const halt = g.events.find(e => e.event === 'halt');
  assert.equal(halt?.gate, DOMAIN);

  g.net.state = 'hang';
  void g.client.sync();
  const started = Date.now();
  for (let i = 0; i < 20; i++) await g.catalog.read(unsigned());
  assert.ok(Date.now() - started < 1000, `20 decisions took ${Date.now() - started} ms`);

  const full = await rig();
  await full.client.sync();
  full.net.state = 'down';
  for (let i = 0; i < 10_003; i++) full.client.record({ event: 'halt', gate: DOMAIN, source: 'operator', target: HANDLE, halted: true, version: i, at: 1 });
  full.net.state = 'up';
  await full.client.sync();
  // Events follow the sync without holding it up.
  while (full.row().events.size < 10_000) await sleep(20);
  assert.equal(full.row().seen?.dropped_events, 3);
  full.client.stop();
  g.client.stop();
});

test('events are checked one by one: another gate, another key or another type is refused', async () => {
  const g = await rig();
  const id = (await g.catalog.read(unsigned())).body.receipt_url.split('/').pop()!;
  const { jws } = (await g.receipts.read(id))!;
  const jwk: ConsoleJwk = g.key.publicJwk;
  assert.equal(verifyEvent(jws, jwk, DOMAIN)?.id, id);
  assert.equal(verifyEvent(jws, jwk, 'other.example'), null);
  assert.equal(verifyEvent(jws, generateGateKey().publicJwk, DOMAIN), null);
  const sync = signConsoleMessage(CONSOLE_TYP.sync, { gate: DOMAIN, id }, { kid: g.key.kid, privateKey: g.key.privateKeyPem });
  assert.equal(verifyEvent(sync, jwk, DOMAIN), null);
});

test('the console key changes only on the word of the old key', async () => {
  const g = await rig();
  await g.client.sync();
  const next = generateGateKey();
  const old = g.app.key;
  g.app.key = next;
  await g.tell({ rules: { limits: { signed_per_day: 1 } } });
  assert.equal(g.client.rules.limits.signed_per_day, 10);
  g.app.key = old;
  g.row().extra = { next_jwk: next.publicJwk };
  await g.client.sync();
  assert.equal(g.client.rules.limits.signed_per_day, 1);
  g.row().extra = {};
  await g.tell({ rules: { limits: { signed_per_day: 2 } } });
  assert.equal(g.row().seen?.console_kid, next.kid);
  assert.equal(g.client.rules.limits.signed_per_day, 1, 'the old key no longer counts');
  g.app.key = next;
  await g.client.sync();
  assert.equal(g.client.rules.limits.signed_per_day, 2);
});

test('a console can end an enrolment and its rules stay; a local disconnect drops them, and the used code never reconnects', async () => {
  const app = new ExampleConsole();
  const code = app.newCode();
  const g = await rig({ app, code, watch: true });
  await g.client.sync();
  await g.tell({ rules: { mode: 'enforce' }, halts: [{ target: bot.thumbprint, halted: true }] });
  g.row().extra = { end: true };
  await g.client.sync();
  const calls = g.net.calls.length;
  await g.client.sync();
  assert.equal(g.net.calls.length, calls, 'an ended enrolment is left alone');
  assert.equal((await g.catalog.read(signed())).body.reason, 'console_halted');
  assert.equal(await disconnectConsole(g.state), true);
  assert.equal(await disconnectConsole(g.state), false);
  const after = await rig({ app, code, watch: true, state: g.state, key: g.key });
  await after.client.sync();
  assert.deepEqual(after.net.calls, []);
  const r = await after.catalog.read(signed());
  assert.deepEqual([r.status, r.body.mode, r.body.would_have], [200, 'monitor', 'allow']);
  app.gates.clear();
  const again = await rig({ app, watch: true, state: g.state, key: g.key });
  await again.client.sync();
  assert.equal(again.row().seen?.version_applied, 0);
});

test('a request after frozen timers catches up, and waits a second at most when the console hangs', async () => {
  const g = await rig();
  await g.client.refresh();
  assert.ok(g.row().seen, 'the first request enrolled and synced');
  const calls = g.net.calls.length;
  await g.client.refresh();
  assert.equal(g.net.calls.length, calls, 'a recent sync is enough');
  const slow = await rig();
  slow.net.state = 'hang';
  const started = Date.now();
  // The client's timers never hold a process open. A server does.
  const open = setInterval(() => undefined, 1000);
  await slow.client.refresh();
  clearInterval(open);
  const waited = Date.now() - started;
  assert.ok(waited >= 900 && waited < 2000, `${waited} ms`);
});

test('the console address is https, or this machine', () => {
  assert.equal(consoleUrl('https://console.example/v1/'), 'https://console.example/v1');
  assert.equal(consoleUrl('http://127.0.0.1:8099'), 'http://127.0.0.1:8099');
  for (const bad of ['http://console.example', 'https://user:pass@console.example', 'https://console.example/?a=b']) assert.throws(() => consoleUrl(bad), /GATE_CONSOLE_URL/);
});

test('a halted caller cannot pass a watching gate by adding a presentation, junk or used', async () => {
  const requestKey = Buffer.from(JSON.stringify(bot.publicJwk)).toString('base64url');
  for (const target of [bot.thumbprint, HANDLE]) {
    const g = await rig({ watch: true });
    await g.client.sync();
    // The gate knows the handle from an open window. It needs none to know the key.
    if (target === HANDLE) assert.equal((await g.catalog.read(signed())).status, 200);
    const send = async (token: string) => (await authorizeRequest(g.gate, g.catalog.policy, signed('/gates/catalog/resource', {
      headers: { 'provian-presentation': token, 'provian-request-key': requestKey } }), { nonceStore: createMemorySeenStore() })).outcome;
    const used = await g.token();
    await g.gate.decide(g.catalog.policy, used, { requestKeyThumbprint: bot.thumbprint });
    assert.equal(await send('junk'), 'admit');
    await g.tell({ halts: [{ target, halted: true }] });
    assert.deepEqual([await send('junk'), await send(used)], ['respond', 'respond'], target);
  }
});

test('a watching gate that cannot read its store does not admit a halted caller', async () => {
  const inner = createMemoryGateStateStore();
  let failures = 0;
  const state = { ...inner, getSessionRecord: async (key: string, now: number) => {
    if (key.includes('console:0') && failures > 0) { failures--; throw new Error('storage unavailable'); }
    return inner.getSessionRecord(key, now);
  } };
  const g = await rig({ watch: true, state });
  await g.client.sync();
  // A caller that is not halted is still let through after one failed read.
  failures = 1;
  const passed = await g.catalog.read(signed());
  assert.deepEqual([passed.status, passed.body.reason], [200, 'verification_unavailable']);
  // So is one whose own host fails. That is no failure of the gate's store.
  const bindings = g.catalog['bindings'];
  const { lookup } = bindings;
  bindings.lookup = async () => { throw new Error('cut off'); };
  assert.equal((await g.catalog.read(signed())).status, 200);
  bindings.lookup = lookup;
  for (const target of [bot.thumbprint, HANDLE]) {
    await g.tell({ halts: [{ target, halted: true }] });
    failures = 1;
    const once = await g.catalog.read(signed());
    assert.deepEqual([once.status, once.body.reason], [403, 'console_halted']);
    // The same when the nonce store fails after the signature verified.
    const { claim } = g.nonces;
    g.nonces.claim = async () => { g.nonces.claim = claim; throw new Error('storage unavailable'); };
    assert.equal((await g.catalog.read(signed())).body.reason, 'console_halted');
    failures = Infinity;
    const down = await g.catalog.read(signed());
    assert.deepEqual([down.status, down.body.decision, 'items' in down.body], [503, 'block', false]);
    // Nor does sending one request twice get past it.
    const req = signed();
    await g.catalog.read(req);
    const again = await g.catalog.read(req);
    assert.deepEqual([again.status, again.body.reason, 'items' in again.body], [503, 'verification_unavailable', false]);
    failures = 0;
    await g.tell({ halts: [{ target, halted: false }] });
  }
});

test('a console that is slow to take events delays neither a halt nor a request', async () => {
  const app = new ExampleConsole();
  const { fetchFn } = wire(app);
  let hang = false;
  const g = await rig({ app, watch: true, fetchFn: (async (url: string, init: RequestInit) => {
    if (hang && url.endsWith('/events')) await sleep(3000);
    return fetchFn(url, init);
  }) as unknown as typeof fetch });
  await g.client.sync();
  hang = true;
  for (let i = 0; i < 300; i++) g.client.record({ event: 'halt', gate: DOMAIN, source: 'operator', target: HANDLE, halted: false, version: i, at: 1 });
  const started = Date.now();
  await g.client.sync();
  await g.tell({ halts: [{ target: bot.thumbprint, halted: true }] });
  assert.equal((await g.catalog.read(signed())).status, 403);
  assert.ok(Date.now() - started < 1500, `${Date.now() - started} ms`);
  hang = false;
  g.client.stop();
});

test('only a real pause makes a request wait, and then every request that arrives meanwhile', async t => {
  const g = await rig();
  await g.client.sync();
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const open = setInterval(() => undefined, 1000);
  t.after(() => clearInterval(open));
  const wait = async () => { const from = performance.now(); await g.client.refresh(); return performance.now() - from; };
  g.net.state = 'hang';
  void g.client.sync();
  // The console hangs for six seconds and the next poll is due five later.
  t.mock.timers.tick(11_000);
  assert.ok(await wait() < 500);
  t.mock.timers.tick(30_000);
  const waits = await Promise.all([wait(), wait()]);
  assert.ok(waits.every(w => w >= 900 && w < 2000), String(waits));
  // The same when no round was under way.
  const idle = await rig();
  await idle.client.sync();
  idle.net.state = 'hang';
  t.mock.timers.tick(30_000);
  const both = await Promise.all([1, 2].map(async () => { const from = performance.now(); await idle.client.refresh(); return performance.now() - from; }));
  assert.ok(both.every(w => w >= 900 && w < 2000), String(both));
});

test('a new halt is applied beside a target accepted earlier, and beside rules or targets that are refused', async () => {
  const device = 'D'.repeat(43);
  const g = await rig({ watch: true });
  await g.client.sync();
  await g.tell({ rules: { blocked: [device] }, halts: [{ target: device, halted: true }] });
  assert.deepEqual(g.client.rules.blocked, [device]);
  await g.gate.decide(g.catalog.policy, await g.token({}, { device: { bound: true, scheme: 'tpm2_quote', non_exportability: 'attested',
    device_ref: device, continuity_days: 1, witnessed_share_bps: 1, bound_via: 'registration' } }));
  await g.tell({ halts: [{ target: bot.thumbprint, halted: true }, { target: device, halted: false }] });
  await g.client.sync();
  assert.equal(g.row().seen?.problem, undefined);
  assert.equal((await g.catalog.read(signed())).status, 403);

  const bad: [string, Parameters<typeof g.tell>[0]][] = [
    ['rules_malformed', { rules: { mode: 'enforce', later: true } as object }],
    ['target_is_a_device', { rules: { mode: 'enforce', blocked: [device] } }],
    ['target_is_a_device', { halts: [{ target: device, halted: true }] }],
  ];
  for (const [problem, change] of bad) {
    const h = await rig({ watch: true });
    await h.client.sync();
    await h.sessions.rememberDevice(device);
    await h.tell({ rules: { limits: { signed_per_day: 7 } }, halts: [{ target: HANDLE, halted: true }] });
    await h.tell({ ...change, halts: [...change.halts ?? [], { target: HANDLE, halted: false }, { target: bot.thumbprint, halted: true }] });
    await h.client.sync();
    assert.deepEqual([h.row().seen?.problem, h.row().seen?.version_applied], [problem, 2]);
    assert.deepEqual([h.client.rules.mode, h.client.rules.limits.signed_per_day], ['watch', 7]);
    // The halt applies at once. The lift waits for a document the gate accepts.
    const reasons = (key: string | null, handle: string | null) => h.sessions.refusalsFor(handle, null, 0, key);
    assert.deepEqual([await reasons(bot.thumbprint, null), await reasons(null, HANDLE)], [['console_halted'], ['console_halted']]);
    h.row().halts.delete(device);
    await h.tell({ rules: {} });
    assert.deepEqual([await reasons(bot.thumbprint, null), await reasons(null, HANDLE)], [['console_halted'], []]);
  }
  // A document that is not newer applies nothing.
  const old = await rig({ watch: true });
  await old.client.sync();
  await old.tell({});
  old.net.tamper = resign(old.app.key, { version: 1, rules: { later: true }, halts: [{ target: bot.thumbprint, halted: true, version: 1 }] });
  await old.client.sync();
  assert.equal((await old.catalog.read(signed())).status, 200);
});

test('no code that was ever used enrols again', async () => {
  const app = new ExampleConsole();
  const [first, second] = [app.newCode(), app.newCode()];
  const g = await rig({ app, code: first });
  await g.client.sync();
  const again = (code: string) => rig({ app, code, state: g.state, key: g.key });
  await disconnectConsole(g.state);
  const next = await again(second);
  await next.client.sync();
  assert.deepEqual(next.net.calls.slice(0, 2), ['/enrol', '/sync']);
  await disconnectConsole(g.state);
  for (const code of [first, second]) {
    const r = await again(code);
    await r.client.sync();
    assert.deepEqual(r.net.calls, []);
  }
});

test('a changed limit keeps the record a caller already presented', async () => {
  const g = await rig();
  await g.client.sync();
  const r = await g.catalog.read(signed('/catalog', { headers: { 'provian-presentation': await g.token() } }));
  assert.equal(r.body.limit, 100);
  for (const limit of [99, 98]) {
    await g.tell({ rules: { limits: { record_per_day: limit } } });
    assert.equal((await g.catalog.read(signed())).body.limit, limit);
  }
  // A changed threshold asks again.
  await g.tell({ rules: { record: { min_acts: 26 } } });
  assert.equal((await g.catalog.read(signed())).body.limit, 10);
});

test('a halted caller cannot pass a watching gate by sending a signed request again', async () => {
  for (const target of [bot.thumbprint, HANDLE]) {
    const g = await rig({ watch: true });
    await g.client.sync();
    const req = signed();
    assert.equal((await g.catalog.read(req)).status, 200);
    const again = await g.catalog.read(req);
    assert.deepEqual([again.status, again.body.reason], [200, 'signature_nonce_replayed']);
    await g.tell({ halts: [{ target, halted: true }] });
    const halted = await g.catalog.read(req);
    assert.deepEqual([halted.status, halted.body.reason, 'items' in halted.body], [403, 'console_halted', false], target);
  }
});

test('one bad halt entry holds back the rules and the lifts, never the other halts', async () => {
  const [lifted, twice, late] = ['lifted', 'twice', 'late'].map(n => 'caller_' + n.padEnd(16, '_')) as [string, string, string];
  const good = { target: bot.thumbprint, halted: true, version: 10 };
  const wallet = { target: '0x' + 'a'.repeat(40), halted: true, version: 10 };
  const many = Array.from({ length: 1000 }, (_, i) => ({ target: 'x'.repeat(16) + i, halted: true, version: 1 }));
  const bad: [string, unknown, string[]][] = [
    ['a wallet address', [wallet, good], [bot.thumbprint]],
    ['an unknown field', [{ ...good, note: 1 }, { ...good, target: late }], [late]],
    ['not an entry', [null, 'x', good], [bot.thumbprint]],
    ['one target twice', [{ target: twice, halted: true, version: 11 }, { target: twice, halted: true, version: 10 }, good], [bot.thumbprint, twice]],
    ['one target twice, halted and lifted', [{ target: twice, halted: true, version: 10 }, { target: twice, halted: false, version: 11 }], [twice]],
    ['too many', [...many, good], [bot.thumbprint]],
    ['no list', {}, []],
  ];
  for (const [what, halts, expected] of bad) {
    const g = await rig({ watch: true });
    await g.client.sync();
    await g.tell({ halts: [{ target: lifted, halted: true }] });
    const before = g.row().halts.get(lifted)!;
    g.net.tamper = resign(g.app.key, { version: 9, rules: { mode: 'enforce' },
      halts: Array.isArray(halts) ? [{ ...before, halted: false, version: before.version + 1 }, ...halts] : halts });
    await g.client.sync();
    await g.client.sync();
    for (const t of [lifted, bot.thumbprint, late, twice])
      assert.equal(await g.sessions.consoleHalt(true, t), [lifted, ...expected].includes(t) ? 'console_halted' : null, `${what}: ${t}`);
    assert.deepEqual([g.gate.modeOf(catalogPolicy), g.row().seen?.problem, g.row().seen?.version_applied], ['monitor', 'halts_malformed', 2], what);
  }
  // Nor does a bad entry pass unseen beside a document already applied.
  const g = await rig({ watch: true });
  await g.client.sync();
  await g.tell({ halts: [{ target: bot.thumbprint, halted: true }] });
  g.net.tamper = resign(g.app.key, { halts: [...g.row().halts.values(), wallet] });
  await g.client.sync();
  await g.client.sync();
  assert.equal(g.row().seen?.problem, 'halts_malformed');
});

test('a mode the gate cannot record is tried again and reported, and halts still arrive', async () => {
  const g = await rig({ watch: true });
  await g.client.sync();
  let full = true;
  (g.gate as unknown as { admissionLog: object }).admissionLog = { append: async () => { if (full) throw new Error('disk full'); } };
  await g.tell({ rules: { mode: 'enforce', limits: { signed_per_day: 7 } } });
  assert.equal(g.client.rules.limits.signed_per_day, 7);
  await g.tell({ rules: { mode: 'enforce' }, halts: [{ target: bot.thumbprint, halted: true }] });
  const r = await g.catalog.read(signed());
  assert.deepEqual([r.status, r.body.mode, r.body.reason], [403, 'monitor', 'console_halted']);
  await g.client.sync();
  assert.deepEqual([g.row().seen?.mode, g.row().seen?.problem, g.row().seen?.version_applied], ['watch', 'mode_change_failed', 3]);
  // A restart does not begin in a looser mode than the store holds.
  const restarted = await rig({ watch: true, app: g.app, state: g.state, key: g.key, code: null });
  (restarted.gate as unknown as { admissionLog: object }).admissionLog = { append: async () => { throw new Error('disk full'); } };
  await assert.rejects(restarted.client.start(), /admission log/);
  full = false;
  await g.client.sync();
  assert.equal(g.gate.modeOf(catalogPolicy), 'enforce');
  await g.client.sync();
  assert.deepEqual([g.row().seen?.mode, g.row().seen?.problem], ['enforce', undefined]);
});

test('GATE_CONSOLE_HALTS=watch changes nothing while the gate enforces', async () => {
  for (const haltsWatch of [false, true]) {
    const g = await rig({ haltsWatch });
    await g.client.sync();
    // The handle this key had before a rotation is halted. The new one is not.
    const old = 'standing_old_handle_000';
    const t = Math.floor(Date.now() / 1000);
    await g.state.putSessionRecord('catalog-binding:' + bot.thumbprint, { version: 1, forget_after: Number.MAX_SAFE_INTEGER, value: old });
    await g.sessions.apply({ kind: 'key_rotated', handle: old, seq: 1 }, t);
    await g.tell({ halts: [{ target: old, halted: true }] });
    const r = await g.catalog.read(signed());
    assert.deepEqual([r.status, r.body.reason], [403, 'console_halted'], String(haltsWatch));
  }
});

test('a disconnect during an enrolment stands, and the code is spent', async () => {
  for (const during of ['answer', 'write', 'never']) {
    const app = new ExampleConsole();
    const first = await rig({ app, watch: true });
    await first.client.sync();
    const { fetchFn } = wire(app);
    let calls = 0;
    let writes = 0;
    const state = { ...first.state, putSessionRecord: async (...args: Parameters<typeof first.state.putSessionRecord>) => {
      if (during === 'write' && args[0] === 'console' && !writes++) assert.equal(await disconnectConsole(first.state), true);
      return first.state.putSessionRecord(...args);
    } };
    const g = await rig({ app, watch: true, state, key: first.key, fetchFn: (async (url: string, init: RequestInit) => {
      const answer = await fetchFn(url, init);
      if (url.endsWith('/enrol') && !calls++) {
        if (during === 'answer') assert.equal(await disconnectConsole(first.state), true);
        // Another replica's write is no disconnect.
        else if (during === 'never') await first.tell({ rules: { limits: { signed_per_day: 3 } } });
      }
      return answer;
    }) as typeof fetch });
    const status = async () => ((await first.state.getSessionRecord('console', 0))!.value as { status: string }).status;
    await g.client.sync();
    await g.client.sync();
    assert.equal(calls, 1, during);
    assert.equal(await status(), during === 'never' ? 'active' : 'disconnected', during);
    const { codes_sha256: codes } = (await first.state.getSessionRecord('console', 0))!.value as { codes_sha256: string[] };
    assert.equal(codes.length, 2);
  }
});

test('events still queued are sent before the gate stops, within a limit', async () => {
  const g = await rig({ watch: true });
  await g.client.sync();
  g.net.state = 'down';
  await g.catalog.read(signed());
  await g.client.sync();
  g.net.state = 'up';
  assert.equal(await g.client.drain(1000), true);
  assert.equal(g.row().events.size, 1);
  g.net.state = 'hang';
  await g.catalog.read(signed());
  const started = Date.now();
  const open = setInterval(() => undefined, 1000);
  assert.equal(await g.client.drain(200), false);
  clearInterval(open);
  assert.ok(Date.now() - started < 1000);
});

test('a server told to stop finishes requests and sends their events, and waits five seconds at most', async () => {
  const running = async (o: { slow: number; hang?: boolean }) => {
    const app = new ExampleConsole();
    const dir = mkdtempSync(path.join(tmpdir(), 'gate-stop-'));
    let hang = false;
    let asked = (): void => undefined;
    const arrived = new Promise<void>(r => { asked = r; });
    const at = createServer((req, res) => { if (!hang || req.url !== '/events') void app.handle(req, res); });
    const service = createServer((_, res) => { asked(); setTimeout(() => res.end('whole'), o.slow); });
    const free = createServer();
    const [console, upstream, port] = await Promise.all([at, service, free].map(async s => {
      await new Promise<void>(r => s.listen(0, '127.0.0.1', r));
      return (s.address() as AddressInfo).port;
    }));
    await new Promise(r => free.close(r));
    const gate = spawn(process.execPath, [fileURLToPath(new URL('../server.js', import.meta.url))], { stdio: 'ignore', env: {
      PATH: process.env.PATH, GATE_DOMAIN: DOMAIN, GATE_WEB_ONLY: 'true', GATE_WATCH: 'true', GATE_DATA_DIR: dir, PORT: String(port),
      GATE_CONSOLE_URL: `http://127.0.0.1:${console}`, GATE_CONSOLE_CODE: app.newCode(), GATE_UPSTREAM_URL: `http://127.0.0.1:${upstream}` } });
    try {
      const row = () => [...app.gates.values()][0];
      const get = (route: string) => fetch(`http://127.0.0.1:${port}${route}`).then(r => r.text(), () => null);
      while (!row()?.seen && gate.exitCode === null) await sleep(20);
      while (await get('/') === null && gate.exitCode === null) await sleep(20);
      hang = o.hang === true;
      // `fetch` keeps its connection open, as a proxy does.
      const answer = get('/api/x');
      await arrived;
      const told = Date.now();
      gate.kill('SIGTERM');
      assert.deepEqual(await once(gate, 'exit'), [0, null]);
      return { took: Date.now() - told, answer: await answer, events: row()!.events.size };
    } finally {
      gate.kill('SIGKILL');
      for (const s of [at, service]) { s.closeAllConnections(); s.close(); }
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const [quick, slow, never, deaf] = await Promise.all([running({ slow: 50 }), running({ slow: 3000 }), running({ slow: 20_000 }), running({ slow: 50, hang: true })]);
  assert.deepEqual([quick.answer, quick.events], ['whole', 1]);
  assert.ok(quick.took < 2000, `${quick.took} ms`);
  assert.deepEqual([slow.answer, slow.events], ['whole', 1]);
  assert.equal(never.answer, null);
  assert.deepEqual([deaf.answer, deaf.events], ['whole', 0]);
  for (const { took } of [slow, never, deaf]) assert.ok(took < 6000, `${took} ms`);
});

test('a disconnect during the first enrolment stands too, also while the console refuses for now', async () => {
  for (const busy of [false, true]) {
    const app = new ExampleConsole();
    const { fetchFn } = wire(app);
    let calls = 0;
    const g = await rig({ app, watch: true, fetchFn: (async (url: string, init: RequestInit) => {
      if (calls++) return fetchFn(url, init);
      const answer = busy ? new Response('later', { status: 503 }) : await fetchFn(url, init);
      assert.equal(await disconnectConsole(g.state), false);
      return answer;
    }) as typeof fetch });
    for (let i = 0; i < 3; i++) await g.client.sync();
    assert.equal(((await g.state.getSessionRecord('console', 0))!.value as { status: string }).status, 'disconnected', String(busy));
    assert.equal(g.row().seen, undefined);
    // A disconnect with nothing under way does not stop a later gate.
    const fresh = await rig({ app, watch: true });
    await disconnectConsole(fresh.state);
    await fresh.client.sync();
    assert.equal(fresh.row().seen?.version_applied, 0);
  }
});

test('while a policy only watches, its resource refuses a presentation sent again only for an enforced console halt', async () => {
  const requestKey = Buffer.from(JSON.stringify(bot.publicJwk)).toString('base64url');
  const t = Math.floor(Date.now() / 1000);
  for (const [who, watch, expected] of [['operator', true, 'admit'], ['owner', true, 'admit'], ['console opt-out', true, 'admit'], ['console', true, 'respond'],
    ['console by handle', true, 'respond'], ['operator', false, 'respond'], ['owner', false, 'respond'], ['console opt-out', false, 'respond']] as const) {
    const g = await rig({ watch, haltsWatch: who === 'console opt-out' });
    await g.client.sync();
    const token = await g.token();
    const send = () => authorizeRequest(g.gate, g.catalog.policy, signed('/gates/catalog/resource', {
      headers: { 'provian-presentation': token, 'provian-request-key': requestKey } }), { nonceStore: createMemorySeenStore() });
    // Decided elsewhere there is no window, so only the recorded decision names the handle.
    if (who === 'console by handle') assert.equal((await g.gate.decide(g.catalog.policy, token, { requestKeyThumbprint: bot.thumbprint })).decision, 'allow');
    else assert.equal((await send()).outcome, 'admit');
    if (who === 'operator') await g.sessions.operatorHalt(bot.thumbprint, true, 1, t);
    else if (who === 'owner') await g.sessions.apply({ kind: 'owner_halted', handle: HANDLE, seq: 1 }, t);
    else await g.tell({ halts: [{ target: who === 'console by handle' ? HANDLE : bot.thumbprint, halted: true }] });
    const r = await send();
    assert.equal(r.outcome, expected, `${who}, ${watch ? 'watching' : 'enforcing'}`);
    if (r.outcome === 'admit') assert.deepEqual([r.via, r.window, r.decision?.would_have], ['monitor', null, 'block'], who);
  }
});
