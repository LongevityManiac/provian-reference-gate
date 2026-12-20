import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createMemorySeenStore, MemoryPeStore, PE_V2_SCHEMA, peHashOf } from '@provian/agent-sdk';
import { privateKeyToAccount } from 'viem/accounts';
import { observedTurn, disclosureMessage, Gate, generateGateKey, generateRequestKey, signRequest, sha256Tagged, issueEvidenceChallenge,
  executeWithEvidence, signEvidence, evidenceDigest, ServiceJournal, newServiceRef, attestService, presenterCommitment,
  type SignedRequest, type Delegation, type EvidenceRule, type Assignment, type ServiceRequirement,
  type ServiceRegistration, type RequestEvidence, type VerifiedRoles } from '../index.js';
import { counterpartyOnboarding as policy } from '../examples/index.js';
import { DOMAIN, forgeReputationToken, makeIssuer, makePresenter } from '../illustrative/forge.js';
import { establishedPresenter, ILLUSTRATIVE_NOW as NOW } from '../illustrative/presenters.js';

const action = { operation: 'read', resource: 'shipment', digest: sha256Tagged({ shipment: 42 }) };
const measurements = { software: sha256Tagged('v1'), tools: sha256Tagged(['reader']), configuration: sha256Tagged('supervised') };
const validity = { audience: DOMAIN, issued: NOW, expires: NOW + 40 };
const status = () => 'active' as const;

type Runtime = { identity: string; operator: string };
async function setup(t: TestContext, domain = DOMAIN, shared?: {
  journal: ServiceJournal; witness: ReturnType<typeof generateRequestKey>; presenter: ReturnType<typeof makePresenter>
}) {
  const temp = mkdtempSync(join(tmpdir(), 'service-history-'));
  t.after(() => rmSync(temp, { recursive: true, force: true }));
  const dir = join(temp, 'history');
  let now = NOW;
  const clock = () => now;
  const issuer = makeIssuer(), presenter = shared?.presenter ?? makePresenter();
  const gate = await Gate.create({ domain: domain, key: generateGateKey('gate'), jwks: issuer.jwks,
    relayVerify: false, nowSeconds: clock });
  gate.sessions.setFeedHealth({ state: 'fresh', head_generated_at: NOW });
  const witness = shared?.witness ?? generateRequestKey(), root = generateRequestKey(), customer = generateRequestKey();
  const observer = generateRequestKey(), runtimeKey = generateRequestKey();
  const store = new MemoryPeStore('private-device');
  const journal = shared?.journal ?? new ServiceJournal(dir, witness.privateKey, clock, 'create');
  const resume = (checkpoint = journal.checkpoint) =>
    new ServiceJournal(dir, witness.privateKey, clock, { resume: checkpoint });
  const nonceStore = createMemorySeenStore();
  const service = (key = generateRequestKey(), runtime: Runtime = { identity: newServiceRef(), operator: newServiceRef() }) => {
    const registration: ServiceRegistration = { service: newServiceRef(), runtime: runtimeKey.publicJwk, operator: { kind: 'person', ref: newServiceRef() },
      presenter: presenterCommitment(domain, presenter.walletId, presenter.address), audience: domain,
      root: root.publicJwk, witness: witness.publicJwk, initialKey: key.publicJwk, receiver: gate.key.publicJwk };
    return { id: journal.register(registration, runtime), registration, key, runtime };
  };
  function task(s: ReturnType<typeof service>, worker = generateRequestKey(), internal = false) {
    const execution = newServiceRef();
    const first = signEvidence<Delegation>({ ...validity, audience: domain, kind: 'delegation', issuer: root.thumbprint,
      delegate: s.key.publicJwk, operations: ['read','redirect'], resource: action.resource, onward: true, parent: null }, root.privateKey);
    const grant = signEvidence<Delegation>({ ...validity, audience: domain, kind: 'delegation', issuer: s.key.thumbprint, delegate: worker.publicJwk,
      operations: ['read'], resource: action.resource, onward: false, parent: evidenceDigest(first) }, s.key.privateKey);
    const grants = worker === s.key ? [first] : [first, grant];
    const a: Assignment = { task: newServiceRef(), registration: s.id, action, expires: NOW + 30,
      role: internal ? 'internal' : 'direct', caller: worker.thumbprint, grant: internal ? null : evidenceDigest(grants.at(-1)!) };
    const order = attestService('assignment', a, s.key.privateKey);
    const source = { execution, store, measurements, status, ...(internal ? {} : { grants, independentCustomer: { key: customer.publicJwk, operator: newServiceRef() } }) };
    const record = (call: string) => attestService('turn',
      observedTurn(order, execution, [call], source.measurements, now), runtimeKey.privateKey);
    return { execution, record, id: a.task, worker, grants, order, source,
      assign: () => journal.assign(order, source),
      observe: (call: string) => journal.observe(a.task, store, record(call), call) };
  }
  async function turn(call: string) {
    const pe = { schema: PE_V2_SCHEMA, device_id: store.deviceId, pe_id: call, timestamp: now * 1000,
      prev_hash: (await store.head()).last_pe_hash, action_type: 'agent_tool_orchestration',
      metadata: { source: 'transcript', capture_unit: 'model_response',
        turn_id: 'tc:' + createHash('sha256').update(call).digest('hex'), private: 'never disclose transcript' } };
    const result = await store.append({ ...pe, pe_hash: peHashOf(pe) }, { recordedAtMs: now * 1000 });
    assert(result.ok && !result.replay);
  }
  async function present(job: ReturnType<typeof task>, fresh = true, wallet = presenter, bound = job.worker) {
    const c = fresh ? await gate.issueChallenge(policy) : null;
    const token = c && await forgeReputationToken({ issuer, presenter: wallet, nowSeconds: now, facts: { ...establishedPresenter().facts },
      challenge: { audience: c.audience, challenge: c.challenge, expiresAt: c.expiresAt as number, predicates: c.predicates ?? [],
        requester: { type: 'domain', id: domain } },
      extraPayload: { session_content: 'clean', standing_handle: 'handle_evidence_1000', request_key_thumbprint: bound.thumbprint } });
    const raw: SignedRequest = { method: 'GET', authority: domain, path: '/shipment/42', headers: token ? {
      'Provian-Presentation': token, 'Provian-Request-Key': Buffer.from(JSON.stringify(job.worker.publicJwk)).toString('base64url'),
    } : {} };
    const req = { ...raw, headers: signRequest(raw, { privateKey: job.worker.privateKey, keyid: job.worker.thumbprint, created: now }) };
    const challenge = issueEvidenceChallenge(gate, policy, req, action);
    const config = (facts = measurements) => signEvidence({ ...validity, audience: domain, issued: now, kind: 'configuration' as const,
      challenge: evidenceDigest(challenge), measured: now, facts }, observer.privateKey);
    const evidence: RequestEvidence = { challenge, grants: job.grants, configuration: config() };
    const rule: EvidenceRule = { delegation: { root: root.publicJwk }, status,
      configuration: { witness: observer.publicJwk, expected: measurements, maxAgeSeconds: 5 } };
    return { req, evidence, rule, config, history: () => journal.present(job.id, challenge) };
  }
  let dispatches = 0;
  const run = (s: ReturnType<typeof service>, job: ReturnType<typeof task>, input: Awaited<ReturnType<typeof present>>,
    proof: unknown, overrides: Partial<ServiceRequirement> = {}, human = false) =>
    executeWithEvidence(gate, policy, input.req, { nonceStore, evidence: input.evidence, rule: () => input.rule, action: () => action,
      ...(human ? { requireHumanApproval: true as const } : {}),
      service: { proof, requirement: () => ({ registration: s.registration, task: job.id, current: journal.current,
        accept: f => f.coverage === 'no_known_gaps', ...overrides }) } }, (_, roles: VerifiedRoles) => {
          dispatches++;
          return roles.service?.registration;
        });
  return { gate, service, task, turn, present, run, journal, resume, witness, customer, presenter, store, dir, root,
    count: () => dispatches, advance: (seconds: number) => { now += seconds; } };
}

test('same device and wallet, isolated histories, adverse outcomes, no relabeling or new PE', async t => {
  const x = await setup(t);
  const one = x.service(), two = x.service();
  const a = x.task(one), b = x.task(two);
  await x.turn('old');
  await a.assign(); await b.assign();
  await assert.rejects(a.observe('old'), /prior_or_missing/);
  await x.turn('finance');
  await assert.rejects(x.journal.observe(b.id, x.store, a.record('finance'), 'finance'), /execution_mismatch/);
  await assert.rejects(x.journal.observe(a.id, x.store, a.record('other'), 'finance'), /turn_mismatch/);
  await assert.rejects(x.journal.observe(a.id, x.store, attestService('turn', a.record('finance').value,
    a.worker.privateKey), 'finance'), /service_signature/);
  const ref = await a.observe('finance');
  await assert.rejects(b.observe('finance'), /already_attributed/);
  const receipt = { reference: ref, outcome: 'accepted' as const };
  assert.throws(() => x.journal.outcome(a.id, attestService('result', receipt, a.worker.privateKey)), /signature/);
  x.journal.outcome(a.id, attestService('result', receipt, x.customer.privateKey));
  await x.turn('software');
  await b.observe('software');
  assert.throws(() => x.journal.outcome(b.id, attestService('result', receipt, x.customer.privateKey)), /outcome_invalid/);
  x.journal.close(b.id, 'failed');
  const head = await x.store.head();
  const checkpoint = x.journal.checkpoint;
  const restarted = x.resume();
  assert.equal(restarted.facts(one.id, 'read', 'direct').lifetime.accepted, 1);
  assert.equal(restarted.facts(two.id, 'read', 'direct').lifetime.accepted, 0);
  assert.equal(restarted.facts(two.id, 'read', 'direct').lifetime.failed, 1);
  assert.equal(restarted.facts(one.id, 'redirect', 'direct').lifetime.assigned, 0);
  x.journal.outcome(a.id, attestService('result', { reference: ref, outcome: 'disputed' }, x.customer.privateKey));
  assert.equal(x.journal.facts(one.id, 'read', 'direct').lifetime.accepted, 0);
  assert.equal(x.journal.facts(one.id, 'read', 'direct').lifetime.disputed, 1);
  assert.equal(head.count, 3);
  assert.deepEqual(await x.store.head(), head);
  assert.throws(() => x.resume(checkpoint), /checkpoint/);
  const path = join(x.dir, readdirSync(x.dir).sort()[1]!);
  writeFileSync(path, readFileSync(path, 'utf8').replace(/"at":\d+/, '"at":1'));
  assert.throws(() => x.resume(), /integrity/);
});

test('narrow direct worker can reuse only its own service window with fresh evidence', async t => {
  const x = await setup(t), s = x.service(), job = x.task(s);
  await job.assign();
  const p = await x.present(job);
  const proof = p.history();
  assert.doesNotMatch(JSON.stringify(proof), /private-device|never disclose transcript|wallet_aw_test/);
  const first = await x.run(s, job, p, proof);
  assert(first.executed, JSON.stringify(first));
  assert.equal(first.result, s.id);
  assert.equal(first.via, 'presentation');
  const later = await x.present(job, false);
  assert.equal((await x.run(s, job, later, proof)).executed, false);
  const reuse = await x.run(s, job, later, later.history());
  assert(reuse.executed && reuse.via === 'window');
  const other = x.service(), wrong = x.task(other, job.worker);
  await wrong.assign();
  const second = await x.present(wrong, false);
  assert.deepEqual(await x.run(other, wrong, second, second.history()), { executed: false, reason: 'service_session' });
  const secondWorker = x.task(s);
  await secondWorker.assign();
  const unsigned = await x.present(secondWorker, false);
  assert.equal((await x.run(s, secondWorker, unsigned, unsigned.history())).executed, false);
  const mismatch = await x.present(secondWorker, true, x.presenter, job.worker);
  assert.equal((await x.run(s, secondWorker, mismatch, mismatch.history())).executed, false);
  const authorized = await x.present(secondWorker);
  assert((await x.run(s, secondWorker, authorized, authorized.history())).executed);
  const stale = await x.present(secondWorker, false), old = stale.history();
  x.journal.close(secondWorker.id, 'revoked');
  assert.equal((await x.run(s, secondWorker, stale, old)).executed, false);
  assert.equal(x.count(), 3);
});

test('two independent receivers, same witnessed service, explicit scoped sharing, no transferred login', async t => {
  const x = await setup(t), original = x.service();
  const a = x.task(original);
  await a.assign();
  const first = await x.present(a);
  assert((await x.run(original, a, first, first.history())).executed);
  await x.turn('carrier-one');
  const reference = await a.observe('carrier-one');
  x.journal.outcome(a.id, attestService('result', { reference, outcome: 'accepted' }, x.customer.privateKey));
  const bad = x.task(original);
  await bad.assign(); await x.turn('failed'); await bad.observe('failed');
  x.journal.close(bad.id, 'failed');
  const y = await setup(t, 'second.example', x);
  const alias = y.service(generateRequestKey(), original.runtime);
  const unrelated = y.service(), stranger = y.task(unrelated);
  await stranger.assign();
  assert.throws(() => y.journal.disclosure(original.id, stranger.id), /continuity/);
  const changed = y.service(generateRequestKey(), { ...original.runtime, operator: newServiceRef() });
  const takeover = y.task(changed);
  await takeover.assign();
  assert.throws(() => y.journal.disclosure(original.id, takeover.id), /continuity/);
  const b = y.task(alias);
  await b.assign();
  const ask = await y.present(b);
  assert.equal(ask.history().value.facts.priorAudience, undefined);
  const scope = y.journal.disclosure(original.id, b.id);
  const signed = attestService('disclosure', scope, original.key.privateKey);
  const account = privateKeyToAccount(`0x${x.presenter.privateKeyHex}`);
  const wallet = x.presenter.walletId;
  const signature = await account.signMessage({ message: disclosureMessage(scope) });
  await assert.rejects(y.journal.authorizeDisclosure(signed, wallet, account.address,
    await account.signMessage({ message: 'other' })), /consent/);
  await assert.rejects(y.journal.authorizeDisclosure(attestService('disclosure', scope, alias.key.privateKey),
    wallet, account.address, signature), /signature/);
  await y.journal.authorizeDisclosure(signed, wallet, account.address, signature);
  const proof = ask.history();
  assert.equal(proof.value.facts.lifetime.accepted, 0);
  assert.equal(proof.value.facts.priorAudience?.lifetime.accepted, 1);
  assert.equal(proof.value.facts.priorAudience?.lifetime.failed, 1);
  for (const secret of [original.id, original.key.thumbprint, reference, DOMAIN, signature, wallet, a.id]) {
    assert(!JSON.stringify(proof).includes(secret));
  }
  assert.equal((await y.run(alias, b, first, proof)).executed, false);
  assert((await y.run(alias, b, ask, proof, { accept: f => f.priorAudience?.lifetime.accepted === 1 })).executed);
  const reuse = await y.present(b, false);
  const previous = reuse.history();
  x.journal.outcome(a.id, attestService('result', { reference, outcome: 'disputed' }, x.customer.privateKey));
  assert.throws(() => reuse.history(), /prior_history_changed/);
  assert.equal((await y.run(alias, b, reuse, previous)).executed, false);
  assert.equal(y.count(), 1);
});

test('internal helpers are neither independent customers nor direct callers', async t => {
  const x = await setup(t), s = x.service();
  const parent = x.task(s, s.key);
  await parent.assign();
  for (let i = 0; i < 30; i++) {
    const job = x.task(s, generateRequestKey(), true);
    await job.assign();
    await x.turn('helper-' + i);
    const reference = await job.observe('helper-' + i);
    assert.throws(() => x.journal.outcome(job.id,
      attestService('result', { reference, outcome: 'accepted' }, x.customer.privateKey)), /external_outcome/);
    assert.equal(x.journal.current(s.id, job.id, NOW), null);
    if (!i) {
      const attempted = await x.present(job);
      assert.throws(() => attempted.history(), /task_inactive/);
    }
  }
  assert.equal(x.journal.facts(s.id, 'read', 'internal').lifetime.observed, 30);
  const p = await x.present(parent);
  assert.equal(p.history().value.facts.lifetime.assigned, 1);
  assert.equal(p.history().value.facts.lifetime.observed, 0);
  assert((await x.run(s, parent, p, p.history())).executed);
  const job = x.task(s);
  for (const k of [s.key, x.root, job.worker, x.witness]) {
    await assert.rejects(x.journal.assign(job.order, { ...job.source, independentCustomer: { key: k.publicJwk, operator: newServiceRef() } }), /independent/);
  }
  await assert.rejects(x.journal.assign(job.order, { ...job.source,
    independentCustomer: { key: x.customer.publicJwk, operator: s.runtime.operator } }), /independent/);
  await assert.rejects(x.journal.assign(job.order, { ...job.source, status: () => 'unknown' }), /inactive/);
  await assert.rejects(x.journal.assign(job.order, { ...job.source, grants: parent.grants }), /grant/);
  const wrong = { ...job.order.value, action: { ...action, operation: 'redirect' } };
  await assert.rejects(x.journal.assign(attestService('assignment', wrong, s.key.privateKey), job.source), /scope/);
  assert.equal(x.count(), 1);
});

test('unrelated presenter, grant, service, task, missing status, absent approval and untrusted evidence fail closed', async t => {
  const x = await setup(t), s = x.service(), job = x.task(s);
  await job.assign();
  const stranger = await x.present(job, true, makePresenter());
  assert.deepEqual(await x.run(s, job, stranger, stranger.history()), { executed: false, reason: 'service_presenter' });
  const p = await x.present(job), proof = p.history();
  const attempt = (options: Partial<ServiceRequirement>) => x.run(s, job, p, proof, options);
  assert.equal((await attempt({ current: () => null })).executed, false);
  assert.equal((await attempt({ task: newServiceRef() })).executed, false);
  assert.equal((await attempt({ registration: x.service().registration })).executed, false);
  assert.equal((await attempt({ accept: () => false })).executed, false);
  assert.equal((await x.run(s, job, p, null)).executed, false);
  assert.equal((await x.run(s, job, p, attestService('history', proof.value, s.key.privateKey))).executed, false);
  const fabricated = structuredClone(proof);
  fabricated.value.facts.lifetime.accepted++;
  assert.equal((await x.run(s, job, p, fabricated)).executed, false);
  const alternate = x.task(s, job.worker);
  const unrelated = { ...p, evidence: { ...p.evidence, grants: [job.grants[0]!, alternate.grants[1]!] } };
  const g = alternate.grants[1]!;
  unrelated.evidence.grants[1] = signEvidence({ ...g.statement, expires: NOW + 39 }, s.key.privateKey);
  assert.deepEqual(await x.run(s, job, unrelated, proof), { executed: false, reason: 'service_assignment' });
  assert.equal((await x.run(s, job, p, proof, {}, true)).executed, false);
  assert.equal(x.count(), 0);
});

test('lost coverage, missing results and withdrawal between admission and dispatch remain visible', async t => {
  const x = await setup(t), s = x.service();
  const lost = x.task(s), job = x.task(s);
  await lost.assign(); await job.assign();
  const p = await x.present(job), old = p.history();
  x.journal.gap(s.id);
  assert.equal((await x.run(s, job, p, old)).executed, false);
  assert.equal(p.history().value.facts.coverage, 'partial');
  assert.equal(p.history().value.facts.lifetime.unresolved, 2);
  assert.deepEqual(await x.run(s, job, p, p.history()), { executed: false, reason: 'service_policy' });
  let reads = 0;
  const stale = await x.run(s, job, p, p.history(), { accept: () => true,
    current: (...args) => ++reads === 1 ? x.journal.current(...args) : null });
  assert.equal(reads, 2);
  assert.deepEqual(stale, { executed: false, reason: 'service_stale' });
  assert.equal(x.count(), 0);
  x.advance(31);
  assert.equal(x.journal.facts(s.id, 'read', 'direct').lifetime.gaps, 3);
  assert.throws(p.history, /task_inactive/);
});

test('configuration drift separates history, and service succession requires both signatures', async t => {
  const x = await setup(t), s = x.service(), a = x.task(s);
  await a.assign(); await x.turn('baseline'); await a.observe('baseline');
  const p = await x.present(a), old = p.history();
  const changed = { ...measurements, configuration: sha256Tagged('different supervision') };
  const drift = { ...p, rule: { ...p.rule, configuration: { ...p.rule.configuration!, expected: changed } },
    evidence: { ...p.evidence, configuration: p.config(changed) } };
  assert.equal((await x.run(s, a, drift, old)).executed, false);
  const b = x.task(s);
  await x.journal.assign(b.order, { ...b.source, measurements: changed });
  assert.equal((await x.run(s, a, p, old)).executed, false);
  const f = x.journal.facts(s.id, 'read', 'direct');
  assert.equal(f.changes, 1);
  assert.equal(f.lifetime.observed, 1);
  assert.equal(f.currentConfiguration.observed, 0);
  await x.turn('drifted');
  await assert.rejects(b.observe('drifted'), /runtime_changed/);
  const next = generateRequestKey();
  const succession = { registration: s.id, previous: s.key.thumbprint, next: next.publicJwk, head: x.journal.head(s.id).head };
  const original = attestService('succession', succession, s.key.privateKey);
  const replacement = attestService('succession', succession, next.privateKey);
  assert.throws(() => x.journal.rotate(original, original), /signature/);
  assert.throws(() => x.journal.rotate(replacement, replacement), /signature/);
  x.journal.rotate(original, replacement);
  assert.throws(() => x.journal.rotate(original, replacement), /signature/);
  assert.throws(() => x.service(s.key), /key_reuse/);
  assert.equal(x.journal.current(s.id, b.id, NOW), null);
  await assert.rejects(x.task(s).assign(), /signature/);
  const continued = { ...s, key: next };
  const c = x.task(continued);
  await c.assign();
  const fresh = await x.present(c);
  assert.equal(fresh.history().value.facts.lifetime.observed, 1);
  assert.equal(x.resume().head(s.id).serviceKey, next.thumbprint);
  assert((await x.run(continued, c, fresh, fresh.history())).executed);
});

test('revoked grant, changed task, expired authority and stale journal cannot reuse a valid login', async t => {
  const x = await setup(t), s = x.service(), job = x.task(s);
  await job.assign();
  const initial = await x.present(job);
  assert((await x.run(s, job, initial, initial.history())).executed);
  const r = await x.present(job, false);
  const proof = r.history();
  const other = await setup(t, 'unrelated.example');
  assert.throws(() => x.journal.present(job.id, issueEvidenceChallenge(other.gate, policy, r.req, action)), /service_challenge/);
  assert.throws(() => x.journal.present(job.id, issueEvidenceChallenge(x.gate, policy, r.req,
    { ...action, digest: sha256Tagged({ shipment: 43 }) })), /service_challenge/);
  for (const state of ['revoked', 'unknown'] as const) {
    const changed = { ...r, rule: { ...r.rule, status: () => state } };
    assert.equal((await x.run(s, job, changed, proof)).executed, false);
  }
  const latest = x.resume();
  latest.close(job.id, 'revoked');
  assert.throws(() => x.journal.current(s.id, job.id, NOW), /journal_stale/);
  assert.equal((await x.run(s, job, r, proof)).executed, false);
  assert.equal(x.count(), 1);
});

test('an assignment cannot smuggle transcript content, and ageing unknowns invalidate a signed summary', async t => {
  const x = await setup(t), s = x.service(), missing = x.task(s), job = x.task(s);
  const extras = { ...missing.order.value, transcript: 'private' };
  await assert.rejects(x.journal.assign(attestService('assignment', extras, s.key.privateKey), missing.source), /service_shape/);
  const brief = { ...missing.order.value, expires: NOW + 1 };
  await x.journal.assign(attestService('assignment', brief, s.key.privateKey), missing.source);
  await job.assign();
  const p = await x.present(job), before = p.history();
  assert.equal(before.value.facts.coverage, 'no_known_gaps');
  assert.equal(before.value.facts.lifetime.unresolved, 2);
  x.advance(2);
  assert.equal(p.history().value.facts.coverage, 'partial');
  assert.deepEqual(await x.run(s, job, p, before), { executed: false, reason: 'service_stale' });
  assert.equal(x.count(), 0);
});

test('direct calls need current evidence again even when the HTTP window and issuer remain valid', async t => {
  const x = await setup(t), s = x.service(), j = x.task(s);
  await j.assign();
  const p = await x.present(j);
  assert((await x.run(s, j, p, p.history())).executed);
  const reuse = await x.present(j, false);
  const proof = reuse.history();
  x.advance(5);
  assert.deepEqual(await x.run(s, j, reuse, proof), { executed: false, reason: 'configuration_freshness' });
  const current = await x.present(j, false);
  const next = current.history();
  x.advance(25);
  assert.equal(x.journal.current(s.id, j.id, NOW + 30), null);
  assert.equal((await x.run(s, j, current, next)).executed, false);
  assert.throws(current.history, /task_inactive/);
  assert.equal(x.count(), 1);
});
