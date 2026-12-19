/** Two agents, a company, an individual authorizer and independent witnesses. Offline only. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createMemorySeenStore } from '@provian/agent-sdk';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { Gate, generateGateKey, generateRequestKey, EvidenceStatusBook, verifyEvidenceChallenge, witnessConfiguration, signRequest, sha256Tagged, issueEvidenceChallenge,
  executeWithEvidence, signEvidence, evidenceDigest, type SignedRequest, type GatePolicy,
  type Delegation, type RequestEvidence, type EvidenceRule, type ReceiverAction, type GateAction } from '../index.js';
import { counterpartyOnboarding } from '../examples/index.js';
import { DOMAIN, forgeReputationToken, makeIssuer, makePresenter } from '../illustrative/forge.js';
import { forgeApprovalReceipt } from '../illustrative/approval-fixture.js';
import { establishedPresenter, ILLUSTRATIVE_NOW as NOW } from '../illustrative/presenters.js';

const target = { operation: 'publish', resource: 'timetable', digest: sha256Tagged(JSON.stringify({ build: 17 })) };
const operator = { kind: 'organization', ref: 'railway' } as const;
const authorizer = { kind: 'person', ref: 'engineer' } as const;
const facts = { software: sha256Tagged('v1'), tools: sha256Tagged(['compiler']), configuration: sha256Tagged('restricted') };
const validity = { audience: DOMAIN, issued: NOW, expires: NOW + 45 };
const device = { bound: true, scheme: 'tpm2_quote', non_exportability: 'attested', device_ref: 'devref_evidence_0001',
  continuity_days: 12, witnessed_share_bps: 10_000, bound_via: 'existing_device' };

async function fixture(policy: GatePolicy = counterpartyOnboarding) {
  let now = NOW;
  const issuer = makeIssuer(), presenter = makePresenter();
  const gate = await Gate.create({ domain: DOMAIN, key: generateGateKey('k1'), jwks: issuer.jwks,
    relayVerify: false, nowSeconds: () => now });
  gate.sessions.setFeedHealth({ state: 'fresh', head_generated_at: NOW });
  const root = generateRequestKey(), middle = generateRequestKey(), client = generateRequestKey();
  const registry = generateRequestKey(), engineer = generateRequestKey(), observer = generateRequestKey();
  const nonceStore = createMemorySeenStore();
  const revoked = new Set<string>();
  const rule: EvidenceRule = {
    operator: { principal: operator, witness: registry.publicJwk },
    authorizer: { principal: authorizer, key: engineer.publicJwk },
    delegation: { root: root.publicJwk },
    configuration: { witness: observer.publicJwk, expected: facts, maxAgeSeconds: 5 },
    status: ref => revoked.has(ref.digest) ? 'revoked' : 'active',
  };
  const token = async () => {
    const c = await gate.issueChallenge(policy);
    return forgeReputationToken({ issuer, presenter, nowSeconds: now, facts: { ...establishedPresenter().facts },
      challenge: { audience: c.audience, challenge: c.challenge, expiresAt: c.expiresAt as number, predicates: c.predicates ?? [],
        requester: { type: 'domain', id: DOMAIN } },
      extraPayload: { session_content: 'clean', standing_handle: 'handle_evidence_1000', device, request_key_thumbprint: client.thumbprint } });
  };
  const request = async (fresh = true) => {
    const req: SignedRequest = { method: 'POST', authority: DOMAIN, path: '/timetable', body: 'build 17', headers: fresh ? {
      'Provian-Presentation': await token(), 'Provian-Request-Key': Buffer.from(JSON.stringify(client.publicJwk)).toString('base64url'),
    } : {} };
    return { ...req, headers: signRequest(req, { privateKey: client.privateKey, keyid: client.thumbprint, created: now }) };
  };
  function chain(first: Partial<Delegation> = {}, last: Partial<Delegation> = {}) {
    const grant = signEvidence({ ...validity, kind: 'delegation', issuer: root.thumbprint, delegate: middle.publicJwk,
      parent: null, resource: target.resource, operations: ['publish', 'read'], onward: true, ...first }, root.privateKey);
    return [grant, signEvidence({ ...validity, kind: 'delegation', issuer: middle.thumbprint, parent: evidenceDigest(grant),
      resource: target.resource, operations: ['publish'], delegate: client.publicJwk, onward: false, ...last }, middle.privateKey)];
  }
  const evidence = (req: SignedRequest): RequestEvidence => {
    const signed = issueEvidenceChallenge(gate, policy, req, target);
    const challenge = evidenceDigest(signed);
    return { challenge: signed, grants: chain(),
      operator: signEvidence({ ...validity, kind: 'operator', subject: client.thumbprint, principal: operator }, registry.privateKey),
      authorization: signEvidence({ ...validity, issued: now, kind: 'authorization', principal: authorizer, challenge }, engineer.privateKey),
      configuration: signEvidence({ ...validity, issued: now, kind: 'configuration', challenge, measured: now, facts }, observer.privateKey) };
  };
  let executions = 0;
  const run = (req: SignedRequest, proof: unknown, rules = rule, action: () => ReceiverAction = () => target,
    approval?: { action: GateAction; receipt: unknown }) =>
    executeWithEvidence(gate, policy, req, { evidence: proof, rule: () => rules, action, nonceStore, ...(approval ? { approval } : {}) },
      actual => { executions++; return actual.digest; });
  return { gate, nonceStore, issuer, token, request, evidence, run, chain, rule, client, engineer, observer, registry, root, revoked,
    executions: () => executions, advance: (seconds: number) => { now += seconds; } };
}

test('independent roles and a narrowing chain admit only the exact signed request, once', async () => {
  const s = await fixture(), req = await s.request(), e = s.evidence(req);
  assert.deepEqual(await s.run(req, e), { executed: true, via: 'presentation', result: target.digest,
    roles: { operator, authorizer, delegationDepth: 2, expires: NOW + 5, measuredAt: NOW } });
  assert.deepEqual(await s.run(req, e).then(r => r.executed ? null : r.reason), 'signature_nonce_replayed');
  const next = await s.request(false);
  assert.equal((await s.run(next, e)).executed, false);
  assert.equal((await s.run(next, s.evidence(next))).executed, true);
  assert.equal(s.executions(), 2);
});

test('beneficiary cannot supply either missing role, or substitute an untrusted or self-issued relationship', async () => {
  const s = await fixture(), req = await s.request(), e = s.evidence(req);
  const { operator: op, authorization, ...rest } = e;
  assert.ok(op && authorization);
  for (const bad of [null, {}, { ...rest, operator: op }, { ...rest, authorization },
    { ...e, operator: signEvidence({ ...op.statement, principal: authorizer }, s.registry.privateKey) },
    { ...e, authorization: signEvidence({ ...authorization.statement, principal: operator }, s.engineer.privateKey) },
    { ...e, operator: signEvidence(op.statement, s.client.privateKey) },
    { ...e, authorization: signEvidence(authorization.statement, s.client.privateKey) },
    { ...e, extra: 'unrequested' }]) assert.equal((await s.run(req, bad)).executed, false);
  assert.equal(s.executions(), 0);
  const reversed = { challenge: e.challenge,
    operator: signEvidence({ ...op.statement, principal: authorizer }, s.registry.privateKey),
    authorization: signEvidence({ ...authorization.statement, principal: operator }, s.engineer.privateKey) };
  const r = await s.run(req, reversed, { status: s.rule.status, operator: { principal: authorizer, witness: s.registry.publicJwk },
    authorizer: { principal: operator, key: s.engineer.publicJwk } });
  assert.ok(r.executed && r.roles.operator?.kind === 'person' && r.roles.authorizer?.kind === 'organization');
});

test('every grant must cover this recipient, agent, resource, operation, parent and interval', async () => {
  const s = await fixture(), req = await s.request(), e = s.evidence(req);
  for (const grants of [[], s.chain({ onward: false }), s.chain({ audience: 'elsewhere.example' }),
    s.chain({ issued: NOW + 1 }), s.chain({ expires: NOW }), s.chain({}, { expires: NOW + 46 }),
    s.chain({}, { issued: NOW - 1 }), s.chain({}, { parent: null }), s.chain({}, { resource: 'billing' }),
    s.chain({}, { operations: ['read'] }), s.chain({}, { operations: ['publish', 'delete'] }),
    s.chain({}, { delegate: s.root.publicJwk }), s.chain({}, { delegate: generateRequestKey().publicJwk }),
    s.chain({}, { issuer: s.root.thumbprint }), s.chain().reverse()]) {
    assert.equal((await s.run(req, { ...e, grants })).executed, false);
  }
  assert.equal(s.executions(), 0);
});

test('current status for every link is mandatory on reuse, including a previously decided presentation', async () => {
  const s = await fixture(), req = await s.request(), e = s.evidence(req);
  assert.ok((await s.run(req, e)).executed);
  for (const item of e.grants!) {
    s.revoked.add(evidenceDigest(item));
    const next = await s.request(false);
    assert.deepEqual(await s.run(next, s.evidence(next)), { executed: false, reason: 'evidence_revoked' });
    s.revoked.clear();
  }
  const next = await s.request(false);
  for (const status of [() => 'unknown' as const, () => { throw Error('offline'); }]) {
    assert.deepEqual(await s.run(next, s.evidence(next), { ...s.rule, status }), { executed: false, reason: 'evidence_status_unknown' });
  }
  const replay = { ...req, headers: signRequest(req, { privateKey: s.client.privateKey, keyid: s.client.thumbprint, created: NOW }) };
  s.revoked.add(evidenceDigest(e.grants![0]!));
  assert.deepEqual(await s.run(replay, s.evidence(replay)), { executed: false, reason: 'evidence_revoked' });
  assert.equal(s.executions(), 1);
});

test('configuration issuer, exact facts, challenge, age and independent witness are required', async () => {
  const s = await fixture(), req = await s.request(), e = s.evidence(req);
  const c = e.configuration!.statement;
  for (const change of [{ challenge: 'unrelated' }, { measured: NOW + 1 }, { measured: NOW - 1 },
    { facts: { ...facts, tools: sha256Tagged(['new tool']) } }, { facts: { software: facts.software } },
    { facts: { ...facts, private: 'oversharing' } }]) {
    assert.equal((await s.run(req, { ...e, configuration: signEvidence({ ...c, ...change }, s.observer.privateKey) })).executed, false);
  }
  for (const k of [s.client, s.engineer, s.root]) {
    const self = { ...e, configuration: signEvidence(c, k.privateKey) };
    assert.equal((await s.run(req, self, { ...s.rule, configuration: { ...s.rule.configuration!, witness: k.publicJwk } })).executed, false);
  }
  s.advance(5);
  assert.deepEqual(await s.run(req, e), { executed: false, reason: 'configuration_freshness' });
  assert.equal(s.executions(), 0);
});

test('revocation, expiry, configuration or artifact change during admission stops execution', async () => {
  for (const failure of ['revoked', 'expired', 'config', 'artifact']) {
    const s = await fixture(), req = await s.request(), e = s.evidence(req);
    let reads = 0;
    const action = () => {
      if (++reads === 2) {
        if (failure === 'revoked') s.revoked.add(evidenceDigest(e.grants![0]!));
        if (failure === 'expired') s.advance(5);
        if (failure === 'config') s.revoked.add(evidenceDigest(e.configuration!));
        if (failure === 'artifact') return { ...target, digest: sha256Tagged({ build: 18 }) };
      }
      return target;
    };
    assert.equal((await s.run(req, e, s.rule, action)).executed, false);
    assert.equal(reads, 2);
    assert.equal(s.executions(), 0);
  }
});

test('optional grant-only check still requires the signed request and a live gate session', async () => {
  const s = await fixture(), req = await s.request();
  const grants = s.chain({}, { expires: NOW + 2 });
  const proof = (r: SignedRequest) => ({ challenge: s.evidence(r).challenge, grants });
  const rule = { delegation: s.rule.delegation!, status: s.rule.status };
  assert.equal((await s.run({ ...req, body: 'build 18' }, proof(req), rule)).executed, false);
  assert.equal((await s.run(req, proof(req), rule)).executed, true);
  const next = await s.request(false);
  s.gate.sessions.setFeedHealth({ state: 'stale', reason: 'offline' });
  assert.equal((await s.run(next, proof(next), rule)).executed, false);
  s.advance(2);
  const later = await s.request(false);
  assert.deepEqual(await s.run(later, proof(later), rule), { executed: false, reason: 'evidence_expired' });
  assert.equal(s.executions(), 1);
});

test('separate authorization cannot replace or widen an exact, single-use human approval', async () => {
  for (const matches of [true, false]) {
    const p: GatePolicy = { ...counterpartyOnboarding, stepUp: () => ['release_requires_review'],
      stepUpAction: () => ({ text: 'Release timetable 17', fields: { action_digest: sha256Tagged(matches ? target : { ...target, resource: 'other' }) } }) };
    const s = await fixture(p);
    const first = await s.gate.decide(p, await s.token());
    assert.equal(first.decision, 'block');
    const action = first.step_up!.action as GateAction;
    const receipt = await forgeApprovalReceipt(s.issuer, action, [privateKeyToAccount(generatePrivateKey())]);
    const unapproved = await s.request();
    assert.equal((await s.run(unapproved, s.evidence(unapproved))).executed, false);
    const req = await s.request();
    const result = await s.run(req, s.evidence(req), s.rule, () => target, { action, receipt });
    assert.equal(result.executed, matches, JSON.stringify(result));
    const again = await s.request();
    assert.equal((await s.run(again, s.evidence(again), s.rule, () => target, { action, receipt })).executed, false);
    assert.equal(s.executions(), Number(matches));
  }
});

test('a witness checks the receiver, request key, target and challenge lifetime before disclosure', async () => {
  const s = await fixture(), req = await s.request(), c = s.evidence(req).challenge;
  const key = s.gate.key.publicJwk;
  assert.equal(verifyEvidenceChallenge(c, DOMAIN, key, s.client.thumbprint, target, NOW), true);
  assert.equal(verifyEvidenceChallenge(c, DOMAIN, key, s.root.thumbprint, target, NOW), false);
  assert.equal(verifyEvidenceChallenge(c, DOMAIN, key, s.client.thumbprint, target, c.statement.expires), false);
  assert.equal(verifyEvidenceChallenge(c, DOMAIN, key, s.client.thumbprint, { ...target, operation: 'delete' }, NOW), false);
  assert.equal(verifyEvidenceChallenge(c, DOMAIN, s.client.publicJwk, s.client.thumbprint, target, NOW), false);
});

test('pinned status source, expiry, outage, withdrawal and older active responses on an existing session', async () => {
  const s = await fixture(), req = await s.request(), grants = s.chain();
  const authority = generateRequestKey();
  let online = true;
  const book = new EvidenceStatusBook(DOMAIN, 3, () => online ? authority.publicJwk : null);
  const rule = { delegation: s.rule.delegation!, status: book.status };
  const run = (r: SignedRequest) => s.run(r, { challenge: s.evidence(r).challenge, grants }, rule);
  const references = grants.map(g => ({ issuer: g.statement.issuer, kind: g.statement.kind, digest: evidenceDigest(g) }));
  const updates = references.map(reference => ({ ...validity, kind: 'status', state: 'active', reference } as const));
  assert.deepEqual(await run(req), { executed: false, reason: 'evidence_status_unknown' });
  assert.throws(() => book.update(signEvidence(updates[0]!, s.client.privateKey), NOW), /signature/);
  for (const u of updates) book.update(signEvidence(u, authority.privateKey), NOW);
  assert.equal((await run(req)).executed, true);
  online = false;
  assert.equal((await run(await s.request(false))).executed, false);
  online = true;
  s.advance(3);
  assert.deepEqual(await run(await s.request(false)), { executed: false, reason: 'evidence_status_unknown' });
  for (const u of updates) book.update(signEvidence({ ...u, issued: NOW + 3 }, authority.privateKey), NOW + 3);
  assert.equal((await run(await s.request(false))).executed, true);
  const current = { ...updates[0]!, issued: NOW + 3 };
  book.update(signEvidence({ ...current, state: 'revoked' }, authority.privateKey), NOW + 3);
  assert.throws(() => book.update(signEvidence(current, authority.privateKey), NOW + 3), /rollback/);
  assert.deepEqual(await run(await s.request(false)), { executed: false, reason: 'evidence_revoked' });
  assert.equal(s.executions(), 2);
});

test('a separate observer measures the permitted build and the resource rechecks its actual bytes on dispatch', async t => {
  const { mkdtempSync, writeFileSync, readFileSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const dir = mkdtempSync(join(tmpdir(), 'gate-evidence-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'timetable.json');
  writeFileSync(file, JSON.stringify({ build: 17 }));
  const s = await fixture();
  const digest = () => sha256Tagged(readFileSync(file, 'utf8'));
  const rule: EvidenceRule = { status: s.rule.status, configuration: {
    witness: s.observer.publicJwk, expected: { software: target.digest }, maxAgeSeconds: 4 } };
  const measure = () => ({ software: digest() });
  const witness = { receiver: { domain: DOMAIN, key: s.gate.key.publicJwk }, subject: s.client.thumbprint,
    privateKey: s.observer.privateKey, nowSeconds: () => NOW, measure };
  for (const change of [false, true]) {
    const req = await s.request(!change);
    const challenge = issueEvidenceChallenge(s.gate, counterpartyOnboarding, req, target);
    const configuration = witnessConfiguration(witness, challenge, target);
    assert.ok(!JSON.stringify(configuration).includes('build'));
    assert.throws(() => witnessConfiguration({ ...witness, subject: s.root.thumbprint }, challenge, target), /challenge/);
    let count = 0;
    const result = await s.run(req, { challenge, configuration }, rule, () => {
      if (++count === 2 && change) writeFileSync(file, JSON.stringify({ build: 18 }));
      return { ...target, digest: digest() };
    });
    assert.equal(result.executed, !change);
    assert.equal(count, 2);
  }
  assert.equal(s.executions(), 1);
});

test('no delegation or observation turns an ordinary session into human consent', async () => {
  const s = await fixture(), first = await s.request();
  assert.equal((await s.run(first, s.evidence(first))).executed, true);
  const next = await s.request(false);
  const result = await executeWithEvidence(s.gate, counterpartyOnboarding, next, {
    evidence: s.evidence(next), rule: () => s.rule, nonceStore: s.nonceStore,
    action: () => target, requireHumanApproval: true,
  }, () => assert.fail('ordinary session executed a human-only action'));
  assert.deepEqual(result, { executed: false, reason: 'human_approval_required' });
});

test('a monitor decision cannot dispatch, and a currently revoked device cannot reuse a valid mandate', async () => {
  const s = await fixture(), req = await s.request();
  await s.gate.setMode(counterpartyOnboarding.slug, 'monitor');
  assert.deepEqual(await s.run(req, s.evidence(req)), { executed: false, reason: 'enforcement_required' });
  await s.gate.setMode(counterpartyOnboarding.slug, 'enforce');
  assert.equal((await s.run(req, s.evidence(req))).executed, true);
  await s.gate.sessions.apply({ kind: 'device_revoked', device_ref: device.device_ref, handle: 'handle_evidence_1000', seq: 1 }, NOW);
  const next = await s.request(false);
  assert.equal((await s.run(next, s.evidence(next))).executed, false);
  assert.equal(s.executions(), 1);
});
