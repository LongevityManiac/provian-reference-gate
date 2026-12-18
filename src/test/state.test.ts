/**
 * The gate's state — issued challenges and the one answer each gets — outlives a process and is
 * shared by every instance over one store: a directory (several processes on one host) or Cloud
 * Storage (several instances). Every passing case has a RED twin: the in-memory store, which a
 * restart or a second instance cannot read, shows the same checks detect the loss.
 */
import { forgeApprovalReceipt } from '../illustrative/approval-fixture.js';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { createHash } from 'node:crypto';
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync, linkSync, writeFileSync, readFileSync, readdirSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { createFileSeenStore, createMemorySeenStore, type PresentationSeenStore } from '@provian/agent-sdk';
import { Gate, generateGateKey, type ChallengeStatus } from '../gate.js';
import { counterpartyOnboarding } from '../examples/index.js';
import { createGateService } from '../service.js';
import { gateStores, readEnv } from '../config.js';
import {
  GateStateError, createDirectoryGateStateStore, createGcsGateStateStore, createGcsSeenStore, createMemoryGateStateStore, parseGcsUrl, tokenSha256,
  type GateStateStore, type StoredAnswer,
} from '../state-store.js';
import type { GateChallengeEnvelope } from '../challenge-require.js';
import { DOMAIN, fakeRelayFetch, forgeReputationToken, makeIssuer, makePresenter, relayShapedAnswer, type Issuer, type Presenter } from '../illustrative/forge.js';
import { establishedPresenter, ILLUSTRATIVE_NOW as NOW } from '../illustrative/presenters.js';
import type { Decision, GateKey } from '../types.js';
import { FakeGcs } from './gcs-fake.js';
import { authorizeRequest } from '../challenge-response.js';
import { generateRequestKey, signRequest, type SignedRequest } from '../http-signature.js';

const policy = counterpartyOnboarding;
const GOOD = { ...establishedPresenter().facts };
const dirs: string[] = [];
const servers: Server[] = [];
after(async () => {
  dirs.forEach((d) => rmSync(d, { recursive: true, force: true }));
  await Promise.all(servers.map((s) => new Promise<void>((r) => { s.closeAllConnections(); s.close(() => r()); })));
});
function temp(): string { const d = mkdtempSync(path.join(tmpdir(), 'gate-state-')); dirs.push(d); return d; }

/** A store backend: each call to `state()` / `seen()` is a new handle, as a new process would open. */
interface Backend { readonly name: string; state(): GateStateStore; seen(): PresentationSeenStore }
function directoryBackend(): Backend {
  const dir = temp();
  return { name: 'directory', state: () => createDirectoryGateStateStore(path.join(dir, 'state')), seen: () => createFileSeenStore(path.join(dir, 'seen.json')) };
}
function gcsBackend(fake = new FakeGcs()): Backend {
  const o = { bucket: fake.bucket, prefix: 'gate', fetchFn: fake.fetch() };
  return { name: 'gcs', state: () => createGcsGateStateStore(o), seen: () => createGcsSeenStore({ ...o, kind: 'presentations-seen' }) };
}
/** RED twin: memory — a "restart" or "another instance" gets an empty store. */
function memoryBackend(): Backend {
  return { name: 'memory', state: () => createMemoryGateStateStore(), seen: () => createMemorySeenStore() };
}

interface World { readonly issuer: Issuer; readonly key: GateKey }
function world(): World { return { issuer: makeIssuer(), key: generateGateKey('k1') }; }

function gateOver(w: World, b: Backend, extra: Partial<Parameters<typeof Gate.create>[0]> = {}): Promise<Gate> {
  return Gate.create({ domain: DOMAIN, key: w.key, jwks: w.issuer.jwks, relayVerify: false, nowSeconds: () => NOW, stateStore: b.state(), seenStore: b.seen(), ...extra });
}

function tokenFor(w: World, env: GateChallengeEnvelope, o: { presenter?: Presenter; issuer?: Issuer } = {}): string {
  return forgeReputationToken({ issuer: o.issuer ?? w.issuer, presenter: o.presenter ?? makePresenter(), nowSeconds: NOW, facts: GOOD,
    challenge: { audience: env.audience, challenge: env.challenge, expiresAt: env.expiresAt as number, predicates: env.predicates ?? [], requester: { type: 'domain', id: DOMAIN } },
    extraPayload: { session_content: 'clean' } });
}

/** The real service routes for `gate`, on loopback. */
async function serve(gate: Gate): Promise<string> {
  const handler = createGateService({ gate, policies: { [policy.slug]: policy }, nonceStore: createMemorySeenStore() });
  const server = createServer((req, res) => { void handler(req, res); });
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}/gates/${policy.slug}`;
}
const post = async (base: string, token: string): Promise<{ status: number; body: Record<string, unknown> }> => {
  const res = await fetch(`${base}/decide`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ token }) });
  return { status: res.status, body: await res.json() as Record<string, unknown> };
};
const status = async (base: string, nonce: string): Promise<{ status: number; body: ChallengeStatus | { error: string } }> => {
  const res = await fetch(`${base}/status?challenge=${nonce}`);
  return { status: res.status, body: await res.json() as ChallengeStatus };
};

for (const make of [directoryBackend, () => gcsBackend()]) {
  const name = make().name;

  test(`${name}: a restarted gate decides a challenge issued before the restart, and the next one reports it and answers the repeat with 409`, async () => {
    const w = world(); const b = make();
    const before = await gateOver(w, b);
    const env = await before.issueChallenge(policy);
    const token = tokenFor(w, env);
    // Restart: a new Gate over the same store finds the challenge it never issued itself.
    const restarted = await gateOver(w, b);
    const d = await restarted.decide(policy, token);
    assert.equal(d.decision, 'allow', JSON.stringify(d.reasons));
    // Another restart: the page's status and the app's repeat survive it.
    const again = await gateOver(w, b);
    const base = await serve(again);
    assert.deepEqual((await status(base, env.challenge)).body, { state: 'decided', decision: 'allow', reasons: d.reasons, scope: d.scope ?? null });
    const repeat = await post(base, token);
    assert.equal(repeat.status, 409);
    assert.deepEqual(repeat.body, { already_decided: true, decision: 'allow', reasons: d.reasons, scope: d.scope ?? null });
    // RED: a different genuine presentation for the same challenge is not a repeat — decided, and refused as already answered.
    const other = tokenFor(w, env);
    assert.equal(await again.priorAnswer(policy, other), null);
    const second = await post(base, other);
    assert.equal(second.status, 403);
    assert.ok((second.body.reasons as string[]).includes('challenge: already answered'));
    assert.equal(((await status(base, env.challenge)).body as { decision: string }).decision, 'allow', 'the first answer stands');
  });

  test(`${name}: two instances over one store agree — one decides, the other reports the status and answers the repeat; a race admits once`, async () => {
    const w = world(); const b = make();
    const [a, z] = await Promise.all([gateOver(w, b), gateOver(w, b)]);
    const env = await a.issueChallenge(policy);
    const token = tokenFor(w, env);
    assert.deepEqual(await z.challengeStatus(policy, env.challenge), { state: 'waiting', expires_at: env.expiresAt });
    const d = await z.decide(policy, token);
    assert.equal(d.decision, 'allow');
    assert.equal((await a.challengeStatus(policy, env.challenge))?.state, 'decided');
    assert.equal((await a.priorAnswer(policy, token))?.decision, 'allow');
    assert.equal((await post(await serve(a), token)).status, 409);
    // The same token at both instances at once: one allow; the other is refused, never a second admission.
    const env2 = await z.issueChallenge(policy);
    const t2 = tokenFor(w, env2);
    const raced = await Promise.all([a.decide(policy, t2), z.decide(policy, t2), a.decide(policy, t2), z.decide(policy, t2)]);
    assert.equal(raced.filter((x) => x.decision === 'allow').length, 1, JSON.stringify(raced.map((x) => x.reasons)));
    const answer = await a.priorAnswer(policy, t2);
    assert.equal(answer?.decision, 'allow');
  });
}

test('RED — the in-memory store loses everything across a restart and between instances (the checks above detect loss)', async () => {
  const w = world(); const b = memoryBackend();
  const before = await gateOver(w, b);
  const env = await before.issueChallenge(policy);
  const token = tokenFor(w, env);
  const restarted = await gateOver(w, b);
  assert.equal(await restarted.challengeStatus(policy, env.challenge), null);
  const d = await restarted.decide(policy, token);
  assert.equal(d.decision, 'block');
  assert.ok(d.reasons.includes('challenge: not one this gate issued, or already answered or expired'));
  // The issuing instance decides; its sibling cannot see the answer.
  assert.equal((await before.decide(policy, token)).decision, 'allow');
  assert.equal(await restarted.priorAnswer(policy, token), null);
  assert.equal((await before.priorAnswer(policy, token))?.decision, 'allow');
});

test('an early refusal of a genuine token is the challenge\'s answer: the page shows it and the same token gets the 409', async () => {
  const w = world(); const b = directoryBackend();
  const refusing = fakeRelayFetch(() => ({ status: 200, json: { valid: false, reason: 'reputation_payload_mismatch' } }));
  const gate = await gateOver(w, b, { relayVerify: true, fetchFn: refusing });
  const base = await serve(gate);
  const env = await gate.issueChallenge(policy);
  const token = tokenFor(w, env);
  const first = await post(base, token);
  assert.equal(first.status, 403);
  assert.deepEqual((first.body as unknown as Decision).reasons, ['relay verify: reputation_payload_mismatch']);
  assert.deepEqual((await status(base, env.challenge)).body, { state: 'decided', decision: 'block', reasons: ['relay verify: reputation_payload_mismatch'], scope: 'none' });
  const repeat = await post(base, token);
  assert.equal(repeat.status, 409);
  assert.equal(repeat.body.decision, 'block');
  // A restarted instance over the same store reads the same answer.
  assert.equal((await (await gateOver(w, b)).challengeStatus(policy, env.challenge))?.state, 'decided');
});

test('RED — a stranger\'s token naming a live nonce records nothing: the challenge stays open for its presenter', async () => {
  const w = world(); const b = directoryBackend();
  // The relay refuses the stranger's token (as it would: it never issued it) and accepts the real one.
  const rogue = makeIssuer(); // the same key id as Provian's, a different key: a token nobody but its maker signed
  let garbage = '';
  const relay = fakeRelayFetch((body) => (body.token === garbage ? { json: { valid: false, reason: 'bad_signature' } } : { json: relayShapedAnswer(body.token as string) }));
  const gate = await gateOver(w, b, { relayVerify: true, fetchFn: relay });
  const base = await serve(gate);
  const env = await gate.issueChallenge(policy);
  garbage = tokenFor(w, env, { issuer: rogue });
  for (const relayOn of [true, false]) {
    // With the relay's second opinion and without it (the local verifier refuses it then).
    const g = relayOn ? gate : await gateOver(w, b);
    const d = await g.decide(policy, garbage);
    assert.equal(d.decision, 'block');
    assert.deepEqual(await g.challengeStatus(policy, env.challenge), { state: 'waiting', expires_at: env.expiresAt });
    assert.equal(await g.priorAnswer(policy, garbage), null);
  }
  const real = await post(base, tokenFor(w, env));
  assert.equal(real.status, 200, JSON.stringify(real.body));
  assert.equal(((await status(base, env.challenge)).body as { decision: string }).decision, 'allow');
});

test('RED — a refusal the presenter can fix by sending again (relay unreachable or rate limiting) is not recorded; the resend is decided', async () => {
  const w = world(); const b = directoryBackend();
  let relayState: 'down' | 'limited' | 'up' = 'down';
  const relay = (async (input: string | URL | Request, init?: RequestInit) => {
    if (relayState === 'down') throw new Error('connect ECONNREFUSED');
    if (relayState === 'limited') return Response.json({ error: 'rate_limited' }, { status: 429 });
    return fakeRelayFetch((body) => ({ json: relayShapedAnswer(body.token as string) }))(input, init);
  }) as typeof fetch;
  const gate = await gateOver(w, b, { relayVerify: true, fetchFn: relay });
  const env = await gate.issueChallenge(policy);
  const token = tokenFor(w, env);
  for (const state of ['down', 'limited'] as const) {
    relayState = state;
    const d = await gate.decide(policy, token);
    assert.deepEqual(d.reasons, [state === 'down' ? 'relay verify: the relay could not be reached' : 'relay verify: the relay gave no verdict (HTTP 429)'], state);
    assert.equal((await gate.challengeStatus(policy, env.challenge))?.state, 'waiting', state);
    assert.equal(await gate.priorAnswer(policy, token), null, state);
  }
  relayState = 'up';
  assert.equal((await gate.decide(policy, token)).decision, 'allow');
});

test('local refusals: an expired genuine presentation is recorded; one that may clear on a resend (seen-store down) is not', async () => {
  const w = world(); const b = directoryBackend();
  // Expired: the presentation (300 s) lapsed while its challenge (900 s) is still live — final, so recorded.
  let now = NOW;
  const late = await gateOver(w, b, { nowSeconds: () => now });
  const env = await late.issueChallenge(policy);
  const token = tokenFor(w, env);
  now = NOW + 400;
  const expired = await late.decide(policy, token);
  assert.deepEqual(expired.reasons, ['local verify: expired']);
  assert.deepEqual(await late.challengeStatus(policy, env.challenge), { state: 'decided', decision: 'block', reasons: ['local verify: expired'], scope: 'none' });
  assert.equal((await late.priorAnswer(policy, token))?.decision, 'block');
  // RED: the seen-store cannot be reached — the presentation was not claimed; nothing is recorded, and
  // the same token sent once the store is back is decided.
  let storeUp = false;
  const flaky: PresentationSeenStore = { claim: (id, exp, n) => { if (!storeUp) throw new Error('seen-store unreachable'); return createMemorySeenStore().claim(id, exp, n); } };
  const gate = await Gate.create({ domain: DOMAIN, key: w.key, jwks: w.issuer.jwks, relayVerify: false, nowSeconds: () => NOW, stateStore: b.state(), seenStore: flaky });
  const env2 = await gate.issueChallenge(policy);
  const t2 = tokenFor(w, env2);
  const down = await gate.decide(policy, t2);
  assert.equal(down.decision, 'block');
  assert.ok(down.reasons[0]?.startsWith('local verify: '), JSON.stringify(down.reasons));
  assert.notDeepEqual(down.reasons, ['local verify: expired']);
  assert.equal((await gate.challengeStatus(policy, env2.challenge))?.state, 'waiting');
  storeUp = true;
  assert.equal((await gate.decide(policy, t2)).decision, 'allow');
});

test('a state store that cannot record the answer answers 503, never a decision', async () => {
  const w = world(); const b = directoryBackend();
  const inner = b.state();
  let failClaims = true;
  const store: GateStateStore = { ...inner, claimAnswer: (n, a) => (failClaims ? Promise.reject(new GateStateError('write refused')) : inner.claimAnswer(n, a)) };
  const gate = await Gate.create({ domain: DOMAIN, key: w.key, jwks: w.issuer.jwks, relayVerify: false, nowSeconds: () => NOW, stateStore: store, seenStore: b.seen() });
  const base = await serve(gate);
  const env = await gate.issueChallenge(policy);
  const res = await post(base, tokenFor(w, env));
  assert.equal(res.status, 503);
  assert.match(String(res.body.error), /gate state unavailable/);
  // RED: with the store writable, the same route decides.
  failClaims = false;
  const env2 = await gate.issueChallenge(policy);
  assert.equal((await post(base, tokenFor(w, env2))).status, 200);
});

test('RED — only the relay\'s definite refusal is final: every answer without a verdict blocks, records nothing, and the resend is decided', async () => {
  const w = world(); const b = directoryBackend();
  const noVerdicts: Array<[string, number, unknown]> = [
    ['400 about the request', 400, { valid: false, error: 'challenge_envelope is malformed' }],
    ['401', 401, { valid: false, error: 'unauthorized' }],
    ['403', 403, { valid: false, reason: 'forbidden' }],
    ['404', 404, { error: 'not found' }],
    ['409', 409, { valid: false, reason: 'conflict' }],
    ['500 with a reason', 500, { valid: false, reason: 'internal' }],
    ['200 without a reason', 200, { valid: false }],
    ['200 with an empty reason', 200, { valid: false, reason: '' }],
    ['200 without valid', 200, { reason: 'x' }],
    ['201 valid', 201, { valid: true }],
    ['200 not JSON', 200, 'not json'],
  ];
  let current: [number, unknown] = [200, {}];
  let good = false;
  const relay = (async (input: string | URL | Request, init?: RequestInit) => {
    if (good) return fakeRelayFetch((body) => ({ json: relayShapedAnswer(body.token as string) }))(input, init);
    const [status, body] = current;
    return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  }) as typeof fetch;
  const gate = await gateOver(w, b, { relayVerify: true, fetchFn: relay });
  const env = await gate.issueChallenge(policy);
  const token = tokenFor(w, env);
  for (const [label, status, body] of noVerdicts) {
    current = [status, body];
    const d = await gate.decide(policy, token);
    assert.equal(d.decision, 'block', label);
    assert.deepEqual(d.reasons, [`relay verify: the relay gave no verdict (HTTP ${status})`], label);
    assert.equal((await gate.challengeStatus(policy, env.challenge))?.state, 'waiting', label);
    assert.equal(await gate.priorAnswer(policy, token), null, label);
  }
  good = true;
  assert.equal((await gate.decide(policy, token)).decision, 'allow');
});

test('RED — a relay refusal is final only when it is about the token: on-chain, record, clock and unknown reasons record nothing', async () => {
  const w = world(); const b = directoryBackend();
  let reason = '';
  let good = false;
  const relay = (async (input: string | URL | Request, init?: RequestInit) => good
    ? fakeRelayFetch((body) => ({ json: relayShapedAnswer(body.token as string) }))(input, init)
    : fakeRelayFetch(() => ({ json: { valid: false, reason } }))(input, init)) as typeof fetch;
  const gate = await gateOver(w, b, { relayVerify: true, fetchFn: relay });
  const env = await gate.issueChallenge(policy);
  const token = tokenFor(w, env);
  // The relay reports its own failed Base read as an invalid proof or record: never final here.
  for (const r of ['pe_fact_proof_onchain_invalid', 'disclosure_record_invalid', 'not_yet_valid', 'a_reason_this_gate_does_not_know']) {
    reason = r;
    const d = await gate.decide(policy, token);
    assert.deepEqual(d.reasons, [`relay verify: ${r}`], r);
    assert.equal((await gate.challengeStatus(policy, env.challenge))?.state, 'waiting', r);
    assert.equal(await gate.priorAnswer(policy, token), null, r);
  }
  good = true;
  assert.equal((await gate.decide(policy, token)).decision, 'allow', 'the resend is decided');
  // A reason about the token itself is final (the twin of the loop above).
  good = false; reason = 'reputation_jws_bad_signature';
  const env2 = await gate.issueChallenge(policy);
  const t2 = tokenFor(w, env2);
  assert.equal((await gate.decide(policy, t2)).decision, 'block');
  assert.equal((await gate.challengeStatus(policy, env2.challenge))?.state, 'decided');
});

test('RED — a relay instance that does not know a key this gate trusts is no verdict: nothing recorded, and the resend is decided', async () => {
  // The token verified under this gate's own copy of Provian's keys, so an unknown kid at the relay
  // means that instance has not loaded the key yet (a key rotation while two revisions serve).
  const w = world(); const b = directoryBackend();
  let reason = '';
  let good = false;
  const relay = (async (input: string | URL | Request, init?: RequestInit) => good
    ? fakeRelayFetch((body) => ({ json: relayShapedAnswer(body.token as string) }))(input, init)
    : fakeRelayFetch(() => ({ json: { valid: false, reason } }))(input, init)) as typeof fetch;
  const gate = await gateOver(w, b, { relayVerify: true, fetchFn: relay });
  for (const r of ['reputation_jws_unknown_kid', 'pe_fact_cosign_unknown_kid']) {
    good = false; reason = r;
    const env = await gate.issueChallenge(policy);
    const token = tokenFor(w, env);
    const d = await gate.decide(policy, token);
    assert.equal(d.decision, 'block', r);
    assert.deepEqual(d.reasons, [`relay verify: ${r}`], r);
    assert.equal((await gate.challengeStatus(policy, env.challenge))?.state, 'waiting', r);
    assert.equal(await gate.priorAnswer(policy, token), null, r);
    // The resend reaches an instance that has the key.
    good = true;
    assert.equal((await gate.decide(policy, token)).decision, 'allow', `${r}: the resend is decided`);
    assert.equal((await gate.challengeStatus(policy, env.challenge))?.state, 'decided', r);
  }
});

test('an unreadable state store answers 503 and admits nothing; RED: the same requests with the store back answer normally', async () => {
  const w = world(); const fake = new FakeGcs(); const b = gcsBackend(fake);
  const gate = await gateOver(w, b);
  const base = await serve(gate);
  const env = await gate.issueChallenge(policy);
  const token = tokenFor(w, env);
  fake.failReads = 503;
  assert.equal((await post(base, token)).status, 503);
  assert.equal((await fetch(`${base}/status?challenge=${env.challenge}`)).status, 503);
  await assert.rejects(gate.decide(policy, token), GateStateError);
  fake.failWrites = 503;
  await assert.rejects(gate.issueChallenge(policy), GateStateError);
  fake.failReads = null; fake.failWrites = null;
  assert.equal(((await status(base, env.challenge)).body as ChallengeStatus).state, 'waiting', 'nothing was consumed while the store was down');
  assert.equal((await post(base, token)).status, 200);
});

test('directory store: several processes claim one answer — exactly one wins, and all read the winner', async () => {
  const dir = path.join(temp(), 'state');
  const module = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'state-store.js');
  const script = `
    import { createDirectoryGateStateStore } from ${JSON.stringify(module)};
    const store = createDirectoryGateStateStore(process.argv[1]);
    const me = process.argv[2];
    const r = await store.claimAnswer('n'.repeat(64), { v: 1, nonce: 'n'.repeat(64), token_sha256: 'sha256:' + me.repeat(64).slice(0, 64), policy_sha256: 'sha256:' + '0'.repeat(64), answered_at: 1, forget_after: 9e9,
      decision: { decision: 'allow', policy: 'p', reasons: [me] } });
    console.log(JSON.stringify({ me, first: r.first, winner: r.answer.decision.reasons[0] }));`;
  const run = promisify(execFile);
  const outs = await Promise.all(['a', 'b', 'c', 'd', 'e', 'f'].map((me) => run(process.execPath, ['--input-type=module', '-e', script, dir, me])));
  const results = outs.map((o) => JSON.parse(o.stdout) as { me: string; first: boolean; winner: string });
  assert.equal(results.length, 6, 'six processes ran');
  assert.equal(results.filter((r) => r.first).length, 1, JSON.stringify(results));
  const winner = results.find((r) => r.first)?.me;
  assert.ok(results.every((r) => r.winner === winner));
  // RED: a claim on a different nonce is its own first writer.
  const other = await createDirectoryGateStateStore(dir).claimAnswer('m'.repeat(64), { v: 1, nonce: 'm'.repeat(64), token_sha256: `sha256:${'0'.repeat(64)}`, policy_sha256: `sha256:${'0'.repeat(64)}`, answered_at: 1, forget_after: 9e9,
    decision: { decision: 'block', policy: 'p', reasons: ['x'] } as unknown as Decision } satisfies StoredAnswer);
  assert.equal(other.first, true);
});

test('Cloud Storage seen-store: the first claim wins, a live claim refuses, an expired one is re-claimed once; the token is the instance\'s own', async () => {
  const fake = new FakeGcs();
  const store = createGcsSeenStore({ bucket: fake.bucket, prefix: 'gate', fetchFn: fake.fetch(), kind: 'request-nonces' });
  const racing = await Promise.all(Array.from({ length: 5 }, () => store.claim('nonce-1', 1_000, 500)));
  assert.equal(racing.filter(Boolean).length, 1);
  assert.equal(await store.claim('nonce-1', 1_000, 999), false, 'still live');
  const expired = await Promise.all([store.claim('nonce-1', 3_000, 1_001), store.claim('nonce-1', 3_000, 1_001)]);
  assert.equal(expired.filter(Boolean).length, 1, 'an expired claim is taken over by exactly one claimant');
  fake.omitGenerationHeader = true;
  assert.equal(await store.claim('nonce-2', 10, 1), true);
  assert.equal(await store.claim('nonce-2', 20, 11), true, 'expired, re-claimed via the metadata generation');
  assert.equal(fake.tokenFetches, 1, 'the metadata token is cached');
  assert.ok([...fake.objects.keys()].every((k) => k.startsWith('gate/request-nonces/') && !k.includes('nonce-')), 'object names are hashes, never the id');
  // RED: a store the token cannot write throws (the verifier then refuses: unknown = block).
  const stranger = createGcsSeenStore({ bucket: fake.bucket, prefix: 'gate', fetchFn: fake.fetch(), kind: 'request-nonces', accessToken: async () => 'not-the-token' });
  await assert.rejects(stranger.claim('nonce-3', 10, 1), GateStateError);
  fake.failWrites = 500;
  await assert.rejects(store.claim('nonce-4', 10, 1), GateStateError);
});

test('directory and Cloud Storage share an allowed window and its feed invalidation across gate instances', async () => {
  for (const backend of [directoryBackend(), gcsBackend()]) {
    const w = world();
    const first = await gateOver(w, backend);
    const second = await gateOver(w, backend);
    const isolated = await gateOver(w, memoryBackend());
    for (const g of [first, second, isolated]) g.sessions.setFeedHealth({ state: 'fresh', head_generated_at: NOW });
    const key = generateRequestKey();
    const envelope = await first.issueChallenge(policy);
    const handle = 'handle_shared_session_proof';
    const token = forgeReputationToken({ issuer: w.issuer, presenter: makePresenter(), nowSeconds: NOW, facts: GOOD,
      challenge: { audience: envelope.audience, challenge: envelope.challenge, expiresAt: envelope.expiresAt as number,
        predicates: envelope.predicates ?? [], requester: { type: 'domain', id: DOMAIN } },
      extraPayload: { session_content: 'clean', request_key_thumbprint: key.thumbprint, standing_handle: handle } });
    const signed = (headers: Record<string, string> = {}): SignedRequest => {
      const req = { method: 'GET', authority: DOMAIN, path: '/gates/counterparty-onboarding/resource', headers };
      return { ...req, headers: signRequest(req, { privateKey: key.privateKey, keyid: key.thumbprint, created: NOW }) };
    };
    const opts = { nonceStore: createMemorySeenStore() };
    const opened = await authorizeRequest(first, policy, signed({
      'Provian-Presentation': token, 'Provian-Request-Key': Buffer.from(JSON.stringify(key.publicJwk)).toString('base64url'),
    }), opts);
    assert.ok(opened.outcome === 'admit' && opened.window, JSON.stringify(opened));
    const shared = await authorizeRequest(second, policy, signed(), opts);
    assert.ok(shared.outcome === 'admit' && shared.via === 'window', backend.name);
    const separate = await authorizeRequest(isolated, policy, signed(), opts);
    assert.ok(separate.outcome === 'respond' && separate.reason === 'session_none', backend.name);
    await first.sessions.apply({ kind: 'adverse_outcome', handle, seq: 1 }, NOW);
    const ended = await authorizeRequest(second, policy, signed(), opts);
    assert.ok(ended.outcome === 'respond' && ended.reason === 'session_rerun_required', backend.name);
    const prior = await first.recordedDecision(policy, token);
    assert.equal(prior?.decision, 'allow', backend.name);
  }
});

test('GATE_STATE_URL selects Cloud Storage for every shared store; RED: anything but gs:// is refused', async () => {
  assert.deepEqual(parseGcsUrl('gs://gate-bucket/prod/gate-1'), { bucket: 'gate-bucket', prefix: 'prod/gate-1' });
  assert.deepEqual(parseGcsUrl('gs://gate-bucket'), { bucket: 'gate-bucket', prefix: 'reference-gate' });
  assert.equal(readEnv({ GATE_DOMAIN: DOMAIN, GATE_STATE_URL: 'gs://gate-bucket/p' }).stateUrl, 'gs://gate-bucket/p');
  assert.equal(readEnv({ GATE_DOMAIN: DOMAIN }).stateUrl, undefined);
  for (const bad of ['https://storage.googleapis.com/b', 's3://b/p', 'gs://B/p', 'gs://gate-bucket/../p']) {
    assert.throws(() => readEnv({ GATE_DOMAIN: DOMAIN, GATE_STATE_URL: bad }), /GATE_STATE_URL/, bad);
  }
  const fake = new FakeGcs();
  const stores = gateStores(temp(), `gs://${fake.bucket}/svc`, fake.fetch());
  assert.equal(stores.where, `gs://${fake.bucket}/svc`);
  const w = world();
  const gate = await Gate.create({ domain: DOMAIN, key: w.key, jwks: w.issuer.jwks, relayVerify: false, nowSeconds: () => NOW, stateStore: stores.state, seenStore: stores.seen });
  const env = await gate.issueChallenge(policy);
  assert.equal((await gate.decide(policy, tokenFor(w, env))).decision, 'allow');
  assert.equal(await stores.nonces.claim('n1', NOW + 60, NOW), true);
  const kinds = new Set([...fake.objects.keys()].map((k) => k.split('/')[1]));
  assert.deepEqual([...kinds].sort(), ['answers', 'challenges', 'presentations-seen', 'request-nonces']);
  // Without it, everything is under the data directory.
  const local = gateStores(temp(), undefined);
  assert.ok(!local.where.startsWith('gs://'));
});

test('a token is the same token in its full and compact forms; RED: any other change is a different token', async () => {
  const w = world();
  const env = await (await gateOver(w, memoryBackend())).issueChallenge(policy);
  const token = tokenFor(w, env);
  const { compactPresentationToken } = await import('@provian/agent-sdk');
  assert.notEqual(compactPresentationToken(token), token);
  assert.equal(tokenSha256(compactPresentationToken(token)), tokenSha256(token));
  assert.equal(tokenSha256(`  ${token}\n`), tokenSha256(token));
  assert.notEqual(tokenSha256(tokenFor(w, env)), tokenSha256(token));
});

test('an answer cannot carry extra authority to a restarted instance with different trusted keys or policy', async () => {
  const w = world();
  for (const backend of [directoryBackend(), gcsBackend()]) {
    const first = await gateOver(w, backend);
    const token = tokenFor(w, await first.issueChallenge(policy));
    assert.equal((await first.decide(policy, token)).decision, 'allow');
    const restart = await gateOver(w, backend);
    assert.equal((await restart.recordedDecision(policy, token))?.decision, 'allow');
    const rotated = await gateOver(w, backend, { jwks: makeIssuer('replacement').jwks });
    assert.notEqual((await rotated.recordedDecision(policy, token))?.decision, 'allow');
    assert.notEqual((await restart.recordedDecision({ ...policy, revision: 'new-policy' }, token))?.decision, 'allow');
  }
});


// Synthetic downstream resource. Publishing one immutable allocation IS the
// complete effect here. A remote service would need its own atomic deduplication.
test('two replicas accept one approval once, and retries publish at most one allocation across restart', async () => {
  const p = { ...policy, stepUpScope: 'read_only' };
  const w = world(), store = gcsBackend();
  const replica = () => gateOver(w, store, { modes: { [p.slug]: 'step_up' } });
  const a = await replica(), b = await replica(), presenter = makePresenter();
  const proof = async (gate: Gate) => {
    const c = await gate.issueChallenge(p);
    return forgeReputationToken({ issuer: w.issuer, presenter, nowSeconds: NOW,
      facts: { ...GOOD, 'continuity.active_days': 0 },
      challenge: { audience: c.audience, challenge: c.challenge, expiresAt: c.expiresAt as number,
        predicates: c.predicates ?? [], requester: { type: 'domain', id: DOMAIN } },
      extraPayload: { session_content: 'clean', device: { bound: true, scheme: 'secure_enclave_p256',
        non_exportability: 'asserted', device_ref: 'devref_0123456789abcdef', continuity_days: 40,
        witnessed_share_bps: 6000, bound_via: 'registration' } } });
  };
  const first = await a.decide(p, await proof(a));
  assert.equal(first.decision, 'block');
  const action = first.step_up!.action;
  assert.ok(action);
  const receipt = await forgeApprovalReceipt(w.issuer, action, [privateKeyToAccount(generatePrivateKey())]);
  const decide = async (g: Gate) => g.decide(p, await proof(g), { approval: { receipt, action } });
  const results = await Promise.all([decide(a), decide(b)]);
  assert.equal(results.filter(d => d.decision === 'allow').length, 1);
  assert.ok(results.some(d => d.reasons.includes('step_up_approval_refused: gate_action_replayed')));
  const restarted = await replica();
  assert.equal((await decide(restarted)).decision, 'block');
  const destination = temp();
  assert.equal(readdirSync(destination).length, 0, 'no execution follows from admission alone');
  const execute = (d: Decision) => {
    if (d.decision !== 'allow' || d.scope !== 'read_only' || !d.approval) return false;
    const id = createHash('sha256').update(d.approval.request_id).digest('hex');
    const file = path.join(temp(), 'candidate');
    writeFileSync(file, JSON.stringify({ id, scope: d.scope }), { mode: 0o600 });
    try { linkSync(file, path.join(destination, id)); return true; }
    catch (e) { if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false; throw e; }
  };
  const accepted = results.find(d => d.decision === 'allow')!;
  assert.equal(execute(first), false);
  assert.equal(execute(accepted), true);
  assert.equal(execute(structuredClone(accepted)), false, 'retry after lost response');
  assert.equal(readdirSync(destination).length, 1);
  assert.equal(JSON.parse(readFileSync(path.join(destination, readdirSync(destination)[0]!), 'utf8')).scope, 'read_only');
});
