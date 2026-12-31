/**
 * The SDK's signed-fetch example, run against the real service's stock request-bound resource with
 * the challenge's return address on.
 *
 * The callback is the README's: `present: (env, { requestKey }) => institutions.respondToChallenge(env,
 * { privateKeyHex, rpcUrl, requestKey })`. Here the burn and the relay's issuance are a fixture (a
 * token signed by a test issuer, as every other suite in this repo does), and the rest is the SDK's
 * own code: `createSignedFetch` signs, verifies the gate's challenge, retries with the presentation
 * and the request key, and `deliverPresentation` sends the token to the challenge's return address
 * exactly as `respondToChallenge` does after the burn. The SDK no longer needs to skip that delivery:
 * one presentation is decided once, and its signed retry reuses the decision.
 */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import http, { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  challengeReturnUrl, createMemorySeenStore, createSignedFetch, deliverPresentation, generateRequestKey, signRequest, signDirectory, signatureAgentHeader,
  type ChallengeEnvelope, type PresentationDelivery, type RequestKey,
} from '@provian/agent-sdk';
import { Catalog, catalogPolicy } from '../catalog.js';
import { DIRECTORY_TYPE, DIRECTORY_PATH } from '../web-bot-auth.js';
import { PublicReceipts } from '../public-receipt.js';
import { signCompactJws } from '../provian-jws.js';
import { Gate, generateGateKey } from '../gate.js';
import { counterpartyOnboarding, requestBoundSession } from '../examples/index.js';
import { definePolicy, revisionOf } from '../policy.js';
import { hardenPolicy, hardeningConfigFromEnv } from '../config.js';
import { createGateService } from '../service.js';
import { SessionRegistry } from '../sessions.js';
import { StandingFeedSubscriber, createMemoryFeedCursorStore } from '../standing-feed.js';
import { FeedFixture } from '../illustrative/feed-fixture.js';
import { DOMAIN, forgeReputationToken, makeIssuer, makePresenter, type Issuer, type Presenter } from '../illustrative/forge.js';
import { establishedPresenter, freshPresenter, ILLUSTRATIVE_NOW as NOW } from '../illustrative/presenters.js';
import type { Decision, EnforcementMode, GatePolicy, VerifiedView } from '../types.js';
import { createMemoryGateStateStore } from '../state-store.js';
import { execFile } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { authorizeRequest } from '../challenge-response.js';
import { forgeApprovalReceipt } from '../illustrative/approval-fixture.js';
import { fakeRelayFetch } from '../illustrative/forge.js';
import type { GateAction } from '../gate-action.js';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';

const policy = requestBoundSession;
const RESOURCE = `https://${DOMAIN}/gates/${policy.slug}/resource`;
const HANDLE = 'handle_signed_fetch_0001';
const DEVICE = { bound: true, scheme: 'tpm2_quote', non_exportability: 'attested', device_ref: 'devref_signed_fetch_0001', continuity_days: 30, witnessed_share_bps: 10_000, bound_via: 'registration' };
/** A public address for the gate's name: the SDK egress guard resolves it, the bridge below carries the bytes. */
const resolveHost = async (): Promise<string[]> => ['93.184.216.34'];

const servers: Server[] = [];
after(async () => { await Promise.all(servers.map((s) => new Promise<void>((r) => { s.closeAllConnections(); s.close(() => r()); }))); });

/** `fetch` for https://gate.example.com, carried to the service listening on loopback (Host kept). */
function bridgeTo(port: number, calls: string[]): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.host !== DOMAIN) throw new Error(`unexpected host ${url.host}`);
    const method = init?.method ?? 'GET';
    calls.push(`${method} ${url.pathname}`);
    const headers: Record<string, string> = { ...(init?.headers as Record<string, string> | undefined), host: url.host };
    const raw = init?.body;
    const body = raw == null ? undefined : typeof raw === 'string' ? raw : Buffer.from(raw as Uint8Array);
    return new Promise<Response>((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port, method, path: `${url.pathname}${url.search}`, headers }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const h = new Headers();
          for (const [k, v] of Object.entries(res.headers)) if (typeof v === 'string') h.set(k, v); else if (Array.isArray(v)) h.set(k, v.join(', '));
          resolve(new Response(chunks.length > 0 ? Buffer.concat(chunks) : null, { status: res.statusCode ?? 500, headers: h }));
        });
      });
      req.on('error', reject);
      if (body !== undefined) req.write(body);
      req.end();
    });
  }) as typeof fetch;
}

interface Rig {
  readonly gate: Gate;
  readonly issuer: Issuer;
  readonly bridge: typeof fetch;
  readonly calls: string[];
  /** How many times `gate.decide` ran, and how many presentation ids the seen-store was asked to claim. */
  readonly counts: { decides: number; claims: number };
}

async function rig(o: { modes?: Record<string, EnforcementMode>; relayFetch?: typeof fetch } = {}): Promise<Rig> {
  const issuer = makeIssuer();
  const sessions = new SessionRegistry({ requireFeed: true });
  const feed = new FeedFixture(issuer, NOW);
  await new StandingFeedSubscriber({ baseUrl: feed.baseUrl, jwks: () => issuer.jwks, registry: sessions, cursorStore: createMemoryFeedCursorStore(),
    maxStalenessSeconds: 600, fetchFn: feed.fetch(), nowSeconds: () => NOW }).poll();
  const counts = { decides: 0, claims: 0 };
  const seen = createMemorySeenStore();
  const gate = await Gate.create({ domain: DOMAIN, key: generateGateKey('k1'), jwks: issuer.jwks, nowSeconds: () => NOW, sessions,
    ...(o.relayFetch ? { relayVerify: true, fetchFn: o.relayFetch } : { relayVerify: false }), ...(o.modes ? { modes: o.modes } : {}),
    seenStore: { claim: (id, exp, now) => { counts.claims++; return seen.claim(id, exp, now); } } });
  const decide = gate.decide.bind(gate);
  gate.decide = (...args: Parameters<Gate['decide']>): Promise<Decision> => { counts.decides++; return decide(...args); };
  const service = createGateService({ gate, policies: { [policy.slug]: policy }, nonceStore: createMemorySeenStore() });
  const server = createServer((req, res) => { void service(req, res); });
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const calls: string[] = [];
  return { gate, issuer, bridge: bridgeTo((server.address() as AddressInfo).port, calls), calls, counts };
}

/** The relay's issuance after the burn (the fixture): a presentation that committed `requestKey`. */
function issued(r: Rig, env: ChallengeEnvelope, requestKey: RequestKey, presenter: Presenter, facts: Record<string, number>, sessionContent = 'clean'): string {
  return forgeReputationToken({ issuer: r.issuer, presenter, nowSeconds: NOW, facts,
    challenge: { audience: env.audience, challenge: env.challenge, expiresAt: env.expiresAt as number, predicates: env.predicates ?? [], disclosures: env.disclosures ?? [], requester: { type: 'domain', id: DOMAIN } },
    extraPayload: { request_key_thumbprint: requestKey.thumbprint, standing_handle: HANDLE, device: DEVICE, session_content: sessionContent } });
}

/**
 * The README's signed fetch. `present` stands in for `institutions.respondToChallenge(env, { …, requestKey })`:
 * the fixture burns and issues, then — when `deliver` — the SDK's own `deliverPresentation` sends the token
 * to the challenge's return address, as respondToChallenge does, before the token is handed back.
 */
function readmeSignedFetch(r: Rig, o: { deliver: boolean; facts: Record<string, number>; presenter?: Presenter; requestKey?: RequestKey; signatureAgent?: string }) {
  const requestKey = o.requestKey ?? generateRequestKey();
  const presenter = o.presenter ?? makePresenter();
  const state = { presentations: 0, delivery: null as PresentationDelivery | null, envelope: null as ChallengeEnvelope | null, token: '' };
  const fetchSigned = createSignedFetch({
    requestKey, ...(o.signatureAgent ? { signatureAgent: o.signatureAgent } : {}),
    present: async (env, { requestKey: key }) => {
      state.presentations++;
      state.envelope = env;
      state.token = issued(r, env, key, presenter, o.facts);
      if (o.deliver && challengeReturnUrl(env) !== null) state.delivery = await deliverPresentation(env, state.token, { fetchFn: r.bridge, resolveHost });
      return { token: state.token };
    },
    fetchRequesterKeys: async () => [r.gate.key.publicJwk],
    fetchFn: r.bridge, resolveHost, nowSeconds: () => NOW,
  });
  return { fetchSigned, state, requestKey };
}

/** A request to the resource signed by `key`, carrying `token` and `key`'s public half (the SDK's retry shape). */
async function signedRetry(r: Rig, token: string, key: RequestKey): Promise<Response> {
  const url = new URL(RESOURCE);
  const headers = signRequest({ method: 'GET', authority: url.host, path: url.pathname, headers: {
    'provian-presentation': token, 'provian-request-key': Buffer.from(JSON.stringify(key.publicJwk)).toString('base64url'),
  } }, key, { created: NOW });
  return r.bridge(RESOURCE, { method: 'GET', headers });
}

const GOOD = { ...establishedPresenter().facts, 'standing.adverse_events': 0, 'standing.adverse_events_365d': 0, 'standing.bond_expired': 0 };

test('the README signed fetch with the return address on: ONE presentation, the resource served, and the window opened', async () => {
  const r = await rig();
  const { fetchSigned, state } = readmeSignedFetch(r, { deliver: true, facts: GOOD });
  const res = await fetchSigned(RESOURCE);
  const body = await res.json() as { admitted?: boolean; via?: string; window?: { expires_at: number } | null; decision?: Decision };
  assert.equal(res.status, 200, JSON.stringify(body));
  assert.equal(body.admitted, true);
  assert.equal(body.via, 'presentation');
  assert.ok(body.window, 'a genuine allow opens the window, as a first decision does');
  // The challenge named the return address, and the SDK's delivery reached it and was decided there.
  assert.equal(challengeReturnUrl(state.envelope as ChallengeEnvelope), `https://${DOMAIN}/gates/${policy.slug}/decide`);
  assert.equal(state.delivery?.delivered, true);
  assert.equal(state.delivery?.delivered === true ? state.delivery.status : 0, 200);
  // One presentation, decided once, claimed once; the signed retry reused that decision.
  assert.equal(state.presentations, 1);
  assert.equal(r.counts.decides, 1);
  assert.equal(r.counts.claims, 1);
  assert.deepEqual(r.calls, [`GET /gates/${policy.slug}/resource`, `POST /gates/${policy.slug}/decide`, `GET /gates/${policy.slug}/resource`]);
  assert.equal(body.decision?.presentation?.id, (state.delivery?.delivered === true ? state.delivery.answer as Decision : null)?.presentation?.id);
  // The next request rides the window: nothing presented, nothing decided.
  const later = await fetchSigned(RESOURCE);
  assert.equal(later.status, 200);
  assert.equal(((await later.json()) as { via?: string }).via, 'window');
  assert.equal(state.presentations, 1);
  assert.equal(r.counts.decides, 1);
});

test('the same signed fetch when the SDK does not deliver first: decided at the resource, once', async () => {
  const r = await rig();
  const { fetchSigned, state } = readmeSignedFetch(r, { deliver: false, facts: GOOD });
  const res = await fetchSigned(RESOURCE);
  const body = await res.json() as { via?: string; window?: unknown };
  assert.equal(res.status, 200, JSON.stringify(body));
  assert.equal(body.via, 'presentation');
  assert.ok(body.window);
  assert.equal(state.presentations, 1);
  assert.equal(state.delivery, null);
  assert.equal(r.counts.decides, 1);
  assert.equal(r.counts.claims, 1);
});

test('RED — the delivered token signed by a different request key is refused; the committed key still gets it', async () => {
  const r = await rig();
  const keyA = generateRequestKey(); const keyB = generateRequestKey();
  // The gate's 401 hands out the challenge; the presenter presents with key A and the app delivers.
  const first = await r.bridge(RESOURCE, { method: 'GET' });
  assert.equal(first.status, 401);
  const env = ((await first.json()) as { challenge: ChallengeEnvelope }).challenge;
  const token = issued(r, env, keyA, makePresenter(), GOOD);
  const delivery = await deliverPresentation(env, token, { fetchFn: r.bridge, resolveHost });
  assert.equal(delivery.delivered && delivery.status, 200);
  // Key B carries the very same token: never a reuse; decided again, it is refused as already answered.
  const stolen = await signedRetry(r, token, keyB);
  const stolenBody = await stolen.json() as Decision;
  assert.equal(stolen.status, 403);
  assert.ok(stolenBody.reasons.includes('challenge: already answered'), JSON.stringify(stolenBody.reasons));
  assert.equal(await r.gate.sessions.keyFor(keyB.thumbprint, policy.slug, NOW, r.gate.policyFingerprint(policy)), null, 'no window for the other key');
  // Key A, the committed key, reuses the recorded allow (nothing consumed by B's attempt).
  const owner = await signedRetry(r, token, keyA);
  assert.equal(owner.status, 200);
  assert.equal(((await owner.json()) as { via?: string }).via, 'presentation');
  assert.equal(r.counts.claims, 1, 'the presentation id was claimed once, at the delivery');
});

test('RED — a token the gate never decided is decided normally, not reused', async () => {
  const r = await rig();
  const key = generateRequestKey();
  const first = await r.bridge(RESOURCE, { method: 'GET' });
  const env = ((await first.json()) as { challenge: ChallengeEnvelope }).challenge;
  const token = issued(r, env, key, makePresenter(), GOOD);
  assert.equal(await r.gate.recordedDecision(policy, token), null);
  const res = await signedRetry(r, token, key);
  assert.equal(res.status, 200);
  assert.equal(r.counts.decides, 1, 'the resource decided it');
  assert.equal(r.counts.claims, 1);
  // Now it is decided, and recorded for that key.
  assert.equal((await r.gate.recordedDecision(policy, token))?.binding?.request_key_thumbprint, key.thumbprint);
});

test('RED — a block stays a block on the signed retry: 403 with the recorded decision, not a second one', async () => {
  const r = await rig();
  const { fetchSigned, state } = readmeSignedFetch(r, { deliver: true, facts: { ...freshPresenter().facts } });
  const res = await fetchSigned(RESOURCE);
  const body = await res.json() as Decision;
  assert.equal(res.status, 403);
  assert.equal(state.delivery?.delivered === true ? state.delivery.status : 0, 403);
  const recorded = (state.delivery?.delivered === true ? state.delivery.answer : null) as Decision;
  assert.equal(recorded.decision, 'block');
  // The very decision the delivery got (same instant, same reasons) — never "already answered".
  assert.deepEqual(body, recorded);
  assert.ok(!body.reasons.includes('challenge: already answered'));
  assert.equal(r.counts.decides, 1);
  assert.equal(state.presentations, 1);
});

test('RED — after the presentation\'s own deadline the recorded decision is not reused', async () => {
  const r = await rig();
  let now = NOW;
  const gate = await Gate.create({ domain: DOMAIN, key: r.gate.key, jwks: r.issuer.jwks, relayVerify: false, nowSeconds: () => now });
  const key = generateRequestKey();
  const env = await gate.issueChallenge(policy);
  const token = issued(r, env, key, makePresenter(), GOOD);
  assert.equal((await gate.decide(policy, token)).decision, 'allow');
  assert.equal((await gate.recordedDecision(policy, token))?.decision, 'allow');
  // The forged presentation's exp is iat + 300; the SDK verifier calls it expired at exp + 60 (skew).
  // The challenge (900 s) is still live.
  now = NOW + 300 + 59;
  assert.equal((await gate.recordedDecision(policy, token))?.decision, 'allow', 'one second before the verifier would call it expired');
  now = NOW + 300 + 60;
  assert.equal(await gate.recordedDecision(policy, token), null);
  assert.equal((await gate.priorAnswer(policy, token))?.decision, 'allow', 'the answer itself is still on record for the page');
});

test('RED — a decision made under another mode is not reused: monitor admitted it, enforce now refuses the retry', async () => {
  const r = await rig({ modes: { [policy.slug]: 'monitor' } });
  const key = generateRequestKey();
  const first = await r.bridge(RESOURCE, { method: 'GET' });
  assert.equal(first.status, 200, 'monitor admits the bare request');
  const env = await r.gate.issueChallenge(policy);
  const token = issued(r, env, key, makePresenter(), { ...freshPresenter().facts });
  const delivered = await deliverPresentation(env, token, { fetchFn: r.bridge, resolveHost });
  assert.equal(delivered.delivered && delivered.status, 200);
  assert.equal(delivered.delivered ? (delivered.answer as Decision).would_have : null, 'block');
  // Still monitor: the retry reuses the monitor admission (and opens no window: it would have blocked).
  const monitored = await signedRetry(r, token, key);
  assert.equal(monitored.status, 200);
  assert.equal(((await monitored.json()) as { window: unknown }).window, null);
  assert.equal(r.counts.decides, 1);
  // Enforce: the recorded monitor admission is not reused; decided again, the used token is refused.
  await r.gate.setMode(policy.slug, 'enforce', 'pilot over');
  const enforced = await signedRetry(r, token, key);
  assert.equal(enforced.status, 403);
  assert.ok(((await enforced.json()) as Decision).reasons.includes('challenge: already answered'));
  assert.equal(r.counts.decides, 2);
});

test('RED — an allow a gate-written approval admitted is single-use: never reused, and it opens no window', async () => {
  const stepPolicy: GatePolicy = { ...policy, sessionContent: 'step_up' };
  const issuer = makeIssuer(); const key = generateGateKey('k1');
  const gate = await Gate.create({ domain: DOMAIN, key, jwks: issuer.jwks, relayVerify: false, nowSeconds: () => NOW });
  const rKey = generateRequestKey();
  const presenter = makePresenter('wallet_aw_step_up');
  const env1 = await gate.issueChallenge(stepPolicy);
  const issue = (env: ChallengeEnvelope, content: 'clean' | 'tainted') => forgeReputationToken({
    issuer, presenter, nowSeconds: NOW, facts: GOOD,
    challenge: { audience: env.audience, challenge: env.challenge, expiresAt: env.expiresAt as number, predicates: env.predicates ?? [], requester: { type: 'domain', id: DOMAIN } },
    extraPayload: { request_key_thumbprint: rKey.thumbprint, standing_handle: HANDLE, device: DEVICE, session_content: content },
  });
  const blocked = await gate.decide(stepPolicy, issue(env1, 'tainted'));
  const action = blocked.step_up?.action as GateAction;
  assert.ok(action, JSON.stringify(blocked.reasons));
  const receipt = await forgeApprovalReceipt(issuer, action, [privateKeyToAccount(generatePrivateKey())]);
  const env2 = await gate.issueChallenge(stepPolicy);
  const token = issue(env2, 'tainted');
  // Through the library AND via Provian-Approval header on /resource (M-1): admitted once with no window.
  const url = new URL(RESOURCE);
  const req = { method: 'GET', authority: url.host, path: url.pathname, headers: {} as Record<string, string> };
  const approvalHeader = Buffer.from(JSON.stringify({ receipt, action }), 'utf8').toString('base64url');
  const headers = signRequest({ ...req, headers: {
    'provian-presentation': token,
    'provian-request-key': Buffer.from(JSON.stringify(rKey.publicJwk)).toString('base64url'),
    'provian-approval': approvalHeader,
  } }, rKey, { created: NOW });
  const nonces = createMemorySeenStore();
  const admitted = await authorizeRequest(gate, stepPolicy, { ...req, headers }, { nonceStore: nonces });
  assert.ok(admitted.outcome === 'admit', JSON.stringify(admitted));
  if (admitted.outcome !== 'admit') return;
  assert.equal(admitted.decision?.approval?.request_id !== undefined, true);
  assert.equal(admitted.decision?.scope, stepPolicy.stepUpScope ?? 'step_up');
  assert.equal(admitted.window, null);
  assert.equal(admitted.windowNotOpened, 'step_up_admits_once');
  // The same token again under the same key, without the approval: not reused, refused.
  const againHeaders = signRequest({ ...req, headers: { 'provian-presentation': token, 'provian-request-key': Buffer.from(JSON.stringify(rKey.publicJwk)).toString('base64url') } }, rKey, { created: NOW });
  const again = await authorizeRequest(gate, stepPolicy, { ...req, headers: againHeaders }, { nonceStore: nonces });
  assert.equal(again.outcome, 'respond');
  if (again.outcome === 'respond') assert.equal(again.response.status, 403);
});

test('an early refusal recorded at the return address stands at the resource too: 403 with that decision, not a second one', async () => {
  const refusing = fakeRelayFetch(() => ({ json: { valid: false, reason: 'reputation_payload_mismatch' } }));
  const r = await rig({ relayFetch: refusing });
  const key = generateRequestKey();
  const env = await r.gate.issueChallenge(policy);
  const token = issued(r, env, key, makePresenter(), GOOD);
  const delivered = await deliverPresentation(env, token, { fetchFn: r.bridge, resolveHost });
  assert.equal(delivered.delivered && delivered.status, 403);
  const recorded = (delivered.delivered ? delivered.answer : null) as Decision;
  assert.deepEqual(recorded.reasons, ['relay verify: reputation_payload_mismatch']);
  const res = await signedRetry(r, token, key);
  assert.equal(res.status, 403);
  assert.deepEqual(await res.json(), recorded);
  assert.equal(r.counts.decides, 1, 'the resource did not decide again');
  // RED: under another key the token is decided again (and refused as already answered).
  const other = await signedRetry(r, token, generateRequestKey());
  assert.equal(other.status, 403);
  assert.ok(((await other.json()) as Decision).reasons.includes('challenge: already answered'));
  assert.equal(r.counts.decides, 2);
});

test('RED — a recorded decision is reused only under the policy as it now stands: a restart with a tightened rule decides afresh', async () => {
  const issuer = makeIssuer(); const key = generateGateKey('k1');
  const state = createMemoryGateStateStore(); const seen = createMemorySeenStore();
  const restart = (): Promise<Gate> => Gate.create({ domain: DOMAIN, key, jwks: issuer.jwks, relayVerify: false, nowSeconds: () => NOW,
    stateStore: state, seenStore: seen, sessions: new SessionRegistry({ requireFeed: false }) });
  const optedOut: GatePolicy = { ...policy, sessionContent: 'off' };
  const first = await restart();
  const rk = generateRequestKey();
  const env = await first.issueChallenge(optedOut);
  const token = forgeReputationToken({ issuer, presenter: makePresenter(), nowSeconds: NOW, facts: GOOD,
    challenge: { audience: env.audience, challenge: env.challenge, expiresAt: env.expiresAt as number, predicates: env.predicates ?? [], requester: { type: 'domain', id: DOMAIN } },
    extraPayload: { request_key_thumbprint: rk.thumbprint, standing_handle: HANDLE, device: DEVICE, session_content: 'tainted' } });
  assert.equal((await first.decide(optedOut, token)).decision, 'allow', 'the opted-out policy admits a tainted session');
  const url = new URL(RESOURCE);
  const signedReq = (): { method: string; authority: string; path: string; headers: Record<string, string> } => {
    const req = { method: 'GET', authority: url.host, path: url.pathname, headers: { 'provian-presentation': token, 'provian-request-key': Buffer.from(JSON.stringify(rk.publicJwk)).toString('base64url') } };
    return { ...req, headers: signRequest(req, rk, { created: NOW }) };
  };
  const nonces = createMemorySeenStore();
  // The same policy after a restart: reused (and the two instances agree on its fingerprint).
  const same = await restart();
  assert.equal(same.policyFingerprint(optedOut), first.policyFingerprint(optedOut));
  const reused = await authorizeRequest(same, optedOut, signedReq(), { nonceStore: nonces });
  assert.ok(reused.outcome === 'admit' && reused.via === 'presentation', JSON.stringify(reused));
  // RED: each change to the policy since the decision is a different fingerprint, and the retry is refused.
  const changes: Array<[string, GatePolicy]> = [
    ['the session-content check turned on', { ...policy, sessionContent: 'step_up' }],
    ['a predicate tightened', { ...optedOut, predicates: optedOut.predicates.map((p, i) => (i === 0 ? { ...p, threshold: (p.threshold ?? 0) + 1 } : p)) }],
    ['the standing rule changed', { ...optedOut, standing: () => ['a new rule objects'] }],
    ['the step-up scope narrowed', { ...optedOut, stepUpScope: 'read_only' }],
  ];
  for (const [label, changed] of changes) {
    const g = await restart();
    assert.notEqual(g.policyFingerprint(changed), first.policyFingerprint(optedOut), label);
    assert.equal(await g.recordedDecision(changed, token), null, label);
    const r = await authorizeRequest(g, changed, signedReq(), { nonceStore: nonces });
    assert.ok(r.outcome === 'respond' && r.response.status === 403, `${label}: ${JSON.stringify(r)}`);
  }
});

/** A request-bound session decided by one gate, then read by a restarted gate over the same stores. */
async function decidedThenRestarted(o: { policy: GatePolicy; jwksAfter?: 'same' | 'withdrawn' }) {
  const issuer = makeIssuer(); const key = generateGateKey('k1');
  const state = createMemoryGateStateStore(); const seen = createMemorySeenStore();
  const make = (jwks: typeof issuer.jwks): Promise<Gate> => Gate.create({ domain: DOMAIN, key, jwks, relayVerify: false, nowSeconds: () => NOW,
    stateStore: state, seenStore: seen, sessions: new SessionRegistry({ requireFeed: false }), fetchFn: async () => { throw new Error('no network'); } });
  const first = await make(issuer.jwks);
  const rk = generateRequestKey();
  const env = await first.issueChallenge(o.policy);
  const token = forgeReputationToken({ issuer, presenter: makePresenter(), nowSeconds: NOW, facts: GOOD,
    challenge: { audience: env.audience, challenge: env.challenge, expiresAt: env.expiresAt as number, predicates: env.predicates ?? [], requester: { type: 'domain', id: DOMAIN } },
    extraPayload: { request_key_thumbprint: rk.thumbprint, standing_handle: HANDLE, device: DEVICE, session_content: 'clean' } });
  assert.equal((await first.decide(o.policy, token)).decision, 'allow');
  // A rotation that withdrew the key the presentation was signed under: a different key under another kid.
  const after = o.jwksAfter === 'withdrawn' ? makeIssuer('provian-k2').jwks : issuer.jwks;
  const url = new URL(RESOURCE);
  const req = { method: 'GET', authority: url.host, path: url.pathname, headers: { 'provian-presentation': token, 'provian-request-key': Buffer.from(JSON.stringify(rk.publicJwk)).toString('base64url') } };
  return { first, make: () => make(after), token, signed: () => ({ ...req, headers: signRequest(req, rk, { created: NOW }) }) };
}

test('RED — a copy that swaps a rule function does not inherit the stock revision', async () => {
  const gate = await Gate.create({ domain: DOMAIN, key: generateGateKey('k1'), jwks: makeIssuer().jwks, relayVerify: false, nowSeconds: () => NOW });
  const closure = (n: number) => (view: VerifiedView): string[] => ((view.standing['standing.adverse_events'] ?? 0) > n ? ['too many adverse events'] : []);
  const copy = (n: number): GatePolicy => ({ ...counterpartyOnboarding, slug: 'closure-rule', standing: closure(n) });
  const lenient = copy(1000); const strict = copy(-1);
  assert.equal(lenient.revision, counterpartyOnboarding.revision, 'the spread carries the stock revision string');
  assert.equal(revisionOf(lenient), undefined, 'but the revision does not vouch for a rule it was not defined with');
  assert.notEqual(gate.policyFingerprint(lenient), gate.policyFingerprint(strict), 'equal source, equal revision string, different closure: never the same');
  // The twin: a spread that keeps the stock functions (the hardening settings) keeps the stock revision.
  const hardened = hardenPolicy(counterpartyOnboarding, hardeningConfigFromEnv({}));
  assert.notEqual(hardened, counterpartyOnboarding);
  assert.equal(revisionOf(hardened), counterpartyOnboarding.revision);
  assert.equal(gate.policyFingerprint(hardened), gate.policyFingerprint(counterpartyOnboarding));
  // A changed revision on the same functions is not one they were defined under either.
  assert.equal(revisionOf({ ...counterpartyOnboarding, revision: 'counterparty-onboarding@2' }), undefined);
  // definePolicy itself needs a revision.
  assert.throws(() => definePolicy({ ...counterpartyOnboarding, revision: '' }), /non-empty revision/);
});

test('RED — a decision signed under a presentation key the gate no longer trusts is not reused', async () => {
  const same = await decidedThenRestarted({ policy, jwksAfter: 'same' });
  const g1 = await same.make();
  assert.ok(await g1.recordedDecision(policy, same.token), 'the twin: the same keys after the restart reuse it');
  const ok = await authorizeRequest(g1, policy, same.signed(), { nonceStore: createMemorySeenStore() });
  assert.ok(ok.outcome === 'admit' && ok.via === 'presentation', JSON.stringify(ok));
  const withdrawn = await decidedThenRestarted({ policy, jwksAfter: 'withdrawn' });
  const g2 = await withdrawn.make();
  assert.equal(await g2.recordedDecision(policy, withdrawn.token), null);
  const r = await authorizeRequest(g2, policy, withdrawn.signed(), { nonceStore: createMemorySeenStore() });
  assert.ok(r.outcome === 'respond' && r.response.status === 403, JSON.stringify(r));
});

test('RED — a rule that closes over a value: without a revision, reuse stays inside the process and the object that decided', async () => {
  // The same source, different behavior: only the closed-over limit differs.
  const withoutRevision = (p: GatePolicy): GatePolicy => { const { revision: _r, ...rest } = p; return rest; };
  const withMax = (n: number, revision?: string): GatePolicy => {
    const p: GatePolicy = { ...withoutRevision(policy), slug: 'with-max', ...(revision !== undefined ? { revision } : {}),
      standing: (view) => ((view.standing['standing.adverse_events'] ?? 0) > n ? ['too many adverse events'] : []) };
    return revision !== undefined ? definePolicy(p) : p;
  };
  const gate = await Gate.create({ domain: DOMAIN, key: generateGateKey('k1'), jwks: makeIssuer().jwks, relayVerify: false, nowSeconds: () => NOW });
  const lenient = withMax(1000); const strict = withMax(-1);
  assert.equal(gate.policyFingerprint(lenient), gate.policyFingerprint(lenient), 'the same object in this process');
  assert.notEqual(gate.policyFingerprint(lenient), gate.policyFingerprint(strict), 'equal source, different closure: never the same');
  assert.notEqual(gate.policyFingerprint(lenient), gate.policyFingerprint(withMax(1000)), 'a restart rebuilds the object: no reuse');
  // With a revision the author defines and keeps, the fingerprint is shared across objects and processes, and moves with it.
  assert.equal(gate.policyFingerprint(withMax(1000, 'with-max@1000')), gate.policyFingerprint(withMax(1000, 'with-max@1000')));
  assert.notEqual(gate.policyFingerprint(withMax(1000, 'with-max@1000')), gate.policyFingerprint(withMax(-1, 'with-max@-1')));
  // Another process: a revision gives the same fingerprint there; no revision never does.
  const here = { rev: gate.policyFingerprint(requestBoundSession), none: gate.policyFingerprint(withoutRevision(requestBoundSession)) };
  const dist = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const script = `
    const { Gate, generateGateKey } = await import(${JSON.stringify(path.join(dist, 'gate.js'))});
    const { requestBoundSession } = await import(${JSON.stringify(path.join(dist, 'examples', 'index.js'))});
    const g = await Gate.create({ domain: 'gate.example.com', key: generateGateKey('k1'), jwks: [{ kty: 'OKP', crv: 'Ed25519', kid: 'x', x: 'x' }], relayVerify: false });
    console.log(JSON.stringify({ rev: g.policyFingerprint(requestBoundSession), none: g.policyFingerprint({ ...requestBoundSession, revision: undefined }) }));`;
  const there = JSON.parse((await promisify(execFile)(process.execPath, ['--input-type=module', '-e', script])).stdout) as typeof here;
  assert.equal(there.rev, here.rev, 'a stock policy (it carries a revision) is the same policy in another process');
  assert.notEqual(there.none, here.none, 'without a revision, another process never reuses');
  // End to end: decided under the lenient object; the strict one after a "restart" is decided afresh.
  const run = await decidedThenRestarted({ policy: lenient });
  const g = await run.make();
  assert.equal(await g.recordedDecision(strict, run.token), null);
  const r = await authorizeRequest(g, strict, run.signed(), { nonceStore: createMemorySeenStore() });
  assert.ok(r.outcome === 'respond' && r.response.status === 403, JSON.stringify(r));
});

test('H-5 RED — createGateService handles invalid Host header safely with 400 instead of crashing', async () => {
  const r = await rig();
  const handler = createGateService({ gate: r.gate, policies: { [policy.slug]: policy }, nonceStore: createMemorySeenStore() });
  let statusCode = 0;
  let body = '';
  const fakeReq = { method: 'GET', url: '/', headers: { host: 'bad:port' } } as unknown as http.IncomingMessage;
  const fakeRes = {
    writeHead(s: number) { statusCode = s; },
    end(b: string) { body = b; },
  } as unknown as http.ServerResponse;
  await handler(fakeReq, fakeRes);
  assert.equal(statusCode, 400);
  assert.ok(JSON.parse(body).error);
});

test('SDK catalog upgrade challenges once, delivers the record and retries the signed query without an extra read', async () => {
  const r = await rig();
  const key = generateRequestKey();
  const agent = 'gate-test.provian.ai';
  const origin = signatureAgentHeader(agent);
  const { params, signature } = signDirectory(agent, key, { created: NOW });
  let bound = false;
  const directory = async (url: URL) => {
    if (url.pathname === DIRECTORY_PATH) return new Response(JSON.stringify({ keys: [key.publicJwk] }), {
      headers: { 'content-type': DIRECTORY_TYPE, 'signature-input': 'sig=' + params, signature: 'sig=:' + signature + ':' } });
    if (!bound) return new Response(null, { status: 404 });
    return new Response(signCompactJws({ iss: 'https://provian.ai', host: agent, standing_handle: HANDLE,
      keys: [key.thumbprint], status: 'active', iat: NOW, exp: NOW + 3600 },
    r.issuer.privateKey, r.issuer.kid, 'provian-agent-binding+jwt'), { headers: { 'content-type': 'application/jwt' } });
  };
  const state = createMemoryGateStateStore();
  const nonces = createMemorySeenStore();
  const receipts = new PublicReceipts(r.gate, state, async () => {});
  const catalog = new Catalog({ gate: r.gate, state, nonces, receipts, directory });
  const server = createServer(createGateService({ gate: r.gate, policies: { catalog: catalogPolicy }, catalog, receipts, nonceStore: nonces }));
  servers.push(server);
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const calls: string[] = [];
  const bridge = bridgeTo((server.address() as AddressInfo).port, calls);
  const client = readmeSignedFetch({ ...r, bridge }, { deliver: true, requestKey: key, signatureAgent: origin,
    facts: { ...GOOD, 'money.witnessed_financial': 25, 'continuity.active_days': 30 } });
  const url = 'https://' + DOMAIN + '/catalog';
  const upgrade = url + '?limit=100';
  const read = client.fetchSigned;
  assert.equal((await read(upgrade)).status, 403);
  bound = true;
  const first = await read(url);
  assert.equal(first.status, 200);
  assert.equal(first.headers.get('provian-challenge'), null);
  assert.equal((await first.json() as { limit: number }).limit, 10);
  const plain = signRequest({ method: 'GET', authority: DOMAIN, path: '/catalog', headers: { 'signature-agent': origin } }, key, { created: NOW });
  const altered = await bridge(upgrade, { headers: plain });
  assert.equal(altered.status, 401);
  assert.equal(altered.headers.get('provian-challenge'), null);
  assert.equal(client.state.presentations, 0);
  for (const used of [2, 3]) {
    const res = await read(upgrade);
    const reply = await res.json() as { limit: number; used: number; receipt_url: string; reason: string };
    assert.equal(res.status, 200, reply.reason);
    assert.equal(reply.limit, 100);
    assert.equal(reply.used, used);
    assert.ok(reply.receipt_url.startsWith('https://' + DOMAIN + '/receipts/'));
    assert.equal(client.state.presentations, 1);
  }
  assert.equal(client.state.delivery?.delivered, true);
  assert.equal(r.counts.claims, 1);
});
