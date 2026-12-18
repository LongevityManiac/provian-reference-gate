/**
 * The HTTP flow end to end, offline: 401/402 challenge, a request-bound presentation, a bound
 * window, later signature-only requests, and the standing feed ending windows.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createMemorySeenStore } from '@provian/agent-sdk';
import { Gate, generateGateKey } from '../gate.js';
import { counterpartyOnboarding } from '../examples/index.js';
import { authorizeRequest, challengeFromWwwAuthenticate, decodeChallengeHeader, type PaymentConfig } from '../challenge-response.js';
import { parseGateChallenge, verifyGateChallenge } from '../challenge-require.js';
import { generateRequestKey, signRequest, type SignedRequest } from '../http-signature.js';
import { SessionRegistry } from '../sessions.js';
import { StandingFeedSubscriber, createMemoryFeedCursorStore } from '../standing-feed.js';
import { FeedFixture } from '../illustrative/feed-fixture.js';
import { DOMAIN, forgeReputationToken, makeIssuer, makePresenter } from '../illustrative/forge.js';
import { establishedPresenter, ILLUSTRATIVE_NOW as NOW } from '../illustrative/presenters.js';
import { EARN_RECORD_LINK, type EnforcementMode } from '../types.js';

const policy = counterpartyOnboarding;
const HANDLE = 'handle_session_000001';
const DEVICE = { bound: true, scheme: 'tpm2_quote', non_exportability: 'attested', device_ref: 'devref_session_000001', continuity_days: 12, witnessed_share_bps: 10_000, bound_via: 'existing_device' };

async function setup(o: { feed?: boolean; modes?: Record<string, EnforcementMode> } = {}) {
  const issuer = makeIssuer(); const key = generateGateKey('k1');
  const sessions = new SessionRegistry({ requireFeed: o.feed === true });
  const gate = await Gate.create({ domain: DOMAIN, key, jwks: issuer.jwks, relayVerify: false, nowSeconds: () => NOW, sessions, ...(o.modes ? { modes: o.modes } : {}) });
  let feed: FeedFixture | null = null; let sub: StandingFeedSubscriber | null = null;
  if (o.feed) {
    feed = new FeedFixture(issuer, NOW);
    sub = new StandingFeedSubscriber({ baseUrl: feed.baseUrl, jwks: () => issuer.jwks, registry: sessions, cursorStore: createMemoryFeedCursorStore(), maxStalenessSeconds: 600, fetchFn: feed.fetch(), nowSeconds: () => NOW });
    await sub.poll();
  }
  const nonces = createMemorySeenStore();
  const rk = generateRequestKey();
  const base = (extra: Record<string, string> = {}): SignedRequest => ({ method: 'GET', authority: DOMAIN, path: '/gates/counterparty-onboarding/resource', headers: extra });
  const signed = (extra: Record<string, string> = {}, k = rk): SignedRequest => {
    const req = base(extra);
    return { ...req, headers: signRequest(req, { privateKey: k.privateKey, keyid: k.thumbprint, created: NOW }) };
  };
  /** The presenter answers a challenge the gate sent in a 401. */
  const present = (challengeHeader: string, payload: Record<string, unknown>) => {
    const env = parseGateChallenge(decodeChallengeHeader(challengeHeader))!;
    return forgeReputationToken({ issuer, presenter: makePresenter(), nowSeconds: NOW, facts: { ...establishedPresenter().facts },
      challenge: { audience: env.audience, challenge: env.challenge, expiresAt: env.expiresAt as number, predicates: env.predicates ?? [], requester: { type: 'domain', id: DOMAIN } },
      extraPayload: { session_content: 'clean', ...payload } });
  };
  const authorize = (req: SignedRequest, payment?: PaymentConfig) => authorizeRequest(gate, policy, req, { nonceStore: nonces, ...(payment ? { payment } : {}) });
  const rkHeader = Buffer.from(JSON.stringify(rk.publicJwk)).toString('base64url');
  return { issuer, key, gate, sessions, feed, sub, rk, rkHeader, signed, present, authorize, base };
}

async function challengeHeader(s: Awaited<ReturnType<typeof setup>>): Promise<string> {
  const r = await s.authorize(s.base());
  assert.equal(r.outcome, 'respond');
  if (r.outcome !== 'respond') throw new Error('unreachable');
  return r.response.headers['provian-challenge'] as string;
}

test('no signature and no window: 401 with the signed challenge in WWW-Authenticate and Provian-Challenge', async () => {
  const s = await setup();
  const r = await s.authorize(s.base());
  assert.equal(r.outcome, 'respond');
  if (r.outcome !== 'respond') return;
  assert.equal(r.response.status, 401);
  const header = r.response.headers['provian-challenge'] as string;
  assert.equal(challengeFromWwwAuthenticate(r.response.headers['www-authenticate'] as string), header);
  const env = parseGateChallenge(decodeChallengeHeader(header))!;
  assert.equal((await verifyGateChallenge(env, { domain: DOMAIN, publicJwk: s.key.publicJwk }, NOW)).status, 'verified');
});

test('a paid resource answers 402 with the x402 v2 body carrying the challenge', async () => {
  const s = await setup();
  const accepts = [{ scheme: 'exact', network: 'eip155:8453', amount: '10000', asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', payTo: '0x' + '22'.repeat(20) }];
  const r = await s.authorize(s.base(), { accepts, resource: { url: `https://${DOMAIN}/gates/counterparty-onboarding/resource` } });
  assert.equal(r.outcome, 'respond');
  if (r.outcome !== 'respond') return;
  assert.equal(r.response.status, 402);
  const body = r.response.body as { x402Version: number; accepts: unknown; extensions: Record<string, { challenge: { challenge: string } }> };
  assert.equal(body.x402Version, 2);
  assert.deepEqual(body.accepts, accepts);
  assert.equal(body.extensions['provian-presentation']?.challenge.challenge, parseGateChallenge(decodeChallengeHeader(r.response.headers['provian-challenge'] as string))!.challenge);
  assert.deepEqual(JSON.parse(Buffer.from(r.response.headers['payment-required'] as string, 'base64').toString('utf8')), body);
});

test('present once, bound to the request key; later requests need only the signature', async () => {
  const s = await setup();
  const token = s.present(await challengeHeader(s), { request_key_thumbprint: s.rk.thumbprint, standing_handle: HANDLE, device: DEVICE });
  const first = await s.authorize(s.signed({ 'Provian-Presentation': token, 'Provian-Request-Key': s.rkHeader }));
  assert.equal(first.outcome, 'admit', JSON.stringify(first));
  if (first.outcome !== 'admit') return;
  assert.equal(first.via, 'presentation');
  assert.equal(first.window?.handle, HANDLE);
  assert.equal(first.window?.device_ref, DEVICE.device_ref);
  const later = s.signed();
  const second = await s.authorize(later);
  assert.equal(second.outcome === 'admit' && second.via, 'window');
  // RED: the same signed request again (nonce replay).
  const replay = await s.authorize(later);
  assert.equal(replay.outcome === 'respond' && replay.reason, 'signature_nonce_replayed');
  // RED: a different key with no presentation gets nothing — there is no session id to borrow.
  const stranger = await s.authorize(s.signed({}, generateRequestKey()));
  assert.equal(stranger.outcome === 'respond' && stranger.reason, 'session_none');
  assert.equal(stranger.outcome === 'respond' && stranger.response.status, 401);
});

test('RED — a presentation not bound to the signing key is refused; without a handle no window opens', async () => {
  const s = await setup();
  const unbound = await s.authorize(s.signed({ 'Provian-Presentation': s.present(await challengeHeader(s), { standing_handle: HANDLE }), 'Provian-Request-Key': s.rkHeader }));
  assert.equal(unbound.outcome === 'respond' && unbound.reason, 'request_key_unbound');
  const other = await s.authorize(s.signed({ 'Provian-Presentation': s.present(await challengeHeader(s), { request_key_thumbprint: generateRequestKey().thumbprint, standing_handle: HANDLE }), 'Provian-Request-Key': s.rkHeader }));
  assert.equal(other.outcome === 'respond' && other.reason, 'request_key_mismatch');
  // A key header whose thumbprint is not the keyid.
  const wrongHeader = Buffer.from(JSON.stringify(generateRequestKey().publicJwk)).toString('base64url');
  const swapped = await s.authorize(s.signed({ 'Provian-Presentation': s.present(await challengeHeader(s), { request_key_thumbprint: s.rk.thumbprint, standing_handle: HANDLE }), 'Provian-Request-Key': wrongHeader }));
  assert.equal(swapped.outcome === 'respond' && swapped.reason, 'signature_key_thumbprint_mismatch');
  const noHandle = await s.authorize(s.signed({ 'Provian-Presentation': s.present(await challengeHeader(s), { request_key_thumbprint: s.rk.thumbprint }), 'Provian-Request-Key': s.rkHeader }));
  assert.equal(noHandle.outcome, 'admit');
  if (noHandle.outcome === 'admit') { assert.equal(noHandle.window, null); assert.equal(noHandle.windowNotOpened, 'standing_handle_absent'); }
});

test('the standing feed ends windows: rotation, revocation, adverse re-run; a stale feed suspends them', async () => {
  for (const [event, expected] of [
    [{ kind: 'key_rotated', handle: HANDLE }, 'session_none'],
    [{ kind: 'device_revoked', handle: 'someone_else_handle', device_ref: DEVICE.device_ref }, 'session_none'],
    [{ kind: 'adverse_event', handle: HANDLE }, 'session_rerun_required'],
  ] as const) {
    const s = await setup({ feed: true });
    const token = s.present(await challengeHeader(s), { request_key_thumbprint: s.rk.thumbprint, standing_handle: HANDLE, device: DEVICE });
    const opened = await s.authorize(s.signed({ 'Provian-Presentation': token, 'Provian-Request-Key': s.rkHeader }));
    assert.ok(opened.outcome === 'admit' && opened.window, JSON.stringify(opened));
    assert.equal((await s.authorize(s.signed())).outcome, 'admit');
    s.feed!.append([event]);
    await s.sub!.poll();
    const after = await s.authorize(s.signed());
    assert.equal(after.outcome, 'respond', event.kind);
    if (after.outcome === 'respond') { assert.equal(after.response.status, 401); assert.equal(after.reason, expected, event.kind); }
  }
  // Without a fresh feed (required by default), a presentation is admitted but opens no window.
  const s = await setup({ feed: true });
  s.sessions.setFeedHealth({ state: 'stale', reason: 'feed_head_stale' });
  const token = s.present(await challengeHeader(s), { request_key_thumbprint: s.rk.thumbprint, standing_handle: HANDLE });
  const r = await s.authorize(s.signed({ 'Provian-Presentation': token, 'Provian-Request-Key': s.rkHeader }));
  assert.ok(r.outcome === 'admit' && r.window === null && r.windowNotOpened === 'session_feed_stale', JSON.stringify(r));
});

test('monitor admits an unsigned request with the earn-record invitation', async () => {
  const s = await setup({ modes: { [policy.slug]: 'monitor' } });
  const r = await s.authorize(s.base());
  assert.ok(r.outcome === 'admit' && r.via === 'monitor');
  if (r.outcome === 'admit') assert.equal(r.headers.link, EARN_RECORD_LINK);
});

test('payment: verified per request; unpaid is 402; no verifier means a paid resource is refused', async () => {
  const s = await setup();
  const accepts = [{ scheme: 'exact', network: 'eip155:8453', amount: '1' }];
  let paid = true;
  const pay: PaymentConfig = { accepts, verify: async () => (paid ? 'paid' : 'unpaid') };
  const token = s.present(await challengeHeader(s), { request_key_thumbprint: s.rk.thumbprint, standing_handle: HANDLE });
  const first = await s.authorize(s.signed({ 'Provian-Presentation': token, 'Provian-Request-Key': s.rkHeader }), pay);
  assert.equal(first.outcome, 'admit', JSON.stringify(first));
  paid = false;
  const unpaid = await s.authorize(s.signed(), pay);
  assert.ok(unpaid.outcome === 'respond' && unpaid.response.status === 402 && unpaid.reason === 'payment_required');
  const noVerifier = await s.authorize(s.signed(), { accepts });
  assert.ok(noVerifier.outcome === 'respond' && noVerifier.reason === 'payment_unverifiable');
});

test('H-2, H-5, M-2, L-4: resource reuse checks TTL/feed/rerun, rejects cross-gate Host, missing accepted is unpaid, default maxHeadAgeSeconds = 900', async () => {
  // L-5: SessionRegistry default maxHeadAgeSeconds is 900 (not Infinity).
  const defaultReg = new SessionRegistry();
  defaultReg.setFeedHealth({ state: 'fresh', head_generated_at: 1000 });
  assert.equal(defaultReg.windowsBlockedBy(1900), null);
  assert.equal(defaultReg.windowsBlockedBy(1901), 'session_feed_stale');

  // M-2: cross-gate Host replay is refused even with matching signature over that wrong @authority.
  const s = await setup({ feed: true });
  const wrongHostReq = { method: 'GET', authority: 'evil-other-gate.example', path: '/gates/counterparty-onboarding/resource', headers: {} as Record<string, string> };
  const wrongHostSigned = { ...wrongHostReq, headers: signRequest(wrongHostReq, { privateKey: s.rk.privateKey, keyid: s.rk.thumbprint, created: NOW }) };
  const m2 = await s.authorize(wrongHostSigned);
  assert.equal(m2.outcome, 'respond');
  if (m2.outcome === 'respond') assert.equal(m2.reason, 'authority_mismatch');

  // H-2: a token already redeemed at /resource cannot keep reusing past absent/stale feed on a second request with Provian-Presentation.
  const token = s.present(await challengeHeader(s), { request_key_thumbprint: s.rk.thumbprint, standing_handle: HANDLE, device: DEVICE });
  const firstAdmit = await s.authorize(s.signed({ 'Provian-Presentation': token, 'Provian-Request-Key': s.rkHeader }));
  assert.equal(firstAdmit.outcome, 'admit');
  s.feed!.append([{ kind: 'adverse_event', handle: HANDLE }]);
  await s.sub!.poll();
  const secondReuse = await s.authorize(s.signed({ 'Provian-Presentation': token, 'Provian-Request-Key': s.rkHeader }));
  assert.equal(secondReuse.outcome, 'respond');
  if (secondReuse.outcome === 'respond') assert.equal(secondReuse.reason, 'session_rerun_required');

  // L-4: PAYMENT-SIGNATURE omitting `accepted` returns unpaid (402), not payment_unverifiable.
  const { x402FacilitatorVerifier } = await import('../challenge-response.js');
  const verifier = x402FacilitatorVerifier('https://facilitator.example', async () => { throw new Error('should not fetch'); });
  const badPayHdr = Buffer.from('{}', 'utf8').toString('base64');
  assert.equal(await verifier({ method: 'GET', authority: DOMAIN, path: '/', headers: { 'payment-signature': badPayHdr } }, [{ scheme: 'exact', amount: '1' }]), 'unpaid');
});

test('stale feed suspends reuse, fresh head recovers, rotation or revocation requires new proof', async () => {
  for (const event of [{ kind: 'key_rotated', handle: HANDLE },
    { kind: 'device_revoked', handle: HANDLE, device_ref: DEVICE.device_ref }] as const) {
    const s = await setup({ feed: true });
    const token = s.present(await challengeHeader(s), { request_key_thumbprint: s.rk.thumbprint, standing_handle: HANDLE, device: DEVICE });
    const first = await s.authorize(s.signed({ 'Provian-Presentation': token, 'Provian-Request-Key': s.rkHeader }));
    assert.ok(first.outcome === 'admit' && first.window);
    s.sessions.setFeedHealth({ state: 'stale', reason: 'feed_head_stale' });
    assert.equal((await s.authorize(s.signed())).outcome, 'respond');
    await s.sub!.poll();
    assert.equal((await s.authorize(s.signed())).outcome, 'admit');
    s.feed!.append([event]);
    await s.sub!.poll();
    assert.equal((await s.authorize(s.signed())).outcome, 'respond');
  }
});
