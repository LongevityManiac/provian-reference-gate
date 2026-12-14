/**
 * Monitor mode logs every would-have: each request it admits — with a presentation, with none, or on
 * a window — carries a decision, and that decision is sealed into the admission log, where
 * `reverify-admission` re-checks it. A request with no presentation would have been challenged
 * (would_have: block). RED controls: a tampered record fails re-verification, a resealed record that
 * contradicts itself is a mismatch, and enforce mode still challenges.
 */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createMemorySeenStore } from '@provian/agent-sdk';
import { Gate, generateGateKey } from '../gate.js';
import { counterpartyOnboarding } from '../examples/index.js';
import { authorizeRequest, decodeChallengeHeader, type RequestAuthorization } from '../challenge-response.js';
import { parseGateChallenge } from '../challenge-require.js';
import { createFileAdmissionLog, reverifyAdmission, sealAdmission, type AdmissionEntry, type AdmissionRecord, type ModeChangeEntry } from '../admission.js';
import { generateRequestKey, signRequest, type SignedRequest } from '../http-signature.js';
import { SessionRegistry } from '../sessions.js';
import { DOMAIN, forgeReputationToken, makeIssuer, makePresenter } from '../illustrative/forge.js';
import { establishedPresenter, ILLUSTRATIVE_NOW as NOW } from '../illustrative/presenters.js';
import { EARN_RECORD_LINK } from '../types.js';

const policy = counterpartyOnboarding;
const HANDLE = 'handle_monitor_00000001';
const dirs: string[] = [];
after(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));

async function setup() {
  const dir = mkdtempSync(path.join(tmpdir(), 'monitor-')); dirs.push(dir);
  const issuer = makeIssuer(); const key = generateGateKey('k1');
  let now = NOW;
  const sessions = new SessionRegistry({ requireFeed: false, ttlSeconds: 60 });
  const gate = await Gate.create({ domain: DOMAIN, key, jwks: issuer.jwks, relayVerify: false, nowSeconds: () => now, sessions,
    admissionLog: createFileAdmissionLog(dir), modes: { [policy.slug]: 'monitor' } });
  const nonces = createMemorySeenStore();
  const rk = generateRequestKey();
  const base = (extra: Record<string, string> = {}): SignedRequest => ({ method: 'GET', authority: DOMAIN, path: `/gates/${policy.slug}/resource`, headers: extra });
  const signed = (extra: Record<string, string> = {}, k = rk): SignedRequest => {
    const req = base(extra);
    return { ...req, headers: signRequest(req, { privateKey: k.privateKey, keyid: k.thumbprint, created: now }) };
  };
  const authorize = (req: SignedRequest): Promise<RequestAuthorization> => authorizeRequest(gate, policy, req, { nonceStore: nonces });
  const admissions = (): AdmissionEntry[] => readdirSync(path.join(dir, 'entries'))
    .map((n) => JSON.parse(readFileSync(path.join(dir, 'entries', n), 'utf8')) as AdmissionEntry | ModeChangeEntry)
    .filter((e): e is AdmissionEntry => e.record.kind === 'provian-gate-admission.v1');
  const token = async (): Promise<string> => {
    const env = await gate.issueChallenge(policy);
    return forgeReputationToken({ issuer, presenter: makePresenter(), nowSeconds: NOW, facts: { ...establishedPresenter().facts },
      challenge: { audience: env.audience, challenge: env.challenge, expiresAt: env.expiresAt as number, predicates: env.predicates ?? [], requester: { type: 'domain', id: DOMAIN } },
      extraPayload: { request_key_thumbprint: rk.thumbprint, standing_handle: HANDLE, session_content: 'clean' } });
  };
  const rkHeader = Buffer.from(JSON.stringify(rk.publicJwk)).toString('base64url');
  return { gate, key, rk, rkHeader, signed, base, authorize, admissions, token, setNow: (v: number) => { now = v; } };
}

/** The admission's decision, and the one sealed record that carries it. */
function logged(s: Awaited<ReturnType<typeof setup>>, r: RequestAuthorization): AdmissionEntry {
  assert.equal(r.outcome, 'admit');
  const d = r.outcome === 'admit' ? r.decision : null;
  assert.ok(d, 'a monitor admission always carries its decision');
  const hits = s.admissions().filter((e) => e.record.decision.at === d.at && JSON.stringify(e.record.decision.reasons) === JSON.stringify(d.reasons));
  assert.equal(hits.length >= 1, true, 'and it is in the admission log');
  return hits[hits.length - 1] as AdmissionEntry;
}

test('monitor: an unsigned request is admitted with its would-have (challenged → block), sealed and re-verifiable', async () => {
  const s = await setup();
  const r = await s.authorize(s.base());
  assert.ok(r.outcome === 'admit' && r.via === 'monitor');
  if (r.outcome !== 'admit') return;
  assert.equal(r.headers.link, EARN_RECORD_LINK);
  assert.equal(r.decision?.decision, 'allow');
  assert.equal(r.decision?.would_have, 'block');
  assert.equal(r.decision?.mode, 'monitor');
  assert.deepEqual(r.decision?.reasons, ['monitor: admitted; enforcement would have blocked', 'presentation_required']);
  const entry = logged(s, r);
  assert.deepEqual(entry.record.without_presentation, { via: 'monitor', reason: 'presentation_required', window_presentation_id: null });
  assert.equal(entry.record.token, '');
  const re = await reverifyAdmission(entry, s.key.publicJwk, policy);
  assert.equal(re.receipt_valid, true);
  assert.equal(re.policy_check, 'matches');
  // RED: the record edited after sealing (the would-have flipped) no longer verifies.
  const tampered = structuredClone(entry);
  (tampered.record.decision as { would_have: string }).would_have = 'allow';
  await assert.rejects(reverifyAdmission(tampered, s.key.publicJwk, policy), /admission receipt signature invalid/);
  // RED: a record sealed with the gate key but contradicting itself (a monitor admission that "would
  // have allowed" with no presentation) re-verifies as a mismatch, not a match.
  const lying: AdmissionRecord = { ...entry.record, decision: { ...entry.record.decision, would_have: 'allow' } };
  assert.equal((await reverifyAdmission(sealAdmission(lying, s.key), s.key.publicJwk, policy)).policy_check, 'mismatch');
  // RED: checked against another policy, a mismatch.
  assert.equal((await reverifyAdmission(entry, s.key.publicJwk, { ...policy, slug: 'other' })).policy_check, 'mismatch');
});

test('monitor: a signed request with no window (unknown key, or a window gone) is admitted with would-have block, its key recorded', async () => {
  const s = await setup();
  const stranger = generateRequestKey();
  const r = await s.authorize(s.signed({}, stranger));
  assert.ok(r.outcome === 'admit' && r.via === 'monitor');
  const entry = logged(s, r);
  assert.equal(entry.record.without_presentation?.reason, 'session_none');
  assert.equal(entry.record.context?.request_key_thumbprint, stranger.thumbprint);
  assert.equal(entry.record.decision.would_have, 'block');
  assert.equal((await reverifyAdmission(entry, s.key.publicJwk, policy)).policy_check, 'matches');

  // A window opened by a presentation, then expired: the next request is admitted, would-have block.
  const opened = await s.authorize(s.signed({ 'Provian-Presentation': await s.token(), 'Provian-Request-Key': s.rkHeader }));
  assert.ok(opened.outcome === 'admit' && opened.via === 'presentation' && opened.window, JSON.stringify(opened));
  s.setNow(NOW + 61);
  const lapsed = await s.authorize(s.signed());
  assert.ok(lapsed.outcome === 'admit' && lapsed.via === 'monitor');
  assert.equal(logged(s, lapsed).record.without_presentation?.reason, 'session_expired');
});

test('monitor: a request on a live window carries a would-have allow, sealed and re-verifiable; every admission is logged', async () => {
  const s = await setup();
  const before = s.admissions().length;
  const first = await s.authorize(s.signed({ 'Provian-Presentation': await s.token(), 'Provian-Request-Key': s.rkHeader }));
  assert.ok(first.outcome === 'admit' && first.window);
  const later = await s.authorize(s.signed());
  assert.ok(later.outcome === 'admit' && later.via === 'window');
  if (later.outcome !== 'admit' || !first.window) return;
  assert.equal(later.decision?.would_have, 'allow');
  const entry = logged(s, later);
  assert.deepEqual(entry.record.without_presentation, { via: 'window', reason: `window: live, opened by presentation ${first.window.presentation_id}`, window_presentation_id: first.window.presentation_id });
  assert.equal((await reverifyAdmission(entry, s.key.publicJwk, policy)).policy_check, 'matches');
  const third = await s.authorize(s.base());
  assert.ok(third.outcome === 'admit');
  // Three requests admitted, three decisions sealed (the presentation's own, the window's, the unsigned one's).
  assert.equal(s.admissions().length - before, 3);
});

test('RED — enforce mode still challenges the same requests, and logs no admission for them', async () => {
  const s = await setup();
  await s.gate.setMode(policy.slug, 'enforce', 'pilot over');
  const before = s.admissions().length;
  for (const req of [s.base(), s.signed({}, generateRequestKey())]) {
    const r = await s.authorize(req);
    assert.equal(r.outcome, 'respond');
    if (r.outcome !== 'respond') continue;
    assert.equal(r.response.status, 401);
    assert.equal(r.decision, null);
    assert.ok(parseGateChallenge(decodeChallengeHeader(r.response.headers['provian-challenge'] as string)));
  }
  assert.equal(s.admissions().length, before);
});
