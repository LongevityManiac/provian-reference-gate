/** Outcome records: signed under the gate's domain key, posted to the relay. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateGateKey } from '../gate.js';
import { createPublicKey, verify } from 'node:crypto';
import { outcomeGroup, postGateOutcome, postGateOutcomeWithdrawal, signGateOutcome, signGateOutcomeWithdrawal, verifyGateOutcome, verifyGateOutcomeWithdrawal } from '../outcome.js';
import { canonicalJson } from '../canonical.js';
import { DOMAIN } from '../illustrative/forge.js';

const KEY = generateGateKey('k1');

test('an outcome record has the spec shape and verifies under the gate key; RED edits are refused', () => {
  const r = signGateOutcome({ gate: DOMAIN, key: KEY, presentation_id: 'b'.repeat(64), outcome: 'completed', occurred_at: 1_800_000_100, detail_sha256: `sha256:${'c'.repeat(64)}` });
  assert.deepEqual(Object.keys(r).sort(), ['detail_sha256', 'gate', 'kid', 'kind', 'occurred_at', 'outcome', 'presentation_id', 'sig', 'v']);
  assert.equal(r.kind, 'provian-gate-outcome');
  assert.equal(verifyGateOutcome(r, KEY.publicJwk).ok, true);
  assert.deepEqual(verifyGateOutcome({ ...r, outcome: 'violated_policy' }, KEY.publicJwk), { ok: false, reason: 'outcome_bad_signature' });
  assert.deepEqual(verifyGateOutcome(r, generateGateKey('k1').publicJwk), { ok: false, reason: 'outcome_bad_signature' });
  assert.deepEqual(verifyGateOutcome({ ...r, outcome: 'delighted' }, KEY.publicJwk), { ok: false, reason: 'outcome_unknown_kind' });
  assert.throws(() => signGateOutcome({ gate: DOMAIN, key: KEY, presentation_id: 'x', outcome: 'nope' as 'paid', occurred_at: 1 }), /outcome_unknown_kind/);
  assert.equal(outcomeGroup('paid'), 'favorable');
  assert.equal(outcomeGroup('security_incident'), 'adverse');
});

test('the client posts the record to /v1/gates/outcomes and reports a refusal without throwing', async () => {
  const r = signGateOutcome({ gate: DOMAIN, key: KEY, presentation_id: 'p1', outcome: 'harmful_output', occurred_at: 1_800_000_100 });
  const seen: Array<{ url: string; body: unknown }> = [];
  const fetchFn = (async (url: string, init?: RequestInit) => {
    seen.push({ url, body: JSON.parse(String(init?.body)) });
    return new Response(JSON.stringify(seen.length === 1 ? { accepted: true } : { error: 'duplicate_outcome' }), { status: seen.length === 1 ? 201 : 409 });
  }) as typeof fetch;
  const first = await postGateOutcome('https://relay.example/', r, fetchFn);
  assert.equal(first.accepted, true);
  assert.equal(seen[0]?.url, 'https://relay.example/v1/gates/outcomes');
  assert.deepEqual(seen[0]?.body, r);
  const second = await postGateOutcome('https://relay.example', r, fetchFn);
  assert.deepEqual(second, { accepted: false, status: 409, body: { error: 'duplicate_outcome' } });
});

test('a withdrawal has the spec shape, signs the relay\'s exact bytes, and RED edits are refused', () => {
  const id = `${'b'.repeat(64)}__adverse`;
  const w = signGateOutcomeWithdrawal({ gate: DOMAIN, key: KEY, outcome_id: id, withdrawn_at: 1_800_000_200 });
  assert.deepEqual(Object.keys(w).sort(), ['gate', 'kid', 'kind', 'outcome_id', 'sig', 'v', 'withdrawn_at']);
  assert.equal(w.kind, 'provian-gate-outcome-withdrawal');
  // The bytes the relay verifies: its tag, a newline, canonical JSON of the record without sig.
  const { sig, ...unsigned } = w;
  const bytes = Buffer.from(`provian-gate-outcome-withdrawal-v1\n${canonicalJson(unsigned)}`, 'utf8');
  assert.equal(verify(null, bytes, createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: KEY.publicJwk.x }, format: 'jwk' }), Buffer.from(sig, 'base64url')), true);
  assert.equal(verifyGateOutcomeWithdrawal(w, KEY.publicJwk).ok, true);
  assert.deepEqual(verifyGateOutcomeWithdrawal({ ...w, withdrawn_at: 1_800_000_201 }, KEY.publicJwk), { ok: false, reason: 'outcome_bad_signature' });
  assert.deepEqual(verifyGateOutcomeWithdrawal(w, generateGateKey('k1').publicJwk), { ok: false, reason: 'outcome_bad_signature' });
  assert.deepEqual(verifyGateOutcomeWithdrawal({ ...w, outcome_id: `${'b'.repeat(64)}__favorable` }, KEY.publicJwk), { ok: false, reason: 'withdrawal_malformed' });
  assert.throws(() => signGateOutcomeWithdrawal({ gate: DOMAIN, key: KEY, outcome_id: `${'b'.repeat(64)}__favorable`, withdrawn_at: 1 }), /adverse outcome/);
});

test('the client posts a withdrawal to /v1/gates/outcomes/withdraw and reports a refusal without throwing', async () => {
  const w = signGateOutcomeWithdrawal({ gate: DOMAIN, key: KEY, outcome_id: `${'b'.repeat(64)}__adverse`, withdrawn_at: 1_800_000_200 });
  const seen: Array<{ url: string; body: unknown }> = [];
  const fetchFn = (async (url: string, init?: RequestInit) => {
    seen.push({ url, body: JSON.parse(String(init?.body)) });
    return new Response(JSON.stringify(seen.length === 1 ? { withdrawn: true } : { error: 'outcome_already_withdrawn' }), { status: seen.length === 1 ? 201 : 409 });
  }) as typeof fetch;
  assert.equal((await postGateOutcomeWithdrawal('https://relay.example/', w, fetchFn)).accepted, true);
  assert.equal(seen[0]?.url, 'https://relay.example/v1/gates/outcomes/withdraw');
  assert.deepEqual(seen[0]?.body, w);
  assert.deepEqual(await postGateOutcomeWithdrawal('https://relay.example', w, fetchFn), { accepted: false, status: 409, body: { error: 'outcome_already_withdrawn' } });
});
