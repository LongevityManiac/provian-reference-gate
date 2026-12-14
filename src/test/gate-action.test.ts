/**
 * Gate-written approvals: the gate signs the action, the receipt must approve exactly that action,
 * and execution happens once. Every RED control changes one thing about an otherwise valid receipt.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { createMemorySeenStore } from '@provian/agent-sdk';
import { Gate, generateGateKey } from '../gate.js';
import {
  actionSha256, buildGateAction, executeIfApproved, gateActionFieldsRefusal, verifyApprovalReceipt, verifyGateAction, APPROVAL_RECEIPT_TYP,
  GATE_ACTION_FIELD_KEY_RE, GATE_ACTION_FIELD_STRING_MAX, GATE_ACTION_FIELDS_MAX, GATE_ACTION_TEXT_MAX, type GateAction,
} from '../gate-action.js';
import { forgeApprovalReceipt } from '../illustrative/approval-fixture.js';
import { DOMAIN, forgeReputationToken, makeIssuer, makePresenter } from '../illustrative/forge.js';
import { establishedPresenter, ILLUSTRATIVE_NOW } from '../illustrative/presenters.js';
import { allExamplePolicies, counterpartyOnboarding } from '../examples/index.js';
import type { GatePolicy } from '../types.js';
import { canonicalJson, sha256Tagged } from '../canonical.js';

const NOW = 1_800_000_000;
const KEY = generateGateKey('k1');
const GATE = { domain: DOMAIN, publicJwk: KEY.publicJwk };
const AGENT = { wallet_id: 'wallet_aw_test', address: '0x' + 'ab'.repeat(20) };

function action(over: Partial<Parameters<typeof buildGateAction>[0]> = {}): GateAction {
  return buildGateAction({ gate: DOMAIN, key: KEY, action_class: 'payment-rail', text: 'Enable instant settlement for 0xabab…', fields: { policy: 'payment-rail', amount_usd: 250 }, agent: AGENT, nowSeconds: NOW, ...over });
}

test('the action envelope has the exact shape and its hash covers what the approver approves', () => {
  const a = action();
  assert.deepEqual(Object.keys(a).sort(), ['action_class', 'agent', 'approvers', 'exp', 'fields', 'gate', 'iat', 'kid', 'kind', 'nonce', 'sig', 'text', 'v']);
  assert.equal(a.kind, 'provian-gate-action');
  assert.deepEqual(a.approvers, { required: 1, from: ['linked_human'] });
  assert.equal(actionSha256(a), sha256Tagged({ gate: a.gate, action_class: a.action_class, text: a.text, fields: a.fields, agent: a.agent, approvers: a.approvers, nonce: a.nonce, iat: a.iat, exp: a.exp }));
  assert.match(actionSha256(a), /^sha256:[0-9a-f]{64}$/);
  const ok = verifyGateAction(a, GATE, NOW);
  assert.equal(ok.ok, true);
  // RED: an edited field, another gate's key, expiry.
  assert.deepEqual(verifyGateAction({ ...a, fields: { ...a.fields, amount_usd: 2500 } }, GATE, NOW), { ok: false, reason: 'gate_action_bad_signature' });
  assert.deepEqual(verifyGateAction(a, { domain: DOMAIN, publicJwk: generateGateKey('k1').publicJwk }, NOW), { ok: false, reason: 'gate_action_bad_signature' });
  assert.deepEqual(verifyGateAction(a, { domain: 'other.example.com', publicJwk: KEY.publicJwk }, NOW), { ok: false, reason: 'gate_action_wrong_gate' });
  assert.deepEqual(verifyGateAction(a, GATE, a.exp + 1), { ok: false, reason: 'gate_action_expired' });
  assert.deepEqual(verifyGateAction({ ...a, approvers: { required: 3, from: ['linked_human'] } }, GATE, NOW), { ok: false, reason: 'gate_action_malformed' });
  assert.ok(canonicalJson(a).includes('"kind":"provian-gate-action"'));
});

test('a valid receipt approves exactly the action; RED controls name each mismatch', async () => {
  const issuer = makeIssuer();
  const human = privateKeyToAccount(generatePrivateKey());
  const a = action();
  const o = { jwks: issuer.jwks, gate: GATE, nowSeconds: NOW };
  const good = await forgeApprovalReceipt(issuer, a, [human]);
  const v = await verifyApprovalReceipt(good, a, o);
  assert.equal(v.ok, true, JSON.stringify(v));
  if (v.ok) assert.deepEqual(v.approval.approvers, [human.address.toLowerCase()]);
  assert.equal((await verifyApprovalReceipt({ receipt: good }, a, o)).ok, true);

  const other = action({ fields: { policy: 'payment-rail', amount_usd: 9999 } });
  const reds: Array<[string, Promise<{ ok: boolean; reason?: string }>]> = [
    // The gate is about to execute a different action than the one approved.
    ['receipt_action_mismatch', verifyApprovalReceipt(good, other, o)],
    ['receipt_jws_bad_signature', (async () => verifyApprovalReceipt(good.slice(0, -4) + (good.endsWith('AAAA') ? 'BBBB' : 'AAAA'), a, o))()],
    ['receipt_jws_unknown_kid', verifyApprovalReceipt(good, a, { ...o, jwks: makeIssuer('other-kid').jwks })],
    ['receipt_jws_wrong_typ', (async () => verifyApprovalReceipt(await forgeApprovalReceipt(issuer, a, [human], { typ: 'provian-presentation+jwt' }), a, o))()],
    ['approval_not_approved', (async () => verifyApprovalReceipt(await forgeApprovalReceipt(issuer, a, [human], { decision: 'denied' }), a, o))()],
    ['receipt_not_satisfied', (async () => verifyApprovalReceipt(await forgeApprovalReceipt(issuer, a, [human], { satisfied: false }), a, o))()],
    ['receipt_wrong_gate', (async () => verifyApprovalReceipt(await forgeApprovalReceipt(issuer, a, [human], { gateOverride: 'evil.example.com' }), a, o))()],
    ['receipt_required_mismatch', (async () => verifyApprovalReceipt(await forgeApprovalReceipt(issuer, a, [human], { required: 2 }), a, o))()],
    ['receipt_jws_malformed', verifyApprovalReceipt(42, a, o)],
  ];
  for (const [reason, p] of reds) assert.deepEqual(await p, { ok: false, reason }, reason);

  // An approver signature over a different action hash than the receipt states.
  const lying = await forgeApprovalReceipt(issuer, a, [human]);
  const parts = lying.split('.');
  const payload = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8')) as { approvals: Array<{ sig: string }> };
  const wrongSig = await human.signMessage({ message: 'provian-gate-approval-v1\nsomething else' });
  payload.approvals[0]!.sig = wrongSig;
  const { signCompactJws } = await import('../provian-jws.js');
  const resigned = signCompactJws(payload as unknown as Record<string, unknown>, issuer.privateKey, issuer.kid, APPROVAL_RECEIPT_TYP);
  assert.deepEqual(await verifyApprovalReceipt(resigned, a, o), { ok: false, reason: 'approval_signature_invalid' });
});

test('two approvers required: distinct approvers count, one approver twice does not', async () => {
  const issuer = makeIssuer();
  const [h1, h2] = [privateKeyToAccount(generatePrivateKey()), privateKeyToAccount(generatePrivateKey())];
  const a = action({ approvers: { required: 2, from: ['linked_human', 'wallet:wallet_h_second'] } });
  const o = { jwks: issuer.jwks, gate: GATE, nowSeconds: NOW };
  assert.equal((await verifyApprovalReceipt(await forgeApprovalReceipt(issuer, a, [h1, h2]), a, o)).ok, true);
  assert.deepEqual(await verifyApprovalReceipt(await forgeApprovalReceipt(issuer, a, [h1, h1]), a, o), { ok: false, reason: 'approvers_insufficient' });
  assert.deepEqual(await verifyApprovalReceipt(await forgeApprovalReceipt(issuer, a, [h1]), a, o), { ok: false, reason: 'approvers_insufficient' });
});

test('executeIfApproved runs only on a match, and only once', async () => {
  const issuer = makeIssuer();
  const human = privateKeyToAccount(generatePrivateKey());
  const a = action();
  const receipt = await forgeApprovalReceipt(issuer, a, [human]);
  const store = createMemorySeenStore();
  let runs = 0;
  const o = { jwks: issuer.jwks, gate: GATE, nowSeconds: NOW, onceStore: store };
  const first = await executeIfApproved(receipt, a, () => ++runs, o);
  assert.equal(first.executed, true);
  assert.deepEqual(await executeIfApproved(receipt, a, () => ++runs, o), { executed: false, reason: 'gate_action_replayed' });
  // RED: the gate is about to run something else — nothing runs.
  assert.deepEqual(await executeIfApproved(receipt, action(), () => ++runs, o), { executed: false, reason: 'receipt_action_mismatch' });
  assert.equal(runs, 1);
});

// ── Action fields: only what the relay carries ─────────────────────────────

const BOUND_DEVICE = { bound: true, scheme: 'secure_enclave_p256', non_exportability: 'asserted', device_ref: 'devref_fields_00000001', continuity_days: 40, witnessed_share_bps: 6000, bound_via: 'registration' };

async function stepUpActionFor(policy: GatePolicy, sessionContent: 'tainted' | 'unknown'): Promise<GateAction | undefined> {
  const issuer = makeIssuer();
  const gate = await Gate.create({ domain: DOMAIN, key: KEY, jwks: issuer.jwks, relayVerify: false, nowSeconds: () => ILLUSTRATIVE_NOW, fetchFn: async () => { throw new Error('no network'); } });
  const env = await gate.issueChallenge(policy);
  const token = forgeReputationToken({ issuer, presenter: makePresenter('wallet_aw_fields'), nowSeconds: ILLUSTRATIVE_NOW, facts: { ...establishedPresenter().facts },
    challenge: { audience: env.audience, challenge: env.challenge, expiresAt: env.expiresAt as number, predicates: env.predicates ?? [], disclosures: env.disclosures ?? [], requester: { type: 'domain', id: DOMAIN } },
    extraPayload: { device: BOUND_DEVICE, session_content: sessionContent } });
  return (await gate.decide(policy, token)).step_up?.action;
}

/** The checks the relay applies to fields, as encoded here: scalars, limits, keys. */
function assertCarriable(a: GateAction, label: string): void {
  const entries = Object.entries(a.fields);
  assert.ok(entries.length > 0 && entries.length <= GATE_ACTION_FIELDS_MAX, `${label}: ${entries.length} fields`);
  for (const [k, v] of entries) {
    assert.ok(GATE_ACTION_FIELD_KEY_RE.test(k), `${label}: key ${k}`);
    assert.ok(typeof v === 'string' || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v)), `${label}: ${k} is ${JSON.stringify(v)}`);
    if (typeof v === 'string') assert.ok(v.length <= GATE_ACTION_FIELD_STRING_MAX, `${label}: ${k} is ${v.length} long`);
  }
  assert.equal(gateActionFieldsRefusal(a.fields), null, label);
  assert.ok(a.text.length <= GATE_ACTION_TEXT_MAX, `${label}: text ${a.text.length}`);
}

test('the default session-content step-up action holds only fields the relay carries (the objections as one string)', async () => {
  const policy: GatePolicy = { ...counterpartyOnboarding, slug: 'fields-default' };
  assert.equal(policy.stepUpAction, undefined, 'no policy-written action: the default one');
  const a = await stepUpActionFor(policy, 'tainted');
  assert.ok(a, 'a tainted session steps up with an action');
  assertCarriable(a, 'default');
  assert.equal(a.fields.objections, 'session_content_tainted');
  assert.equal(a.fields.presenter, a.agent.address);
  assert.equal(verifyGateAction(a, { domain: DOMAIN, publicJwk: KEY.publicJwk }, ILLUSTRATIVE_NOW).ok, true);
  // Every stock policy's step-up action, tainted and unknown alike.
  let checked = 0;
  for (const p of Object.values(allExamplePolicies())) {
    for (const content of ['tainted', 'unknown'] as const) {
      const sa = await stepUpActionFor(p, content);
      if (!sa) continue;
      assertCarriable(sa, `${p.slug}/${content}`);
      checked++;
    }
  }
  assert.ok(checked >= 10, `checked ${checked} stock step-up actions, not zero`);
  // Many long objections: the field and the text are clipped inside the limits, never refused.
  const noisy: GatePolicy = { ...policy, slug: 'fields-noisy', stepUp: () => Array.from({ length: 40 }, (_, i) => `objection ${i} ${'x'.repeat(80)}`) };
  const long = await stepUpActionFor(noisy, 'tainted');
  assert.ok(long);
  assertCarriable(long, 'noisy');
  assert.equal((long.fields.objections as string).length, GATE_ACTION_FIELD_STRING_MAX);
  assert.ok((long.fields.objections as string).endsWith('…'));
  assert.equal(long.text.length, GATE_ACTION_TEXT_MAX);
});

test('RED — buildGateAction refuses any field the relay would refuse; the limits themselves pass', () => {
  const base = { gate: DOMAIN, key: KEY, action_class: 'payment-rail', text: 'Release the payment', agent: AGENT, nowSeconds: NOW };
  const refused: Array<[string, Record<string, unknown>]> = [
    ['an array', { objections: ['a', 'b'] }],
    ['an object', { payment: { amount: '1' } }],
    ['null', { amount: null }],
    ['NaN', { amount: Number.NaN }],
    ['Infinity', { amount: Number.POSITIVE_INFINITY }],
    ['a string one over the limit', { note: 'x'.repeat(GATE_ACTION_FIELD_STRING_MAX + 1) }],
    ['one field too many', Object.fromEntries(Array.from({ length: GATE_ACTION_FIELDS_MAX + 1 }, (_, i) => [`f${i}`, i]))],
    ['a key with a space', { 'bad key': 1 }],
    ['a key one over 64', { ['k'.repeat(65)]: 1 }],
    ['an empty key', { '': 1 }],
    ['__proto__', JSON.parse('{"__proto__": 1}') as Record<string, unknown>],
    ['constructor', { constructor: 1 }],
  ];
  for (const [label, fields] of refused) {
    assert.ok(Object.keys(fields).length > 0, `${label}: the violating key is really there`);
    assert.throws(() => buildGateAction({ ...base, fields }), /gate action fields refused/, label);
  }
  // The boundaries are allowed.
  const edge = buildGateAction({ ...base, fields: {
    ...Object.fromEntries(Array.from({ length: GATE_ACTION_FIELDS_MAX - 3 }, (_, i) => [`f${i}`, i])),
    note: 'x'.repeat(GATE_ACTION_FIELD_STRING_MAX), ['k'.repeat(64)]: true, 'a.b_c-d': -1.5,
  } });
  assert.equal(Object.keys(edge.fields).length, GATE_ACTION_FIELDS_MAX);
  // A verifier refuses an action whose fields were swapped for an array after signing.
  const tampered = { ...edge, fields: { ...edge.fields, note: ['x'] } } as unknown as GateAction;
  assert.deepEqual(verifyGateAction(tampered, GATE, NOW), { ok: false, reason: 'gate_action_malformed' });
  // The rest of the relay's structure: text length, action class, approvers.
  assert.throws(() => buildGateAction({ ...base, fields: {}, text: 'x'.repeat(GATE_ACTION_TEXT_MAX + 1) }), /not well-formed/);
  assert.ok(buildGateAction({ ...base, fields: {}, text: 'x'.repeat(GATE_ACTION_TEXT_MAX) }));
  assert.throws(() => buildGateAction({ ...base, fields: {}, action_class: 'Payments' }), /not well-formed/);
  assert.throws(() => buildGateAction({ ...base, fields: {}, approvers: { required: 1, from: ['linked_human', 'wallet:a', 'wallet:b', 'wallet:c', 'wallet:d'] } }), /not well-formed/);
  assert.throws(() => buildGateAction({ ...base, fields: {}, approvers: { required: 2, from: ['linked_human'] } }), /not well-formed/);
  assert.ok(buildGateAction({ ...base, fields: {}, approvers: { required: 2, from: ['linked_human', 'wallet:a'] } }));
});
