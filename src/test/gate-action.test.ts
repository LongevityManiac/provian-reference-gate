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
  // The relay's limits as literals (Provian's relay, core/pe/gate-action.ts parseGateAction), never
  // this module's own constants: at most 32 fields, keys [A-Za-z0-9_.-]{1,64}, strings of at most 512
  // UTF-16 units, finite numbers, booleans; text of at most 2000.
  const entries = Object.entries(a.fields);
  assert.ok(entries.length > 0 && entries.length <= 32, `${label}: ${entries.length} fields`);
  for (const [k, v] of entries) {
    assert.ok(/^[A-Za-z0-9_.-]{1,64}$/.test(k) && !['__proto__', 'constructor', 'prototype'].includes(k), `${label}: key ${k}`);
    assert.ok(typeof v === 'string' || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v)), `${label}: ${k} is ${JSON.stringify(v)}`);
    if (typeof v === 'string') assert.ok(v.length <= 512, `${label}: ${k} is ${v.length} long`);
  }
  assert.equal(gateActionFieldsRefusal(a.fields), null, label);
  assert.ok(a.text.length <= 2000, `${label}: text ${a.text.length}`);
}

test('the default session-content step-up action holds only fields the relay carries (the objections as one string)', async () => {
  const policy: GatePolicy = { ...counterpartyOnboarding, slug: 'fields-default', sessionContent: 'step_up' };
  assert.equal(policy.stepUpAction, undefined, 'no policy-written action: the default one');
  const a = await stepUpActionFor(policy, 'tainted');
  assert.ok(a, 'a tainted session steps up with an action');
  assertCarriable(a, 'default');
  assert.equal(a.fields.objections, 'session_content_tainted');
  assert.equal(a.fields.presenter, a.agent.address);
  assert.equal(verifyGateAction(a, { domain: DOMAIN, publicJwk: KEY.publicJwk }, ILLUSTRATIVE_NOW).ok, true);
  // Any stock policy turned on with sessionContent: 'step_up', tainted and unknown alike.
  let checked = 0;
  for (const p of Object.values(allExamplePolicies())) {
    const withCheck: GatePolicy = p.sessionContent ? p : { ...p, sessionContent: 'step_up' };
    for (const content of ['tainted', 'unknown'] as const) {
      const sa = await stepUpActionFor(withCheck, content);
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
  assert.equal((long.fields.objections as string).length, 512);
  assert.ok((long.fields.objections as string).endsWith('…'));
  assert.equal(long.text.length, 2000);
});

test('the relay\'s limits, pinned as literals (core/pe/gate-action.ts in Provian\'s relay)', () => {
  assert.equal(GATE_ACTION_FIELDS_MAX, 32);
  assert.equal(GATE_ACTION_FIELD_STRING_MAX, 512);
  assert.equal(GATE_ACTION_TEXT_MAX, 2000);
  assert.equal(GATE_ACTION_FIELD_KEY_RE.source, '^[A-Za-z0-9_.-]{1,64}$');
});

test('RED — buildGateAction refuses anything the relay would refuse; the exact limits pass', () => {
  const base = { gate: DOMAIN, key: KEY, action_class: 'payment-rail', text: 'Release the payment', agent: AGENT, nowSeconds: NOW };
  const refused: Array<[string, Record<string, unknown>]> = [
    ['an array', { objections: ['a', 'b'] }],
    ['an object', { payment: { amount: '1' } }],
    ['null', { amount: null }],
    ['NaN', { amount: Number.NaN }],
    ['Infinity', { amount: Number.POSITIVE_INFINITY }],
    ['a 513-character string', { note: 'x'.repeat(513) }],
    ['33 fields', Object.fromEntries(Array.from({ length: 33 }, (_, i) => [`f${i}`, i]))],
    ['a key with a space', { 'bad key': 1 }],
    ['a 65-character key', { ['k'.repeat(65)]: 1 }],
    ['an empty key', { '': 1 }],
    ['__proto__', JSON.parse('{"__proto__": 1}') as Record<string, unknown>],
    ['constructor', { constructor: 1 }],
    ['prototype', { prototype: 1 }],
  ];
  for (const [label, fields] of refused) {
    assert.ok(Object.keys(fields).length > 0, `${label}: the violating key is really there`);
    assert.throws(() => buildGateAction({ ...base, fields }), /gate action fields refused/, label);
  }
  // The exact limits pass: 32 fields, a 512-character string, a 64-character key.
  const edge = buildGateAction({ ...base, fields: {
    ...Object.fromEntries(Array.from({ length: 29 }, (_, i) => [`f${i}`, i])),
    note: 'x'.repeat(512), ['k'.repeat(64)]: true, 'a.b_c-d': -1.5,
  } });
  assert.equal(Object.keys(edge.fields).length, 32);
  // A verifier refuses an action whose fields were swapped for an array after signing.
  const tampered = { ...edge, fields: { ...edge.fields, note: ['x'] } } as unknown as GateAction;
  assert.deepEqual(verifyGateAction(tampered, GATE, NOW), { ok: false, reason: 'gate_action_malformed' });
  // The rest of the relay's structure, at its literal limits.
  const malformed = /not well-formed/;
  assert.throws(() => buildGateAction({ ...base, fields: {}, text: 'x'.repeat(2001) }), malformed);
  assert.ok(buildGateAction({ ...base, fields: {}, text: 'x'.repeat(2000) }));
  assert.throws(() => buildGateAction({ ...base, fields: {}, action_class: 'Payments' }), malformed);
  assert.throws(() => buildGateAction({ ...base, fields: {}, approvers: { required: 1, from: ['linked_human', 'wallet:a', 'wallet:b', 'wallet:c', 'wallet:d'] } }), malformed);
  assert.throws(() => buildGateAction({ ...base, fields: {}, approvers: { required: 2, from: ['linked_human'] } }), malformed);
  assert.ok(buildGateAction({ ...base, fields: {}, approvers: { required: 2, from: ['linked_human', 'wallet:a'] } }));
  // Key id: at most 128 of [A-Za-z0-9_.:-].
  assert.throws(() => buildGateAction({ ...base, fields: {}, key: { ...KEY, kid: 'k 1' } }), malformed);
  assert.throws(() => buildGateAction({ ...base, fields: {}, key: { ...KEY, kid: 'k'.repeat(129) } }), malformed);
  assert.ok(buildGateAction({ ...base, fields: {}, key: { ...KEY, kid: `k.1:${'a'.repeat(124)}` } }));
  // Wallet id: at most 128 of [A-Za-z0-9_-].
  assert.throws(() => buildGateAction({ ...base, fields: {}, agent: { ...AGENT, wallet_id: 'wallet aw' } }), malformed);
  assert.throws(() => buildGateAction({ ...base, fields: {}, agent: { ...AGENT, wallet_id: 'wallet.aw' } }), malformed);
  assert.throws(() => buildGateAction({ ...base, fields: {}, agent: { ...AGENT, wallet_id: 'w'.repeat(129) } }), malformed);
  assert.ok(buildGateAction({ ...base, fields: {}, agent: { ...AGENT, wallet_id: 'w'.repeat(128) } }));
  // The gate: a lowercase DNS hostname.
  assert.throws(() => buildGateAction({ ...base, fields: {}, gate: 'Gate.Example.com' }), malformed);
  assert.throws(() => buildGateAction({ ...base, fields: {}, gate: 'localhost' }), malformed);
  // The window: safe integers, iat above zero.
  for (const nowSeconds of [0, -5, 1.5, 2 ** 53]) {
    assert.throws(() => buildGateAction({ ...base, fields: {}, nowSeconds }), malformed, String(nowSeconds));
  }
  assert.ok(buildGateAction({ ...base, fields: {}, nowSeconds: 1 }));
  // Only exp unsafe: iat is a safe integer near 2^53, and iat + 3600 is not (a plain integer check passed it).
  const nearTop = 2 ** 53 - 100;
  assert.equal(Number.isSafeInteger(nearTop), true);
  assert.equal(Number.isSafeInteger(nearTop + 3600), false);
  assert.equal(Number.isInteger(nearTop + 3600), true, 'what the earlier check accepted');
  assert.throws(() => buildGateAction({ ...base, fields: {}, nowSeconds: nearTop, ttlSeconds: 3600 }), malformed);
});
