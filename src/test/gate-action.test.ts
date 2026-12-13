/**
 * Gate-written approvals: the gate signs the action, the receipt must approve exactly that action,
 * and execution happens once. Every RED control changes one thing about an otherwise valid receipt.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { createMemorySeenStore } from '@provian/agent-sdk';
import { generateGateKey } from '../gate.js';
import { actionSha256, buildGateAction, executeIfApproved, verifyApprovalReceipt, verifyGateAction, APPROVAL_RECEIPT_TYP, type GateAction } from '../gate-action.js';
import { forgeApprovalReceipt } from '../illustrative/approval-fixture.js';
import { DOMAIN, makeIssuer } from '../illustrative/forge.js';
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
