import { createServer } from 'node:http';
import { once } from 'node:events';
import { Catalog } from '../catalog.js';
import { createGateService } from '../service.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { keccak256, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  createMemorySeenStore, actLeafOf, batchLeafOf, merkleRootOf, receiptActsDigestOf, receiptDigestOf, receiptLinesRootOf,
  receiptSealedDigestOf, receiptSigningText, verifyReceipt, RECEIPT_ANSWER_TYP, RECEIPT_EVIDENCE_SCHEMA,
  RECEIPT_SCHEMA, RECEIPT_SPEC_URL, RECEIPT_STATEMENT_TYP, type Receipt, type ReceiptAnswerKind,
} from '@provian/agent-sdk';
import { checkWorkReceipt, decideWork, issueWorkDecision, workResult } from '../work-receipt.js';
import { Gate, generateGateKey } from '../gate.js';
import { PublicReceipts } from '../public-receipt.js';
import { createMemoryGateStateStore } from '../state-store.js';

test('SDK checks signed work, Base anchor, issuer and client answer for this exact digest', async () => {
  const issuer = privateKeyToAccount(generatePrivateKey());
  const address = issuer.address.toLowerCase();
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pub = publicKey.export({ format: 'jwk' });
  const pins = { keys: { test: pub.x! }, minimumBurnAtomic: '5000000000000000000' };
  const encode = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
  function signed(typ: string, claims: object) {
    const input = encode({ typ, kid: 'test', alg: 'EdDSA' }) + '.' + encode({ iss: 'https://provian.ai', ...claims });
    return input + '.' + sign(null, Buffer.from(input), privateKey).toString('base64url');
  }
  const timestamp = Date.UTC(2026, 11, 31);
  const act = { pe_id: 'example', pe_hash: 'a1'.repeat(32), prev_hash: 'genesis', timestamp,
    action_type: 'agent_tool_orchestration', pricing: { private_pricing: { schema: 'provian.private-pricing.v1', nonce: 'cd'.repeat(12), data: 'ab'.repeat(32) } } };
  const batch = { seq: 1, batch_hash: 'bb'.repeat(32), device_id: 'device', actor_id: 'worker',
    acts_root: merkleRootOf([actLeafOf(act)]) };
  const root = keccak256(('0x00' + batchLeafOf(batch)) as Hex);
  const lines: Receipt['lines'] = [{ n: 1, kind: 'work', salt: '12'.repeat(16), count: 1, witness: 'device',
    action_type: act.action_type, first_at_ms: timestamp, last_at_ms: timestamp, acts_digest: receiptActsDigestOf([act.pe_hash]) }];
  const sealed = { alg: 'A256GCM', iv: 'a'.repeat(16), ciphertext: 'b'.repeat(40) } as const;
  const receipt: Receipt = { schema: RECEIPT_SCHEMA, receipt_id: 'rcp_' + 'ab'.repeat(16), issuer: { address, kind: 'person' },
    issued_at_ms: timestamp + 1000, lines, hidden: [], lines_root: receiptLinesRootOf(lines, []), private: sealed,
    scope: { kind: 'project', project_ref: 'prj_' + '11'.repeat(16), from_ms: timestamp, to_ms: timestamp + 1000 } };
  const digest = receiptDigestOf(receipt);
  const token = '0x' + 'fe'.repeat(20), tx = '0x' + 'de'.repeat(32);
  const amount = pins.minimumBurnAtomic;
  const common = { digest, receipt_id: receipt.receipt_id };
  const evidence = {
    schema: RECEIPT_EVIDENCE_SCHEMA, spec: RECEIPT_SPEC_URL, receipt, digest,
    signature: { scheme: 'eip191_secp256k1', address, value: await issuer.signMessage({ message: receiptSigningText(receipt, tx) }) },
    burn: { chain_id: 8453, token, tx_hash: tx, from: address, amount_atomic: amount },
    batches: [{ ...batch, anchor: { day: '2026-12-31', proof: [], merkle_root: root } }],
    acts: [{ n: 1, batch: 0, act, act_proof: [] }],
    statement: signed(RECEIPT_STATEMENT_TYP, { ...common, issuer: address, actor_id: batch.actor_id, burn_tx: tx,
      burn_token: token, burn_atomic: amount, published_at_ms: timestamp + 2000, redacted_digest: null }),
    answers: [], keys: [{ kid: 'test', ...pub }],
  };
  const answer = (kind: ReceiptAnswerKind, hash = digest) => ({ ...evidence, answers: [{ sealed,
    statement: signed(RECEIPT_ANSWER_TYP, { ...common, digest: hash, answer: kind, answer_id: 'ans_1',
      email_commitment: '23'.repeat(32), sealed_digest: receiptSealedDigestOf(sealed), answered_at_ms: timestamp + 3000 }) }] });
  const word = (s: string) => s.replace(/^0x/, '').padStart(64, '0');
  const fetchFn: typeof fetch = async (_, init) => {
    const { method } = JSON.parse(String(init?.body));
    if (method === 'eth_chainId') return Response.json({ result: '0x2105' });
    if (method === 'eth_call') return Response.json({ result: '0x' + [root, '1', '123', '1', '1'].map(word).join('') });
    assert.equal(method, 'eth_getTransactionReceipt');
    return Response.json({ result: { status: '0x1', from: address, to: token, logs: [{ address: token,
      data: '0x' + word(BigInt(amount).toString(16)), topics: [
        '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef', '0x' + word(address), '0x' + word('0')] }] } });
  };
  const gate = Gate.webOnly({ domain: 'gate.example.org', key: generateGateKey() });
  const receipts = new PublicReceipts(gate, createMemoryGateStateStore(), async () => {});
  for (const kind of [null, 'questioned', 'milestone_accepted', 'approved'] as const) {
    const file = kind ? answer(kind) : evidence;
    const report = await verifyReceipt(file, { pins, fetchFn });
    assert.equal(report.verdict, 'verified', JSON.stringify(report.checks));
    assert.deepEqual(workResult(file, report, address), { valid: true, clientApproved: kind === 'approved',
      verdict: 'verified', hidden_count: 0, digest });
    for (const policy of ['required', 'approved'] as const) {
      const decision = await issueWorkDecision(policy, workResult(file, report, address), receipts);
      assert.equal(decision.status, policy === 'required' || kind === 'approved' ? 200 : 403);
      const link = new URL(decision.body.receipt_url);
      const proof = await receipts.read(link.pathname.split('/').pop()!);
      assert.equal(proof?.claims.work_digest, digest);
      assert.equal(proof?.claims.client_approved, kind === 'approved');
      assert.equal(proof?.claims.decision, decision.status === 200 ? 'allow' : 'block');
      assert.ok(!JSON.stringify(proof).includes(address));
    }
    assert.equal(workResult(file, report, token).valid, false);
    assert.equal(workResult(file, await verifyReceipt(file, { pins, offline: true })).valid, false);
  }
  for (const altered of [answer('approved', 'ff'.repeat(32)), { ...evidence, receipt: { ...receipt, issued_at_ms: 0 } }]) {
    const report = await verifyReceipt(altered, { pins, fetchFn });
    assert.equal(report.verdict, 'failed');
    assert.equal(workResult(altered, report).clientApproved, false);
  }
  const pending = { ...evidence, batches: [batch] };
  const incomplete = workResult(pending, await verifyReceipt(pending, { pins, fetchFn }));
  assert.equal(incomplete.verdict, 'confirming');
  assert.equal((await issueWorkDecision('required', incomplete, receipts)).status, 403);
  const unavailable = await issueWorkDecision('required', undefined, receipts);
  assert.equal(unavailable.status, 503);
  assert.equal(unavailable.body.reason, 'verification_unavailable');
  // Production pins must reject the test issuer even with internally consistent evidence.
  assert.equal((await checkWorkReceipt(answer('approved'))).valid, false);
});

test('a client flag never grants approval and private input stays outside the public decision', async () => {
  const gate = Gate.webOnly({ domain: 'gate.example.org', key: generateGateKey() });
  const receipts = new PublicReceipts(gate, createMemoryGateStateStore(), async () => {});
  for (const policy of ['required', 'approved'] as const) {
    const result = await decideWork(policy, { verified: true, approved: true, note: 'confidential' }, receipts);
    assert.equal(result.status, 403);
    const receipt = await receipts.read(new URL(result.body.receipt_url).pathname.split('/').pop()!);
    assert.equal(receipt?.claims.reason, 'work_receipt_failed');
    assert.doesNotMatch(JSON.stringify(receipt), /confidential/);
  }
});

test('browser clients discover both checks and can open signed refusals, even for malformed JSON', async t => {
  const gate = Gate.webOnly({ domain: 'gate.example.org', key: generateGateKey() });
  const state = createMemoryGateStateStore();
  const receipts = new PublicReceipts(gate, state, async () => {});
  const nonces = createMemorySeenStore();
  const catalog = new Catalog({ gate, state, receipts, nonces });
  const server = createServer(createGateService({ gate, catalog, receipts, policies: {}, nonceStore: nonces,
    workChecks: { rpcUrl: undefined } }));
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { server.close(); });
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const root = 'http://127.0.0.1:' + addr.port;
  const info = await (await fetch(root)).json() as { work: Record<string, string> };
  for (const policy of ['required', 'approved']) {
    const route = '/work/' + policy;
    assert.equal(info.work[policy], 'POST ' + route);
    const options = await fetch(root + route, { method: 'OPTIONS' });
    assert.equal(options.status, 204);
    assert.equal(options.headers.get('access-control-allow-origin'), '*');
    const response = await fetch(root + route, { method: 'POST', body: '{', headers: { 'content-type': 'application/json' } });
    assert.equal(response.status, 403);
    const result = await response.json() as { receipt_json: string };
    const file = await fetch(root + new URL(result.receipt_json).pathname);
    assert.equal(file.status, 200);
    const { claims } = await file.json() as { claims: Record<string, string> };
    assert.equal(claims.policy, 'work-' + policy);
    assert.equal(claims.decision, 'block');
    assert.equal(claims.reason, 'work_receipt_failed');
  }
});
