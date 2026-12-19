/**
 * Graduated enforcement, device binding, session content, request-key binding and the sealed
 * mode-change log. Every passing case has a RED twin that changes one input.
 */
import { observeRead, readLimitPolicy, readTier } from '../examples/read-limit.js';
import { test, after, mock } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { challengeSigningString, verifyChallengeEnvelope } from '@provian/agent-sdk';
import { Gate, generateGateKey } from '../gate.js';
import { createFileAdmissionLog, reverifyAdmission, AdmissionLogError, type AdmissionEntry, type ModeChangeEntry } from '../admission.js';
import { allExamplePolicies, counterpartyOnboarding } from '../examples/index.js';
import { hardenPolicy, hardeningConfigFromEnv } from '../config.js';
import { parseChallengeRequire, parseGateChallenge, verifyGateChallenge } from '../challenge-require.js';
import { createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { forgeApprovalReceipt } from '../illustrative/approval-fixture.js';
import { DOMAIN, forgeReputationToken, makeIssuer, makePresenter, type Presenter } from '../illustrative/forge.js';
import { establishedPresenter, ILLUSTRATIVE_NOW as NOW } from '../illustrative/presenters.js';
import { generateRequestKey } from '../http-signature.js';
import { EARN_RECORD_LINK, type EnforcementMode, type GatePolicy } from '../types.js';
import type { GateAction } from '../gate-action.js';

const dirs: string[] = [];
after(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));
const noNetwork: typeof fetch = async () => { throw new Error('network forbidden'); };
const BOUND = { bound: true, scheme: 'secure_enclave_p256', non_exportability: 'asserted', device_ref: 'devref_0123456789abcdef', continuity_days: 40, witnessed_share_bps: 6000, bound_via: 'registration' };
const HANDLE = 'handle_0123456789abcdef';
const FAILING = { 'continuity.active_days': 0 };

async function setup(o: { modes?: Record<string, EnforcementMode>; log?: boolean } = {}) {
  const issuer = makeIssuer(); const key = generateGateKey('k1');
  const dir = mkdtempSync(path.join(tmpdir(), 'enforcement-')); dirs.push(dir);
  const log = o.log ? createFileAdmissionLog(dir) : undefined;
  const gate = await Gate.create({ domain: DOMAIN, key, jwks: issuer.jwks, relayVerify: false, fetchFn: noNetwork, nowSeconds: () => NOW,
    ...(o.modes ? { modes: o.modes } : {}), ...(log ? { admissionLog: log } : {}) });
  /** A token for `policy`. Unless `extra` says otherwise, the presenter's observer saw a clean session. */
  const token = async (policy: GatePolicy, extra: Record<string, unknown> = {}, facts: Record<string, number> = {}, presenter: Presenter = makePresenter()) => {
    const c = await gate.issueChallenge(policy);
    return forgeReputationToken({ issuer, presenter, nowSeconds: NOW, facts: { ...establishedPresenter().facts, ...facts },
      challenge: { audience: c.audience, challenge: c.challenge, expiresAt: c.expiresAt as number, predicates: c.predicates ?? [], disclosures: c.disclosures ?? [], requester: { type: 'domain', id: DOMAIN } },
      extraPayload: { session_content: 'clean', ...extra } });
  };
  const entries = () => readdirSync(path.join(dir, 'entries')).map((n) => JSON.parse(readFileSync(path.join(dir, 'entries', n), 'utf8')) as AdmissionEntry | ModeChangeEntry);
  return { issuer, key, gate, token, entries };
}

test('device binding required: the challenge says so under the gate signature; an unbound presentation is refused', async () => {
  const policy: GatePolicy = { ...counterpartyOnboarding, slug: 'bound-onboarding', requireDeviceBinding: true };
  const s = await setup();
  const c = await s.gate.issueChallenge(policy);
  assert.deepEqual(c.require, { device_binding: true });
  assert.equal((await verifyGateChallenge(c, { domain: DOMAIN, publicJwk: s.key.publicJwk }, NOW)).status, 'verified');
  // The signature covers exactly the SDK signing string plus `require=device_binding` (the relay's line).
  const { sig, require: _r, ...stripped } = c;
  const line = `${challengeSigningString({ audience: c.audience, challenge: c.challenge, issuedAt: c.issuedAt as number, expiresAt: c.expiresAt as number,
    requester: c.requester!, ...(c.predicates ? { predicates: c.predicates } : {}) })}\nrequire=device_binding\nreturn=${c.return}`;
  assert.equal(cryptoVerify(null, Buffer.from(line), createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: s.key.publicJwk.x }, format: 'jwk' }), Buffer.from(sig as string, 'base64url')), true);
  // RED: the requirement stripped — the envelope no longer verifies anywhere.
  const strippedSigned = { ...stripped, sig: sig as string };
  assert.equal((await verifyGateChallenge(strippedSigned, { domain: DOMAIN, publicJwk: s.key.publicJwk }, NOW)).status, 'invalid');
  assert.equal((await verifyChallengeEnvelope(strippedSigned, { fetchRequesterKeys: async () => [s.key.publicJwk], nowSeconds: NOW })).status, 'invalid');
  // RED: any other key, or a value other than true, is malformed.
  for (const bad of [{ device_binding: true, session_content: 'clean' }, { device_binding: false }, { session_content: 'clean' }, {}]) {
    assert.equal(parseChallengeRequire(bad), 'malformed', JSON.stringify(bad));
    assert.equal(parseGateChallenge({ ...c, require: bad }), null);
    assert.equal((await verifyGateChallenge({ ...c, require: bad } as typeof c, { domain: DOMAIN, publicJwk: s.key.publicJwk }, NOW)).status, 'invalid');
  }
  // An envelope without `require` still signs exactly as before.
  const plain = await s.gate.issueChallenge(counterpartyOnboarding);
  assert.equal(plain.require, undefined);
  assert.equal((await verifyChallengeEnvelope(plain, { fetchRequesterKeys: async () => [s.key.publicJwk], nowSeconds: NOW })).status, 'verified');

  assert.equal((await s.gate.decide(policy, await s.token(policy, { device: BOUND }))).decision, 'allow');
  for (const extra of [{ device: { bound: false } }, {}]) {
    const d = await s.gate.decide(policy, await s.token(policy, extra));
    assert.equal(d.decision, 'block');
    // The verifier refuses it (the gate names its verifier's reason) — never an allow.
    assert.ok(d.reasons.some((r) => r === 'device_binding_required' || r === 'local verify: device_binding_required'), JSON.stringify(d.reasons));
  }
  const malformed = await s.gate.decide(policy, await s.token(policy, { device: { ...BOUND, non_exportability: 'trust-me' } }));
  assert.ok(malformed.reasons.some((r) => r === 'presentation_extension_malformed: device' || r === 'local verify: malformed'), JSON.stringify(malformed.reasons));
});

test('request key: the presentation must commit the key that signed the request', async () => {
  const s = await setup();
  const k = generateRequestKey();
  const ok = await s.gate.decide(counterpartyOnboarding, await s.token(counterpartyOnboarding, { request_key_thumbprint: k.thumbprint }), { requestKeyThumbprint: k.thumbprint });
  assert.equal(ok.decision, 'allow', JSON.stringify(ok.reasons));
  assert.equal(ok.binding?.request_key_thumbprint, k.thumbprint);
  const unbound = await s.gate.decide(counterpartyOnboarding, await s.token(counterpartyOnboarding), { requestKeyThumbprint: k.thumbprint });
  assert.deepEqual(unbound.reasons, ['request_key_unbound']);
  const other = await s.gate.decide(counterpartyOnboarding, await s.token(counterpartyOnboarding, { request_key_thumbprint: generateRequestKey().thumbprint }), { requestKeyThumbprint: k.thumbprint });
  assert.deepEqual(other.reasons, ['request_key_mismatch']);
});

test('monitor admits and records what enforcement would have done; enforce blocks the same token', async () => {
  const s = await setup({ modes: { [counterpartyOnboarding.slug]: 'monitor' } });
  const d = await s.gate.decide(counterpartyOnboarding, await s.token(counterpartyOnboarding, {}, FAILING));
  assert.equal(d.decision, 'allow');
  assert.equal(d.mode, 'monitor');
  assert.equal(d.would_have, 'block');
  assert.equal(d.link, EARN_RECORD_LINK);
  assert.ok(d.reasons.some((r) => r.startsWith('false: continuity.active_days')));
  assert.equal(d.report.decision, 'ALLOW');
  // Even an unreadable token is admitted in monitor, and recorded as a would-have block.
  const junk = await s.gate.decide(counterpartyOnboarding, 'not-a-token');
  assert.deepEqual([junk.decision, junk.would_have], ['allow', 'block']);
  // RED: the same failing record under enforce.
  await s.gate.setMode(counterpartyOnboarding.slug, 'enforce');
  const e = await s.gate.decide(counterpartyOnboarding, await s.token(counterpartyOnboarding, {}, FAILING));
  assert.deepEqual([e.decision, e.would_have, e.mode, e.link], ['block', 'block', 'enforce', undefined]);
  assert.equal(e.step_up, undefined);
});

test('step-up: a policy objection asks for a device-bound presentation and a gate-written approval; both admit the narrower scope', async () => {
  const policy: GatePolicy = { ...counterpartyOnboarding, stepUpScope: 'read_only' };
  const s = await setup({ modes: { [policy.slug]: 'step_up' } });
  const presenter = makePresenter('wallet_aw_stepup');
  const human = privateKeyToAccount(generatePrivateKey());
  const first = await s.gate.decide(policy, await s.token(policy, { device: BOUND }, FAILING, presenter));
  assert.equal(first.decision, 'block');
  assert.equal(first.step_up?.scope, 'read_only');
  assert.equal(first.step_up?.device_binding, true);
  const action = first.step_up?.action as GateAction;
  assert.equal(action.agent.address, presenter.address);
  assert.equal(action.fields.policy, policy.slug);
  const receipt = await forgeApprovalReceipt(s.issuer, action, [human]);

  const approved = await s.gate.decide(policy, await s.token(policy, { device: BOUND }, FAILING, presenter), { approval: { receipt, action } });
  assert.equal(approved.decision, 'allow', JSON.stringify(approved.reasons));
  assert.equal(approved.scope, 'read_only');
  // RED: the same approval twice (each action executes once).
  const again = await s.gate.decide(policy, await s.token(policy, { device: BOUND }, FAILING, presenter), { approval: { receipt, action } });
  assert.equal(again.decision, 'block');
  assert.ok(again.reasons.includes('step_up_approval_refused: gate_action_replayed'), JSON.stringify(again.reasons));
  // RED: an approval without a device-bound presentation.
  const second = (await s.gate.decide(policy, await s.token(policy, { device: BOUND }, FAILING, presenter))).step_up?.action as GateAction;
  const r2 = await forgeApprovalReceipt(s.issuer, second, [human]);
  const unbound = await s.gate.decide(policy, await s.token(policy, { device: { bound: false } }, FAILING, presenter), { approval: { receipt: r2, action: second } });
  assert.ok(unbound.reasons.includes('step_up_device_binding_required'), JSON.stringify(unbound.reasons));
  // RED: another presenter carrying this presenter's approval.
  const stolen = await s.gate.decide(policy, await s.token(policy, { device: BOUND }, FAILING, makePresenter('wallet_aw_thief')), { approval: { receipt: r2, action: second } });
  assert.ok(stolen.reasons.includes('step_up_approval_refused: gate_action_wrong_agent'), JSON.stringify(stolen.reasons));
  // RED: a binding failure is never stepped over.
  const k = generateRequestKey();
  const keyless = await s.gate.decide(policy, await s.token(policy, { device: BOUND }, FAILING, presenter), { requestKeyThumbprint: k.thumbprint, approval: { receipt: r2, action: second } });
  assert.equal(keyless.decision, 'block');
  assert.ok(keyless.reasons.includes('request_key_unbound'));
  assert.equal(keyless.step_up, undefined);
});

test('session content defaults to off: every policy passes regardless of session content unless enabled (step_up or refuse)', async () => {
  // No sessionContent set: clean, tainted, unknown, and unstated each pass.
  const policy: GatePolicy = { ...counterpartyOnboarding, slug: 'content-default' };
  assert.equal(policy.stepUp, undefined);
  assert.equal(policy.sessionContent, undefined);
  const s = await setup();
  for (const extra of [
    { device: BOUND, session_content: 'clean' },
    { device: BOUND, session_content: 'tainted' },
    { device: BOUND, session_content: 'unknown' },
    { session_content: undefined },
  ]) {
    assert.equal((await s.gate.decide(policy, await s.token(policy, extra))).decision, 'allow', JSON.stringify(extra));
  }
  // Every stock policy passes tainted/unknown unless it explicitly turned sessionContent on.
  for (const p of Object.values(allExamplePolicies())) {
    const hardened = hardenPolicy(p, hardeningConfigFromEnv({}));
    const d = await s.gate.decide(hardened, await s.token(hardened, { device: BOUND, session_content: 'tainted' }));
    if (hardened.sessionContent === 'step_up') {
      assert.ok(d.reasons.includes('session_content_tainted'), `${p.slug}: ${JSON.stringify(d.reasons)}`);
    } else {
      assert.equal(d.reasons.includes('session_content_tainted'), false, `${p.slug}: ${JSON.stringify(d.reasons)}`);
      assert.equal(d.step_up?.reasons.includes('session_content_tainted') ?? false, false, `${p.slug}: unexpected session_content_tainted step_up`);
    }
  }
  // Opt-in via library field or GATE_SESSION_CONTENT_STEP_UP steps tainted/unknown up.
  const stepped = hardenPolicy(policy, hardeningConfigFromEnv({ GATE_SESSION_CONTENT_STEP_UP: policy.slug }));
  assert.equal(stepped.sessionContent, 'step_up');
  for (const [extra, reason] of [
    [{ device: BOUND, session_content: 'tainted' }, 'session_content_tainted'],
    [{ device: BOUND, session_content: 'unknown' }, 'session_content_unknown'],
    [{ session_content: undefined }, 'session_content_unknown'],
  ] as const) {
    const d = await s.gate.decide(stepped, await s.token(stepped, extra));
    assert.equal(d.decision, 'block', JSON.stringify(extra));
    assert.deepEqual(d.step_up?.reasons, [reason]);
    assert.ok(d.step_up?.action);
  }
  // Opt-in via GATE_SESSION_CONTENT_REFUSE refuses tainted/unknown hard (even in step_up mode).
  const refusedPolicy = hardenPolicy(policy, hardeningConfigFromEnv({ GATE_SESSION_CONTENT_REFUSE: policy.slug }));
  assert.equal(refusedPolicy.sessionContent, 'refuse');
  const refusedGate = await setup({ modes: { [policy.slug]: 'step_up' } });
  const r = await refusedGate.gate.decide(refusedPolicy, await refusedGate.token(refusedPolicy, { device: BOUND, session_content: 'tainted' }));
  assert.equal(r.decision, 'block');
  assert.equal(r.step_up, undefined);
  assert.ok(r.reasons.includes('session_content_tainted'));
  assert.equal((await refusedGate.gate.decide(refusedPolicy, await refusedGate.token(refusedPolicy, { device: BOUND, session_content: 'clean' }))).decision, 'allow');
});

test('every mode change is sealed in the admission log; receipts re-verify, step-ups included', async () => {
  const policy: GatePolicy = { ...counterpartyOnboarding, slug: 'content-checked', sessionContent: 'step_up' };
  const s = await setup({ log: true, modes: { [policy.slug]: 'monitor' } });
  await s.gate.setMode(policy.slug, 'enforce', 'pilot over');
  const modes = s.entries().filter((e): e is ModeChangeEntry => e.record.kind === 'provian-gate-mode-change.v1');
  assert.deepEqual(modes.map((e) => [e.record.from, e.record.to]).sort(), [[null, 'monitor'], ['monitor', 'enforce']].sort());
  for (const e of modes) assert.equal((await reverifyAdmission(e, s.key.publicJwk)).kind, 'mode_change');
  // RED: a mode change edited after sealing.
  const forged = structuredClone(modes[0]!);
  (forged.record as { to: string }).to = modes[0]!.record.to === 'monitor' ? 'enforce' : 'monitor';
  await assert.rejects(reverifyAdmission(forged, s.key.publicJwk), /mode-change receipt signature invalid/);

  // A step-up decision with an approval re-verifies offline.
  const presenter = makePresenter('wallet_aw_reverify');
  const first = await s.gate.decide(policy, await s.token(policy, { device: BOUND, session_content: 'tainted' }, {}, presenter));
  const action = first.step_up?.action as GateAction;
  const receipt = await forgeApprovalReceipt(s.issuer, action, [privateKeyToAccount(generatePrivateKey())]);
  const approved = await s.gate.decide(policy, await s.token(policy, { device: BOUND, session_content: 'tainted' }, {}, presenter), { approval: { receipt, action } });
  assert.equal(approved.decision, 'allow', JSON.stringify(approved.reasons));
  const entry = s.entries().find((e): e is AdmissionEntry => e.record.kind === 'provian-gate-admission.v1' && e.record.decision.at === approved.at && e.record.decision.decision === 'allow')!;
  assert.equal(entry.record.context?.mode, 'enforce');
  assert.equal(entry.record.context?.approval?.claim, 'first');
  const r = await reverifyAdmission(entry, s.key.publicJwk, policy);
  assert.equal(r.policy_check, 'matches');
  // A verified approval that could not be used (no device binding) and a replayed one re-verify too.
  const next = (await s.gate.decide(policy, await s.token(policy, { device: BOUND, session_content: 'tainted' }, {}, presenter))).step_up?.action as GateAction;
  const nextReceipt = await forgeApprovalReceipt(s.issuer, next, [privateKeyToAccount(generatePrivateKey())]);
  const unboundTry = await s.gate.decide(policy, await s.token(policy, { device: { bound: false }, session_content: 'tainted' }, {}, presenter), { approval: { receipt: nextReceipt, action: next } });
  const replayTry = await s.gate.decide(policy, await s.token(policy, { device: BOUND, session_content: 'tainted' }, {}, presenter), { approval: { receipt, action } });
  for (const d of [unboundTry, replayTry]) {
    assert.equal(d.decision, 'block');
    const e = s.entries().find((x): x is AdmissionEntry => x.record.kind === 'provian-gate-admission.v1' && x.record.decision.presentation?.id === d.presentation?.id)!;
    assert.equal((await reverifyAdmission(e, s.key.publicJwk, policy)).policy_check, 'matches', JSON.stringify(d.reasons));
  }
  assert.equal(s.entries().find((x): x is AdmissionEntry => x.record.kind === 'provian-gate-admission.v1' && x.record.decision.presentation?.id === replayTry.presentation?.id)!.record.context?.approval?.claim, 'gate_action_replayed');
  // RED: the same receipt re-checked against the policy with the session-content rule opted out disagrees.
  assert.equal((await reverifyAdmission(entry, s.key.publicJwk, { ...policy, sessionContent: 'off' })).policy_check, 'mismatch');
});

test('a mode change that cannot be logged does not take effect', async () => {
  const issuer = makeIssuer(); const key = generateGateKey('k1');
  const broken = { rememberChallenge() {}, findChallenge() { return null; }, async append() { throw new Error('disk full'); } };
  await assert.rejects(Gate.create({ domain: DOMAIN, key, jwks: issuer.jwks, relayVerify: false, admissionLog: broken, modes: { x: 'monitor' } }), AdmissionLogError);
  const gate = await Gate.create({ domain: DOMAIN, key, jwks: issuer.jwks, relayVerify: false });
  const flaky = await Gate.create({ domain: DOMAIN, key, jwks: issuer.jwks, relayVerify: false, admissionLog: broken });
  await assert.rejects(flaky.setMode(counterpartyOnboarding.slug, 'monitor'), AdmissionLogError);
  assert.equal(flaky.modeOf(counterpartyOnboarding), 'enforce');
  await gate.setMode(counterpartyOnboarding.slug, 'monitor');
  assert.equal(gate.modeOf(counterpartyOnboarding), 'monitor');
  await assert.rejects(gate.setMode('x', 'lenient' as EnforcementMode), /unknown enforcement mode/);
});

test('a TPM-resident device key (tpm_p256) is a recognized scheme; RED: an unknown scheme is malformed', async () => {
  const { readPresentationExtensions } = await import('../presentation-extensions.js');
  const ok = readPresentationExtensions({ device: { ...BOUND, scheme: 'tpm_p256' } });
  assert.deepEqual(ok.malformed, []);
  assert.equal(ok.device?.bound === true ? ok.device.scheme : null, 'tpm_p256');
  const bad = readPresentationExtensions({ device: { ...BOUND, scheme: 'tpm_p384' } });
  assert.deepEqual(bad.malformed, ['device']);
});

test('a device not yet approved by its owner\'s other device (bound_via unapproved) is well-formed; RED: an unknown bound_via is malformed', async () => {
  const { readPresentationExtensions } = await import('../presentation-extensions.js');
  const ok = readPresentationExtensions({ device: { ...BOUND, scheme: 'apple_app_attest', non_exportability: 'attested', bound_via: 'unapproved' } });
  assert.deepEqual(ok.malformed, []);
  assert.equal(ok.device?.bound === true ? ok.device.bound_via : null, 'unapproved');
  const bad = readPresentationExtensions({ device: { ...BOUND, bound_via: 'self_declared' } });
  assert.deepEqual(bad.malformed, ['device']);
});

test('H-3 RED — approvalVerdictFor rejects an approval for different fields, objections, scope, or approvers', async () => {
  let stepAmount = '1';
  const policy: GatePolicy = {
    ...counterpartyOnboarding,
    slug: 'step-up-spec-check',
    stepUpScope: 'transfer',
    stepUp: () => [`amount=${stepAmount}`],
    stepUpAction: (_v, reasons) => ({ text: `Transfer ${stepAmount} USDC (${reasons.join(', ')})`, fields: { amount: stepAmount } }),
  };
  const s = await setup({ modes: { [policy.slug]: 'step_up' } });
  const presenter = makePresenter('wallet_aw_h3');
  const human = privateKeyToAccount(generatePrivateKey());
  const first = await s.gate.decide(policy, await s.token(policy, { device: BOUND }, {}, presenter));
  const action1 = first.step_up?.action as GateAction;
  const receipt1 = await forgeApprovalReceipt(s.issuer, action1, [human]);

  // Now the step-up asks for $10,000, not $1: submitting the $1 approval MUST fail.
  stepAmount = '10000';
  const rejected = await s.gate.decide(policy, await s.token(policy, { device: BOUND }, {}, presenter), { approval: { receipt: receipt1, action: action1 } });
  assert.equal(rejected.decision, 'block');
  assert.ok(rejected.reasons.some((r) => r.includes('gate_action_mismatch_action')), JSON.stringify(rejected.reasons));

  // Changing approvers requirement on the policy also invalidates prior approval.
  const tighterApprovers: GatePolicy = { ...policy, stepUpApprovers: { required: 2, from: ['linked_human', 'wallet:co_signer'] } };
  const wrongAppr = await s.gate.decide(tighterApprovers, await s.token(tighterApprovers, { device: BOUND }, {}, presenter), { approval: { receipt: receipt1, action: action1 } });
  assert.equal(wrongAppr.decision, 'block');
  assert.ok(wrongAppr.reasons.some((r) => r.includes('gate_action_wrong_approvers')), JSON.stringify(wrongAppr.reasons));
});


test('extra reads: valid ordinary access, independent observation, signed thresholds and recovery', async () => {
  const presenter = makePresenter();
  for (const days of [3, 30, 60] as const) {
    const policy = readLimitPolicy(days);
    const s = await setup({ modes: { [policy.slug]: 'monitor' }, log: true });
    const proof = (n: number, bound = true) => s.token(policy, bound ? { device: BOUND } : {},
      { 'continuity.active_days': n, 'standing.invalidation_active': 0 }, presenter);
    for (const n of [4, 42, days]) {
      const observed = await observeRead(async () => s.gate.decide(policy, await proof(n)));
      assert.equal(observed, n >= days ? 'would_raise' : 'would_keep');
    }
    const recorded = s.entries().find((e): e is AdmissionEntry => 'token' in e.record);
    assert.ok(recorded);
    const checked = await reverifyAdmission(recorded, s.key.publicJwk, policy);
    assert.equal(checked.presentation?.valid, true);
    assert.equal(checked.policy_check, 'matches');
    const tier = (value: string | null) => readTier(true, presenter.address, days, s.gate, value, 2000);
    assert.equal(await tier(await proof(60)), 'standard', 'monitor cannot grant a benefit');
    assert.equal(await observeRead(null), 'missing');
    assert.equal(await observeRead(() => s.gate.decide(policy, 'malformed')), 'invalid');
    assert.equal(await observeRead(async () => { throw new Error('log unavailable'); }), 'unavailable');
    assert.equal(await tier(null), 'standard');
    await s.gate.setMode(policy.slug, 'enforce');
    assert.equal(await tier(await proof(days - 1)), 'standard');
    assert.equal(await tier(await proof(days, false)), 'standard');
    assert.equal(await tier('malformed'), 'standard');
    assert.equal(await readTier(false, presenter.address, days, s.gate, await proof(days), 2000), 'denied');
    assert.equal(await readTier(true, makePresenter().address, days, s.gate, await proof(days), 2000), 'standard');
    const once = await proof(days);
    assert.equal(await tier(once), 'extra');
    assert.equal(await tier(once), 'standard');
    const broken = await setup();
    const fail = mock.method(broken.gate, 'decide', async () => { throw new Error('offline'); });
    try {
      assert.equal(await readTier(true, presenter.address, days, broken.gate, once, 2000), 'standard');
      fail.mock.mockImplementation(async () => new Promise<never>(() => {}));
      assert.equal(await readTier(true, presenter.address, days, broken.gate, once, 5), 'standard');
    } finally { fail.mock.restore(); }
    assert.equal(await tier(await proof(days)), 'extra');
  }
});

test('extra reads: an active invalidation keeps a qualified caller at the ordinary limit', async () => {
  const policy = readLimitPolicy(30);
  const s = await setup({ modes: { [policy.slug]: 'monitor' }, log: true });
  const presenter = makePresenter();
  const proof = (active: 0 | 1) => s.token(policy, { device: BOUND },
    { 'continuity.active_days': 42, 'standing.invalidation_active': active }, presenter);

  assert.equal(await observeRead(async () => s.gate.decide(policy, await proof(0))), 'would_raise');
  assert.equal(await observeRead(async () => s.gate.decide(policy, await proof(1))), 'would_keep');
  await s.gate.setMode(policy.slug, 'enforce');
  const invalidated = await s.gate.decide(policy, await proof(1));
  assert.equal(invalidated.verification?.local, 'valid');
  assert.equal(invalidated.decision, 'block');
  assert.deepEqual(invalidated.reasons, ['invalidation check failed']);
  assert.equal(await readTier(true, presenter.address, 30, s.gate, await proof(1), 2000), 'standard');
  assert.equal(await readTier(true, presenter.address, 30, s.gate, await proof(0), 2000), 'extra');
});

test('extra reads: a successful decision arriving after timeout cannot upgrade the request or be reused', { timeout: 5000 }, async () => {
  const policy = readLimitPolicy(30);
  const s = await setup({ modes: { [policy.slug]: 'enforce' } });
  const presenter = makePresenter();
  const proof = () => s.token(policy, { device: BOUND },
    { 'continuity.active_days': 42, 'standing.invalidation_active': 0 }, presenter);
  const token = await proof();
  // Hold the real verifier until the caller has already received the ordinary tier.
  let release!: () => void;
  const pause = new Promise<void>(resolve => { release = resolve; });
  const decide = s.gate.decide.bind(s.gate);
  let late: ReturnType<Gate['decide']> | undefined;
  const delayed = mock.method(s.gate, 'decide', (...args: Parameters<Gate['decide']>) => {
    late = pause.then(() => decide(...args));
    return late;
  });
  const request = readTier(true, presenter.address, 30, s.gate, token, 5);
  try {
    assert.equal(await request, 'standard');
  } finally {
    delayed.mock.restore();
    release();
  }
  assert.ok(late);
  const completed = await late;
  assert.equal(completed.decision, 'allow');
  assert.equal(completed.verification?.replay, 'first');
  assert.equal(await request, 'standard');
  assert.equal(await readTier(true, presenter.address, 30, s.gate, token, 2000), 'standard');
  assert.equal(await readTier(true, presenter.address, 30, s.gate, await proof(), 2000), 'extra');
});
