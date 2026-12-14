/**
 * THE CAPABILITY EXAMPLES, RUN — each of the seven capability examples on both fixture presenters
 * (each replayed), then the case that shows what the capability does.
 *
 * Illustrative in the same way as the five: presentations signed by the reference's TEST issuer,
 * fixture presenters, the live verifier and gate. The standing feed is a local feed signed by the
 * same test issuer; the relay's outcome route is a local stub; approvers are TEST keys.
 */
import crypto from 'node:crypto';
import { privateKeyToAccount } from 'viem/accounts';
import { createMemorySeenStore, type PresentationSeenStore } from '@provian/agent-sdk';
import { Gate } from './gate.js';
import type { AdmissionLog, ModeChangeRecord } from './admission.js';
import { authorizeRequest, decodeChallengeHeader, type RequestAuthorization } from './challenge-response.js';
import { parseGateChallenge, type GateChallengeEnvelope } from './challenge-require.js';
import { signRequest, type SignedRequest } from './http-signature.js';
import { SessionRegistry } from './sessions.js';
import { StandingFeedSubscriber, createMemoryFeedCursorStore } from './standing-feed.js';
import { buildGateAction, executeIfApproved, type GateAction } from './gate-action.js';
import { postGateOutcome, signGateOutcome, outcomeGroup, type GateOutcomeKind, type GateOutcomeRecord } from './outcome.js';
import { sha256Tagged } from './canonical.js';
import { capabilityExamplePolicies } from './examples/index.js';
import { DOMAIN, forgeReputationToken, type Issuer } from './illustrative/forge.js';
import { forgeApprovalReceipt } from './illustrative/approval-fixture.js';
import { FeedFixture } from './illustrative/feed-fixture.js';
import {
  ILLUSTRATIVE_DEVICES, ILLUSTRATIVE_NOW, illustrativeApproverKey, illustrativeHandle, illustrativeRequestKey, presentationFields,
  type IllustrativePresenter, type PresentationFieldOptions,
} from './illustrative/presenters.js';
import type { Decision, GateKey, GatePolicy } from './types.js';

/** One case that shows what a capability does. */
export interface ContrastCase {
  readonly id: string;
  readonly label: string;
  /** allow | block (a decision); admit | challenge | refuse (an HTTP request); executed | not_executed
   *  (an approved action); accepted | rejected (an outcome post); sealed (a mode change). */
  readonly outcome: 'allow' | 'block' | 'admit' | 'challenge' | 'refuse' | 'executed' | 'not_executed' | 'accepted' | 'rejected' | 'sealed';
  /** The named reason, when there is one. */
  readonly reason: string | null;
  readonly decision?: Decision;
  /** What else the case shows (HTTP status, window, action, receipt, outcome record, mode change …). */
  readonly detail?: Readonly<Record<string, unknown>>;
}

export interface CapabilityRun {
  readonly presenter: IllustrativePresenter['id'];
  readonly challenge: { readonly nonce: string; readonly issued_at: number; readonly expires_at: number; readonly kid: string; readonly sig: string };
  readonly presentation_id: string;
  readonly burn: { readonly tier: 'reputation'; readonly floor_pvt: number; readonly id: string; readonly onchain: false };
  readonly signature_check: 'valid' | 'invalid';
  readonly decision: Decision;
  readonly replay: Decision;
}

export interface CapabilityExample {
  readonly capability: string;
  readonly policy: GatePolicy;
  readonly runs: readonly CapabilityRun[];
  readonly cases: readonly ContrastCase[];
}

interface Ctx {
  readonly issuer: Issuer;
  readonly key: GateKey;
  readonly floor: number;
  readonly presenters: readonly IllustrativePresenter[];
  readonly log: AdmissionLog;
}

const burnOf = (label: string): string => crypto.createHash('sha256').update(`illustrative-burn/${label}`).digest('hex');

function tokenFor(ctx: Ctx, env: GateChallengeEnvelope, who: IllustrativePresenter, label: string, fields: PresentationFieldOptions = {}): string {
  // A challenge that requires a bound device gets one: a presenter with no bound device cannot present
  // (the relay refuses before the burn), so the fresh key presents from a new, unapproved device.
  const device = fields.device ?? (env.require?.device_binding === true && who.id !== 'established' ? ILLUSTRATIVE_DEVICES.unapproved : undefined);
  const f = presentationFields(who, { ...fields, ...(device ? { device } : {}) });
  return forgeReputationToken({
    issuer: ctx.issuer, presenter: who.presenter, nowSeconds: ILLUSTRATIVE_NOW, facts: { ...who.facts, ...f.facts }, burnId: burnOf(label), held: who.held,
    challenge: { audience: env.audience, challenge: env.challenge, expiresAt: env.expiresAt as number, predicates: env.predicates ?? [], disclosures: env.disclosures ?? [], requester: { type: 'domain', id: DOMAIN } },
    extraPayload: f.payload,
  });
}

function runRecord(who: IllustrativePresenter, env: GateChallengeEnvelope, label: string, floor: number, decision: Decision, replay: Decision): CapabilityRun {
  return {
    presenter: who.id,
    challenge: { nonce: env.challenge, issued_at: env.issuedAt as number, expires_at: env.expiresAt as number, kid: env.requester?.kid ?? '', sig: env.sig ?? '' },
    presentation_id: burnOf(label),
    burn: { tier: 'reputation', floor_pvt: floor, id: burnOf(label), onchain: false },
    signature_check: decision.verification?.local === 'valid' ? 'valid' : 'invalid',
    decision, replay,
  };
}

/** Fresh and established, each presented once through `decide` and replayed. */
async function decideRuns(ctx: Ctx, gate: Gate, policy: GatePolicy, fields: (who: IllustrativePresenter) => PresentationFieldOptions = () => ({})): Promise<CapabilityRun[]> {
  const runs: CapabilityRun[] = [];
  for (const who of ctx.presenters) {
    const env = await gate.issueChallenge(policy);
    const label = `${policy.slug}/${who.id}`;
    const token = tokenFor(ctx, env, who, label, fields(who));
    const decision = await gate.decide(policy, token);
    runs.push(runRecord(who, env, label, ctx.floor, decision, await gate.decide(policy, token, { challenge: env })));
  }
  return runs;
}

async function gateFor(ctx: Ctx, o: { sessions?: SessionRegistry; modes?: Record<string, 'monitor' | 'step_up' | 'enforce'>; log?: AdmissionLog } = {}): Promise<Gate> {
  return Gate.create({
    domain: DOMAIN, key: ctx.key, jwks: ctx.issuer.jwks, relayVerify: false, nowSeconds: () => ILLUSTRATIVE_NOW,
    admissionLog: o.log ?? ctx.log, seenStore: createMemorySeenStore(),
    ...(o.sessions ? { sessions: o.sessions } : {}), ...(o.modes ? { modes: o.modes } : {}),
  });
}

/** The HTTP side of a presenter: an unsigned request, the 401, a presentation, a signed retry. */
function client(gate: Gate, policy: GatePolicy, nonces: PresentationSeenStore, keyLabel: string) {
  const key = illustrativeRequestKey(keyLabel);
  let n = 0;
  const base = (headers: Record<string, string> = {}): SignedRequest => ({ method: 'GET', authority: DOMAIN, path: `/gates/${policy.slug}/resource`, headers });
  const signed = (headers: Record<string, string> = {}): SignedRequest => {
    const req = base(headers);
    n++;
    return { ...req, headers: signRequest(req, { privateKey: key.privateKey, keyid: key.thumbprint, created: ILLUSTRATIVE_NOW,
      nonce: crypto.createHash('sha256').update(`illustrative-nonce/${keyLabel}/${n}`).digest('base64url') }) };
  };
  const authorize = (req: SignedRequest): Promise<RequestAuthorization> => authorizeRequest(gate, policy, req, { nonceStore: nonces });
  return {
    key, base, signed, authorize,
    /** Ask, receive the 401 challenge, present inside a signed request bound to this key. */
    async present(ctx: Ctx, who: IllustrativePresenter, label: string, fields: PresentationFieldOptions = {}): Promise<{ env: GateChallengeEnvelope; token: string; result: RequestAuthorization }> {
      const first = await authorize(base());
      if (first.outcome !== 'respond') throw new Error('expected a challenge');
      const env = parseGateChallenge(decodeChallengeHeader(first.response.headers['provian-challenge'] as string)) as GateChallengeEnvelope;
      const token = tokenFor(ctx, env, who, label, { request_key_thumbprint: key.thumbprint, ...fields });
      const result = await authorize(signed({ 'provian-presentation': token, 'provian-request-key': Buffer.from(JSON.stringify(key.publicJwk)).toString('base64url') }));
      return { env, token, result };
    },
  };
}

function httpCase(id: string, label: string, r: RequestAuthorization, extra: Record<string, unknown> = {}): ContrastCase {
  if (r.outcome === 'admit') {
    return { id, label, outcome: 'admit', reason: null, ...(r.decision ? { decision: r.decision } : {}),
      detail: { via: r.via, window: r.window ? { expires_at: r.window.expires_at, policy: r.window.policy } : null, ...(r.windowNotOpened ? { window_not_opened: r.windowNotOpened } : {}), ...extra } };
  }
  return { id, label, outcome: r.response.status === 401 && !r.decision && r.response.headers['provian-challenge'] ? 'challenge' : 'refuse', reason: r.reason,
    ...(r.decision ? { decision: r.decision } : {}), detail: { status: r.response.status, ...extra } };
}

const decisionCase = (id: string, label: string, d: Decision, detail?: Record<string, unknown>): ContrastCase =>
  ({ id, label, outcome: d.decision, reason: d.decision === 'block' ? (d.reasons[0] ?? null) : null, decision: d, ...(detail ? { detail } : {}) });

// ── the seven ──────────────────────────────────────────────────────────────────────────────

async function deviceBound(ctx: Ctx, policy: GatePolicy): Promise<CapabilityExample> {
  const gate = await gateFor(ctx);
  const runs = await decideRuns(ctx, gate, policy);
  const est = ctx.presenters.find((p) => p.id === 'established') as IllustrativePresenter;
  const env = await gate.issueChallenge(policy);
  const asserted = await gate.decide(policy, tokenFor(ctx, env, est, `${policy.slug}/established/asserted`, { device: ILLUSTRATIVE_DEVICES.asserted }));
  return {
    capability: 'device-bound presentation', policy, runs,
    cases: [
      { id: 'challenge-requires-device', label: 'The signed challenge requires a device-bound presentation', outcome: 'sealed', reason: null, detail: { require: env.require ?? null } },
      decisionCase('asserted-device', 'The same agent from its Mac: the Secure Enclave key is only asserted non-exportable', asserted),
    ],
  };
}

async function requestBound(ctx: Ctx, policy: GatePolicy): Promise<CapabilityExample> {
  const sessions = new SessionRegistry({ requireFeed: false });
  const gate = await gateFor(ctx, { sessions });
  const nonces = createMemorySeenStore();
  const runs: CapabilityRun[] = [];
  const cases: ContrastCase[] = [];
  for (const who of ctx.presenters) {
    const c = client(gate, policy, nonces, `${policy.slug}/${who.id}`);
    const label = `${policy.slug}/${who.id}`;
    const { env, token, result } = await c.present(ctx, who, label);
    const decision = result.decision as Decision;
    runs.push(runRecord(who, env, label, ctx.floor, decision, await gate.decide(policy, token, { challenge: env })));
    if (who.id !== 'established') continue;
    cases.push(httpCase('first-request', 'The first request: a presentation inside an RFC 9421 signed request, bound to the request key', result));
    const later = c.signed();
    cases.push(httpCase('later-request', 'A later request: the signature alone, on the live window', await c.authorize(later)));
    cases.push(httpCase('replayed-request', 'The same signed request again (single-use nonce)', await c.authorize(later)));
    // Everything the first request exposed — presentation id, standing handle — under another key.
    const thief = client(gate, policy, nonces, `${policy.slug}/thief`);
    const handle = decision.binding?.standing_handle ?? '';
    cases.push(httpCase('stolen-session-id', 'A copied session identifier (presentation id, standing handle) without the request key', await thief.authorize(thief.signed({ 'x-session-id': decision.presentation?.id ?? '', 'x-standing-handle': handle })), { presented_identifiers: ['presentation_id', 'standing_handle'] }));
    const unbound = client(gate, policy, nonces, `${policy.slug}/unbound`);
    const first = await unbound.authorize(unbound.base());
    if (first.outcome === 'respond') {
      const e2 = parseGateChallenge(decodeChallengeHeader(first.response.headers['provian-challenge'] as string)) as GateChallengeEnvelope;
      const loose = tokenFor(ctx, e2, who, `${policy.slug}/established/unbound`);
      cases.push(httpCase('presentation-not-bound', 'A presentation that committed no request key, sent in a signed request', await unbound.authorize(unbound.signed({ 'provian-presentation': loose, 'provian-request-key': Buffer.from(JSON.stringify(unbound.key.publicJwk)).toString('base64url') }))));
    }
  }
  return { capability: 'request-bound presentation and bound session', policy, runs, cases };
}

async function approval(ctx: Ctx, policy: GatePolicy): Promise<CapabilityExample> {
  const gate = await gateFor(ctx);
  const runs = await decideRuns(ctx, gate, policy);
  const est = ctx.presenters.find((p) => p.id === 'established') as IllustrativePresenter;
  const human = privateKeyToAccount(illustrativeApproverKey('linked-human'));
  const treasurer = privateKeyToAccount(illustrativeApproverKey('treasurer'));
  const asked = runs.find((r) => r.presenter === 'established')?.decision;
  const action = asked?.step_up?.action as GateAction;
  const opts = { jwks: ctx.issuer.jwks, gate: { domain: DOMAIN, publicJwk: ctx.key.publicJwk }, nowSeconds: ILLUSTRATIVE_NOW };
  const receipt = await forgeApprovalReceipt(ctx.issuer, action, [human, treasurer], { request_id: 'apr_illustrative_payment_two' });
  const env = await gate.issueChallenge(policy);
  const admitted = await gate.decide(policy, tokenFor(ctx, env, est, `${policy.slug}/established/approved`), { approval: { receipt, action } });
  const executed: string[] = [];
  const pay = async (a: GateAction): Promise<string> => { executed.push(`${a.fields.amount} ${a.fields.currency} → ${a.fields.recipient}`); return 'paid'; };
  const once = createMemorySeenStore();
  const run1 = await executeIfApproved(receipt, action, pay, { ...opts, onceStore: once });
  const oneReceipt = await forgeApprovalReceipt(ctx.issuer, action, [human], { request_id: 'apr_illustrative_payment_one' });
  const run2 = await executeIfApproved(oneReceipt, action, pay, { ...opts, onceStore: once });
  // The agent changes the recipient and the amount, then gets the changed action approved.
  const altered = { ...action, fields: { ...action.fields, amount: '12500.00', recipient: '0x' + 'ee'.repeat(20) } } as GateAction;
  const alteredReceipt = await forgeApprovalReceipt(ctx.issuer, altered, [human, treasurer], { request_id: 'apr_illustrative_payment_altered' });
  const run3 = await executeIfApproved(alteredReceipt, altered, pay, { ...opts, onceStore: once });
  // A genuine receipt for one action, offered when the gate is about to run another it also wrote.
  const other = buildGateAction({ gate: DOMAIN, key: ctx.key, action_class: action.action_class, text: action.text.replace(action.fields.amount as string, '9800.00'),
    fields: { ...action.fields, amount: '9800.00' }, agent: action.agent, approvers: action.approvers, nowSeconds: ILLUSTRATIVE_NOW });
  const run4 = await executeIfApproved(receipt, other, pay, { ...opts, onceStore: once });
  const result = (r: { executed: boolean; reason?: string }): { outcome: 'executed' | 'not_executed'; reason: string | null } => ({ outcome: r.executed ? 'executed' : 'not_executed', reason: r.executed ? null : r.reason ?? null });
  return {
    capability: 'gate-written two-person approval', policy, runs,
    cases: [
      { id: 'gate-wrote-action', label: 'The gate writes and signs the exact payment, to be approved by two people', outcome: 'sealed', reason: null, detail: { action } },
      decisionCase('approved', 'The agent re-presents, device-bound, with both approvals', admitted, { receipt_request_id: 'apr_illustrative_payment_two' }),
      { id: 'execute-matching', label: 'executeIfApproved: the receipt approves exactly this action', ...result(run1), detail: { executed: executed[0] ?? null } },
      { id: 'one-approver', label: 'Only one of the two people approved', ...result(run2) },
      { id: 'agent-altered-action', label: 'The agent altered the amount and recipient and had that approved', ...result(run3), detail: { amount: altered.fields.amount, recipient: altered.fields.recipient } },
      { id: 'receipt-for-other-action', label: 'A genuine receipt offered while the gate is about to run a different action it wrote', ...result(run4), detail: { amount: other.fields.amount } },
    ],
  };
}

async function feedRevocation(ctx: Ctx, policy: GatePolicy): Promise<CapabilityExample> {
  const sessions = new SessionRegistry();
  const gate = await gateFor(ctx, { sessions });
  const feed = new FeedFixture(ctx.issuer, ILLUSTRATIVE_NOW);
  const sub = new StandingFeedSubscriber({ baseUrl: feed.baseUrl, jwks: () => ctx.issuer.jwks, registry: sessions, cursorStore: createMemoryFeedCursorStore(), maxStalenessSeconds: 900, fetchFn: feed.fetch(), nowSeconds: () => ILLUSTRATIVE_NOW });
  await sub.poll();
  const nonces = createMemorySeenStore();
  const runs: CapabilityRun[] = [];
  for (const who of ctx.presenters) {
    const label = `${policy.slug}/${who.id}`;
    const { env, token, result } = await client(gate, policy, nonces, label).present(ctx, who, label);
    runs.push(runRecord(who, env, label, ctx.floor, result.decision as Decision, await gate.decide(policy, token, { challenge: env })));
  }
  const est = ctx.presenters.find((p) => p.id === 'established') as IllustrativePresenter;
  const cases: ContrastCase[] = [];
  /** Open a window, let the feed report `event`, poll, and send a signature-only request. */
  const scenario = async (id: string, label: string, event: { kind: string; handle: string; device_ref?: string }, fields: PresentationFieldOptions): Promise<void> => {
    const c = client(gate, policy, nonces, `${policy.slug}/${id}`);
    const opened = await c.present(ctx, est, `${policy.slug}/${id}`, fields);
    feed.append([event]);
    const poll = await sub.poll();
    cases.push(httpCase(id, label, await c.authorize(c.signed()), { window_opened: opened.result.outcome === 'admit' && opened.result.window !== null, feed: poll.status, event: event.kind }));
  };
  await scenario('key-rotated', 'The feed reports the key rotated: the window ends', { kind: 'key_rotated', handle: illustrativeHandle(est.id, 1) }, { key_epoch: 1 });
  const stale = client(gate, policy, nonces, `${policy.slug}/old-handle`);
  cases.push(httpCase('rotated-handle-presents-again', 'A presentation issued under the rotated key arrives afterwards', (await stale.present(ctx, est, `${policy.slug}/old-handle`, { key_epoch: 1 })).result));
  await scenario('device-revoked', 'The feed reports the binding device revoked: its window ends', { kind: 'device_revoked', handle: illustrativeHandle(est.id, 2), device_ref: ILLUSTRATIVE_DEVICES.asserted.device_ref }, { key_epoch: 2, device: ILLUSTRATIVE_DEVICES.asserted });
  const revoked = client(gate, policy, nonces, `${policy.slug}/after-revocation`);
  cases.push(httpCase('revoked-device-presents-again', 'A fresh presentation from the revoked device', (await revoked.present(ctx, est, `${policy.slug}/after-revocation`, { key_epoch: 2, device: ILLUSTRATIVE_DEVICES.asserted })).result));
  await scenario('adverse-event', 'The feed reports an adverse event: the next request presents afresh and the policy runs again', { kind: 'adverse_event', handle: illustrativeHandle(est.id, 2) }, { key_epoch: 2 });
  // A stale feed: the head stops advancing.
  const c = client(gate, policy, nonces, `${policy.slug}/stale`);
  const opened = await c.present(ctx, est, `${policy.slug}/stale`, { key_epoch: 2 });
  feed.publish(ILLUSTRATIVE_NOW - 3600);
  const poll = await sub.poll();
  cases.push(httpCase('stale-feed', 'The feed head is an hour old: every window is suspended', await c.authorize(c.signed()), { feed: poll.status, window_opened_before: opened.result.outcome === 'admit' && opened.result.window !== null }));
  const fresh = client(gate, policy, nonces, `${policy.slug}/stale-fresh`);
  cases.push(httpCase('stale-feed-fresh-presentation', 'While the feed is stale, a fresh presentation is still decided; no window opens', (await fresh.present(ctx, est, `${policy.slug}/stale-fresh`, { key_epoch: 2 })).result));
  return { capability: 'standing-feed revocation', policy, runs, cases };
}

async function sessionContent(ctx: Ctx, policy: GatePolicy): Promise<CapabilityExample> {
  const gate = await gateFor(ctx);
  const runs = await decideRuns(ctx, gate, policy);
  const est = ctx.presenters.find((p) => p.id === 'established') as IllustrativePresenter;
  const tainted = await gate.decide(policy, tokenFor(ctx, await gate.issueChallenge(policy), est, `${policy.slug}/established/tainted`, { session_content: 'tainted' }));
  const unknown = await gate.decide(policy, tokenFor(ctx, await gate.issueChallenge(policy), est, `${policy.slug}/established/unknown`, { session_content: 'unknown' }));
  const action = tainted.step_up?.action as GateAction;
  const receipt = await forgeApprovalReceipt(ctx.issuer, action, [privateKeyToAccount(illustrativeApproverKey('linked-human'))], { request_id: 'apr_illustrative_session_change' });
  const approved = await gate.decide(policy, tokenFor(ctx, await gate.issueChallenge(policy), est, `${policy.slug}/established/tainted-approved`, { session_content: 'tainted' }), { approval: { receipt, action } });
  return {
    capability: 'session-content check', policy, runs,
    cases: [
      decisionCase('tainted', 'The session read input no one witnessed: step up to a gate-written approval', tainted),
      decisionCase('unknown', 'Nothing says what the session read: step up as well', unknown),
      decisionCase('tainted-approved', 'The same tainted session, with a person’s approval of the change the gate wrote', approved),
    ],
  };
}

async function outcome(ctx: Ctx, policy: GatePolicy): Promise<CapabilityExample> {
  const gate = await gateFor(ctx);
  const runs = await decideRuns(ctx, gate, policy);
  const admitted = new Set(runs.filter((r) => r.decision.decision === 'allow').map((r) => r.presentation_id));
  // The relay's outcome route, stubbed: a known presentation this gate admitted, first per group.
  const seen = new Set<string>();
  const relay: typeof fetch = (async (_url: string, init?: RequestInit) => {
    const r = JSON.parse(String(init?.body)) as GateOutcomeRecord;
    if (!admitted.has(r.presentation_id) || r.gate !== DOMAIN) return new Response(JSON.stringify({ error: 'presentation_unknown' }), { status: 404 });
    const key = `${r.presentation_id}__${outcomeGroup(r.outcome)}`;
    if (seen.has(key)) return new Response(JSON.stringify({ error: 'outcome_already_recorded' }), { status: 409 });
    seen.add(key);
    return new Response(JSON.stringify({ accepted: true, recorded_as: outcomeGroup(r.outcome) === 'favorable' ? 'gate_outcome_favorable' : 'gate_outcome_adverse' }), { status: 201 });
  }) as typeof fetch;
  const est = runs.find((r) => r.presenter === 'established') as CapabilityRun;
  const fresh = runs.find((r) => r.presenter === 'fresh') as CapabilityRun;
  const post = async (id: string, label: string, presentationId: string, kind: GateOutcomeKind, detail?: string): Promise<ContrastCase> => {
    const record = signGateOutcome({ gate: DOMAIN, key: ctx.key, presentation_id: presentationId, outcome: kind, occurred_at: ILLUSTRATIVE_NOW + 3600,
      ...(detail ? { detail_sha256: sha256Tagged({ note: detail }) } : {}) });
    const res = await postGateOutcome('https://relay.illustrative.invalid', record, relay);
    return { id, label, outcome: res.accepted ? 'accepted' : 'rejected', reason: res.accepted ? null : String((res.body as { error?: unknown } | null)?.error ?? res.status), detail: { record, status: res.status, response: res.body } };
  };
  return {
    capability: 'gate outcome record', policy, runs,
    cases: [
      await post('favorable', 'The job completed: the gate signs and posts a favorable outcome', est.presentation_id, 'completed'),
      await post('adverse', 'It also touched records outside the job: the gate posts an adverse outcome, keeping its detail', est.presentation_id, 'exceeded_scope', 'wrote to 3 records outside the delivery manifest'),
      await post('duplicate', 'A second favorable outcome for the same presentation', est.presentation_id, 'paid'),
      await post('not-admitted', 'An outcome for a presentation this gate never admitted', fresh.presentation_id, 'completed'),
    ],
  };
}

async function graduated(ctx: Ctx, policy: GatePolicy): Promise<CapabilityExample> {
  const sealed: ModeChangeRecord[] = [];
  const log: AdmissionLog = {
    rememberChallenge: (c) => ctx.log.rememberChallenge(c),
    findChallenge: (n) => ctx.log.findChallenge(n),
    async append(entry) {
      await ctx.log.append(entry);
      if (entry.record.kind === 'provian-gate-mode-change.v1') sealed.push(entry.record as ModeChangeRecord);
    },
  };
  const cls = policy.actionClass ?? policy.slug;
  const gate = await gateFor(ctx, { log, modes: { [cls]: 'monitor' } });
  const fresh = ctx.presenters.find((p) => p.id === 'fresh') as IllustrativePresenter;
  const cases: ContrastCase[] = [];
  const at = async (mode: 'monitor' | 'step_up' | 'enforce', label: string): Promise<void> => {
    if (gate.modeOf(policy) !== mode) await gate.setMode(cls, mode, `illustrative: move to ${mode}`);
    const d = await gate.decide(policy, tokenFor(ctx, await gate.issueChallenge(policy), fresh, `${policy.slug}/fresh/${mode}`));
    cases.push(decisionCase(mode, label, d, { mode: d.mode, would_have: d.would_have, link: d.link ?? null, step_up: d.step_up ? { scope: d.step_up.scope, reasons: d.step_up.reasons } : null }));
  };
  await at('monitor', 'Monitor: the fresh key is admitted; the decision enforcement would have made is recorded, with the invitation');
  await at('step_up', 'Step-up: the same objection asks for a device-bound presentation and a gate-written approval');
  await at('enforce', 'Enforce: the same objection blocks');
  cases.push({ id: 'mode-changes', label: 'Every mode, from the configured start to each change, sealed in the admission log', outcome: 'sealed', reason: null,
    detail: { mode_changes: sealed.map((r) => ({ action_class: r.action_class, from: r.from, to: r.to, at: r.at, reason: r.reason })) } });
  // The runs: both presenters under the final mode, each replayed.
  const runs = await decideRuns(ctx, gate, policy);
  return { capability: 'graduated enforcement', policy, runs, cases };
}

export async function runCapabilityExamples(ctx: Ctx): Promise<CapabilityExample[]> {
  const p = capabilityExamplePolicies();
  const get = (slug: string): GatePolicy => p[slug] as GatePolicy;
  return [
    await deviceBound(ctx, get('device-bound-access')),
    await requestBound(ctx, get('request-bound-session')),
    await approval(ctx, get('gate-written-approval')),
    await feedRevocation(ctx, get('standing-feed-revocation')),
    await sessionContent(ctx, get('session-content-step-up')),
    await outcome(ctx, get('gate-outcome')),
    await graduated(ctx, get('graduated-enforcement')),
  ];
}
