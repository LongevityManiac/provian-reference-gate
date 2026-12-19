/** Operator-owned admission receipts. No transport and no replay authority. */
import { createHash, createPublicKey, randomUUID, sign, verify } from 'node:crypto';
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import {
  decodePresentationToken, verifyPresentationToken,
  type ChallengeEnvelope, type PresentationJwk, type VerifyPresentationResult,
} from '@provian/agent-sdk';
import { adverseStandingOf } from './policy.js';
import { buildReport } from './report.js';
import type { EnforcementMode, VerifiedView } from './types.js';
import { offlineAnchorCheck, type AnchorObservation } from './anchor-evidence.js';
import type { Decision, GateKey, GatePolicy } from './types.js';
import { canonicalJson } from './canonical.js';
import { parseGateChallenge, verifyGateChallenge } from './challenge-require.js';
import { extensionsOf } from './presentation-extensions.js';
import { approvalVerdictFor, evaluatePolicy, type ApprovalVerdict } from './enforcement.js';

/** All fields are receipt-time snapshots. No HTTP headers, IPs, owner lookup or undisclosed facts. */
export interface AdmissionRecord {
  readonly kind: 'provian-gate-admission.v1';
  readonly id: string;
  readonly received_at: string;
  readonly verified_at_seconds: number;
  /** Exact token argument, including whitespace; never decoded and re-encoded for storage. */
  readonly token: string;
  /** Null only when the arrival could not be associated with an issued challenge. */
  readonly challenge: ChallengeEnvelope | null;
  readonly policy: Pick<GatePolicy, 'slug' | 'name' | 'action' | 'description' | 'predicates' | 'disclosures'>;
  readonly verification: {
    readonly local: VerifyPresentationResult | null;
    readonly jwks: readonly PresentationJwk[];
  };
  readonly anchor_observations: readonly AnchorObservation[];
  readonly decision: Decision;
  readonly gate_public_jwk: GateKey['publicJwk'];
  /** What the decision read beyond the token (absent on receipts from before modes). */
  readonly context?: DecisionContext;
  /** Present on the record of a request the gate admitted without deciding a presentation (monitor
   *  mode): `token` is then empty and `challenge` null. */
  readonly without_presentation?: RequestWithoutPresentation;
}

/**
 * A request admitted with no presentation decided for it. `monitor`: it carried none (or a window
 * that was not live), and enforcement would have challenged it — so `would_have` is block, for
 * `reason` (presentation_required, session_none, or the window's refusal). `window`: it was admitted
 * on a live bound window opened by `window_presentation_id`, and would have been under enforcement too.
 */
export interface RequestWithoutPresentation {
  readonly via: 'monitor' | 'window';
  readonly reason: string;
  readonly window_presentation_id: string | null;
}

/** The gate-side inputs to a decision, retained so offline re-verification can repeat it. */
export interface DecisionContext {
  readonly mode: EnforcementMode;
  /** The key that signed the request, for a signed request; null otherwise. */
  readonly request_key_thumbprint: string | null;
  /** Refusals from the gate's own standing-feed state at decision time. */
  readonly gate_state_reasons: readonly string[];
  /** A gate-written approval the presenter supplied, and whether its single-use claim succeeded. */
  readonly approval: { readonly receipt: unknown; readonly action: unknown; readonly claim: string } | null;
}

/** Every enforcement-mode change, sealed into the same log as the decisions it governs. */
export interface ModeChangeRecord {
  readonly kind: 'provian-gate-mode-change.v1';
  readonly id: string;
  readonly at: string;
  readonly gate: string;
  readonly action_class: string;
  /** null: the mode in force when the gate started (its configured mode). */
  readonly from: EnforcementMode | null;
  readonly to: EnforcementMode;
  readonly reason: string;
  readonly gate_public_jwk: GateKey['publicJwk'];
}
export interface ModeChangeEntry {
  readonly record: ModeChangeRecord;
  readonly sha256: string;
  readonly signature: string;
}
export interface AdmissionEntry {
  readonly record: AdmissionRecord;
  /** Signature over SHA-256(canonical JSON(record)), domain separated from challenges. */
  readonly sha256: string;
  readonly signature: string;
}

/** Attach to Gate.create, or omit entirely. Implementations must durably append before resolving.
 * Challenge retention is for receipts only; it must never authorize acceptance. */
export interface AdmissionLog {
  rememberChallenge(challenge: ChallengeEnvelope): void;
  findChallenge(nonce: string): ChallengeEnvelope | null;
  append(entry: AdmissionEntry | ModeChangeEntry): Promise<void>;
}

export class AdmissionLogError extends Error {
  constructor() { super('admission log unavailable; no admission decision returned'); this.name = 'AdmissionLogError'; }
}

/** JSON objects sorted recursively; array order and string bytes are preserved. */
export const admissionCanonicalJson: (value: unknown) => string = canonicalJson;
const digest = (value: unknown): string => createHash('sha256').update(admissionCanonicalJson(value)).digest('hex');
const signingBytes = (hash: string): Buffer => Buffer.from(`provian-gate-admission:v1:${hash}`, 'utf8');

export function sealAdmission(record: AdmissionRecord, key: GateKey): AdmissionEntry {
  const snapshot = JSON.parse(admissionCanonicalJson(record)) as AdmissionRecord;
  const sha256 = digest(snapshot);
  return { record: snapshot, sha256, signature: sign(null, signingBytes(sha256), key.privateKeyPem).toString('base64url') };
}

export function sealModeChange(record: ModeChangeRecord, key: GateKey): ModeChangeEntry {
  const snapshot = JSON.parse(admissionCanonicalJson(record)) as ModeChangeRecord;
  const sha256 = digest(snapshot);
  return { record: snapshot, sha256, signature: sign(null, signingBytes(sha256), key.privateKeyPem).toString('base64url') };
}

function sealValid(entry: { record: { kind: string; gate_public_jwk: GateKey['publicJwk'] }; sha256: string; signature: string }, kind: string, trustedGateKey: GateKey['publicJwk']): boolean {
  try {
    return entry.record.kind === kind && digest(entry.record) === entry.sha256 &&
      admissionCanonicalJson(entry.record.gate_public_jwk) === admissionCanonicalJson(trustedGateKey) &&
      verify(null, signingBytes(entry.sha256), createPublicKey({ key: trustedGateKey, format: 'jwk' }), Buffer.from(entry.signature, 'base64url'));
  } catch { return false; }
}

/** Create-only files, fsynced before returning, one UUID-named JSON per decision. No overwrite,
 * update or delete API. Mount this directory on the operator's durable volume. */
export function createFileAdmissionLog(directory: string): AdmissionLog {
  const root = path.resolve(directory);
  const challenges = path.join(root, 'challenges');
  const entries = path.join(root, 'entries');
  for (const dir of [root, challenges, entries]) mkdirSync(dir, { recursive: true, mode: 0o700 });
  const create = (file: string, value: unknown): void => {
    const fd = openSync(file, 'wx', 0o600);
    try { writeFileSync(fd, `${JSON.stringify(value)}\n`); fsyncSync(fd); } finally { closeSync(fd); }
    const parent = openSync(path.dirname(file), 'r');
    try { fsyncSync(parent); } finally { closeSync(parent); }
  };
  const challengeFile = (nonce: string): string => path.join(challenges, `${createHash('sha256').update(nonce).digest('hex')}.json`);
  return {
    rememberChallenge(challenge) {
      const file = challengeFile(challenge.challenge);
      try { create(file, challenge); } catch (err) {
        // Another process may have filed the identical challenge. Never overwrite it.
        if (!(err instanceof Error && 'code' in err && err.code === 'EEXIST') ||
          admissionCanonicalJson(JSON.parse(readFileSync(file, 'utf8'))) !== admissionCanonicalJson(challenge)) throw err;
      }
    },
    findChallenge(nonce) {
      const file = challengeFile(nonce);
      if (!existsSync(file)) return null;
      const challenge = parseGateChallenge(readFileSync(file, 'utf8'));
      if (!challenge || challenge.challenge !== nonce) throw new Error('invalid retained challenge');
      return challenge;
    },
    async append(entry) {
      // IDs are generated here as filenames too: untrusted/custom IDs never become paths.
      create(path.join(entries, `${randomUUID()}.json`), entry);
    },
  };
}

/** No private key fields can enter a receipt, even when an injected JWK carries extra properties. */
export function publicPresentationKeys(keys: readonly PresentationJwk[]): PresentationJwk[] {
  return keys.map((key) => ({ kty: key.kty, kid: key.kid,
    ...(key.crv !== undefined ? { crv: key.crv } : {}), ...(key.x !== undefined ? { x: key.x } : {}),
    ...(key.alg !== undefined ? { alg: key.alg } : {}),
  }));
}

export interface AdmissionReverification {
  readonly kind: 'admission';
  receipt_valid: boolean;
  challenge: string;
  presentation: VerifyPresentationResult | null;
  recorded_decision: Decision['decision'];
  recorded_replay: Decision['verification'];
  anchor_check: ReturnType<typeof offlineAnchorCheck>;
  verification_matches: boolean | null;
  policy_check: 'matches' | 'mismatch' | 'not_run';
}

export interface ModeChangeReverification {
  readonly kind: 'mode_change';
  readonly receipt_valid: true;
  readonly gate: string;
  readonly action_class: string;
  readonly from: EnforcementMode | null;
  readonly to: EnforcementMode;
  readonly at: string;
}

// Read only. Older signed reports used a different heading, two sentences and two
// example descriptions. Reconstruct those exact bytes from the same verified inputs.
// Never translate a submitted receipt or relax comparison of rules or outcomes.
function historicalDescription(policy: GatePolicy): string {
  if (policy.slug === 'counterparty-onboarding') return policy.description.replace('a human beneficiary is linked', 'a person answers for it');
  if (policy.slug === 'repository-merge') return policy.description.replace('a human beneficiary is linked', 'a person is accountable for it');
  return policy.description;
}

function historicalReport(report: ReturnType<typeof buildReport>): string {
  return admissionCanonicalJson(report)
    .replace('"heading":"Human links"', '"heading":"Accountable human"')
    .replaceAll('A human beneficiary is linked', 'A person is linked to this agent and answers for it')
    .replaceAll('No human beneficiary is linked', 'No person is linked to this agent or answers for it');
}

/**
 * Re-check the would-have of a request admitted without a presentation: no token and no challenge;
 * `monitor` — admitted only in monitor mode, `would_have` block, the recorded reason among the
 * decision's reasons; `window` — allow and would-have allow, naming the window's presentation.
 */
function reverifyWithoutPresentation(record: AdmissionRecord, receiptValid: boolean, policy?: GatePolicy): AdmissionReverification {
  const w = record.without_presentation as RequestWithoutPresentation;
  const d = record.decision;
  const mode = record.context?.mode;
  let consistent = record.token === '' && record.challenge === null && d.presentation === null && typeof w.reason === 'string' && w.reason.length > 0;
  if (w.via === 'monitor') {
    consistent &&= mode === 'monitor' && d.decision === 'allow' && d.would_have === 'block' && d.reasons.includes(w.reason) && w.window_presentation_id === null;
  } else if (w.via === 'window') {
    consistent &&= mode === 'monitor' && d.decision === 'allow' && d.would_have === 'allow' && d.reasons.includes(w.reason) && typeof w.window_presentation_id === 'string';
  } else {
    consistent = false;
  }
  if (policy) {
    const descriptor = { slug: policy.slug, name: policy.name, action: policy.action, description: policy.description,
      predicates: policy.predicates, ...(policy.disclosures ? { disclosures: policy.disclosures } : {}) };
    if (String(d.report?.sections?.[1]?.heading) === 'Accountable human') descriptor.description = historicalDescription(policy);
    consistent &&= d.policy === policy.slug && admissionCanonicalJson(descriptor) === admissionCanonicalJson(record.policy);
  }
  return {
    kind: 'admission', receipt_valid: receiptValid, challenge: 'unavailable', presentation: null,
    recorded_decision: d.decision, recorded_replay: d.verification,
    anchor_check: offlineAnchorCheck(record.token, record.anchor_observations), verification_matches: null,
    policy_check: consistent ? 'matches' : 'mismatch',
  };
}

function isModeChangeEntry(entry: AdmissionEntry | ModeChangeEntry): entry is ModeChangeEntry {
  return (entry.record as { kind?: unknown }).kind === 'provian-gate-mode-change.v1';
}

/** Recheck the receipt against an independently retained gate key and recheck the token at the
 * original verification time. Never fetch keys, contact Provian, or claim a replay slot.
 * The gate's signed on-chain observation is historical evidence, not a fresh Base read.
 * A mode-change entry is checked for its seal and returned as what it records. */
export async function reverifyAdmission(entry: ModeChangeEntry, trustedGateKey: GateKey['publicJwk']): Promise<ModeChangeReverification>;
export async function reverifyAdmission(entry: AdmissionEntry, trustedGateKey: GateKey['publicJwk'], policy?: GatePolicy): Promise<AdmissionReverification>;
export async function reverifyAdmission(entry: AdmissionEntry | ModeChangeEntry, trustedGateKey: GateKey['publicJwk'], policy?: GatePolicy): Promise<AdmissionReverification | ModeChangeReverification>;
export async function reverifyAdmission(entry: AdmissionEntry | ModeChangeEntry, trustedGateKey: GateKey['publicJwk'], policy?: GatePolicy): Promise<AdmissionReverification | ModeChangeReverification> {
  if (isModeChangeEntry(entry)) {
    if (!sealValid(entry, 'provian-gate-mode-change.v1', trustedGateKey)) throw new Error('mode-change receipt signature invalid (or untrusted gate key)');
    const r = entry.record;
    return { kind: 'mode_change', receipt_valid: true, gate: r.gate, action_class: r.action_class, from: r.from, to: r.to, at: r.at };
  }
  const record = entry.record;
  const receiptValid = sealValid(entry, 'provian-gate-admission.v1', trustedGateKey);
  if (!receiptValid) throw new Error('admission receipt signature invalid (or untrusted gate key)');
  if (record.without_presentation !== undefined) return reverifyWithoutPresentation(record, receiptValid, policy);
  const noNetwork: typeof fetch = async () => { throw new Error('offline admission verification forbids network'); };
  let challenge = 'unavailable';
  let presentation: VerifyPresentationResult | null = null;
  const retained = record.challenge ? parseGateChallenge(record.challenge) : null;
  if (record.challenge) {
    const verdict = retained
      ? await verifyGateChallenge(retained, { domain: record.decision.gate, publicJwk: trustedGateKey }, record.verified_at_seconds)
      : { status: 'invalid' as const, reason: 'malformed' as const };
    challenge = verdict.status === 'invalid' ? `invalid:${verdict.reason}` : verdict.status;
    presentation = await verifyPresentationToken(record.token.trim(), {
      challenge: record.challenge, jwks: record.verification.jwks, nowSeconds: record.verified_at_seconds,
      acceptOnce: false, requireOnchain: false, fetchFn: noNetwork,
    });
  } else if (!decodePresentationToken(record.token.trim())) {
    presentation = { valid: false, reason: 'malformed' };
  }
  const anchorCheck = offlineAnchorCheck(record.token, record.anchor_observations);
  if (presentation?.valid && (anchorCheck === 'invalid' || anchorCheck === 'unavailable' || anchorCheck === 'untrusted')) {
    presentation = { valid: false, reason: presentation.tier === 'reputation' ? 'disclosure_record_invalid' : anchorCheck === 'untrusted' ? 'pe_fact_anchor_untrusted' : 'pe_fact_proof_onchain_invalid' };
  }
  let policyCheck: 'matches' | 'mismatch' | 'not_run' = 'not_run';
  if (policy && presentation?.valid && record.verification.local?.valid) {
    const descriptor = { slug: policy.slug, name: policy.name, action: policy.action, description: policy.description,
      predicates: policy.predicates, ...(policy.disclosures ? { disclosures: policy.disclosures } : {}) };
    const historical = String(record.decision.report?.sections?.[1]?.heading) === 'Accountable human';
    if (historical) descriptor.description = historicalDescription(policy);
    if (admissionCanonicalJson(descriptor) !== admissionCanonicalJson(record.policy)) policyCheck = 'mismatch';
    else {
      const view: VerifiedView = { tier: presentation.tier, presentationId: presentation.presentationId,
        presenterAddress: presentation.presenterAddress.toLowerCase(), presenterWalletId: presentation.sub,
        requester: presentation.requester, predicates: presentation.predicates ?? [], standing: presentation.standing ?? {},
        disclosed: presentation.disclosed ?? {}, disclosures: presentation.disclosures ?? [], challengeExpiresAt: presentation.challengeExpiresAt,
        extensions: extensionsOf(presentation) };
      const ctx = record.context;
      let approval: ApprovalVerdict = null;
      if (ctx?.approval) {
        const v = await approvalVerdictFor(ctx.approval, policy, view, {
          jwks: record.verification.jwks, gate: { domain: record.decision.gate, publicJwk: trustedGateKey }, nowSeconds: record.verified_at_seconds,
        });
        // 'first': the single-use claim succeeded; 'not_claimed': the decision never reached it.
        const claimed = ctx.approval.claim === 'first' || ctx.approval.claim === 'not_claimed';
        approval = v.ok ? (claimed ? { ok: true, request_id: v.request_id } : { ok: false, reason: ctx.approval.claim }) : { ok: false, reason: v.reason };
      }
      const evaluation = evaluatePolicy(policy, view, {
        gateDomain: record.decision.gate, envelopePresenter: retained?.presenter, mode: ctx?.mode ?? 'enforce',
        ...(ctx?.request_key_thumbprint ? { requestKeyThumbprint: ctx.request_key_thumbprint } : {}),
        gateStateReasons: ctx?.gate_state_reasons ?? [], approval,
      });
      const report = buildReport({ policy, view, decision: evaluation.decision, reasons: evaluation.reasons, nowSeconds: record.verified_at_seconds });
      policyCheck = evaluation.decision === record.decision.decision && (historical ? historicalReport(report) : admissionCanonicalJson(report)) === admissionCanonicalJson(record.decision.report) &&
        (record.decision.would_have === undefined || record.decision.would_have === evaluation.would_have) &&
        admissionCanonicalJson(adverseStandingOf(view.standing)) === admissionCanonicalJson(record.decision.standing) ? 'matches' : 'mismatch';
    }
  }
  const original = record.verification.local;
  const matches = original === null || presentation === null ? null : original.valid ? presentation.valid
    : original.reason === 'replayed' ? presentation.valid && record.decision.verification?.replay === 'replayed'
    : !presentation.valid && original.reason === presentation.reason;
  return {
    kind: 'admission', receipt_valid: receiptValid, challenge, presentation,
    recorded_decision: record.decision.decision, recorded_replay: record.decision.verification,
    anchor_check: anchorCheck, verification_matches: matches, policy_check: policyCheck,
  };
}
