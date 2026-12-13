/**
 * GATES AS WITNESSES — the gate reports what happened after it admitted a presentation.
 *
 * An outcome record is signed by the gate's domain key (the same key its well-known document
 * publishes) and posted to Provian, which records it on the presenter's record:
 *
 *   { v: 1, kind: 'provian-gate-outcome', gate, kid, presentation_id, outcome, occurred_at, detail_sha256?, sig }
 *
 *   outcome      favorable: completed | paid
 *                adverse:   violated_policy | exceeded_scope | harmful_output | security_incident
 *   occurred_at  unix seconds; within 30 days of the presentation and not in the future
 *   detail_sha256  optional sha256:<hex> of the gate's own detail, which it keeps
 *   sig          Ed25519 over  "provian-gate-outcome-v1\n" + canonicalJson(record minus sig)
 *
 * Provian accepts one record per presentation per group (favorable / adverse), only for a
 * presentation that was issued against this gate's challenge, and only from a gate that is not one
 * of the presenter's own identities. An adverse outcome enters the standing feed.
 */
import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { canonicalJson, isRecord, SHA256_TAGGED_RE } from './canonical.js';
import type { GateKey } from './types.js';

export const GATE_OUTCOME_KIND = 'provian-gate-outcome';
export const GATE_OUTCOME_SIGNING_TAG = 'provian-gate-outcome-v1';
export const FAVORABLE_OUTCOMES = ['completed', 'paid'] as const;
export const ADVERSE_OUTCOMES = ['violated_policy', 'exceeded_scope', 'harmful_output', 'security_incident'] as const;
export type GateOutcomeKind = (typeof FAVORABLE_OUTCOMES)[number] | (typeof ADVERSE_OUTCOMES)[number];

export interface GateOutcomeRecord {
  readonly v: 1;
  readonly kind: typeof GATE_OUTCOME_KIND;
  readonly gate: string;
  readonly kid: string;
  readonly presentation_id: string;
  readonly outcome: GateOutcomeKind;
  readonly occurred_at: number;
  readonly detail_sha256?: string;
  readonly sig: string;
}

const OUTCOMES: readonly string[] = [...FAVORABLE_OUTCOMES, ...ADVERSE_OUTCOMES];

export function outcomeGroup(outcome: GateOutcomeKind): 'favorable' | 'adverse' {
  return (FAVORABLE_OUTCOMES as readonly string[]).includes(outcome) ? 'favorable' : 'adverse';
}

function signingBytes(r: Omit<GateOutcomeRecord, 'sig'>): Buffer {
  const { sig: _sig, ...unsigned } = r as GateOutcomeRecord;
  return Buffer.from(`${GATE_OUTCOME_SIGNING_TAG}\n${canonicalJson(unsigned)}`, 'utf8');
}

function structure(r: unknown): string | null {
  if (!isRecord(r) || r.v !== 1 || r.kind !== GATE_OUTCOME_KIND) return 'outcome_malformed';
  if (typeof r.gate !== 'string' || typeof r.kid !== 'string') return 'outcome_malformed';
  if (typeof r.presentation_id !== 'string' || !/^[A-Za-z0-9_:-]{1,256}$/.test(r.presentation_id)) return 'outcome_malformed';
  if (typeof r.outcome !== 'string' || !OUTCOMES.includes(r.outcome)) return 'outcome_unknown_kind';
  if (!Number.isInteger(r.occurred_at) || (r.occurred_at as number) <= 0) return 'outcome_malformed';
  if (r.detail_sha256 !== undefined && (typeof r.detail_sha256 !== 'string' || !SHA256_TAGGED_RE.test(r.detail_sha256))) return 'outcome_malformed';
  return null;
}

/** Sign an outcome record under the gate's domain key. */
export function signGateOutcome(p: {
  gate: string; key: GateKey; presentation_id: string; outcome: GateOutcomeKind; occurred_at: number; detail_sha256?: string;
}): GateOutcomeRecord {
  const unsigned: Omit<GateOutcomeRecord, 'sig'> = {
    v: 1, kind: GATE_OUTCOME_KIND, gate: p.gate, kid: p.key.kid, presentation_id: p.presentation_id, outcome: p.outcome,
    occurred_at: p.occurred_at, ...(p.detail_sha256 !== undefined ? { detail_sha256: p.detail_sha256 } : {}),
  };
  const bad = structure(unsigned);
  if (bad) throw new Error(`outcome record is not well-formed (${bad})`);
  return { ...unsigned, sig: sign(null, signingBytes(unsigned), createPrivateKey(p.key.privateKeyPem)).toString('base64url') };
}

/** Verify an outcome record against a gate public key (what Provian does on receipt). */
export function verifyGateOutcome(r: unknown, publicJwk: GateKey['publicJwk']): { ok: true; record: GateOutcomeRecord } | { ok: false; reason: string } {
  const bad = structure(r);
  if (bad) return { ok: false, reason: bad };
  const rec = r as GateOutcomeRecord;
  if (typeof rec.sig !== 'string') return { ok: false, reason: 'outcome_malformed' };
  if (rec.kid !== publicJwk.kid) return { ok: false, reason: 'outcome_wrong_key' };
  let good = false;
  try { good = verify(null, signingBytes(rec), createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: publicJwk.x }, format: 'jwk' }), Buffer.from(rec.sig, 'base64url')); }
  catch { good = false; }
  return good ? { ok: true, record: rec } : { ok: false, reason: 'outcome_bad_signature' };
}

export interface PostOutcomeResult {
  readonly accepted: boolean;
  readonly status: number;
  readonly body: unknown;
}

/** `POST <relay>/v1/gates/outcomes` with the record as the JSON body. Never throws on a refusal. */
export async function postGateOutcome(relayUrl: string, record: GateOutcomeRecord, fetchFn: typeof fetch = fetch): Promise<PostOutcomeResult> {
  const res = await fetchFn(`${relayUrl.replace(/\/+$/, '')}/v1/gates/outcomes`, {
    method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify(record),
  });
  let body: unknown = null;
  try { body = await res.json(); } catch { body = null; }
  return { accepted: res.status >= 200 && res.status < 300, status: res.status, body };
}
