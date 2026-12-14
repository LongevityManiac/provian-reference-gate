/**
 * GATE-WRITTEN APPROVALS — the gate writes the action, a human approves exactly that, and the gate
 * executes only what was approved.
 *
 * An agent that wants a human's approval for something a gate will do cannot be trusted to describe
 * it: the approver would be approving the agent's words. So the gate writes the action itself and
 * signs it with its domain key:
 *
 *   { v: 1, kind: 'provian-gate-action', gate, kid, action_class, text, fields: {…},
 *     agent: { wallet_id, address }, approvers: { required: 1 | 2, from: ['linked_human' | 'wallet:<id>', …] },
 *     nonce, iat, exp, sig }
 *
 *   action_sha256 = sha256:<hex>(canonicalJson({ gate, action_class, text, fields, agent, approvers, nonce, iat, exp }))
 *   sig           = Ed25519 over  "provian-gate-action-v1\n" + canonicalJson(envelope minus sig)
 *
 * The agent carries the envelope to Provian; the approver's phone re-verifies the gate's signature,
 * shows the gate's `text` and `fields` under the verified domain (never agent text), and the
 * approver signs (EIP-191):
 *
 *   provian-gate-approval-v1\n<gate>\n<action_sha256>\n<request_id>\n<decision>
 *
 * Provian returns a RECEIPT — a Provian JWS over { request_id, gate, action_sha256, required,
 * approvals: [{ approver_address, decision, sig }], satisfied }. Before executing, the gate
 * recomputes action_sha256 from the action it is about to run, checks the JWS, every approver
 * signature, that distinct approvers are at least `required`, and that every decision is `approved`.
 * Any mismatch blocks.
 */
import { createPrivateKey, createPublicKey, randomBytes, sign, verify } from 'node:crypto';
import { verifyMessage, type Hex } from 'viem';
import type { PresentationJwk, PresentationSeenStore } from '@provian/agent-sdk';
import { canonicalJson, isRecord, sha256Tagged, SHA256_TAGGED_RE } from './canonical.js';
import { verifyProvianJws } from './provian-jws.js';
import type { GateKey } from './types.js';

export const GATE_ACTION_KIND = 'provian-gate-action';
export const GATE_ACTION_SIGNING_TAG = 'provian-gate-action-v1';
export const GATE_APPROVAL_SIGNING_TAG = 'provian-gate-approval-v1';
/** The `typ` of the Provian JWS an approval receipt arrives as. */
export const APPROVAL_RECEIPT_TYP = 'provian-approval-receipt+jwt';
export const GATE_ACTION_MAX_TTL_SECONDS = 7 * 24 * 3600;

export type ApproverSource = 'linked_human' | `wallet:${string}`;

/**
 * What an action's `fields` may hold — the rules the relay applies when an agent carries the action
 * for approval (Provian's `parseGateAction`, in the relay's core/pe/gate-action.ts; the values below
 * equal its GATE_ACTION_FIELDS_MAX, GATE_ACTION_FIELD_STRING_MAX, FIELD_KEY_RE and FORBIDDEN_KEYS and
 * are pinned as literals in this repo's tests), so a gate never signs an action the relay refuses (`bad_fields`): at most 32 keys;
 * each key 1–64 characters of letters, digits, `_`, `.` or `-` (and never `__proto__`, `constructor`
 * or `prototype`); each value a string of at most 512 characters (UTF-16 code units), a finite
 * number, or a boolean. No arrays, objects or null.
 */
export type GateActionFieldValue = string | number | boolean;
export const GATE_ACTION_FIELDS_MAX = 32;
export const GATE_ACTION_FIELD_STRING_MAX = 512;
export const GATE_ACTION_FIELD_KEY_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const FORBIDDEN_FIELD_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);

/** Why `fields` break the rules above, or null when they keep them. */
export function gateActionFieldsRefusal(fields: unknown): string | null {
  if (!isRecord(fields)) return 'fields must be an object';
  const keys = Object.keys(fields);
  if (keys.length > GATE_ACTION_FIELDS_MAX) return `at most ${GATE_ACTION_FIELDS_MAX} fields`;
  for (const key of keys) {
    if (!GATE_ACTION_FIELD_KEY_RE.test(key) || FORBIDDEN_FIELD_KEYS.has(key)) return `field key ${JSON.stringify(key.slice(0, 80))} is not allowed`;
    const value: unknown = fields[key];
    if (typeof value === 'string') {
      if (value.length > GATE_ACTION_FIELD_STRING_MAX) return `field ${key} is longer than ${GATE_ACTION_FIELD_STRING_MAX} characters`;
    } else if (typeof value === 'number') {
      if (!Number.isFinite(value)) return `field ${key} is not a finite number`;
    } else if (typeof value !== 'boolean') {
      return `field ${key} must be a string, number or boolean`;
    }
  }
  return null;
}

/** The rest of what the relay checks in an action the agent carries: text of at most 2000
 *  characters, an action class of lowercase letters, digits and `_.:-` (starting with a letter or
 *  digit, at most 64), a key id of at most 128 `[A-Za-z0-9_.:-]`, a wallet id of at most 128
 *  `[A-Za-z0-9_-]`, and one to four approvers, no fewer than `required`. */
export const GATE_ACTION_TEXT_MAX = 2000;
export const GATE_ACTION_APPROVERS_MAX = 4;
const ACTION_CLASS_RE = /^[a-z0-9][a-z0-9_.:-]{0,63}$/;
/** The gate's domain as the relay reads it: a lowercase DNS hostname. */
const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const KID_RE = /^[A-Za-z0-9_.:-]{1,128}$/;
const WALLET_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

/** `text` kept whole when it is at most `max` UTF-16 units, else cut (never mid-character) with an ellipsis. */
export function clipText(text: string, max: number): string {
  if (text.length <= max) return text;
  let cut = text.slice(0, max - 1);
  const last = cut.charCodeAt(cut.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) cut = cut.slice(0, -1);
  return `${cut}…`;
}

/** A string for an action field: kept whole when it fits, else cut (never mid-character) with an ellipsis. */
export function fieldString(text: string): string {
  return clipText(text, GATE_ACTION_FIELD_STRING_MAX);
}

export interface GateAction {
  readonly v: 1;
  readonly kind: typeof GATE_ACTION_KIND;
  readonly gate: string;
  readonly kid: string;
  readonly action_class: string;
  /** What the approver reads, written by the gate. */
  readonly text: string;
  /** The exact parameters the gate will execute with (scalars only; see GateActionFieldValue). */
  readonly fields: Readonly<Record<string, GateActionFieldValue>>;
  readonly agent: { readonly wallet_id: string; readonly address: string };
  readonly approvers: { readonly required: 1 | 2; readonly from: readonly ApproverSource[] };
  readonly nonce: string;
  readonly iat: number;
  readonly exp: number;
  readonly sig: string;
}

const ADDRESS_RE = /^0x[0-9a-f]{40}$/;
const APPROVER_RE = /^(linked_human|wallet:[A-Za-z0-9_-]{1,128})$/;

/** The hashed part of an action (everything the approver approves). */
export function actionSha256(a: Omit<GateAction, 'v' | 'kind' | 'kid' | 'sig'>): string {
  return sha256Tagged({ gate: a.gate, action_class: a.action_class, text: a.text, fields: a.fields, agent: a.agent, approvers: a.approvers, nonce: a.nonce, iat: a.iat, exp: a.exp });
}

function actionSigningBytes(a: Omit<GateAction, 'sig'>): Buffer {
  const { sig: _sig, ...unsigned } = a as GateAction;
  return Buffer.from(`${GATE_ACTION_SIGNING_TAG}\n${canonicalJson(unsigned)}`, 'utf8');
}

export interface BuildGateActionParams {
  readonly gate: string;
  readonly key: GateKey;
  readonly action_class: string;
  readonly text: string;
  /** Checked at run time against the relay's rules (an action the relay would refuse is never signed). */
  readonly fields: Readonly<Record<string, unknown>>;
  readonly agent: { readonly wallet_id: string; readonly address: string };
  readonly approvers?: { readonly required: 1 | 2; readonly from: readonly ApproverSource[] };
  readonly nowSeconds: number;
  /** Default 3600. */
  readonly ttlSeconds?: number;
}

/** Write and sign an action. Default approvers: one, the agent's linked human. Throws on fields the
 *  relay would refuse (see GateActionFieldValue): the gate never signs an action it cannot carry. */
export function buildGateAction(p: BuildGateActionParams): GateAction {
  const refused = gateActionFieldsRefusal(p.fields);
  if (refused) throw new Error(`gate action fields refused: ${refused}`);
  const approvers = p.approvers ?? { required: 1 as const, from: ['linked_human' as const] };
  const ttl = p.ttlSeconds ?? 3600;
  if (!Number.isInteger(ttl) || ttl <= 0 || ttl > GATE_ACTION_MAX_TTL_SECONDS) throw new Error('ttlSeconds out of range');
  const unsigned: Omit<GateAction, 'sig'> = {
    v: 1, kind: GATE_ACTION_KIND, gate: p.gate, kid: p.key.kid, action_class: p.action_class, text: p.text,
    fields: JSON.parse(canonicalJson(p.fields)) as Record<string, GateActionFieldValue>,
    agent: { wallet_id: p.agent.wallet_id, address: p.agent.address.toLowerCase() },
    approvers: { required: approvers.required, from: [...approvers.from] },
    nonce: randomBytes(32).toString('hex'), iat: p.nowSeconds, exp: p.nowSeconds + ttl,
  };
  const structural = actionStructure(unsigned);
  if (structural) throw new Error(`gate action is not well-formed (${structural})`);
  const sig = sign(null, actionSigningBytes(unsigned), createPrivateKey(p.key.privateKeyPem)).toString('base64url');
  return { ...unsigned, sig };
}

export type GateActionRefusal =
  | 'gate_action_malformed' | 'gate_action_wrong_gate' | 'gate_action_wrong_key' | 'gate_action_bad_signature'
  | 'gate_action_expired' | 'gate_action_not_yet_valid';

function actionStructure(a: unknown): GateActionRefusal | null {
  if (!isRecord(a)) return 'gate_action_malformed';
  if (a.v !== 1 || a.kind !== GATE_ACTION_KIND) return 'gate_action_malformed';
  if (typeof a.gate !== 'string' || !DOMAIN_RE.test(a.gate) || typeof a.kid !== 'string' || !KID_RE.test(a.kid) || typeof a.action_class !== 'string' || !ACTION_CLASS_RE.test(a.action_class)) return 'gate_action_malformed';
  if (typeof a.text !== 'string' || a.text.trim().length === 0 || a.text.length > GATE_ACTION_TEXT_MAX) return 'gate_action_malformed';
  if (gateActionFieldsRefusal(a.fields) !== null) return 'gate_action_malformed';
  const agent = a.agent;
  if (!isRecord(agent) || typeof agent.wallet_id !== 'string' || !WALLET_ID_RE.test(agent.wallet_id) || typeof agent.address !== 'string' || !ADDRESS_RE.test(agent.address)) return 'gate_action_malformed';
  const ap = a.approvers;
  if (!isRecord(ap) || (ap.required !== 1 && ap.required !== 2) || !Array.isArray(ap.from) || ap.from.length === 0 ||
    ap.from.length > GATE_ACTION_APPROVERS_MAX || ap.from.length < ap.required) return 'gate_action_malformed';
  if (!ap.from.every((x) => typeof x === 'string' && APPROVER_RE.test(x)) || new Set(ap.from).size !== ap.from.length) return 'gate_action_malformed';
  if (typeof a.nonce !== 'string' || !/^[0-9a-f]{32,128}$/.test(a.nonce)) return 'gate_action_malformed';
  if (!Number.isSafeInteger(a.iat) || !Number.isSafeInteger(a.exp) || (a.iat as number) <= 0 || (a.exp as number) <= (a.iat as number) ||
    (a.exp as number) - (a.iat as number) > GATE_ACTION_MAX_TTL_SECONDS) return 'gate_action_malformed';
  return null;
}

/** Verify an action against the gate's own key, for the domain and the time given. */
export function verifyGateAction(a: unknown, gate: { domain: string; publicJwk: GateKey['publicJwk'] }, nowSeconds: number): { ok: true; action: GateAction; action_sha256: string } | { ok: false; reason: GateActionRefusal } {
  const structural = actionStructure(a);
  if (structural) return { ok: false, reason: structural };
  const action = a as GateAction;
  if (typeof action.sig !== 'string') return { ok: false, reason: 'gate_action_malformed' };
  if (action.gate !== gate.domain) return { ok: false, reason: 'gate_action_wrong_gate' };
  if (action.kid !== gate.publicJwk.kid) return { ok: false, reason: 'gate_action_wrong_key' };
  let good = false;
  try {
    good = verify(null, actionSigningBytes(action), createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: gate.publicJwk.x }, format: 'jwk' }), Buffer.from(action.sig, 'base64url'));
  } catch { good = false; }
  if (!good) return { ok: false, reason: 'gate_action_bad_signature' };
  if (nowSeconds < action.iat - 60) return { ok: false, reason: 'gate_action_not_yet_valid' };
  if (nowSeconds > action.exp) return { ok: false, reason: 'gate_action_expired' };
  return { ok: true, action, action_sha256: actionSha256(action) };
}

/** The exact message an approver signs (EIP-191 personal_sign). */
export function approvalMessage(gate: string, action_sha256: string, request_id: string, decision: string): string {
  return `${GATE_APPROVAL_SIGNING_TAG}\n${gate}\n${action_sha256}\n${request_id}\n${decision}`;
}

export type ApprovalReceiptRefusal =
  | GateActionRefusal
  | 'receipt_jws_malformed' | 'receipt_jws_unsupported_alg' | 'receipt_jws_wrong_typ' | 'receipt_jws_unknown_kid'
  | 'receipt_jws_bad_signature' | 'receipt_jws_issuer_mismatch'
  | 'receipt_malformed' | 'receipt_wrong_gate' | 'receipt_action_mismatch' | 'receipt_required_mismatch'
  | 'receipt_not_satisfied' | 'approval_signature_invalid' | 'approval_not_approved' | 'approvers_insufficient'
  | 'gate_action_replayed' | 'gate_action_store_unavailable';

export interface VerifiedApproval {
  readonly request_id: string;
  readonly action_sha256: string;
  readonly approvers: readonly string[];
}

export interface VerifyApprovalOptions {
  /** Provian's presentation keys (`GET /v1/present/jwks`). */
  readonly jwks: readonly PresentationJwk[];
  /** The gate's identity, to check the action is its own. */
  readonly gate: { readonly domain: string; readonly publicJwk: GateKey['publicJwk'] };
  readonly nowSeconds: number;
  /** When given, each action executes at most once: its nonce is claimed here after verification. */
  readonly onceStore?: PresentationSeenStore;
}

/** Claim an action's nonce (single execution). */
export async function claimGateAction(store: PresentationSeenStore, action: GateAction, nowSeconds: number): Promise<ApprovalReceiptRefusal | null> {
  try { return (await store.claim(`gate-action:${action.gate}:${action.nonce}`, action.exp + 60, nowSeconds)) ? null : 'gate_action_replayed'; }
  catch { return 'gate_action_store_unavailable'; }
}

/**
 * Verify an approval receipt against the action the gate is about to execute. `receipt` is the
 * compact Provian JWS (or `{ receipt: <jws> }`, the relay's response body).
 */
export async function verifyApprovalReceipt(receipt: unknown, action: unknown, o: VerifyApprovalOptions): Promise<{ ok: true; approval: VerifiedApproval } | { ok: false; reason: ApprovalReceiptRefusal }> {
  const own = verifyGateAction(action, o.gate, o.nowSeconds);
  if (!own.ok) return own;
  const jws = typeof receipt === 'string' ? receipt : isRecord(receipt) && typeof receipt.receipt === 'string' ? receipt.receipt : null;
  if (jws === null) return { ok: false, reason: 'receipt_jws_malformed' };
  const v = verifyProvianJws(jws, o.jwks, APPROVAL_RECEIPT_TYP);
  if (!v.ok) return { ok: false, reason: `receipt_${v.reason}` as ApprovalReceiptRefusal };
  const r = v.payload;
  if (typeof r.request_id !== 'string' || r.request_id.length === 0 || r.request_id.length > 256 || /\n/.test(r.request_id)) return { ok: false, reason: 'receipt_malformed' };
  if (typeof r.action_sha256 !== 'string' || !SHA256_TAGGED_RE.test(r.action_sha256)) return { ok: false, reason: 'receipt_malformed' };
  if (!Array.isArray(r.approvals) || typeof r.satisfied !== 'boolean' || (r.required !== 1 && r.required !== 2)) return { ok: false, reason: 'receipt_malformed' };
  if (r.gate !== own.action.gate) return { ok: false, reason: 'receipt_wrong_gate' };
  // The action the gate is about to run must be the one approved, byte for byte.
  if (r.action_sha256 !== own.action_sha256) return { ok: false, reason: 'receipt_action_mismatch' };
  if (r.required !== own.action.approvers.required) return { ok: false, reason: 'receipt_required_mismatch' };
  if (r.satisfied !== true) return { ok: false, reason: 'receipt_not_satisfied' };
  const distinct = new Set<string>();
  for (const a of r.approvals as unknown[]) {
    if (!isRecord(a) || typeof a.approver_address !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(a.approver_address) ||
      typeof a.decision !== 'string' || typeof a.sig !== 'string' || !/^0x[0-9a-fA-F]+$/.test(a.sig)) return { ok: false, reason: 'receipt_malformed' };
    if (a.decision !== 'approved') return { ok: false, reason: 'approval_not_approved' };
    let good = false;
    try {
      good = await verifyMessage({ address: a.approver_address as Hex, message: approvalMessage(own.action.gate, own.action_sha256, r.request_id, a.decision), signature: a.sig as Hex });
    } catch { good = false; }
    if (!good) return { ok: false, reason: 'approval_signature_invalid' };
    distinct.add(a.approver_address.toLowerCase());
  }
  if (distinct.size < own.action.approvers.required) return { ok: false, reason: 'approvers_insufficient' };
  return { ok: true, approval: { request_id: r.request_id, action_sha256: own.action_sha256, approvers: [...distinct].sort() } };
}

/**
 * Execute `run` only when the receipt approves exactly `action`. The action passed here must be the
 * one the gate is about to execute (rebuilt from the gate's own state, not taken from the agent).
 */
export async function executeIfApproved<T>(receipt: unknown, action: GateAction, run: (action: GateAction, approval: VerifiedApproval) => Promise<T> | T, o: VerifyApprovalOptions): Promise<{ executed: true; result: T; approval: VerifiedApproval } | { executed: false; reason: ApprovalReceiptRefusal }> {
  const verdict = await verifyApprovalReceipt(receipt, action, o);
  if (!verdict.ok) return { executed: false, reason: verdict.reason };
  if (o.onceStore) {
    const claimed = await claimGateAction(o.onceStore, action, o.nowSeconds);
    if (claimed) return { executed: false, reason: claimed };
  }
  return { executed: true, result: await run(action, verdict.approval), approval: verdict.approval };
}
