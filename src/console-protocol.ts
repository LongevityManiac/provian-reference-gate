/**
 * `gate-console-v1` on the wire (docs/console.md), for both ends. Every message is a compact EdDSA
 * JWS. Its `typ` names the message, so one kind can never be read as another. An unknown field
 * refuses the whole message.
 */
import { createPrivateKey, type KeyObject } from 'node:crypto';
import { isRecord } from './canonical.js';
import { signCompactJws, verifyProvianJws } from './provian-jws.js';
import { isTarget, MAX_TARGETS, only, parseRules, type GateRules } from './rules.js';
import type { HaltEvent } from './sessions.js';
import type { GateKey } from './types.js';

export type ConsoleJwk = GateKey['publicJwk'];
export const CONSOLE_TYP = {
  enrol: 'gate-console-enrol+jwt', enrolled: 'gate-console-enrolled+jwt',
  sync: 'gate-console-sync+jwt', document: 'gate-console-document+jwt',
  events: 'gate-console-events+jwt', halt: 'gate-halt+jwt', decision: 'gate-decision+jwt',
} as const;
/** How far a gate's clock may be from the console's. */
export const CONSOLE_CLOCK_SECONDS = 300;
export const MAX_EVENTS = 100;

export interface EnrolRequest { v: 1; code: string; gate: string; jwk: ConsoleJwk; nonce: string; at: number }
export interface EnrolAnswer { v: 1; gate_id: string; console_jwk: ConsoleJwk; poll_seconds?: number; nonce: string }
export interface SyncRequest {
  v: 1; gate_id: string; nonce: string; at: number;
  /** The key the answer must be signed with. */
  console_kid: string;
  version_applied: number; gate_version: string;
  mode: 'watch' | 'enforce'; floor: GateRules; routes: string[];
  /** Whether a console halt also blocks while the gate is only watching. */
  halts: 'enforce' | 'watch';
  /** Since this gate process started. */
  dropped_events: number;
  /** Why the last document was refused. */
  problem?: string;
}
export interface ConsoleHalt { target: string; halted: boolean; version: number }
export interface ConsoleDocument {
  v: 1; gate_id: string; nonce: string; version: number; issued_at: number;
  rules: GateRules; halts: ConsoleHalt[];
  /** Sign every later answer with this key. */
  next_jwk?: ConsoleJwk;
  /** The console ends this enrolment. */
  end?: true;
}
export interface EventBatch { v: 1; gate_id: string; at: number; events: string[] }

const text = (v: unknown, max = 200): v is string => typeof v === 'string' && v.length > 0 && v.length <= max;
const nonce = (v: unknown): v is string => typeof v === 'string' && /^[\w-]{16,128}$/.test(v);
const count = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;

function parseJwk(v: unknown): ConsoleJwk | null {
  return only(v, ['kty', 'crv', 'x', 'kid']) && v.kty === 'OKP' && v.crv === 'Ed25519' && text(v.kid) &&
    typeof v.x === 'string' && /^[\w-]{43}$/.test(v.x) ? { kty: 'OKP', crv: 'Ed25519', x: v.x, kid: v.kid } : null;
}

/** The verified payload, or null. With no key, the one the message itself names in `field`. */
function open(jws: string, typ: string, key: ConsoleJwk | 'jwk' | 'console_jwk', fields: readonly string[]) {
  let jwk = typeof key === 'string' ? null : key;
  if (typeof key === 'string') try {
    const claims: unknown = JSON.parse(Buffer.from(jws.split('.')[1] ?? '', 'base64url').toString());
    jwk = parseJwk(isRecord(claims) ? claims[key] : null);
  } catch { return null; }
  const verdict = jwk && verifyProvianJws(jws, [jwk], typ);
  return verdict && verdict.ok && verdict.payload.v === 1 && only(verdict.payload, fields) ? verdict.payload : null;
}
const fresh = (at: unknown, now: number) => count(at) && Math.abs(at - now) <= CONSOLE_CLOCK_SECONDS;
const clock = () => Math.floor(Date.now() / 1000);

export function signConsoleMessage(typ: string, payload: object, key: { kid: string; privateKey: KeyObject | string }): string {
  return signCompactJws({ ...payload }, typeof key.privateKey === 'string' ? createPrivateKey(key.privateKey) : key.privateKey, key.kid, typ);
}

// ── What a console checks ────────────────────────────────────────────────────

/** Proves the sender holds `jwk`. The code says whose gate it is. */
export function verifyEnrol(jws: string, now = clock()): EnrolRequest | null {
  const m = open(jws, CONSOLE_TYP.enrol, 'jwk', ['v', 'code', 'gate', 'jwk', 'nonce', 'at']);
  return m && text(m.code) && text(m.gate, 253) && nonce(m.nonce) && fresh(m.at, now) ? m as unknown as EnrolRequest : null;
}
export function verifySync(jws: string, gateKey: ConsoleJwk, now = clock()): SyncRequest | null {
  const m = open(jws, CONSOLE_TYP.sync, gateKey, ['v', 'gate_id', 'nonce', 'at', 'console_kid', 'version_applied',
    'gate_version', 'mode', 'floor', 'routes', 'halts', 'dropped_events', 'problem']);
  return m && text(m.gate_id) && nonce(m.nonce) && fresh(m.at, now) && text(m.console_kid) && count(m.version_applied) &&
    text(m.gate_version) && (m.mode === 'watch' || m.mode === 'enforce') && parseRules(m.floor) &&
    Array.isArray(m.routes) && m.routes.every(r => text(r)) && (m.halts === 'enforce' || m.halts === 'watch') &&
    count(m.dropped_events) && (m.problem === undefined || text(m.problem)) ? m as unknown as SyncRequest : null;
}
export function verifyEvents(jws: string, gateKey: ConsoleJwk, now = clock()): EventBatch | null {
  const m = open(jws, CONSOLE_TYP.events, gateKey, ['v', 'gate_id', 'at', 'events']);
  return m && text(m.gate_id) && fresh(m.at, now) && Array.isArray(m.events) && m.events.length <= MAX_EVENTS &&
    m.events.every(e => typeof e === 'string') ? m as unknown as EventBatch : null;
}
/** One event of a batch. `id` is its idempotency key. */
export function verifyEvent(jws: string, gateKey: ConsoleJwk, gate: string): { kind: 'decision' | 'halt'; id: string; claims: Record<string, unknown> } | null {
  for (const kind of ['decision', 'halt'] as const) {
    const verdict = verifyProvianJws(jws, [gateKey], CONSOLE_TYP[kind]);
    if (verdict.ok) return verdict.payload.gate === gate && text(verdict.payload.id, 400) ? { kind, id: verdict.payload.id, claims: verdict.payload } : null;
  }
  return null;
}

// ── What a gate checks ───────────────────────────────────────────────────────

export function verifyEnrolled(jws: string, sentNonce: string): EnrolAnswer | null {
  const m = open(jws, CONSOLE_TYP.enrolled, 'console_jwk', ['v', 'gate_id', 'console_jwk', 'poll_seconds', 'nonce']);
  return m && text(m.gate_id) && m.nonce === sentNonce && (m.poll_seconds === undefined ||
    (Number.isInteger(m.poll_seconds) && (m.poll_seconds as number) >= 5 && (m.poll_seconds as number) <= 300)) ? m as unknown as EnrolAnswer : null;
}

/** The document, or why it is refused. The caller compares versions with what it holds. */
export function verifyDocument(jws: string, consoleKey: ConsoleJwk, gateId: string, sentNonce: string): ConsoleDocument | string {
  const read = readDocument(jws, consoleKey, gateId, sentNonce);
  return typeof read === 'string' ? read : read.problem ?? read.doc;
}

/** As `verifyDocument`, but a document whose only fault is its rules or its halts still yields the halts
 *  that are well formed. A list at fault yields no lifts, and its newest entries when it is too long. */
export function readDocument(jws: string, consoleKey: ConsoleJwk, gateId: string, sentNonce: string): { doc: ConsoleDocument; problem?: string } | string {
  const verdict = verifyProvianJws(jws, [consoleKey], CONSOLE_TYP.document);
  if (!verdict.ok) return verdict.reason;
  const m = verdict.payload;
  if (m.gate_id !== gateId) return 'wrong_gate';
  if (m.nonce !== sentNonce) return 'wrong_nonce';
  if (m.v !== 1 || !only(m, ['v', 'gate_id', 'nonce', 'version', 'issued_at', 'rules', 'halts', 'next_jwk', 'end'])) return 'document_malformed';
  if (!count(m.version) || m.version < 1 || !count(m.issued_at) || (m.end !== undefined && m.end !== true) ||
      (m.next_jwk !== undefined && !parseJwk(m.next_jwk))) return 'document_malformed';
  const doc = m as unknown as ConsoleDocument;
  const sent: unknown[] = Array.isArray(m.halts) ? m.halts : [];
  const good = sent.filter((h): h is ConsoleHalt => only(h, ['target', 'halted', 'version']) && isTarget(h.target) &&
    typeof h.halted === 'boolean' && count(h.version));
  const whole = Array.isArray(m.halts) && good.length === sent.length && sent.length <= MAX_TARGETS && new Set(good.map(h => h.target)).size === sent.length;
  const problem = !parseRules(m.rules) ? 'rules_malformed' : whole ? null : 'halts_malformed';
  const newest = new Map(good.filter(h => h.halted).sort((a, b) => a.version - b.version).map(h => [h.target, h]));
  return { doc: whole ? doc : { ...doc, halts: [...newest.values()].slice(-MAX_TARGETS) }, ...(problem ? { problem } : {}) };
}

/** A halt or lift as evidence, whichever source ordered it. */
export function signHalt(event: HaltEvent & { gate: string }, key: GateKey): string {
  return signConsoleMessage(CONSOLE_TYP.halt, { ...event, id: [event.source, event.target, event.version].join(':') },
    { kid: key.kid, privateKey: key.privateKeyPem });
}
