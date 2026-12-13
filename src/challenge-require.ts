/**
 * CHALLENGE REQUIREMENTS — what a gate requires of the presentation, stated in the signed challenge.
 *
 *   require: { device_binding?: true, session_content?: 'clean' }
 *
 * The presenter's surface reads it before burning, and refuses to burn when it cannot meet it (no
 * device statement source); the relay refuses before consuming the burn. The requirement is
 * committed by the gate's signature through one more signing-string line, present ONLY when the
 * envelope carries `require`:
 *
 *   require=<sha256 hex of canonicalJson(require)>
 *
 * appended after the existing lines, so every envelope without `require` signs byte-identical bytes
 * and verifies under any existing verifier.
 */
import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import {
  challengeSigningString, checkSignedStructure, issuePresentationChallenge, parseChallengeEnvelope, verifyChallengeEnvelope,
  type ChallengeEnvelope, type ChallengeVerdict, type EnvelopeRequester,
} from '@provian/agent-sdk';
import { canonicalJson, isRecord, sha256Hex } from './canonical.js';
import type { GateKey, Predicate } from './types.js';
import type { CanonicalDisclosureRequest } from '@provian/agent-sdk';

export interface ChallengeRequire {
  readonly device_binding?: true;
  readonly session_content?: 'clean';
}

/** A challenge envelope that may carry `require`. */
export type GateChallengeEnvelope = ChallengeEnvelope & { readonly require?: ChallengeRequire };

/** Parse a `require` block; null when absent, 'malformed' when present but not exactly this shape. */
export function parseChallengeRequire(v: unknown): ChallengeRequire | null | 'malformed' {
  if (v === undefined) return null;
  if (!isRecord(v)) return 'malformed';
  const keys = Object.keys(v);
  if (keys.length === 0 || keys.some((k) => k !== 'device_binding' && k !== 'session_content')) return 'malformed';
  if (v.device_binding !== undefined && v.device_binding !== true) return 'malformed';
  if (v.session_content !== undefined && v.session_content !== 'clean') return 'malformed';
  return { ...(v.device_binding === true ? { device_binding: true as const } : {}), ...(v.session_content === 'clean' ? { session_content: 'clean' as const } : {}) };
}

export function requireLine(req: ChallengeRequire): string {
  return `require=${sha256Hex(canonicalJson(req))}`;
}

function signingString(env: GateChallengeEnvelope & { requester: EnvelopeRequester; issuedAt: number; expiresAt: number }): string {
  const base = challengeSigningString({
    audience: env.audience, challenge: env.challenge, issuedAt: env.issuedAt, expiresAt: env.expiresAt, requester: env.requester,
    ...(env.presenter !== undefined ? { presenter: env.presenter } : {}),
    ...(env.predicates !== undefined ? { predicates: env.predicates } : {}),
    ...(env.disclosures !== undefined ? { disclosures: env.disclosures } : {}),
  });
  return env.require ? `${base}\n${requireLine(env.require)}` : base;
}

/** Issue a domain challenge, signed by the gate, carrying `require` when given. */
export function issueGateChallenge(params: {
  key: GateKey; domain: string; predicates: readonly Predicate[]; disclosures?: readonly CanonicalDisclosureRequest[];
  ttlSeconds: number; nowSeconds: number; presenter?: string; require?: ChallengeRequire;
}): GateChallengeEnvelope {
  const base = issuePresentationChallenge({
    requester: { domain: params.domain, kid: params.key.kid, privateKeyPem: params.key.privateKeyPem },
    predicates: params.predicates as Predicate[],
    ...(params.disclosures && params.disclosures.length > 0 ? { disclosures: params.disclosures } : {}),
    ttlSeconds: params.ttlSeconds,
    nowSeconds: params.nowSeconds,
    ...(params.presenter ? { presenter: params.presenter } : {}),
  });
  if (!params.require || Object.keys(params.require).length === 0) return base;
  const { sig: _drop, ...unsigned } = base;
  const env = { ...unsigned, require: params.require } as GateChallengeEnvelope & { requester: EnvelopeRequester; issuedAt: number; expiresAt: number };
  const sig = sign(null, Buffer.from(signingString(env), 'utf8'), createPrivateKey(params.key.privateKeyPem)).toString('base64url');
  return { ...env, sig };
}

/** Parse an untrusted envelope, keeping `require` (which the SDK's structural parser drops). */
export function parseGateChallenge(raw: unknown): GateChallengeEnvelope | null {
  let obj: unknown = raw;
  if (typeof raw === 'string') { try { obj = JSON.parse(raw); } catch { return null; } }
  const env = parseChallengeEnvelope(obj as ChallengeEnvelope);
  if (!env || !isRecord(obj)) return null;
  const req = parseChallengeRequire(obj.require);
  if (req === 'malformed') return null;
  return req ? { ...env, require: req } : env;
}

/**
 * Verify a challenge the gate signed, `require` included. Without `require` this is exactly the
 * SDK's verifier; with it, the same checks with the extra signing-string line.
 */
export async function verifyGateChallenge(env: GateChallengeEnvelope, gate: { domain: string; publicJwk: GateKey['publicJwk'] }, nowSeconds: number): Promise<ChallengeVerdict> {
  if (env.require === undefined) {
    return verifyChallengeEnvelope(env, { fetchRequesterKeys: async (d) => (d === gate.domain ? [gate.publicJwk] : []), nowSeconds });
  }
  const req = parseChallengeRequire(env.require);
  if (req === null || req === 'malformed') return { status: 'invalid', reason: 'malformed', envelope: env };
  const structural = checkSignedStructure(env);
  if (structural) return { status: 'invalid', reason: structural, envelope: env };
  const r = env.requester as EnvelopeRequester;
  if (r.type !== 'domain' || r.id !== gate.domain || r.kid !== gate.publicJwk.kid) return { status: 'invalid', reason: 'key_not_found', envelope: env };
  let good = false;
  try {
    good = verify(null, Buffer.from(signingString({ ...env, require: req } as GateChallengeEnvelope & { requester: EnvelopeRequester; issuedAt: number; expiresAt: number }), 'utf8'),
      createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: gate.publicJwk.x }, format: 'jwk' }), Buffer.from(env.sig ?? '', 'base64url'));
  } catch { good = false; }
  if (!good) return { status: 'invalid', reason: 'bad_signature', envelope: env };
  const identity = { type: 'domain' as const, id: r.id };
  if (nowSeconds > (env.expiresAt as number) + 60) return { status: 'expired', requester: identity, envelope: env };
  return { status: 'verified', requester: identity, envelope: env };
}
