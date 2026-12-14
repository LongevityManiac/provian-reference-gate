/**
 * CHALLENGE REQUIREMENTS — what a gate requires of the presentation, stated in the signed challenge.
 *
 *   require: { device_binding: true }
 *
 * The presenter's surface reads it before burning, and refuses to burn when it cannot meet it (no
 * device statement source); the relay refuses before consuming the burn. The requirement is
 * committed by the gate's signature through one more signing-string line, present ONLY when the
 * envelope carries `require`:
 *
 *   require=<names>      the keys whose value is true, sorted, comma-joined (today: device_binding)
 *
 * appended after the `disclosures=` line, present only when at least one requirement is true, so every
 * envelope without one signs byte-identical bytes and verifies under any existing verifier.
 * `device_binding` is the only key; any other key or a value other than `true` is malformed.
 *
 * THE RETURN ADDRESS. The gate also names where the presenter's app sends the token after the burn:
 *
 *   return=<https://<gate domain>/gates/<policy>/decide>
 *
 * one more line after `require=`, present only when the envelope carries `return`. The address must
 * be on the gate's own domain; any other host fails the presenter's check before a burn. The app
 * POSTs {"token": "…"} there, which is exactly what `POST /gates/<policy>/decide` takes.
 */
import {
  issuePresentationChallenge, parseChallengeEnvelope, parseChallengeLink, verifyChallengeEnvelope,
  type ChallengeEnvelope, type ChallengeVerdict,
} from '@provian/agent-sdk';
import { isRecord } from './canonical.js';
import type { GateKey, Predicate } from './types.js';
import type { CanonicalDisclosureRequest } from '@provian/agent-sdk';

/** The `require` block (the same shape the SDK's challenge envelope carries). */
export interface ChallengeRequire {
  readonly device_binding?: true;
}

/** A challenge envelope this gate issues: it may carry `require` and a `return` address. */
export type GateChallengeEnvelope = ChallengeEnvelope;

/** Parse a `require` block; null when absent, 'malformed' when present but not exactly this shape. */
export function parseChallengeRequire(v: unknown): ChallengeRequire | null | 'malformed' {
  if (v === undefined) return null;
  if (!isRecord(v)) return 'malformed';
  const keys = Object.keys(v);
  if (keys.length === 0 || keys.some((k) => k !== 'device_binding') || v.device_binding !== true) return 'malformed';
  return { device_binding: true };
}

export function requireLine(req: ChallengeRequire): string {
  const names = Object.entries(req).filter(([, value]) => value === true).map(([k]) => k).sort();
  return `require=${names.join(',')}`;
}

/**
 * Issue a domain challenge, signed by the gate, carrying `require` when given and the `return`
 * address the presenter's app sends the token to (an https URL on this gate's own domain).
 */
export function issueGateChallenge(params: {
  key: GateKey; domain: string; predicates: readonly Predicate[]; disclosures?: readonly CanonicalDisclosureRequest[];
  ttlSeconds: number; nowSeconds: number; presenter?: string; require?: ChallengeRequire; returnUrl?: string;
}): GateChallengeEnvelope {
  return issuePresentationChallenge({
    requester: { domain: params.domain, kid: params.key.kid, privateKeyPem: params.key.privateKeyPem },
    predicates: params.predicates as Predicate[],
    ...(params.disclosures && params.disclosures.length > 0 ? { disclosures: params.disclosures } : {}),
    ttlSeconds: params.ttlSeconds,
    nowSeconds: params.nowSeconds,
    ...(params.presenter ? { presenter: params.presenter } : {}),
    ...(params.require?.device_binding === true ? { requireDeviceBinding: true } : {}),
    ...(params.returnUrl !== undefined ? { returnUrl: params.returnUrl } : {}),
  });
}

/** Parse an untrusted envelope: the JSON (object or string) or the provian.ai challenge link. */
export function parseGateChallenge(raw: unknown): GateChallengeEnvelope | null {
  if (typeof raw === 'string' && raw.trim().startsWith('https://')) return parseChallengeLink(raw);
  let obj: unknown = raw;
  if (typeof raw === 'string') { try { obj = JSON.parse(raw); } catch { return null; } }
  if (!isRecord(obj)) return null;
  if (parseChallengeRequire(obj.require) === 'malformed') return null;
  return parseChallengeEnvelope(obj);
}

/**
 * Verify a challenge the gate signed (`require` and `return` lines included) against the gate's own
 * key: the SDK's verifier, with this gate's domain as the only key source.
 */
export async function verifyGateChallenge(env: GateChallengeEnvelope, gate: { domain: string; publicJwk: GateKey['publicJwk'] }, nowSeconds: number): Promise<ChallengeVerdict> {
  if (env.require !== undefined && parseChallengeRequire(env.require) === 'malformed') return { status: 'invalid', reason: 'malformed', envelope: env };
  return verifyChallengeEnvelope(env, { fetchRequesterKeys: async (d) => (d === gate.domain ? [gate.publicJwk] : []), nowSeconds });
}
