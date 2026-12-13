/**
 * Provian compact JWS verification (EdDSA / Ed25519) against Provian's published keys, for the
 * signed documents a gate reads outside a presentation: approval receipts and the standing feed.
 *
 * Every document type has its own `typ`; a JWS of one type is refused as another (`jws_wrong_typ`),
 * so a presentation can never be read as a feed head or a receipt. `iss` must be Provian's issuer
 * when the payload carries it, and must be present when the caller requires it (the standing feed). Every refusal is named; anything unexpected is refused.
 */
import { createPublicKey, sign, verify, type KeyObject } from 'node:crypto';
import type { PresentationJwk } from '@provian/agent-sdk';
import { isRecord } from './canonical.js';

export const PROVIAN_ISSUER = 'https://provian.ai';

export type JwsRefusal =
  | 'jws_malformed' | 'jws_unsupported_alg' | 'jws_wrong_typ' | 'jws_unknown_kid' | 'jws_bad_signature' | 'jws_issuer_mismatch';

export type JwsVerdict =
  | { readonly ok: true; readonly payload: Record<string, unknown>; readonly kid: string }
  | { readonly ok: false; readonly reason: JwsRefusal };

const B64URL = /^[A-Za-z0-9_-]+$/;

export function verifyProvianJws(jws: string, keys: readonly PresentationJwk[], expectedTyp: string, o: { requireIssuer?: boolean } = {}): JwsVerdict {
  if (typeof jws !== 'string') return { ok: false, reason: 'jws_malformed' };
  const parts = jws.trim().split('.');
  if (parts.length !== 3) return { ok: false, reason: 'jws_malformed' };
  const [h, p, s] = parts as [string, string, string];
  if (!B64URL.test(h) || !B64URL.test(p) || !B64URL.test(s)) return { ok: false, reason: 'jws_malformed' };
  let header: unknown;
  try { header = JSON.parse(Buffer.from(h, 'base64url').toString('utf8')); } catch { return { ok: false, reason: 'jws_malformed' }; }
  if (!isRecord(header)) return { ok: false, reason: 'jws_malformed' };
  if (header.alg !== 'EdDSA' || 'crit' in header) return { ok: false, reason: 'jws_unsupported_alg' };
  if (header.typ !== expectedTyp) return { ok: false, reason: 'jws_wrong_typ' };
  const kid = header.kid;
  if (typeof kid !== 'string' || kid.length === 0) return { ok: false, reason: 'jws_unknown_kid' };
  const key = keys.find((k) => k.kid === kid);
  if (!key || typeof key.x !== 'string' || (key.crv !== undefined && key.crv !== 'Ed25519')) return { ok: false, reason: 'jws_unknown_kid' };
  const signature = Buffer.from(s, 'base64url');
  if (signature.length !== 64) return { ok: false, reason: 'jws_bad_signature' };
  let good = false;
  try {
    good = verify(null, Buffer.from(`${h}.${p}`, 'utf8'), createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: key.x }, format: 'jwk' }), signature);
  } catch { good = false; }
  if (!good) return { ok: false, reason: 'jws_bad_signature' };
  let payload: unknown;
  try { payload = JSON.parse(Buffer.from(p, 'base64url').toString('utf8')); } catch { return { ok: false, reason: 'jws_malformed' }; }
  if (!isRecord(payload)) return { ok: false, reason: 'jws_malformed' };
  if ((o.requireIssuer || payload.iss !== undefined) && payload.iss !== PROVIAN_ISSUER) return { ok: false, reason: 'jws_issuer_mismatch' };
  return { ok: true, payload, kid };
}

/** Sign a compact EdDSA JWS — used by the illustrative fixtures (the issuer there is not Provian). */
export function signCompactJws(payload: Record<string, unknown>, privateKey: KeyObject, kid: string, typ: string): string {
  const b64 = (v: unknown): string => Buffer.from(JSON.stringify(v), 'utf8').toString('base64url');
  const header = b64({ alg: 'EdDSA', kid, typ });
  const body = b64(payload);
  return `${header}.${body}.${sign(null, Buffer.from(`${header}.${body}`, 'utf8'), privateKey).toString('base64url')}`;
}
