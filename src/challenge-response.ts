/**
 * THE HTTP FLOW — a request-bound presentation, then a bound session, over plain HTTP.
 *
 *   1. No signature and no window → 401 with the gate's signed challenge:
 *        WWW-Authenticate: Provian challenge="<base64url(JSON envelope)>"
 *        Provian-Challenge: <base64url(JSON envelope)>
 *      When the resource also requires payment → 402 with the x402 `PaymentRequired` body
 *      (x402Version 2) whose `extensions["provian-presentation"] = { challenge: <envelope> }`,
 *      the same two headers, and the body base64-encoded in `PAYMENT-REQUIRED`.
 *   2. The presenter presents (committing its request key), then retries signed by that key, with
 *      `Provian-Presentation: <token>` covered by the signature. The gate verifies the signature
 *      (the key's thumbprint is the keyid; the key travels in `Provian-Request-Key` or in the
 *      presentation), checks the presentation committed that same key, decides, and on allow opens
 *      a window.
 *   3. Later requests: the signature alone, with a fresh nonce, while the window is live and the
 *      standing feed has not ended it.
 *
 * A presentation this gate already decided (delivered to the challenge's return address first, or
 * sent here before) is not decided again: the request signed by the key that presentation committed
 * reuses the recorded decision — an allow admits and opens the window as a first decision would, a
 * block is answered 403 with that decision. Nothing is consumed a second time, and no other key and
 * no token the gate never decided can reuse anything.
 *
 * In monitor mode a request with no presentation is admitted with the earn-record invitation, and
 * every admitted request carries a decision sealed into the admission log: what enforcement would
 * have done (a request with no presentation, or no live window, would have been challenged, so
 * `would_have` is block).
 *
 * Payment, when configured, is verified by the operator's verifier on every admitted request; with
 * none configured, a paid resource is refused (`payment_unverifiable`).
 */
import type { PresentationSeenStore } from '@provian/agent-sdk';
import type { Decision, GatePolicy } from './types.js';
import { EARN_RECORD_LINK } from './types.js';
import type { Gate } from './gate.js';
import type { GateChallengeEnvelope } from './challenge-require.js';
import { canonicalJson, isRecord } from './canonical.js';
import {
  PRESENTATION_HEADER, REQUEST_KEY_HEADER, parseEd25519PublicJwk, readRequestSignature, requestHeader, verifyRequestSignature,
  type Ed25519PublicJwk, type SignedRequest,
} from './http-signature.js';
import { CONSOLE_HALTED, type SessionWindow } from './sessions.js';
import { compactPresentationToken, decodePresentationToken } from '@provian/agent-sdk';

export const PROVIAN_CHALLENGE_HEADER = 'provian-challenge';
export const PROVIAN_APPROVAL_HEADER = 'provian-approval';
export const PRESENTATION_EXTENSION_KEY = 'provian-presentation';

/** Parse base64url JSON `{ receipt, action }` from `Provian-Approval`. Returns null if absent or malformed. */
export function parseApprovalHeader(value: string | undefined): { readonly receipt: unknown; readonly action: unknown } | null {
  if (value === undefined) return null;
  try {
    const parsed: unknown = JSON.parse(Buffer.from(value.trim(), 'base64url').toString('utf8'));
    if (!isRecord(parsed) || !('receipt' in parsed) || !('action' in parsed)) return null;
    return { receipt: parsed.receipt, action: parsed.action };
  } catch {
    return null;
  }
}

/** True when `authority` (normalized host, ignoring default HTTP/HTTPS ports) equals `domain`. */
export function authorityMatchesDomain(authority: string, domain: string): boolean {
  const clean = authority.trim().toLowerCase().replace(/:(?:80|443)$/, '');
  return clean === domain.trim().toLowerCase();
}

export function encodeChallengeHeader(envelope: GateChallengeEnvelope): string {
  return Buffer.from(JSON.stringify(envelope), 'utf8').toString('base64url');
}

export function decodeChallengeHeader(value: string): unknown {
  try { return JSON.parse(Buffer.from(value.trim(), 'base64url').toString('utf8')) as unknown; } catch { return null; }
}

/** The `challenge` parameter of a `WWW-Authenticate: Provian …` header, or null. */
export function challengeFromWwwAuthenticate(header: string): string | null {
  const m = /(?:^|,)\s*Provian\s+(?:[^,]*?\s)?challenge="([A-Za-z0-9_-]+)"/.exec(header);
  return m ? (m[1] as string) : null;
}

/** x402 payment requirements, as the operator configures them. */
export interface PaymentConfig {
  /** The x402 v2 `accepts` list (scheme, network, amount, asset, payTo, …), passed through as given. */
  readonly accepts: readonly Record<string, unknown>[];
  /** The x402 v2 `resource` block. */
  readonly resource?: { readonly url: string; readonly description?: string; readonly mimeType?: string };
  /** Verify (and settle) the payment a request carries. Absent: a paid resource is refused. */
  readonly verify?: (request: SignedRequest, accepts: readonly Record<string, unknown>[]) => Promise<'paid' | 'unpaid'>;
}

export interface HttpResponse {
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly body: unknown;
}

/** The 401 (or, with payment, 402) that hands the presenter a signed challenge. */
export function challengeResponse(envelope: GateChallengeEnvelope, o: { payment?: PaymentConfig; reason?: string } = {}): HttpResponse {
  const encoded = encodeChallengeHeader(envelope);
  const headers: Record<string, string> = {
    'www-authenticate': `Provian challenge="${encoded}"`,
    [PROVIAN_CHALLENGE_HEADER]: encoded,
    'cache-control': 'no-store',
  };
  if (o.payment) {
    const body = {
      x402Version: 2,
      error: o.reason ?? 'presentation_and_payment_required',
      ...(o.payment.resource ? { resource: o.payment.resource } : {}),
      accepts: o.payment.accepts,
      extensions: { [PRESENTATION_EXTENSION_KEY]: { challenge: envelope } },
    };
    headers['payment-required'] = Buffer.from(JSON.stringify(body), 'utf8').toString('base64');
    return { status: 402, headers, body };
  }
  return { status: 401, headers, body: { error: o.reason ?? 'presentation_required', challenge: envelope } };
}

/** A 402 for a request that is admitted but unpaid (no presentation needed). */
export function paymentRequiredResponse(payment: PaymentConfig, reason = 'payment_required'): HttpResponse {
  const body = { x402Version: 2, error: reason, ...(payment.resource ? { resource: payment.resource } : {}), accepts: payment.accepts };
  return { status: 402, headers: { 'payment-required': Buffer.from(JSON.stringify(body), 'utf8').toString('base64'), 'cache-control': 'no-store' }, body };
}

export type RequestAuthorization =
  | { readonly outcome: 'admit'; readonly via: 'presentation' | 'window' | 'monitor'; readonly decision: Decision | null; readonly window: SessionWindow | null; readonly windowNotOpened?: string; readonly headers: Record<string, string> }
  | { readonly outcome: 'respond'; readonly reason: string; readonly response: HttpResponse; readonly decision: Decision | null };

export interface AuthorizeOptions {
  /** Single-use request-signature nonces. Default: the gate's own store is not reused; pass one. */
  readonly nonceStore: PresentationSeenStore;
  readonly payment?: PaymentConfig;
  /** A gate-written approval for a step-up. */
  readonly approval?: { readonly receipt: unknown; readonly action: unknown };
}

function refuse(status: number, reason: string, decision: Decision | null = null, extra: Record<string, string> = {}): RequestAuthorization {
  return { outcome: 'respond', reason, decision, response: { status, headers: { 'cache-control': 'no-store', ...extra }, body: decision ?? { error: reason } } };
}

/** The request key for a presentation-bearing request: from `Provian-Request-Key` (base64url JSON
 *  JWK) or from the presentation payload's `request_key.jwk`. Bound by thumbprint either way. */
function presentedRequestKey(req: SignedRequest, token: string): Ed25519PublicJwk | null {
  const header = requestHeader(req, REQUEST_KEY_HEADER);
  if (header !== undefined) {
    try { return parseEd25519PublicJwk(JSON.parse(Buffer.from(header, 'base64url').toString('utf8'))); } catch { return null; }
  }
  const decoded = decodePresentationToken(token.trim()) as { payload?: unknown } | null;
  const payload = decoded?.payload;
  if (isRecord(payload) && isRecord(payload.request_key)) return parseEd25519PublicJwk(payload.request_key.jwk);
  return null;
}

/**
 * The request key a decided presentation committed: the verified thumbprint recorded with the
 * decision, or — for an early refusal recorded before the extensions were read, which the gate records
 * only for a token proven to be Provian's answer to the challenge — the thumbprint in the payload under
 * Provian's signature (the compact form carries only that payload). Null when none was committed.
 */
function committedThumbprint(recorded: Decision, token: string): string | null {
  if (recorded.binding !== undefined) return recorded.binding.request_key_thumbprint;
  const payload = (decodePresentationToken(compactPresentationToken(token.trim())) as { payload?: unknown } | null)?.payload;
  return isRecord(payload) && typeof payload.request_key_thumbprint === 'string' ? payload.request_key_thumbprint : null;
}

/**
 * Authorize one HTTP request for `policy`. Returns either `admit` (serve the resource, sending
 * `headers`) or `respond` (send `response` as is).
 */
export async function authorizeRequest(gate: Gate, policy: GatePolicy, req: SignedRequest, o: AuthorizeOptions): Promise<RequestAuthorization> {
  if (!authorityMatchesDomain(req.authority, gate.domain)) return refuse(401, 'authority_mismatch');
  const now = gate.nowSeconds();
  const mode = gate.modeOf(policy);
  const policyFingerprint = gate.policyFingerprint(policy);
  const challenge = async (reason: string): Promise<RequestAuthorization> => {
    const envelope = await gate.issueChallenge(policy);
    return { outcome: 'respond', reason, decision: null, response: challengeResponse(envelope, { ...(o.payment ? { payment: o.payment } : {}), reason }) };
  };
  /** Monitor: admit a request enforcement would have challenged, with its would-have decision logged.
   *  A console halt on the key it names still stops it. */
  const monitorAdmit = async (reason: string, requestKeyThumbprint: string | null): Promise<RequestAuthorization> => {
    const halt = await gate.sessions.consoleHalt(true, requestKeyThumbprint);
    if (halt) return refuse(403, halt);
    const decision = await gate.decideWithoutPresentation(policy, { via: 'monitor', reason, requestKeyThumbprint });
    return paid({ outcome: 'admit', via: 'monitor', decision, window: null, headers: { link: EARN_RECORD_LINK } });
  };
  const paid = async (admit: RequestAuthorization & { outcome: 'admit' }): Promise<RequestAuthorization> => {
    if (!o.payment) return admit;
    if (!o.payment.verify) return refuse(402, 'payment_unverifiable', admit.decision);
    let verdict: 'paid' | 'unpaid';
    try { verdict = await o.payment.verify(req, o.payment.accepts); } catch { return refuse(402, 'payment_unverifiable', admit.decision); }
    if (verdict !== 'paid') {
      return admit.via === 'window' ? { outcome: 'respond', reason: 'payment_required', decision: null, response: paymentRequiredResponse(o.payment) }
        : challenge('payment_required');
    }
    return admit;
  };

  const read = readRequestSignature(req);
  const token = requestHeader(req, PRESENTATION_HEADER);
  if (!read.ok) {
    if (read.reason === 'signature_missing' && token === undefined) {
      if (mode === 'monitor') return monitorAdmit('presentation_required', null);
      return challenge('presentation_required');
    }
    return refuse(401, read.reason);
  }
  const keyid = read.params.keyid;

  if (token !== undefined) {
    // A fresh presentation, bound to the key that signs this request.
    const presented = presentedRequestKey(req, token);
    const sig = await verifyRequestSignature(req, { nowSeconds: now, nonceStore: o.nonceStore, resolveKey: () => presented });
    if (!sig.ok) return refuse(401, sig.reason);
    // A console halt stands before the presentation is read: what a caller sends cannot lift it.
    if (gate.sessions.console) {
      const known = await gate.sessions.find(keyid, policy.slug, now, policyFingerprint);
      if (await gate.sessions.consoleHalt(mode === 'monitor', keyid) || (!known.ok && known.reason === CONSOLE_HALTED)) return refuse(403, CONSOLE_HALTED);
    }
    // The signature verified under the presented key, whose thumbprint is the keyid. A token this gate
    // already decided (its app delivered it to the challenge's return address, or it was sent here
    // before) is not decided again — that would refuse it as already used. Its recorded decision
    // stands for the request signed by the key the presentation COMMITTED: never for another key, never
    // for a token the gate did not decide, never after the presentation's own deadline, never once the
    // action class's mode has changed since (the decision was made under another rule), never for an
    // allow a gate-written approval admitted (that approval is single-use), and nothing is claimed
    // twice. Anything else is decided afresh (and a second decision of a used token blocks).
    const recorded = await gate.recordedDecision(policy, token);
    const reuse = recorded !== null && committedThumbprint(recorded, token) === keyid && recorded.mode === mode && recorded.approval === undefined;
    const rawApproval = requestHeader(req, PROVIAN_APPROVAL_HEADER);
    const headerApproval = rawApproval !== undefined ? parseApprovalHeader(rawApproval) ?? undefined : undefined;
    const approval = o.approval ?? headerApproval;
    const decision = reuse ? recorded : await gate.decide(policy, token, { requestKeyThumbprint: keyid, ...(approval ? { approval } : {}) });
    const headers: Record<string, string> = decision.link ? { link: decision.link } : {};
    if (decision.decision !== 'allow') return refuse(403, decision.reasons[0] ?? 'blocked', decision, headers);
    let window: SessionWindow | null = null;
    let windowNotOpened: string | undefined;
    if (reuse) {
      const decidedAt = Math.floor(Date.parse(decision.at) / 1000);
      if (!Number.isFinite(decidedAt) || now >= decidedAt + gate.sessions.ttlSeconds) {
        return mode === 'monitor' ? monitorAdmit('session_expired', keyid) : challenge('session_expired');
      }
      // The standing feed may have ended this presenter's handle or device, or posted an adverse event, since the decision.
      const handle = decision.binding?.standing_handle ?? null;
      const deviceRef = decision.binding?.device?.bound === true ? decision.binding.device.device_ref : null;
      const ended = await gate.sessions.refusalsFor(handle, deviceRef, now, keyid, decidedAt);
      // Watching, only a console halt stops a caller. Anything else is recorded.
      if (ended.length > 0) return mode === 'monitor' && !ended.includes(CONSOLE_HALTED) ? monitorAdmit(ended[0]!, keyid) : refuse(403, ended[0]!);
      if (await gate.sessions.rerunRequiredFor(handle, decidedAt, now)) return challenge('session_rerun_required');
      const firstResourceUse = await gate.claimResourceReuse(policy, token, decision);
      if (!firstResourceUse) {
        const found = await gate.sessions.find(keyid, policy.slug, now, policyFingerprint);
        if (!found.ok) return mode === 'monitor' ? monitorAdmit(found.reason, keyid) : challenge(found.reason);
        window = found.window;
      } else if (decision.would_have === 'allow' && decision.presentation) {
        const blocked = gate.sessions.windowsBlockedBy(now);
        if (decision.approval !== undefined) windowNotOpened = 'step_up_admits_once';
        else if (blocked) windowNotOpened = blocked;
        else if (handle == null) windowNotOpened = 'standing_handle_absent';
        else {
          window = await gate.sessions.open({
            thumbprint: keyid, jwk: sig.jwk, presentation_id: decision.presentation.id, handle,
            device_ref: deviceRef, policy: policy.slug,
          }, now, { policyFingerprint, decidedAt });
          if (!window) windowNotOpened = 'session_window_unavailable';
        }
      }
      await gate.decideWithoutPresentation(policy, {
        via: 'window',
        reason: `reuse: recorded decision for presentation ${decision.presentation?.id ?? 'unknown'}`,
        requestKeyThumbprint: keyid,
        windowPresentationId: decision.presentation?.id ?? null,
      });
      return paid({ outcome: 'admit', via: 'presentation', decision, window, ...(windowNotOpened ? { windowNotOpened } : {}), headers });
    }
    // A window opens only on a genuine allow (never on a monitor admission of what would block, and
    // never on a step-up a single-use approval admitted).
    if (decision.would_have === 'allow' && decision.presentation) {
      const blocked = gate.sessions.windowsBlockedBy(now);
      if (decision.approval !== undefined) windowNotOpened = 'step_up_admits_once';
      else if (blocked) windowNotOpened = blocked;
      else if (decision.binding?.standing_handle == null) windowNotOpened = 'standing_handle_absent';
      else {
        window = await gate.sessions.open({
          thumbprint: keyid, jwk: sig.jwk, presentation_id: decision.presentation.id, handle: decision.binding.standing_handle,
          device_ref: decision.binding.device?.bound === true ? decision.binding.device.device_ref : null,
          policy: policy.slug,
        }, now, { policyFingerprint, decidedAt: Math.floor(Date.parse(decision.at) / 1000) });
        if (!window) windowNotOpened = 'session_window_unavailable';
      }
    }
    return paid({ outcome: 'admit', via: 'presentation', decision, window, ...(windowNotOpened ? { windowNotOpened } : {}), headers });
  }

  // A later request: the signature alone, on a live window.
  const known = await gate.sessions.keyFor(keyid, policy.slug, now, policyFingerprint);
  if (!known) return mode === 'monitor' ? monitorAdmit('session_none', keyid) : challenge('session_none');
  const sig = await verifyRequestSignature(req, { nowSeconds: now, nonceStore: o.nonceStore, resolveKey: () => known });
  if (!sig.ok) return refuse(401, sig.reason);
  const found = await gate.sessions.find(keyid, policy.slug, now, policyFingerprint);
  if (!found.ok && found.reason === CONSOLE_HALTED) return refuse(403, CONSOLE_HALTED);
  if (!found.ok) return mode === 'monitor' ? monitorAdmit(found.reason, keyid) : challenge(found.reason);
  if (mode === 'monitor') {
    const decision = await gate.decideWithoutPresentation(policy, {
      via: 'window', reason: `window: live, opened by presentation ${found.window.presentation_id}`, requestKeyThumbprint: keyid, windowPresentationId: found.window.presentation_id,
    });
    return paid({ outcome: 'admit', via: 'window', decision, window: found.window, headers: { link: EARN_RECORD_LINK } });
  }
  return paid({ outcome: 'admit', via: 'window', decision: null, window: found.window, headers: {} });
}

/**
 * A payment verifier backed by an x402 facilitator the operator names: the request's
 * `PAYMENT-SIGNATURE` header (base64 JSON payment payload) is verified (`POST <facilitator>/verify`)
 * and then settled (`POST <facilitator>/settle`) against the configured requirement the payload
 * accepted. Anything missing, unmatched or refused is `unpaid`.
 */
export function x402FacilitatorVerifier(facilitatorUrl: string, fetchFn: typeof fetch = fetch): NonNullable<PaymentConfig['verify']> {
  const base = facilitatorUrl.replace(/\/+$/, '');
  return async (req, accepts) => {
    const header = requestHeader(req, 'payment-signature');
    if (header === undefined) return 'unpaid';
    let payload: unknown;
    try { payload = JSON.parse(Buffer.from(header, 'base64').toString('utf8')); } catch { return 'unpaid'; }
    if (!isRecord(payload)) return 'unpaid';
    const accepted = payload.accepted;
    if (!isRecord(accepted)) return 'unpaid';
    const requirement = accepts.find((a) => canonicalJson(a) === canonicalJson(accepted));
    if (!requirement) return 'unpaid';
    const call = async (path: string): Promise<Record<string, unknown> | null> => {
      const res = await fetchFn(`${base}${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ x402Version: 2, paymentPayload: payload, paymentRequirements: requirement }) });
      if (!res.ok) return null;
      const body: unknown = await res.json().catch(() => null);
      return isRecord(body) ? body : null;
    };
    const verified = await call('/verify');
    if (verified?.isValid !== true) return 'unpaid';
    const settled = await call('/settle');
    return settled?.success === true ? 'paid' : 'unpaid';
  };
}
