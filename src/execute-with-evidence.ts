import { sha256Tagged, isRecord } from './canonical.js';
import { authorizeRequest, parseApprovalHeader, PROVIAN_APPROVAL_HEADER,
  type AuthorizeOptions, type RequestAuthorization } from './challenge-response.js';
import type { Gate } from './gate.js';
import type { GatePolicy } from './types.js';
import { requestHeader, type SignedRequest } from './http-signature.js';
import { checkEvidence, EvidenceRefusal, type EvidenceRule, type ReceiverAction,
  type RequestEvidence, type VerifiedRoles } from './receiver-evidence.js';

import { ensure, presenterCommitment, publicId, verifyService,
  type ServiceRequirement, type Attested, type HistoryStatement } from './service-proof.js';

// Only sessions actually admitted for this registered service can be reused.
// No service details enter ordinary session storage. A restart needs fresh proof.
const links = new WeakMap<Gate, Map<string, { link: string; expires: number }>>();

export interface ProtectedOperation extends AuthorizeOptions {
  /** Receiver-owned, synchronous reads of the actual parameters and requirements. */
  action(): ReceiverAction;
  rule(): EvidenceRule;
  /** Set on routes that always require the gate's single-use human approval. */
  readonly requireHumanApproval?: true;
  /** Untrusted sidecar. Never put private facts or delegation chains in a URL or admission log. */
  readonly evidence: unknown;
  /** Receiver-owned route configuration. Never decide whether this is required
   * by inspecting the presence of a caller-supplied proof. */
  readonly service?: { requirement(): ServiceRequirement; proof: unknown };
}
export type ExecutionResult<T> =
  | { executed: false; reason: string; response?: Extract<RequestAuthorization, { outcome: 'respond' }>['response'] }
  | { executed: true; via: 'window' | 'presentation'; result: T; roles: VerifiedRoles };

/**
 * Install as the sole path to a protected operation. The normal gate's decision
 * is necessary but never sufficient here. No delegated rights enter SessionRegistry.
 * The effect must dispatch the exact action synchronously or commit conditionally
 * against that exact version. Errors after dispatch propagate to the receiver.
 */
export async function executeWithEvidence<T>(gate: Gate, policy: GatePolicy, request: SignedRequest,
  options: ProtectedOperation, dispatch: (action: Readonly<ReceiverAction>, roles: VerifiedRoles) => T,
): Promise<ExecutionResult<Awaited<T>>> {
  let action: ReceiverAction;
  let roles: VerifiedRoles;
  let via: 'window' | 'presentation';
  try {
    if (gate.modeOf(policy) === 'monitor') return { executed: false, reason: 'enforcement_required' };
    const req = structuredClone(request);
    const evidence = structuredClone(options.evidence) as RequestEvidence;
    const service = options.service;
    ensure(!('service' in options) || service, 'service_required');
    const proof = structuredClone(service?.proof) as Attested<HistoryStatement>;
    const approval = structuredClone(options.approval ?? parseApprovalHeader(requestHeader(req, PROVIAN_APPROVAL_HEADER)));
    const check = () => {
      const current = Object.freeze(structuredClone(options.action()));
      const rule = options.rule();
      const checked = checkEvidence(gate, policy, req, current, rule, evidence);
      if (!service) return { current, roles: checked };
      const requirement = service.requirement();
      const identity = requirement.registration;
      ensure(publicId(identity.receiver) === publicId(gate.key.publicJwk), 'service_receiver');
      const history = verifyService(rule, evidence, proof, requirement, gate.nowSeconds());
      return { current, presenter: identity.presenter, roles: { ...checked, service: history,
        expires: Math.min(checked.expires, proof.value.expires) } };
    };
    // Avoid consuming an approval or taking a payment for evidence already known to be invalid.
    check();
    const admission = await authorizeRequest(gate, policy, req, {
      nonceStore: options.nonceStore, ...(approval ? { approval } : {}), ...(options.payment ? { payment: options.payment } : {}),
    });
    if (admission.outcome === 'respond') return { executed: false, reason: admission.reason, response: admission.response };
    if (admission.via === 'monitor' || admission.decision?.would_have === 'block') return { executed: false, reason: 'enforcement_required' };
    via = admission.via;
    const window = admission.window;
    if (admission.windowNotOpened === 'session_feed_stale' || admission.windowNotOpened === 'session_feed_broken') {
      return { executed: false, reason: admission.windowNotOpened };
    }
    if (window) {
      const live = await gate.sessions.find(window.thumbprint, policy.slug, gate.nowSeconds(), gate.policyFingerprint(policy));
      if (!live.ok) return { executed: false, reason: live.reason };
      if (live.window.presentation_id !== window.presentation_id) return { executed: false, reason: 'session_changed' };
    }
    // No await between the last status, time and exact-action checks and dispatch.
    const final = check();
    ({ current: action, roles } = final);
    const now = gate.nowSeconds();
    if (window && (now >= window.expires_at || gate.sessions.windowsBlockedBy(now))) {
      return { executed: false, reason: 'session_unavailable' };
    }
    const decision = admission.decision;
    const deadline = decision?.presentation?.challenge_expires_at;
    if (deadline != null && now >= deadline) return { executed: false, reason: 'presentation_expired' };
    if (options.requireHumanApproval && !decision?.approval) return { executed: false, reason: 'human_approval_required' };
    if (decision?.approval) {
      const approved = approval?.action;
      if (!isRecord(approved) || !isRecord(approved.fields) || approved.fields.action_digest !== sha256Tagged(action)
          || typeof approved.exp !== 'number' || now >= approved.exp) {
        return { executed: false, reason: 'approval_action_mismatch' };
      }
      roles = { ...roles, expires: Math.min(roles.expires, approved.exp) };
    }
    // These times are an upper bound for this dispatch only, never a reusable credential.
    roles = { ...roles, expires: Math.min(roles.expires, window?.expires_at ?? Infinity, deadline ?? Infinity) };
    if (now >= roles.expires) return { executed: false, reason: 'evidence_expired' };
    if (service) {
      ensure(roles.service && final.presenter, 'service_required');
      const link = sha256Tagged([roles.service.registration, proof.value.serviceKey]);
      const cache = links.get(gate) ?? new Map<string, { link: string; expires: number }>();
      const slot = window && sha256Tagged([window.presentation_id, window.thumbprint, window.handle, window.policy,
        gate.policyFingerprint(policy), window.opened_at]);
      if (decision?.presentation) {
        const p = decision.presentation;
        ensure(p.tier === 'reputation' && p.presenter.wallet_id && (!window || window.presentation_id === p.id)
          && presenterCommitment(gate.domain, p.presenter.wallet_id, p.presenter.address) === final.presenter,
        'service_presenter');
        if (slot && window) {
          for (const [key, entry] of cache) if (entry.expires <= now) cache.delete(key);
          ensure(!cache.has(slot) || cache.get(slot)?.link === link, 'service_session');
          cache.set(slot, { link, expires: window.expires_at });
          links.set(gate, cache);
        }
      } else {
        ensure(slot && cache.get(slot)?.link === link && cache.get(slot)!.expires > now, 'service_session');
      }
    }
  } catch (e) {
    return { executed: false, reason: e instanceof EvidenceRefusal ? e.message : 'evidence_unavailable' };
  }
  return { executed: true, via, roles, result: await dispatch(action, roles) };
}
