import { sha256Tagged, isRecord } from './canonical.js';
import { authorizeRequest, parseApprovalHeader, PROVIAN_APPROVAL_HEADER,
  type AuthorizeOptions, type RequestAuthorization } from './challenge-response.js';
import type { Gate } from './gate.js';
import type { GatePolicy } from './types.js';
import { requestHeader, type SignedRequest } from './http-signature.js';
import { checkEvidence, EvidenceRefusal, type EvidenceRule, type ReceiverAction,
  type RequestEvidence, type VerifiedRoles } from './receiver-evidence.js';

export interface ProtectedOperation extends AuthorizeOptions {
  /** Receiver-owned, synchronous reads of the actual parameters and requirements. */
  action(): ReceiverAction;
  rule(): EvidenceRule;
  /** Set on routes that always require the gate's single-use human approval. */
  readonly requireHumanApproval?: true;
  /** Untrusted sidecar. Never put private facts or delegation chains in a URL or admission log. */
  readonly evidence: unknown;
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
    const approval = structuredClone(options.approval ?? parseApprovalHeader(requestHeader(req, PROVIAN_APPROVAL_HEADER)));
    const check = () => {
      const current = Object.freeze(structuredClone(options.action()));
      return { current, roles: checkEvidence(gate, policy, req, current, options.rule(), evidence) };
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
    ({ current: action, roles } = check());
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
  } catch (e) {
    return { executed: false, reason: e instanceof EvidenceRefusal ? e.message : 'evidence_unavailable' };
  }
  return { executed: true, via, roles, result: await dispatch(action, roles) };
}
