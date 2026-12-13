/**
 * GRADUATED ENFORCEMENT — one evaluation, three modes, the same in a live decision and in offline
 * re-verification of its receipt.
 *
 * Objections fall in three groups:
 *
 *   binding    the presentation is not what this request needs: not addressed to this presenter, not
 *              issued against our challenge, an extension field malformed, the request key unbound
 *              or different, a device binding or clean session the challenge required and did not
 *              get, a handle or device the standing feed already ended. Never admitted except in
 *              monitor mode.
 *   policy     a predicate false, the gate's rule over Standing or disclosures objected. Blocks in
 *              enforce; steps up in step_up.
 *   step-up    the policy's `stepUp` objections (the session-content rule). Step up in enforce and
 *              step_up alike.
 *
 * A step-up is satisfied by a device-bound presentation plus a verified gate-written approval, and
 * admits the class's narrower scope. Monitor admits everything and records `would_have`.
 */
import type { EnforcementMode, GatePolicy, VerifiedView } from './types.js';
import { ENFORCEMENT_MODES } from './types.js';
import { describePredicate, evaluatePredicates } from './policy.js';
import { verifyApprovalReceipt, type GateAction, type VerifyApprovalOptions } from './gate-action.js';

export type ApprovalVerdict = { readonly ok: true; readonly request_id: string } | { readonly ok: false; readonly reason: string } | null;

export interface EvaluationContext {
  readonly gateDomain: string;
  /** The presenter the challenge addressed, if any. */
  readonly envelopePresenter?: string | undefined;
  readonly mode: EnforcementMode;
  /** The request key that signed the request, when the decision is for a signed request. */
  readonly requestKeyThumbprint?: string | undefined;
  /** Refusals from the gate's own state (the standing feed). */
  readonly gateStateReasons: readonly string[];
  readonly approval: ApprovalVerdict;
}

export interface Evaluation {
  readonly decision: 'allow' | 'block';
  readonly would_have: 'allow' | 'block';
  readonly reasons: readonly string[];
  /** Objections an approval would answer (non-empty only when a step-up is what blocks). */
  readonly stepUpReasons: readonly string[];
  readonly steppedUp: boolean;
  readonly scope: string;
}

export function actionClassOf(policy: GatePolicy): string {
  return policy.actionClass ?? policy.slug;
}

export function isEnforcementMode(v: unknown): v is EnforcementMode {
  return typeof v === 'string' && (ENFORCEMENT_MODES as readonly string[]).includes(v);
}

export function evaluatePolicy(policy: GatePolicy, view: VerifiedView, ctx: EvaluationContext): Evaluation {
  const ext = view.extensions;
  const binding: string[] = [];
  if (ctx.envelopePresenter !== undefined && ctx.envelopePresenter.toLowerCase() !== view.presenterAddress) {
    binding.push(`presenter ${view.presenterAddress} is not the one addressed (${ctx.envelopePresenter})`);
  }
  if (!view.requester || view.requester.type !== 'domain' || view.requester.id !== ctx.gateDomain) {
    binding.push('the presentation was not issued against a challenge the relay verified as ours');
  }
  for (const f of ext?.malformed ?? []) binding.push(`presentation_extension_malformed: ${f}`);
  if (ctx.requestKeyThumbprint !== undefined) {
    const committed = ext?.requestKeyThumbprint ?? null;
    if (committed === null) binding.push('request_key_unbound');
    else if (committed !== ctx.requestKeyThumbprint) binding.push('request_key_mismatch');
  }
  if (policy.requireDeviceBinding && ext?.device?.bound !== true) binding.push('device_binding_required');
  if (policy.requireCleanSession && ext?.sessionContent !== 'clean') binding.push('session_content_not_clean');
  binding.push(...ctx.gateStateReasons);

  const objections = [...evaluatePredicates(policy.predicates, view.predicates), ...policy.standing(view), ...(policy.disclosed?.(view) ?? [])];
  const stepUpOnly = policy.stepUp?.(view) ?? [];
  const scope = policy.stepUpScope ?? 'step_up';
  const allowReasons = policy.predicates.map((p) => `true: ${describePredicate(p)}`);
  const enforceWould: 'allow' | 'block' = binding.length + objections.length + stepUpOnly.length > 0 ? 'block' : 'allow';

  if (ctx.mode === 'monitor') {
    const why = [...binding, ...objections, ...stepUpOnly];
    return {
      decision: 'allow', would_have: enforceWould, stepUpReasons: [], steppedUp: false, scope: 'full',
      reasons: why.length > 0 ? ['monitor: admitted; enforcement would have blocked', ...why] : allowReasons,
    };
  }
  if (binding.length > 0) {
    return { decision: 'block', would_have: 'block', reasons: [...binding, ...objections, ...stepUpOnly], stepUpReasons: [], steppedUp: false, scope: 'none' };
  }
  const blocking = ctx.mode === 'enforce' ? objections : [];
  const satisfiable = ctx.mode === 'step_up' ? [...objections, ...stepUpOnly] : stepUpOnly;
  if (blocking.length > 0) {
    return { decision: 'block', would_have: 'block', reasons: [...blocking, ...stepUpOnly], stepUpReasons: [], steppedUp: false, scope: 'none' };
  }
  if (satisfiable.length === 0) {
    return { decision: 'allow', would_have: 'allow', reasons: allowReasons, stepUpReasons: [], steppedUp: false, scope: 'full' };
  }
  // A step-up: device-bound presentation + verified gate-written approval.
  const deviceBound = ext?.device?.bound === true;
  const approval = ctx.approval;
  if (deviceBound && approval?.ok === true) {
    return {
      decision: 'allow', would_have: 'allow', stepUpReasons: [], steppedUp: true, scope,
      reasons: [`step-up approved (request ${approval.request_id}) for scope ${scope}`, ...satisfiable.map((r) => `answered by approval: ${r}`)],
    };
  }
  const missing: string[] = [];
  if (!deviceBound) missing.push('step_up_device_binding_required');
  if (approval === null) missing.push('step_up_approval_required');
  else if (approval.ok === false) missing.push(`step_up_approval_refused: ${approval.reason}`);
  return { decision: 'block', would_have: 'block', reasons: [...satisfiable, ...missing], stepUpReasons: satisfiable, steppedUp: false, scope: 'none' };
}

/**
 * Verify an approval for this policy and presenter: the receipt approves exactly the action, and the
 * action is the gate's own, for this action class and policy, naming this presenter.
 */
export async function approvalVerdictFor(
  approval: { readonly receipt: unknown; readonly action: unknown },
  policy: GatePolicy,
  view: VerifiedView,
  o: VerifyApprovalOptions,
): Promise<{ ok: true; request_id: string; action: GateAction } | { ok: false; reason: string }> {
  const v = await verifyApprovalReceipt(approval.receipt, approval.action, o);
  if (!v.ok) return v;
  const action = approval.action as GateAction;
  if (action.action_class !== actionClassOf(policy)) return { ok: false, reason: 'gate_action_wrong_class' };
  if (action.fields.policy !== policy.slug) return { ok: false, reason: 'gate_action_wrong_policy' };
  if (action.agent.address !== view.presenterAddress || action.agent.wallet_id !== view.presenterWalletId) return { ok: false, reason: 'gate_action_wrong_agent' };
  return { ok: true, request_id: v.approval.request_id, action };
}
