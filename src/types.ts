/**
 * The shapes a gate reads and produces.
 *
 * The WIRE shapes — the challenge envelope, the presentation token, the verify result — belong
 * to the Provian protocol and come from `@provian/agent-sdk`. The shapes here are the gate's own:
 * the predicates it asks, the policy it applies, and the decision it renders.
 */
import type { CanonicalDisclosureRequest, DisclosureAnswer } from '@provian/agent-sdk';
import type { GateReport } from './report.js';
import type { PresentationExtensions } from './presentation-extensions.js';
import type { ApproverSource, GateAction, GateActionFieldValue } from './gate-action.js';

/**
 * How a gate enforces one action class:
 *   monitor   admit; record what the decision would have been; invite the presenter to earn a record.
 *   step_up   a policy objection demands a device-bound presentation, a gate-written approval and
 *             the class's narrower scope.
 *   enforce   a policy objection blocks.
 */
export type EnforcementMode = 'monitor' | 'step_up' | 'enforce';
export const ENFORCEMENT_MODES: readonly EnforcementMode[] = ['monitor', 'step_up', 'enforce'];

/** The invitation a monitor-mode gate sends with every admitted request. */
export const EARN_RECORD_LINK = '<https://provian.ai/gates>; rel="provian-earn-record"';

/** The frozen predicate grammar: five comparisons and one set membership. Nothing else exists. */
export type PredicateOp = 'gte' | 'gt' | 'lte' | 'lt' | 'eq' | 'in';

/**
 * One predicate over one vocabulary field. `threshold` for a comparison, `set` for `in`.
 * The relay evaluates it against the presenter's live record at issuance; Provian co-signs the
 * boolean; the gate reads the boolean. A field the vocabulary does not know is refused at issuance,
 * so a predicate over a misspelt field can never be "answered".
 */
export interface Predicate {
  readonly field: string;
  readonly op: PredicateOp;
  readonly threshold?: number;
  readonly set?: readonly number[];
}

/** A predicate as the relay answered it: the request plus the co-signed result. */
export interface AnsweredPredicate extends Predicate {
  readonly result: boolean;
}

/** The gate's own Ed25519 identity: the private half signs challenges, the public half is published
 *  at `https://<domain>/.well-known/provian-requester.json`. No Provian account is involved. */
export interface GateKey {
  readonly kid: string;
  readonly privateKeyPem: string;
  readonly publicJwk: { readonly kty: 'OKP'; readonly crv: 'Ed25519'; readonly x: string; readonly kid: string };
}

/** What a verified presentation lets the gate read. Every number is a fact Provian co-signed. */
export interface VerifiedView {
  readonly tier: 'reputation' | 'pe_fact';
  /** The dedupe key: the burn id. One burn backs exactly one presentation, network-wide. */
  readonly presentationId: string;
  readonly presenterAddress: string;
  readonly presenterWalletId: string | null;
  readonly requester: { readonly type: 'domain' | 'wallet'; readonly id: string } | null;
  readonly predicates: readonly AnsweredPredicate[];
  /** Standing — always present on a reputation presentation; the presenter cannot withhold it. */
  readonly standing: Readonly<Record<string, number>>;
  /** Every other raw fact the presenter chose to disclose (may be empty). */
  readonly disclosed: Readonly<Record<string, number>>;
  /**
   * The requester-named disclosure answers (2026-10-10): one per request the challenge named, each
   * `disclosed` (with the records the presenter holds, proven against their anchored acts) or
   * `declined`. Empty when the challenge named nothing.
   */
  readonly disclosures: readonly DisclosureAnswer[];
  readonly challengeExpiresAt: number | null;
  /** Device binding, session content, request key and standing handle (absent on older tokens). */
  readonly extensions?: PresentationExtensions;
}

/**
 * A gate policy: the questions (predicates in the frozen grammar) and the gate's OWN rule over
 * the verified view. Provian defines no policy vocabulary — what to ask and what to do with the
 * answers is entirely the gate's. The five worked examples are instances of this interface.
 */
export interface GatePolicy {
  /** URL-safe id, e.g. `payment-rail`. */
  readonly slug: string;
  /**
   * The policy's revision, which its author changes whenever its behavior changes — including any
   * value its rule functions close over. A gate cannot read a closure, so this string is how a
   * decision made before a restart (or on another instance) is known to have been made under the same
   * rules: a recorded decision is reused across processes only under the same revision. The revision
   * counts only for a policy made with `definePolicy`, and only for the exact rule functions it was
   * defined with: a copy that replaces a rule function does not inherit it. Otherwise a decision is
   * reused only inside the process that made it, for the same policy object.
   */
  readonly revision?: string;
  readonly name: string;
  /** The consequential action this policy guards, in one line. */
  readonly action: string;
  readonly description: string;
  readonly predicates: readonly Predicate[];
  /**
   * Requester-named disclosures (2026-10-10): the specific records the challenge asks the presenter
   * to put forward — a PE by output digest, or PEs under a named issuer or signer — with the fields
   * and content it elects to see. Distinct from the predicates; the presenter elects per request.
   */
  readonly disclosures?: readonly CanonicalDisclosureRequest[];
  /**
   * The gate's own rules beyond "every predicate answered true" — typically over Standing, which
   * is always present. Returns the reasons that BLOCK (empty = no objection).
   */
  standing(view: VerifiedView): string[];
  /** The gate's own rule over the disclosure answers (a declined request is a signed no). Reasons that BLOCK. */
  disclosed?(view: VerifiedView): string[];
  /**
   * Objections a gate-written approval can satisfy (in enforce and step_up modes alike): the request
   * is admitted only with a device-bound presentation and an approved gate action. These are added to
   * the session-content rule (`sessionContent`), which applies to every policy unless it opts out.
   */
  stepUp?(view: VerifiedView): string[];
  /**
   * The session-content rule, the default for EVERY policy: a session the presenter's device observer
   * saw read only witnessed input (`clean`) passes; `tainted` or `unknown` — including a presentation
   * with no device statement — steps up to a gate-written approval (`sessionContentStepUp`). Set
   * `'off'` to opt this policy out explicitly. Absent means `'step_up'`.
   */
  readonly sessionContent?: 'step_up' | 'off';
  /** The action class this policy guards — the unit a mode is set for. Default: the slug. */
  readonly actionClass?: string;
  /** The narrower scope admitted after a step-up (default `step_up`). */
  readonly stepUpScope?: string;
  /**
   * The exact action a step-up asks a person to approve, written by the gate from its own state
   * (e.g. a payment's amount and recipient). The gate adds `policy` and `scope` to `fields`. Field
   * values are strings (at most 512 characters), finite numbers or booleans, at most 30 of them
   * besides `policy` and `scope`, keys of letters, digits, `_`, `.` or `-`: what the relay carries.
   * Default: the policy's action, the presenter and the objections (joined into one string).
   */
  stepUpAction?(view: VerifiedView, reasons: readonly string[]): { readonly text: string; readonly fields: Readonly<Record<string, GateActionFieldValue>> };
  /** Who must approve a step-up (default: one, the presenter's linked human). */
  readonly stepUpApprovers?: { readonly required: 1 | 2; readonly from: readonly ApproverSource[] };
  /** Require a device-bound presentation: the challenge says so, and an unbound one is refused. */
  readonly requireDeviceBinding?: boolean;
}

/** What admits a request a policy objected to, under step-up. */
export interface StepUpRequirement {
  readonly device_binding: true;
  readonly gate_approval: true;
  readonly scope: string;
  /** The objections the approval answers. */
  readonly reasons: readonly string[];
  /** The gate-written action to carry for approval (absent when the presenter's wallet is unknown). */
  readonly action?: GateAction;
}

/** Adverse standing as the decision shows it — read from the always-present `standing.*` facts. */
export interface AdverseStanding {
  readonly adverse_events: number;
  readonly adverse_events_30d: number;
  readonly adverse_events_90d: number;
  readonly adverse_events_365d: number;
  readonly bond_active: boolean;
  readonly open_bond_claims_against: number;
  readonly invalidation_active: boolean;
  /** Every per-type adverse count that is not zero, e.g. `{ "standing.promises_defaulted": 1 }`. */
  readonly by_type: Readonly<Record<string, number>>;
}

/** How the presentation was verified. Both verifiers must agree for a decision to allow. */
export interface VerificationRecord {
  /** The stateless public relay verify (`POST /v1/present/verify`), when enabled. */
  readonly relay: 'valid' | 'invalid' | 'unreachable' | 'skipped';
  /** The local verify against Provian's published keys (and Base, for a PE fact). */
  readonly local: 'valid' | 'invalid' | 'not_run';
  readonly onchain_checked: boolean;
  /** `first` when this presentation id had never been accepted here; `replayed` when it had. */
  readonly replay: 'first' | 'replayed' | 'n/a';
}

/** The decision a gate renders. `block` is the answer to anything unknown, failed, or false.
 *  Every decision carries its `report`: the six headings, then the decision and its reason. */
export interface Decision {
  readonly decision: 'allow' | 'block';
  /** The gate's domain (the audience every challenge binds to). */
  readonly gate: string;
  readonly policy: string;
  readonly action: string;
  readonly at: string;
  /** Why. On `block`, every objection; on `allow`, what was satisfied. */
  readonly reasons: readonly string[];
  readonly presentation: {
    readonly id: string;
    readonly tier: 'reputation' | 'pe_fact';
    readonly presenter: { readonly address: string; readonly wallet_id: string | null };
    readonly requester: { readonly type: 'domain' | 'wallet'; readonly id: string } | null;
    readonly challenge_expires_at: number | null;
  } | null;
  /** The enforcement mode the action class was in (absent on receipts from before modes). */
  readonly mode?: EnforcementMode;
  /** What the decision would have been under enforcement — differs from `decision` only in monitor. */
  readonly would_have?: 'allow' | 'block';
  /** Present when a gate-written approval would admit what was blocked. */
  readonly step_up?: StepUpRequirement;
  /** The scope admitted: `full`, or the narrower step-up scope. */
  readonly scope?: string;
  /** A `Link` header value to send with the response (monitor's invitation). */
  readonly link?: string;
  /** Present when a gate-written approval admitted this step-up. Such an allow is single-use: it
   *  opens no bound-session window and is never reused for a later request. */
  readonly approval?: { readonly request_id: string };
  /** The request key, device and session facts the decision read (absent when nothing verified). */
  readonly binding?: {
    readonly request_key_thumbprint: string | null;
    readonly standing_handle: string | null;
    readonly device: PresentationExtensions['device'];
    readonly session_content: PresentationExtensions['sessionContent'];
  };
  /** Every predicate the relay answered, with its co-signed result. */
  readonly predicates: readonly AnsweredPredicate[];
  /** The requester-named disclosure answers, as verified (empty when none were named or nothing verified). */
  readonly disclosures: readonly DisclosureAnswer[];
  /** Adverse standing — shown in every decision over a verified presentation. */
  readonly standing: AdverseStanding | null;
  readonly verification: VerificationRecord | null;
  /** The decision read as sentences — Identity, Accountable human, Witnessed history, Standing,
   *  Counterparties, Money witnessed — then the decision and its reason. Never a bare allow/block. */
  readonly report: GateReport;
}
