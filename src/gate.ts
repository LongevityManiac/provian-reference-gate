/**
 * THE REFERENCE GATE — the complete outsider path over a Provian presentation, in one file.
 *
 * A gate is any system that must decide what to do with an instruction from an agent (or a
 * person) it has never met. It holds no Provian account, no API key, no wallet, and pays nothing.
 * It needs a domain it controls and an HTTPS endpoint. The path, start to finish:
 *
 *   STEP 0 · IDENTITY     The gate owns an Ed25519 key. Its public half is published at
 *                         https://<domain>/.well-known/provian-requester.json  →  { keys: [jwk] }
 *                         (see wellKnownDocument). That URL IS the gate's identity: the relay
 *                         fetches it when a presenter presents against the gate's challenge, so
 *                         the presentation names a requester the relay verified.
 *
 *   STEP 1 · CHALLENGE    The gate issues a SIGNED challenge (`provian-challenge-v1`, Ed25519):
 *                           { v: 1, audience: <domain>, challenge: <32 random bytes, hex>,
 *                             predicates: [...], disclosures?: [...], issuedAt, expiresAt, presenter?,
 *                             requester: { type: 'domain', id: <domain>, kid }, sig }
 *                         `disclosures` (2026-10-10) names specific RECORDS beyond the predicates —
 *                         a PE by output digest, or PEs under a named issuer or signer, with the
 *                         fields and content the gate elects to see; the presenter elects what to
 *                         disclose and signs either answer. Its digest rides the signing string.
 *                         `audience` MUST equal the domain (the presentation's `aud` is then the
 *                         verified requester identity). `predicates` are the gate's questions in the
 *                         frozen grammar. `presenter` (optional) addresses one presenter. The gate
 *                         keeps the envelope; it hands the presenter a copy over any channel.
 *
 *   STEP 2 · PRESENT      The presenter verifies the signature against the well-known key, burns
 *                         PVT, and presents to the Provian relay, which computes every predicate
 *                         from the presenter's live record, co-signs, and hands back a TOKEN —
 *                         base64url(JSON { tier, payload, provian_jws }). The presenter returns the
 *                         token to the gate. The gate paid nothing and called nothing.
 *
 *   STEP 3 · VERIFY       Two independent verifications, both required:
 *                           (a) stateless relay verify — POST https://api.provian.ai/v1/present/verify
 *                               { token, challenge_envelope }  →  { valid, presentation_id, ... }
 *                               The relay records nothing; the same token verifies again. It is a
 *                               second opinion from the issuer, not the gate's memory.
 *                           (b) local verify — Provian's public keys (GET /v1/present/jwks, cached)
 *                               check the EdDSA signature over the presentation; the presenter's own
 *                               signature over the binding proves live key possession; audience,
 *                               nonce, deadline, version and tier are checked; a PE fact also reads
 *                               the PEAnchor contract on Base. ONE-SHOT: the presentation id (the
 *                               burn id) is claimed in a seen-store; a second arrival is `replayed`.
 *                         The two must agree on the presentation, the presenter and every answer.
 *
 *   STEP 4 · DECIDE       Every predicate the gate asked must be answered `true`; the gate's own
 *                         rule runs over Standing (always present, never redactable); the presenter
 *                         must be the one addressed, if one was. Anything unknown, failed, or false
 *                         is BLOCKED, never warned.
 *
 * Nothing here is Provian policy. The questions, the thresholds and the consequence are the gate's.
 */
import { randomBytes, randomUUID } from 'node:crypto';
import {
  verifyPresentationToken,
  decodePresentationToken,
  compactPresentationToken,
  fetchProvianPresentationKeys,
  generateRequesterKey,
  requesterWellKnownDocument,
  createMemorySeenStore,
  REQUESTER_WELL_KNOWN_PATH,
  CHALLENGE_DEFAULT_TTL_SECONDS,
  type ChallengeEnvelope,
  type PresentationJwk,
  type PresentationSeenStore,
  type VerifyPresentationResult,
} from '@provian/agent-sdk';
import type { AnsweredPredicate, Decision, EnforcementMode, GateKey, GatePolicy, Predicate, StepUpRequirement, VerificationRecord, VerifiedView } from './types.js';
import { EARN_RECORD_LINK } from './types.js';
import { sha256Tagged } from './canonical.js';
import { adverseStandingOf, describePredicate, revisionOf, samePredicate, samePredicateSet, sameDisclosureSet } from './policy.js';
import { issueGateChallenge, parseGateChallenge, verifyGateChallenge, type ChallengeRequire, type GateChallengeEnvelope } from './challenge-require.js';
import { extensionsOf } from './presentation-extensions.js';
import { actionClassOf, approvalVerdictFor, evaluatePolicy, expectedStepUpSpec, isEnforcementMode, type ApprovalVerdict } from './enforcement.js';
import { claimGateAction, buildGateAction, type GateAction } from './gate-action.js';
import { SessionRegistry } from './sessions.js';
import type { DisclosureAnswer } from '@provian/agent-sdk';
import { buildReport } from './report.js';
import { captureAnchorObservations, anchorFetch, anchorReader } from './anchor-evidence.js';
import { AdmissionLogError, publicPresentationKeys, sealAdmission, sealModeChange, type AdmissionLog, type AdmissionRecord, type DecisionContext, type RequestWithoutPresentation } from './admission.js';
import { GateStateError, createMemoryGateStateStore, tokenSha256, type GateStateStore, type StoredChallenge } from './state-store.js';

export const DEFAULT_RELAY_URL = 'https://api.provian.ai';
/** Mirrors the relay: a token is checked inside ±60 s of clock skew. */
const CLOCK_SKEW_SECONDS = 60;

interface DecisionEvidence {
  challenge: ChallengeEnvelope | null;
  local: VerifyPresentationResult | null;
  jwks: readonly PresentationJwk[];
  context: DecisionContext;
}

/** What a decision may carry beyond the token. */
export interface DecideOptions {
  /** CLI mode: the challenge envelope the token answers, handed back explicitly. */
  readonly challenge?: ChallengeEnvelope | string;
  /** The thumbprint of the request key that signed the request this decision is for. The
   *  presentation must have committed exactly this key (`request_key_unbound` / `request_key_mismatch`). */
  readonly requestKeyThumbprint?: string;
  /** A gate-written action and the approval receipt for it (a step-up). */
  readonly approval?: { readonly receipt: unknown; readonly action: unknown };
}

export interface GateOptions {
  /** Optional operator-owned receipts; independent of the seen-store. */
  readonly admissionLog?: AdmissionLog;
  /** The gate's domain — a lowercase DNS hostname it controls and serves HTTPS on. */
  readonly domain: string;
  /** The gate's Ed25519 key (`generateGateKey()`), whose public half the domain publishes. */
  readonly key: GateKey;
  /** The Provian relay. Default: the public relay. */
  readonly relayUrl?: string;
  /** Also ask the relay's stateless verify as a second opinion. Default true. */
  readonly relayVerify?: boolean;
  /** Provian's presentation keys, if already fetched (offline / tests). Else fetched once from the relay. */
  readonly jwks?: readonly PresentationJwk[];
  /** Where accepted presentation ids are remembered. Default: in memory (one process). Use the SDK's
   *  `createFileSeenStore(path)` when more than one process on one host may decide, or
   *  `createGcsSeenStore(...)` when several instances do. */
  readonly seenStore?: PresentationSeenStore;
  /** Challenge lifetime in seconds (60..604800). Default 900. */
  readonly challengeTtlSeconds?: number;
  /**
   * Name a return address in every challenge: the presenter's app POSTs {"token": "…"} to
   * `https://<domain>/gates/<policy>/decide` after the burn and shows this gate's decision, so nobody
   * copies anything. Default true. Set false for a gate that collects tokens another way.
   */
  readonly returnAddress?: boolean;
  /** Base RPC for the PE-fact anchor read. Default: the SDK's canonical Base RPC. */
  readonly rpcUrl?: string;
  /** Injected fetch (tests). */
  readonly fetchFn?: typeof fetch;
  /** Injected clock in unix seconds (tests). */
  readonly nowSeconds?: () => number;
  /** Enforcement mode per action class (a policy's `actionClass`, default its slug). Unlisted
   *  classes enforce. Each configured mode is sealed into the admission log at start. */
  readonly modes?: Readonly<Record<string, EnforcementMode>>;
  /** Bound-session windows and the standing-feed state they depend on. Default: a registry that
   *  opens windows only while a standing feed is attached and fresh. */
  readonly sessions?: SessionRegistry;
  /** Where issued challenges and their answers are kept. Default: in memory (one process, lost on
   *  restart). The service uses a directory under GATE_DATA_DIR, or Cloud Storage (GATE_STATE_URL),
   *  so a restart or another instance reads the same challenges and answers. */
  readonly stateStore?: GateStateStore;
}

/** This process's identity, and a random identity per policy object (for policies with no revision). */
const PROCESS_IDENTITY = randomBytes(16).toString('hex');
const OBJECT_IDENTITIES = new WeakMap<object, string>();
function objectIdentity(o: object): string {
  let id = OBJECT_IDENTITIES.get(o);
  if (id === undefined) { id = randomBytes(16).toString('hex'); OBJECT_IDENTITIES.set(o, id); }
  return id;
}

/** A token's payload read from its compact form: for a reputation token, the payload under Provian's
 *  signature, never the unsigned copy a full token repeats beside it. Unverified until `decide` runs. */
function compactPayload(token: string): Record<string, unknown> | null {
  const payload = decodePresentationToken(compactPresentationToken(token.trim()))?.payload as unknown;
  return typeof payload === 'object' && payload !== null ? payload as Record<string, unknown> : null;
}

/** The challenge nonce a token names (a lookup key, never a fact). */
function nonceOf(token: string): string | null {
  const chal = compactPayload(token)?.chal;
  return typeof chal === 'string' && chal.length > 0 ? chal : null;
}

/** The presentation's own deadline (`exp`), or null. */
function presentationExpiry(token: string): number | null {
  const exp = compactPayload(token)?.exp;
  return typeof exp === 'number' && Number.isFinite(exp) ? exp : null;
}

/**
 * The local-verify refusals that become the challenge's answer (when the token genuinely answers it).
 * A genuine token can fail the live local verify only on what the provenance check does not repeat:
 * time, the one-shot claim and the on-chain anchor read. Only an expired presentation is final. A
 * replay means a first acceptance exists (its decision is the answer); a seen-store that could not be
 * reached, an anchor read whose RPC failed (reported as an invalid proof) and a clock behind the
 * presenter's (`not_yet_valid`) may all clear on a resend, so they are never recorded. Any reason not
 * listed here is not recorded: an unrecorded refusal only leaves the page waiting.
 */
const RECORDED_LOCAL_REASONS: readonly string[] = ['expired'];

/**
 * The relay's refusals (`POST /v1/present/verify` → 200 `{ valid: false, reason }`) that become the
 * challenge's answer: the ones about the token itself — its shape, its signatures and keys, its
 * binding to this challenge, its deadline, its answers. Not listed, so never recorded: the relay's
 * on-chain and record checks (`pe_fact_proof_onchain_invalid`, `disclosure_record_invalid`), which it
 * also reports when its own Base read fails; `not_yet_valid` (a clock); an unknown signing key
 * (`reputation_jws_unknown_kid`, `pe_fact_cosign_unknown_kid`): an answer is recorded only after the
 * token verified under this gate's own copy of Provian's keys, so the relay instance that answered has
 * not yet loaded a key this gate trusts, and a resend can reach one that has; and any reason this gate
 * does not know. Those block, record nothing, and the presenter can send the same token again.
 */
const RECORDED_RELAY_REASONS: readonly string[] = [
  'malformed', 'unsupported_version', 'tier_mismatch', 'missing_binding_fields', 'audience_mismatch', 'challenge_mismatch',
  'expired', 'window_too_long', 'bad_presenter_pop', 'presenter_address_mismatch',
  'reputation_not_signed', 'reputation_jws_malformed', 'reputation_jws_unsupported_alg', 'reputation_jws_wrong_typ',
  'reputation_jws_bad_signature', 'reputation_jws_issuer_mismatch', 'reputation_payload_mismatch',
  'pe_fact_no_claims', 'pe_fact_not_cosigned', 'pe_fact_cosign_malformed', 'pe_fact_cosign_unsupported_alg', 'pe_fact_cosign_wrong_typ',
  'pe_fact_cosign_bad_signature', 'pe_fact_cosign_issuer_mismatch', 'pe_fact_cosign_payload_mismatch',
  'pe_fact_no_proofs', 'pe_fact_claim_proof_mismatch', 'pe_fact_too_many_claims', 'pe_fact_duplicate_claim',
  'predicates_unanswered', 'disclosures_unanswered', 'disclosures_require_reputation_tier', 'standing_withheld',
  'predicates_require_reputation_tier', 'presenter_mismatch', 'challenge_expired', 'requester_mismatch',
  'device_binding_required', 'request_key_mismatch', 'gate_facts_mismatch',
];

/** What a requester's page reads while it waits: still waiting, or the decision. */
export type ChallengeStatus =
  | { readonly state: 'waiting'; readonly expires_at: number | null }
  | { readonly state: 'decided'; readonly decision: 'allow' | 'block'; readonly reasons: readonly string[]; readonly scope: string | null };

/** Generate the gate's Ed25519 key. Keep `privateKeyPem` secret; publish `publicJwk`. */
export function generateGateKey(kid?: string): GateKey {
  const k = kid !== undefined ? generateRequesterKey({ kid }) : generateRequesterKey();
  return { kid: k.kid, privateKeyPem: k.privateKeyPem, publicJwk: k.publicJwk };
}

/** The response shape of `POST /v1/present/verify` that the gate reads (the fields it compares). */
interface RelayVerifyResponse {
  valid?: unknown;
  reason?: unknown;
  error?: unknown;
  tier?: unknown;
  presentation_id?: unknown;
  presenter_address?: unknown;
  sub?: unknown;
  predicates?: unknown;
  disclosures?: unknown;
}

export class Gate {
  readonly domain: string;
  readonly key: GateKey;
  readonly relayUrl: string;
  private readonly relayVerify: boolean;
  private readonly admissionLog: AdmissionLog | undefined;
  private jwks: readonly PresentationJwk[];
  private jwksRefresh: Promise<readonly PresentationJwk[]> | null = null;
  private jwksRefreshedAt = 0;
  private readonly seenStore: PresentationSeenStore;
  private readonly challengeTtl: number;
  private readonly returnAddress: boolean;
  private readonly rpcUrl: string | undefined;
  private readonly fetchFn: typeof fetch;
  private readonly anchorFetchFn: typeof fetch;
  private readonly now: () => number;
  /** Challenges this gate issued and the answer each got (shared across restarts and instances). */
  private readonly state: GateStateStore;
  /** The mode each action class is in (unlisted: enforce). */
  private readonly modes = new Map<string, EnforcementMode>();
  /** Bound-session windows and the standing-feed state. */
  readonly sessions: SessionRegistry;

  private constructor(opts: GateOptions, jwks: readonly PresentationJwk[]) {
    if (!/^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(opts.domain)) {
      throw new Error('domain must be a lowercase DNS hostname (the requester identity)');
    }
    this.admissionLog = opts.admissionLog;
    this.domain = opts.domain;
    this.key = opts.key;
    this.relayUrl = (opts.relayUrl ?? DEFAULT_RELAY_URL).replace(/\/+$/, '');
    this.relayVerify = opts.relayVerify !== false;
    this.jwks = jwks;
    this.seenStore = opts.seenStore ?? createMemorySeenStore();
    this.challengeTtl = opts.challengeTtlSeconds ?? CHALLENGE_DEFAULT_TTL_SECONDS;
    this.returnAddress = opts.returnAddress !== false;
    this.rpcUrl = opts.rpcUrl;
    this.fetchFn = opts.fetchFn ?? fetch;
    this.anchorFetchFn = opts.fetchFn ?? anchorFetch;
    this.now = opts.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    this.state = opts.stateStore ?? createMemoryGateStateStore();
    this.sessions = opts.sessions ?? new SessionRegistry({ stateStore: this.state });
  }

  /** Web Bot Auth alone, with no relay calls or presentation trust roots. */
  static webOnly(opts: GateOptions): Gate {
    const gate = new Gate({ ...opts, relayVerify: false, fetchFn: async () => { throw new Error('web-only gate'); } }, []);
    for (const [name, mode] of Object.entries(opts.modes ?? {})) gate.modes.set(name, mode);
    return gate;
  }

  /** Build a gate. Fetches Provian's presentation keys once unless `jwks` is given. */
  static async create(opts: GateOptions): Promise<Gate> {
    const jwks = opts.jwks ?? await fetchProvianPresentationKeys((opts.relayUrl ?? DEFAULT_RELAY_URL), opts.fetchFn);
    if (jwks.length === 0) throw new Error('the relay published no presentation keys');
    const gate = new Gate(opts, jwks);
    for (const [actionClass, mode] of Object.entries(opts.modes ?? {})) {
      await gate.recordMode(actionClass, null, mode, 'configured at start');
    }
    return gate;
  }

  /** Provian's presentation keys as currently held (the standing feed and receipts verify against them). */
  presentationKeys(): readonly PresentationJwk[] {
    return this.jwks;
  }

  /** Refresh Provian's presentation keys from the relay (coalesced and rate-limited). */
  async refreshPresentationKeys(): Promise<readonly PresentationJwk[]> {
    const now = this.now();
    if (this.jwksRefresh) return this.jwksRefresh;
    if (this.jwksRefreshedAt > 0 && now - this.jwksRefreshedAt < 10) return this.jwks;
    this.jwksRefresh = (async () => {
      try {
        const fresh = await fetchProvianPresentationKeys(this.relayUrl, this.fetchFn);
        if (fresh.length > 0) this.jwks = fresh;
        this.jwksRefreshedAt = this.now();
        return this.jwks;
      } finally {
        this.jwksRefresh = null;
      }
    })();
    return this.jwksRefresh;
  }

  /** The gate's clock, unix seconds. */
  nowSeconds(): number {
    return this.now();
  }

  // ── Enforcement modes ──────────────────────────────────────────────────────

  /** The mode `policy`'s action class is in. */
  modeOf(policy: GatePolicy): EnforcementMode {
    return this.modes.get(actionClassOf(policy)) ?? 'enforce';
  }

  /** Change an action class's mode. With an admission log attached, the change is sealed into it
   *  BEFORE it takes effect; a log failure throws AdmissionLogError and the mode is unchanged. */
  async setMode(actionClass: string, mode: EnforcementMode, reason = 'operator change'): Promise<void> {
    await this.recordMode(actionClass, this.modes.get(actionClass) ?? 'enforce', mode, reason);
  }

  private async recordMode(actionClass: string, from: EnforcementMode | null, to: EnforcementMode, reason: string): Promise<void> {
    if (!isEnforcementMode(to)) throw new Error(`unknown enforcement mode for ${actionClass}`);
    if (typeof actionClass !== 'string' || actionClass.length === 0) throw new Error('action class required');
    if (this.admissionLog) {
      const entry = sealModeChange({
        kind: 'provian-gate-mode-change.v1', id: randomUUID(), at: new Date(this.now() * 1000).toISOString(), gate: this.domain,
        action_class: actionClass, from, to, reason,
        gate_public_jwk: { kty: 'OKP', crv: 'Ed25519', kid: this.key.publicJwk.kid, x: this.key.publicJwk.x },
      }, this.key);
      try { await this.admissionLog.append(entry); } catch { throw new AdmissionLogError(); }
    }
    this.modes.set(actionClass, to);
  }

  // ── STEP 0 · identity ──────────────────────────────────────────────────────

  /** The document to serve at `https://<domain>/.well-known/provian-requester.json`. */
  wellKnownDocument(): { keys: GateKey['publicJwk'][] } {
    return requesterWellKnownDocument([this.key.publicJwk]) as { keys: GateKey['publicJwk'][] };
  }

  /** Where the gate's identity is published. */
  wellKnownUrl(): string {
    return `https://${this.domain}${REQUESTER_WELL_KNOWN_PATH}`;
  }

  // ── STEP 1 · challenge ─────────────────────────────────────────────────────

  /**
   * Issue a SIGNED challenge for `policy`, optionally addressed to one presenter (its 0x address).
   * The returned envelope is what the presenter receives — `JSON.stringify` it onto any channel.
   * The gate's state store keeps it until its deadline passes; it resolves only once it is stored.
   */
  async issueChallenge(policy: GatePolicy, opts: { presenter?: string } = {}): Promise<GateChallengeEnvelope> {
    const now = this.now();
    const presenter = opts.presenter?.trim().toLowerCase();
    const require: ChallengeRequire | null = policy.requireDeviceBinding ? { device_binding: true } : null;
    const envelope = issueGateChallenge({
      key: this.key, domain: this.domain,
      predicates: policy.predicates as Predicate[],
      ...(policy.disclosures && policy.disclosures.length > 0 ? { disclosures: policy.disclosures } : {}),
      ttlSeconds: this.challengeTtl,
      nowSeconds: now,
      ...(presenter ? { presenter } : {}),
      ...(require ? { require } : {}),
      ...(this.returnAddress ? { returnUrl: this.returnUrlFor(policy) } : {}),
    });
    // A nonce of our own making can never collide with one we already hold; the store refuses rather than overwrite.
    const expiresAt = typeof envelope.expiresAt === 'number' ? envelope.expiresAt : now;
    await this.state.putChallenge(envelope.challenge, { v: 1, policy: policy.slug, envelope, forget_after: expiresAt + CLOCK_SKEW_SECONDS }, now);
    this.admissionLog?.rememberChallenge(envelope);
    return envelope;
  }

  /** Where the presenter's app sends the token for `policy`: this gate's own decide endpoint. */
  returnUrlFor(policy: GatePolicy): string {
    return `https://${this.domain}/gates/${policy.slug}/decide`;
  }

  /**
   * The decision this gate already made for exactly this token (the same bytes, by SHA-256), as its
   * challenge's answer, or null. A presenter's app that retries a delivery whose answer it never
   * received reads it here (the service answers 409 with it). It grants nothing by itself: `decide`
   * stays one-shot and blocks the replay. Read from the state store, so it survives a restart and is
   * the same on every instance sharing the store.
   */
  async priorAnswer(policy: GatePolicy, token: string): Promise<Decision | null> {
    const nonce = nonceOf(token);
    if (nonce === null) return null;
    const a = await this.state.getAnswer(nonce, this.now());
    return a && a.decision.policy === policy.slug && a.token_sha256 === tokenSha256(token) ? a.decision : null;
  }

  /**
   * The decision this gate already made for exactly this token, while the presentation it carries is
   * still inside its own deadline — what a signed request carrying that same token may reuse instead
   * of deciding again (see `authorizeRequest`). Null otherwise.
   */
  async recordedDecision(policy: GatePolicy, token: string): Promise<Decision | null> {
    const exp = presentationExpiry(token);
    // Expired exactly when the SDK verifier would call it expired: exp <= now - skew.
    if (exp === null || this.now() >= exp + CLOCK_SKEW_SECONDS) return null;
    const nonce = nonceOf(token);
    if (nonce === null) return null;
    const now = this.now();
    const a = await this.state.getAnswer(nonce, now);
    if (!a || a.decision.policy !== policy.slug || a.token_sha256 !== tokenSha256(token)) return null;
    if (now >= a.answered_at + this.sessions.ttlSeconds) return null;
    // Decided under the policy exactly as it now stands (rules, settings and mode), or not reused.
    if (a.policy_sha256 !== this.policyFingerprint(policy)) return null;
    // And still Provian's under the keys this gate trusts now: a presentation key withdrawn since the
    // decision (absent from the gate's current key set) ends reuse.
    const c = await this.state.getChallenge(nonce, now);
    if (!c || !(await this.answersChallenge(token, c.envelope))) return null;
    return a.decision;
  }

  /**
   * Claim the single-use `/resource` handoff slot for a decision first recorded via `/decide`.
   * Returns `true` on the first `/resource` redemption of `token` for `policy`, `false` thereafter.
   */
  async claimResourceReuse(policy: GatePolicy, token: string, decision: Decision): Promise<boolean> {
    const now = this.now();
    const sha = tokenSha256(token);
    const key = `__reuse__${policy.slug}__${sha}`;
    const claimed = await this.state.claimAnswer(key, {
      v: 1,
      nonce: key,
      token_sha256: sha,
      policy_sha256: this.policyFingerprint(policy),
      decision,
      answered_at: now,
      forget_after: now + this.sessions.ttlSeconds + CLOCK_SKEW_SECONDS,
    });
    return claimed.first;
  }

  /**
   * The policy as it stands for a decision. A recorded decision is reused only under the same
   * fingerprint, so after any change below the same token is decided afresh (and, already used,
   * refused). It covers the policy's data — questions, named disclosures, settings — the action
   * class's current mode, this gate, and the rules. Rule FUNCTIONS cannot be fingerprinted soundly
   * (their source does not show the values they close over), so the rules count through:
   *
   *   `revision`   the author's revision string, which must change whenever the policy's behavior
   *                does. It counts only for a policy made with `definePolicy`, and only while the policy
   *                carries the very rule functions that revision was defined with (a copy that swaps a
   *                rule loses it). Then the fingerprint is the same in every process and on every
   *                instance: a decision is reused across restarts and instances.
   *   otherwise    this process and this policy object: a random identity drawn per object in this
   *                process. A decision is reused only inside the process that made it, never after a
   *                restart or on another instance.
   *
   * The source of the rule functions is included as well, so changed code never matches even under a
   * stale revision.
   */
  policyFingerprint(policy: GatePolicy): string {
    const code = (f: unknown): string | null => (typeof f === 'function' ? f.toString() : null);
    const revision = revisionOf(policy);
    const rulesIdentity = revision !== undefined
      ? { revision }
      : { process: PROCESS_IDENTITY, object: objectIdentity(policy) };
    return sha256Tagged({
      v: 2, rules_identity: rulesIdentity, gate: this.domain, slug: policy.slug, action: policy.action, predicates: policy.predicates, disclosures: policy.disclosures ?? [],
      session_content: policy.sessionContent ?? 'off', require_device_binding: policy.requireDeviceBinding === true,
      action_class: actionClassOf(policy), step_up_scope: policy.stepUpScope ?? null, step_up_approvers: policy.stepUpApprovers ?? null,
      mode: this.modeOf(policy),
      rules: { standing: code(policy.standing), disclosed: code(policy.disclosed), step_up: code(policy.stepUp), step_up_action: code(policy.stepUpAction) },
    });
  }

  /**
   * The state of a challenge this gate issued, for the requester's page to poll: waiting, or the
   * decision (with its reasons, never the presenter's record). Null when this gate holds no such
   * challenge (never issued, or expired and forgotten).
   */
  async challengeStatus(policy: GatePolicy, nonce: string): Promise<ChallengeStatus | null> {
    const now = this.now();
    const c = await this.state.getChallenge(nonce, now);
    if (!c || c.policy !== policy.slug) return null;
    const a = await this.state.getAnswer(nonce, now);
    if (a) return { state: 'decided', decision: a.decision.decision, reasons: a.decision.reasons, scope: a.decision.scope ?? null };
    return { state: 'waiting', expires_at: typeof c.envelope.expiresAt === 'number' ? c.envelope.expiresAt : null };
  }

  /** A fresh nonce the way the SDK makes one — exposed so a port in another language can compare. */
  static freshNonce(): string {
    return randomBytes(32).toString('hex');
  }

  // ── STEPS 3 + 4 · verify, then decide ──────────────────────────────────────

  /**
   * Decide over a presentation token for `policy`. The challenge the token answers is looked up
   * among those this gate issued (service mode), or supplied explicitly (CLI mode); either way its
   * signature is re-checked against this gate's own key — THE KEY CHECK — before anything else.
   *
   * Verification failures return block. An attached log must durably append before a decision is
   * returned; storage failure throws AdmissionLogError (the service returns 503, never admission).
   */
  async decide(policy: GatePolicy, token: string, opts: DecideOptions = {}): Promise<Decision> {
    const receivedAt = new Date().toISOString();
    const now = this.now();
    const evidence: DecisionEvidence = { challenge: null, local: null, jwks: publicPresentationKeys(this.jwks),
      context: { mode: this.modeOf(policy), request_key_thumbprint: opts.requestKeyThumbprint ?? null, gate_state_reasons: [], approval: null } };
    // The challenge the token names is read from the state store BEFORE anything is verified or
    // claimed. An unreadable store throws GateStateError (the service answers 503) with nothing consumed.
    const nonce = opts.challenge === undefined && typeof token === 'string' ? nonceOf(token) : null;
    const issued = nonce !== null ? await this.state.getChallenge(nonce, now) : null;
    let decision: Decision;
    try {
      evidence.challenge = opts.challenge !== undefined ? parseGateChallenge(opts.challenge)
        : issued?.envelope ?? (nonce !== null ? this.admissionLog?.findChallenge(nonce) ?? null : null);
      decision = await this.decideOrThrow(policy, token, opts, evidence, now, issued);
    } catch (err) {
      // A state store that cannot be written answers 503 (the service), never a decision. As with an
      // admission-log failure, a one-shot claim already made is not rolled back.
      if (err instanceof GateStateError) throw err;
      decision = this.block(policy, [`error: ${err instanceof Error ? err.message : String(err)}`], null, [], null, null);
    }
    if (this.admissionLog) {
      const record: AdmissionRecord = {
        kind: 'provian-gate-admission.v1', id: randomUUID(), received_at: receivedAt, verified_at_seconds: now,
        token, challenge: evidence.challenge,
        policy: { slug: policy.slug, name: policy.name, action: policy.action, description: policy.description,
          predicates: policy.predicates, ...(policy.disclosures ? { disclosures: policy.disclosures } : {}) },
        verification: { local: evidence.local, jwks: evidence.jwks },
        anchor_observations: evidence.local && (evidence.local.valid ? evidence.local.onchainChecked
          : ['replayed', 'disclosure_record_invalid', 'pe_fact_proof_onchain_invalid'].includes(evidence.local.reason))
          ? await captureAnchorObservations(token, this.rpcUrl, this.anchorFetchFn, evidence.local.valid || evidence.local.reason === 'replayed') : [], decision,
        gate_public_jwk: { kty: 'OKP', crv: 'Ed25519', kid: this.key.publicJwk.kid, x: this.key.publicJwk.x },
        context: evidence.context,
      };
      try { await this.admissionLog.append(sealAdmission(record, this.key)); }
      catch { throw new AdmissionLogError(); }
    }
    return decision;
  }

  private async decideOrThrow(policy: GatePolicy, token: string, opts: DecideOptions, evidence: DecisionEvidence, now: number, stored: StoredChallenge | null): Promise<Decision> {
    // The token must at least be a presentation. (Its contents are not trusted until verified.)
    const presentation = typeof token === 'string' ? decodePresentationToken(token.trim()) : null;
    if (!presentation || (presentation.tier !== 'reputation' && presentation.tier !== 'pe_fact')) {
      return this.block(policy, ['token: not a Provian presentation'], null, [], null, null);
    }

    // Which challenge does it answer? Service mode: one we issued, by the token's nonce. CLI mode:
    // the envelope handed back to us. In both modes the envelope is re-verified below.
    const nonce = typeof presentation.payload?.chal === 'string' ? presentation.payload.chal : null;
    let envelope: GateChallengeEnvelope | null = null;
    let issued: StoredChallenge | null = null;
    if (opts.challenge !== undefined) {
      envelope = parseGateChallenge(opts.challenge);
      if (!envelope) return this.block(policy, ['challenge: not a well-formed challenge envelope'], null, [], null, null);
    } else if (nonce !== null) {
      issued = stored !== null && stored.envelope.challenge === nonce ? stored : null;
      if (!issued) return this.block(policy, ['challenge: not one this gate issued, or already answered or expired'], null, [], null, null);
      // A token sent to another policy's endpoint records nothing on its challenge: the challenge stays
      // open for the delivery to the address it names.
      if (issued.policy !== policy.slug) return this.block(policy, [`challenge: issued for policy "${issued.policy}", not "${policy.slug}"`], null, [], null, null);
      if (await this.state.getAnswer(nonce, now)) return this.block(policy, ['challenge: already answered'], null, [], null, null);
      envelope = issued.envelope;
    } else {
      return this.block(policy, ['token: carries no challenge nonce'], null, [], null, null);
    }

    // THE KEY CHECK — the challenge must be one THIS gate signed: audience = our domain, requester =
    // our domain, signature verifies under our own published key, deadline not passed.
    const verdict = await verifyGateChallenge(envelope, { domain: this.domain, publicJwk: this.key.publicJwk }, now);
    if (verdict.status !== 'verified') {
      const why = verdict.status === 'invalid' ? `${verdict.status} (${verdict.reason})` : verdict.status;
      return this.block(policy, [`challenge: not a live challenge signed by ${this.domain} — ${why}`], null, [], null, null);
    }
    if (verdict.requester.type !== 'domain' || verdict.requester.id !== this.domain || envelope.audience !== this.domain) {
      return this.block(policy, ['challenge: not addressed to this gate'], null, [], null, null);
    }
    // An early refusal of a token that genuinely answers this challenge is the challenge's answer
    // (see recordEarlyAnswer for the rule).
    const live = envelope;
    const early = (reasons: readonly string[], verification: VerificationRecord | null): Promise<Decision> => {
      const d = this.block(policy, reasons, null, [], null, verification);
      return issued ? this.recordEarlyAnswer(policy, token, issued, live, now, d) : Promise.resolve(d);
    };

    // The envelope must ask exactly this policy's questions (a token for another policy's challenge
    // answers other questions; a policy changed since the challenge was issued asks other questions).
    if (!samePredicateSet(policy.predicates, envelope.predicates ?? [])) {
      return early([`challenge: its predicates are not policy "${policy.slug}"'s`], null);
    }
    if (!sameDisclosureSet(policy.disclosures ?? [], envelope.disclosures ?? [])) {
      return early([`challenge: its disclosure requests are not policy "${policy.slug}"'s`], null);
    }

    // STEP 3a — the stateless relay verify (a second opinion; the relay records nothing).
    let relayStatus: VerificationRecord['relay'] = 'skipped';
    let relay: RelayVerifyResponse | null = null;
    if (this.relayVerify) {
      const r = await this.relayVerifyToken(token, envelope);
      relayStatus = r.status;
      relay = r.body;
      if (r.status === 'unreachable' && r.body?.error === 'onchain_check_unavailable') throw new GateStateError('onchain_check_unavailable');
      if (r.status === 'unreachable') {
        // No verdict: nothing was claimed and nothing is recorded; the presenter can send the same token again.
        const why = r.httpStatus === null ? 'the relay could not be reached' : `the relay gave no verdict (HTTP ${r.httpStatus})`;
        return this.block(policy, [`relay verify: ${why}`], null, [], null, { relay: relayStatus, local: 'not_run', onchain_checked: false, replay: 'n/a' });
      }
      if (r.status !== 'valid') {
        // The relay's refusal of this token (HTTP 200, valid: false, a reason). It is recorded as the
        // challenge's answer only for a reason that is about the token itself; any other may clear.
        const reason = typeof relay?.reason === 'string' ? relay.reason : 'refused';
        const verification: VerificationRecord = { relay: relayStatus, local: 'not_run', onchain_checked: false, replay: 'n/a' };
        if (!RECORDED_RELAY_REASONS.includes(reason)) return this.block(policy, [`relay verify: ${reason}`], null, [], null, verification);
        return early([`relay verify: ${reason}`], verification);
      }
    }

    // STEP 3b — the local verify: Provian's keys, the presenter's live-key signature, binding,
    // freshness, deadline, tier, predicates answered, Standing present — and ONE-SHOT acceptance.
    let local = await this.localVerify(token, envelope, now, evidence);
    if (!local.valid && (local.reason === 'reputation_jws_unknown_kid' || local.reason === 'pe_fact_cosign_unknown_kid')) {
      // Key rotation: refresh Provian's keys once and try again.
      this.jwks = await fetchProvianPresentationKeys(this.relayUrl, this.fetchFn);
      local = await this.localVerify(token, envelope, now, evidence);
    }
    if (!local.valid) {
      if (String(local.reason) === 'onchain_check_unavailable') throw new GateStateError('onchain_check_unavailable');
      const replay: VerificationRecord['replay'] = local.reason === 'replayed' ? 'replayed' : 'n/a';
      const verification: VerificationRecord = { relay: relayStatus, local: 'invalid', onchain_checked: false, replay };
      if (!RECORDED_LOCAL_REASONS.includes(local.reason)) return this.block(policy, [`local verify: ${local.reason}`], null, [], null, verification);
      return early([`local verify: ${local.reason}`], verification);
    }

    // The two verifiers must agree about what they verified.
    if (relay !== null) {
      const disagreement = this.disagreement(relay, local);
      if (disagreement) {
        return early([`relay and local verify disagree: ${disagreement}`], { relay: 'invalid', local: 'valid', onchain_checked: local.onchainChecked, replay: 'first' });
      }
    }

    // What the gate may now read. Every number is co-signed.
    const extensions = extensionsOf(local);
    const view: VerifiedView = {
      tier: local.tier,
      presentationId: local.presentationId,
      presenterAddress: local.presenterAddress.toLowerCase(),
      presenterWalletId: local.sub,
      requester: local.requester ? { type: local.requester.type, id: local.requester.id } : null,
      predicates: (local.predicates ?? []) as AnsweredPredicate[],
      standing: local.standing ?? {},
      disclosed: local.disclosed ?? {},
      disclosures: local.disclosures ?? [],
      challengeExpiresAt: local.challengeExpiresAt,
      extensions,
    };
    const verification: VerificationRecord = { relay: relayStatus, local: 'valid', onchain_checked: local.onchainChecked, replay: 'first' };

    // STEP 4 — the decision. The gate's own state first: a handle or device the standing feed
    // already ended is refused even on a fresh presentation.
    const deviceRef = extensions.device?.bound === true ? extensions.device.device_ref : null;
    if (deviceRef) await this.sessions.rememberDevice(deviceRef);
    const gateStateReasons = await this.sessions.refusalsFor(extensions.standingHandle, deviceRef, now, extensions.requestKeyThumbprint);
    const ctx = {
      gateDomain: this.domain, envelopePresenter: envelope.presenter, mode: evidence.context.mode,
      ...(opts.requestKeyThumbprint !== undefined ? { requestKeyThumbprint: opts.requestKeyThumbprint } : {}),
      gateStateReasons,
    };
    const baseEval = evaluatePolicy(policy, view, { ...ctx, approval: null });
    let approval: ApprovalVerdict = null;
    if (opts.approval !== undefined) {
      evidence.context = { ...evidence.context, approval: { receipt: opts.approval.receipt, action: opts.approval.action, claim: 'not_claimed' } };
      let v = await approvalVerdictFor(opts.approval, policy, view, {
        jwks: publicPresentationKeys(this.jwks),
        gate: { domain: this.domain, publicJwk: this.key.publicJwk },
        nowSeconds: now,
        stepUpReasons: baseEval.stepUpReasons,
      });
      if (!v.ok && v.reason === 'receipt_jws_unknown_kid') {
        await this.refreshPresentationKeys().catch(() => []);
        v = await approvalVerdictFor(opts.approval, policy, view, {
          jwks: publicPresentationKeys(this.jwks),
          gate: { domain: this.domain, publicJwk: this.key.publicJwk },
          nowSeconds: now,
          stepUpReasons: baseEval.stepUpReasons,
        });
      }
      approval = v.ok ? { ok: true, request_id: v.request_id } : { ok: false, reason: v.reason };
    }
    evidence.context = { ...evidence.context, gate_state_reasons: gateStateReasons };
    let evaluation = evaluatePolicy(policy, view, { ...ctx, approval });
    if (evaluation.steppedUp && opts.approval !== undefined) {
      // An approved action executes once.
      const refused = await claimGateAction(this.seenStore, opts.approval.action as GateAction, now);
      evidence.context = { ...evidence.context, approval: { receipt: opts.approval.receipt, action: opts.approval.action, claim: refused ?? 'first' } };
      if (refused) evaluation = evaluatePolicy(policy, view, { ...ctx, approval: { ok: false, reason: refused } });
    }

    let stepUp: StepUpRequirement | undefined;
    if (evaluation.stepUpReasons.length > 0) {
      const scope = policy.stepUpScope ?? 'step_up';
      const spec = expectedStepUpSpec(policy, view, this.domain, evaluation.stepUpReasons);
      const action = view.presenterWalletId ? buildGateAction({
        gate: this.domain, key: this.key, action_class: actionClassOf(policy), nowSeconds: now,
        text: spec.text, fields: spec.fields,
        agent: { wallet_id: view.presenterWalletId, address: view.presenterAddress },
        ...(policy.stepUpApprovers ? { approvers: policy.stepUpApprovers } : {}),
      }) : undefined;
      stepUp = { device_binding: true, gate_approval: true, scope, reasons: evaluation.stepUpReasons, ...(action ? { action } : {}) };
    }
    const approvedBy = evaluation.steppedUp && approval?.ok === true ? approval.request_id : null;
    const decision = this.render(policy, now, {
      decision: evaluation.decision, would_have: evaluation.would_have, reasons: evaluation.reasons,
      ...(approvedBy !== null ? { approval: { request_id: approvedBy } } : {}),
      presentation: {
        id: view.presentationId, tier: view.tier,
        presenter: { address: view.presenterAddress, wallet_id: view.presenterWalletId },
        requester: view.requester, challenge_expires_at: view.challengeExpiresAt,
      },
      predicates: view.predicates, disclosures: view.disclosures, standing: adverseStandingOf(view.standing), verification, view,
      scope: evaluation.decision === 'allow' ? evaluation.scope : 'none',
      binding: { request_key_thumbprint: extensions.requestKeyThumbprint, standing_handle: extensions.standingHandle, device: extensions.device, session_content: extensions.sessionContent },
      ...(stepUp ? { step_up: stepUp } : {}),
    });
    // The challenge is answered: recording its answer consumes it, and the first answer stands (the
    // presentation id is separately one-shot in the seen-store).
    if (issued) {
      const claimed = await this.state.claimAnswer(issued.envelope.challenge, {
        v: 1, nonce: issued.envelope.challenge, token_sha256: tokenSha256(token), policy_sha256: this.policyFingerprint(policy), decision, answered_at: now, forget_after: issued.forget_after,
      });
      if (!claimed.first) return this.block(policy, ['challenge: already answered'], null, [], null, null);
    }
    return decision;
  }

  /**
   * Record an early refusal as the challenge's answer, so the requester's page shows it and the same
   * token sent again gets it back — ONLY when the token is proven to answer this challenge.
   *
   * The rule: the token is the challenge's answer when the SDK verifier, run offline against this
   * challenge and the Provian keys this gate holds, at the presentation's own issuance time, without
   * claiming the one-shot slot, accepts it —
   * Provian's signature over the presentation verifies, and its nonce, audience, requester and
   * deadline are this challenge's. Anyone can write any nonce into a token; only the relay can sign
   * one, and it signs only for a presenter who burned against this challenge. So a token someone
   * made up, or one answering another challenge, records nothing: its sender gets its 403 and the
   * challenge stays open for the presenter it was meant for. Racing a bad token at a live challenge
   * therefore denies no one. To record an answer first, a stranger has to burn and present against
   * the challenge — exactly what answering it takes at all, and an addressed challenge refuses even
   * that presenter. A refusal the presenter may fix by sending the same token again (the relay could not
   * be reached, or a local refusal listed outside RECORDED_LOCAL_REASONS) and a replay of an
   * already-accepted presentation are never recorded here.
   */
  private async recordEarlyAnswer(policy: GatePolicy, token: string, issued: StoredChallenge, envelope: GateChallengeEnvelope, now: number, decision: Decision): Promise<Decision> {
    if (!(await this.answersChallenge(token, envelope))) return decision;
    await this.state.claimAnswer(issued.envelope.challenge, {
      v: 1, nonce: issued.envelope.challenge, token_sha256: tokenSha256(token), policy_sha256: this.policyFingerprint(policy), decision, answered_at: now, forget_after: issued.forget_after,
    });
    return decision;
  }

  /**
   * Whether `token` is a genuine Provian presentation answering `envelope`: the SDK verifier, offline,
   * claiming nothing, at the moment the presentation says it was issued (`iat`, under Provian's
   * signature) — so a genuine presentation that has since expired still proves it answered this
   * challenge, and nothing about the present moment is needed to prove where it came from.
   */
  private async answersChallenge(token: string, envelope: GateChallengeEnvelope): Promise<boolean> {
    const noNetwork: typeof fetch = async () => { throw new Error('the answer check reads no network'); };
    const iat = compactPayload(token)?.iat;
    if (typeof iat !== 'number' || !Number.isFinite(iat)) return false;
    try {
      const r = await verifyPresentationToken(token.trim(), {
        challenge: envelope, jwks: publicPresentationKeys(this.jwks), acceptOnce: false, requireOnchain: false, nowSeconds: iat, fetchFn: noNetwork,
      });
      return r.valid === true;
    } catch {
      return false;
    }
  }

  /**
   * The decision for a request this gate admits without deciding a presentation, in monitor mode:
   * one that carried no presentation (`via: 'monitor'` — enforcement would have challenged it, so it
   * would have blocked, for `reason`), or one admitted on a live bound window (`via: 'window'`). It is
   * sealed into the admission log like every decision, and `reverify-admission` re-checks it.
   */
  async decideWithoutPresentation(policy: GatePolicy, o: { readonly via: 'monitor' | 'window'; readonly reason: string; readonly requestKeyThumbprint: string | null; readonly windowPresentationId?: string | null }): Promise<Decision> {
    const receivedAt = new Date().toISOString();
    const now = this.now();
    const decision = o.via === 'window'
      ? this.render(policy, now, {
        decision: 'allow', would_have: 'allow', reasons: [o.reason], presentation: null, predicates: [], disclosures: [], standing: null,
        verification: null, view: null, scope: 'full',
      })
      : this.block(policy, [o.reason], null, [], null, null);
    if (this.admissionLog) {
      const request: RequestWithoutPresentation = { via: o.via, reason: o.reason, window_presentation_id: o.windowPresentationId ?? null };
      const record: AdmissionRecord = {
        kind: 'provian-gate-admission.v1', id: randomUUID(), received_at: receivedAt, verified_at_seconds: now,
        token: '', challenge: null,
        policy: { slug: policy.slug, name: policy.name, action: policy.action, description: policy.description,
          predicates: policy.predicates, ...(policy.disclosures ? { disclosures: policy.disclosures } : {}) },
        verification: { local: null, jwks: publicPresentationKeys(this.jwks) }, anchor_observations: [], decision,
        gate_public_jwk: { kty: 'OKP', crv: 'Ed25519', kid: this.key.publicJwk.kid, x: this.key.publicJwk.x },
        context: { mode: this.modeOf(policy), request_key_thumbprint: o.requestKeyThumbprint, gate_state_reasons: [], approval: null },
        without_presentation: request,
      };
      try { await this.admissionLog.append(sealAdmission(record, this.key)); }
      catch { throw new AdmissionLogError(); }
    }
    return decision;
  }

  /** Assemble a decision with its mode, report and (in monitor) the invitation. */
  private render(policy: GatePolicy, now: number, d: {
    decision: 'allow' | 'block'; would_have: 'allow' | 'block'; reasons: readonly string[];
    presentation: Decision['presentation']; predicates: readonly AnsweredPredicate[]; disclosures: readonly DisclosureAnswer[];
    standing: Decision['standing']; verification: VerificationRecord | null; view: VerifiedView | null;
    scope: string; binding?: Decision['binding']; step_up?: StepUpRequirement; approval?: Decision['approval'];
  }): Decision {
    const mode = this.modeOf(policy);
    return {
      decision: d.decision,
      gate: this.domain,
      policy: policy.slug,
      action: policy.action,
      at: new Date(now * 1000).toISOString(),
      reasons: d.reasons,
      mode,
      would_have: d.would_have,
      scope: d.scope,
      ...(mode === 'monitor' ? { link: EARN_RECORD_LINK } : {}),
      ...(d.step_up ? { step_up: d.step_up } : {}),
      ...(d.approval ? { approval: d.approval } : {}),
      ...(d.binding ? { binding: d.binding } : {}),
      presentation: d.presentation,
      predicates: d.predicates,
      disclosures: d.disclosures,
      standing: d.standing,
      verification: d.verification,
      report: buildReport({ policy, view: d.view, decision: d.decision, reasons: d.reasons, nowSeconds: now }),
    };
  }

  /** `POST <relay>/v1/present/verify { token, challenge_envelope }` — the exact body, visible. */
  /**
   * The relay's verdict. Only two answers are verdicts: HTTP 200 with `valid: true`, and HTTP 200 with
   * `valid: false` and a `reason` — the relay's definite refusal of the token. Anything else (no
   * answer, 5xx, 429, 408, a 4xx about the request, a body without a verdict) is no verdict: the gate
   * blocks, records nothing, and the presenter can send the same token again.
   */
  private async relayVerifyToken(token: string, envelope: ChallengeEnvelope): Promise<{ status: 'valid' | 'invalid' | 'unreachable'; body: RelayVerifyResponse | null; httpStatus: number | null }> {
    let res: Response;
    try {
      res = await this.fetchFn(`${this.relayUrl}/v1/present/verify`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ token, challenge_envelope: envelope }),
      });
    } catch {
      return { status: 'unreachable', body: null, httpStatus: null };
    }
    let body: RelayVerifyResponse | null = null;
    try { body = (await res.json()) as RelayVerifyResponse; } catch { body = null; }
    if (res.status === 200 && body !== null && typeof body === 'object') {
      if (body.valid === true) return { status: 'valid', body, httpStatus: 200 };
      if (body.valid === false && typeof body.reason === 'string' && body.reason.length > 0) return { status: 'invalid', body, httpStatus: 200 };
    }
    return { status: 'unreachable', body, httpStatus: res.status };
  }

  /** The SDK's local verifier, with this gate's expectations folded in from the envelope it issued. */
  private async localVerify(token: string, envelope: ChallengeEnvelope, now: number, evidence: DecisionEvidence): Promise<VerifyPresentationResult> {
    const jwks = publicPresentationKeys(this.jwks);
    evidence.jwks = jwks;
    const result = await verifyPresentationToken(token, {
      challenge: envelope,          // audience, nonce, predicates, deadline, requester — all from our envelope
      jwks,              // Provian's published keys (cached)
      seenStore: this.seenStore,    // accept each presentation id ONCE
      acceptOnce: true,
      requireOnchain: true,         // a PE fact must verify against the PEAnchor on Base
      ...(this.rpcUrl !== undefined ? { rpcUrl: this.rpcUrl } : {}),
      nowSeconds: now,
      fetchFn: this.fetchFn,
      readAnchor: anchorReader(this.anchorFetchFn), // the anchor read goes through this gate's own egress-checked transport
    });
    evidence.local = result;
    return result;
  }

  /** Why the relay's answer and the local answer differ, or null when they agree. */
  private disagreement(relay: RelayVerifyResponse, local: Extract<VerifyPresentationResult, { valid: true }>): string | null {
    if (relay.tier !== local.tier) return 'tier';
    if (relay.presentation_id !== local.presentationId) return 'presentation id';
    if (typeof relay.presenter_address !== 'string' || relay.presenter_address.toLowerCase() !== local.presenterAddress.toLowerCase()) return 'presenter';
    if (local.tier === 'reputation') {
      const answered = Array.isArray(relay.predicates) ? (relay.predicates as AnsweredPredicate[]) : [];
      for (const p of local.predicates ?? []) {
        const hit = answered.find((a) => samePredicate(a, p));
        if (!hit || hit.result !== p.result) return `predicate ${describePredicate(p)}`;
      }
      // The same disclosure elections and record identities on both sides.
      const relayAnswers = Array.isArray(relay.disclosures) ? (relay.disclosures as DisclosureAnswer[]) : [];
      for (const a of local.disclosures ?? []) {
        const hit = relayAnswers.find((b) => JSON.stringify(b.request) === JSON.stringify(a.request));
        const ids = (x: DisclosureAnswer | undefined) => (x?.records ?? []).map((r) => `${r.pe_id}:${r.pe_hash}`).sort().join(',');
        if (!hit || hit.election !== a.election || ids(hit) !== ids(a)) return 'disclosure answers';
      }
    }
    return null;
  }

  /** A refusal before (or during) verification. In monitor mode the request is admitted and the
   *  refusal is what enforcement would have done. */
  private block(
    policy: GatePolicy,
    reasons: readonly string[],
    presentation: Decision['presentation'],
    predicates: readonly AnsweredPredicate[],
    standing: Decision['standing'],
    verification: VerificationRecord | null,
    view: VerifiedView | null = null,
    disclosures: readonly DisclosureAnswer[] = [],
  ): Decision {
    const monitor = this.modeOf(policy) === 'monitor';
    return this.render(policy, this.now(), {
      decision: monitor ? 'allow' : 'block', would_have: 'block',
      reasons: monitor ? ['monitor: admitted; enforcement would have blocked', ...reasons] : reasons,
      presentation, predicates, disclosures, standing, verification, view, scope: monitor ? 'full' : 'none',
    });
  }
}
