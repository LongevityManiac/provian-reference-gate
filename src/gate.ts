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
import { adverseStandingOf, describePredicate, samePredicate, samePredicateSet, sameDisclosureSet } from './policy.js';
import { issueGateChallenge, parseGateChallenge, verifyGateChallenge, type ChallengeRequire, type GateChallengeEnvelope } from './challenge-require.js';
import { extensionsOf } from './presentation-extensions.js';
import { actionClassOf, approvalVerdictFor, evaluatePolicy, isEnforcementMode, type ApprovalVerdict } from './enforcement.js';
import { buildGateAction, claimGateAction, type GateAction } from './gate-action.js';
import { SessionRegistry } from './sessions.js';
import type { DisclosureAnswer } from '@provian/agent-sdk';
import { buildReport } from './report.js';
import { captureAnchorObservations, anchorFetch, anchorReader } from './anchor-evidence.js';
import { AdmissionLogError, publicPresentationKeys, sealAdmission, sealModeChange, type AdmissionLog, type AdmissionRecord, type DecisionContext } from './admission.js';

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
   *  `createFileSeenStore(path)` when more than one process may decide. */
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
}

interface IssuedChallenge {
  readonly envelope: GateChallengeEnvelope;
  readonly policy: string;
  consumedAt: number | null;
  /** The token that answered it and the decision, so the same token sent again gets the same answer. */
  answer: { readonly token: string; readonly decision: Decision } | null;
}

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
  private readonly seenStore: PresentationSeenStore;
  private readonly challengeTtl: number;
  private readonly returnAddress: boolean;
  private readonly rpcUrl: string | undefined;
  private readonly fetchFn: typeof fetch;
  private readonly anchorFetchFn: typeof fetch;
  private readonly now: () => number;
  /** Challenges this gate issued and has not yet consumed, by nonce. */
  private readonly issued = new Map<string, IssuedChallenge>();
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
    this.sessions = opts.sessions ?? new SessionRegistry();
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
   * The gate remembers it until it expires or is answered.
   */
  issueChallenge(policy: GatePolicy, opts: { presenter?: string } = {}): GateChallengeEnvelope {
    this.prune();
    const presenter = opts.presenter?.trim().toLowerCase();
    const require: ChallengeRequire | null = policy.requireDeviceBinding ? { device_binding: true } : null;
    const envelope = issueGateChallenge({
      key: this.key, domain: this.domain,
      predicates: policy.predicates as Predicate[],
      ...(policy.disclosures && policy.disclosures.length > 0 ? { disclosures: policy.disclosures } : {}),
      ttlSeconds: this.challengeTtl,
      nowSeconds: this.now(),
      ...(presenter ? { presenter } : {}),
      ...(require ? { require } : {}),
      ...(this.returnAddress ? { returnUrl: this.returnUrlFor(policy) } : {}),
    });
    // A nonce of our own making can never collide with one we already hold; refuse rather than overwrite.
    if (this.issued.has(envelope.challenge)) throw new Error('challenge nonce collision');
    this.admissionLog?.rememberChallenge(envelope);
    this.issued.set(envelope.challenge, { envelope, policy: policy.slug, consumedAt: null, answer: null });
    return envelope;
  }

  /** Where the presenter's app sends the token for `policy`: this gate's own decide endpoint. */
  returnUrlFor(policy: GatePolicy): string {
    return `https://${this.domain}/gates/${policy.slug}/decide`;
  }

  /**
   * The decision this gate already made for exactly this token, or null. A presenter's app that
   * retries a delivery whose answer it never received reads it here (the service answers 409 with
   * it). It grants nothing: `decide` itself stays one-shot and blocks the replay.
   */
  priorAnswer(policy: GatePolicy, token: string): Decision | null {
    const nonce = decodePresentationToken(token.trim())?.payload?.chal;
    if (typeof nonce !== 'string') return null;
    const c = this.issued.get(nonce);
    return c && c.policy === policy.slug && c.answer && c.answer.token === token.trim() ? c.answer.decision : null;
  }

  /**
   * The state of a challenge this gate issued, for the requester's page to poll: waiting, or the
   * decision (with its reasons, never the presenter's record). Null when this gate holds no such
   * challenge (never issued, or expired and forgotten).
   */
  challengeStatus(policy: GatePolicy, nonce: string): ChallengeStatus | null {
    this.prune();
    const c = this.issued.get(nonce);
    if (!c || c.policy !== policy.slug) return null;
    if (c.answer) return { state: 'decided', decision: c.answer.decision.decision, reasons: c.answer.decision.reasons, scope: c.answer.decision.scope ?? null };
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
    let decision: Decision;
    try {
      const decoded = decodePresentationToken(token.trim());
      const nonce = decoded?.payload?.chal;
      evidence.challenge = opts.challenge !== undefined ? parseGateChallenge(opts.challenge)
        : typeof nonce === 'string' ? this.issued.get(nonce)?.envelope ?? this.admissionLog?.findChallenge(nonce) ?? null : null;
      const entry = typeof nonce === 'string' && opts.challenge === undefined ? this.issued.get(nonce) : undefined;
      const consumedBefore = entry !== undefined && entry.consumedAt !== null;
      decision = await this.decideOrThrow(policy, token, opts, evidence, now);
      if (entry && !consumedBefore && entry.consumedAt !== null && entry.answer === null) entry.answer = { token: token.trim(), decision };
    } catch (err) {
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

  private async decideOrThrow(policy: GatePolicy, token: string, opts: DecideOptions, evidence: DecisionEvidence, now: number): Promise<Decision> {
    this.prune();

    // The token must at least be a presentation. (Its contents are not trusted until verified.)
    const presentation = typeof token === 'string' ? decodePresentationToken(token.trim()) : null;
    if (!presentation || (presentation.tier !== 'reputation' && presentation.tier !== 'pe_fact')) {
      return this.block(policy, ['token: not a Provian presentation'], null, [], null, null);
    }

    // Which challenge does it answer? Service mode: one we issued, by the token's nonce. CLI mode:
    // the envelope handed back to us. In both modes the envelope is re-verified below.
    const nonce = typeof presentation.payload?.chal === 'string' ? presentation.payload.chal : null;
    let envelope: GateChallengeEnvelope | null = null;
    let issued: IssuedChallenge | null = null;
    if (opts.challenge !== undefined) {
      envelope = parseGateChallenge(opts.challenge);
      if (!envelope) return this.block(policy, ['challenge: not a well-formed challenge envelope'], null, [], null, null);
    } else if (nonce !== null) {
      issued = this.issued.get(nonce) ?? null;
      if (!issued) return this.block(policy, ['challenge: not one this gate issued, or already answered or expired'], null, [], null, null);
      if (issued.policy !== policy.slug) return this.block(policy, [`challenge: issued for policy "${issued.policy}", not "${policy.slug}"`], null, [], null, null);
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
    // The envelope must ask exactly this policy's questions (a token for another policy's challenge
    // answers other questions).
    if (!samePredicateSet(policy.predicates, envelope.predicates ?? [])) {
      return this.block(policy, [`challenge: its predicates are not policy "${policy.slug}"'s`], null, [], null, null);
    }
    if (!sameDisclosureSet(policy.disclosures ?? [], envelope.disclosures ?? [])) {
      return this.block(policy, [`challenge: its disclosure requests are not policy "${policy.slug}"'s`], null, [], null, null);
    }

    // STEP 3a — the stateless relay verify (a second opinion; the relay records nothing).
    let relayStatus: VerificationRecord['relay'] = 'skipped';
    let relay: RelayVerifyResponse | null = null;
    if (this.relayVerify) {
      const r = await this.relayVerifyToken(token, envelope);
      relayStatus = r.status;
      relay = r.body;
      if (r.status !== 'valid') {
        const detail = r.status === 'invalid'
          ? (typeof relay?.reason === 'string' ? relay.reason : typeof relay?.error === 'string' ? relay.error : 'refused')
          : 'the relay could not be reached';
        return this.block(policy, [`relay verify: ${detail}`], null, [], null, { relay: relayStatus, local: 'not_run', onchain_checked: false, replay: 'n/a' });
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
      const replay: VerificationRecord['replay'] = local.reason === 'replayed' ? 'replayed' : 'n/a';
      return this.block(policy, [`local verify: ${local.reason}`], null, [], null, { relay: relayStatus, local: 'invalid', onchain_checked: false, replay });
    }

    // The two verifiers must agree about what they verified.
    if (relay !== null) {
      const disagreement = this.disagreement(relay, local);
      if (disagreement) {
        return this.block(policy, [`relay and local verify disagree: ${disagreement}`], null, [], null, { relay: 'invalid', local: 'valid', onchain_checked: local.onchainChecked, replay: 'first' });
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
    const gateStateReasons = this.sessions.refusalsFor(extensions.standingHandle, deviceRef, now);
    let approval: ApprovalVerdict = null;
    if (opts.approval !== undefined) {
      evidence.context = { ...evidence.context, approval: { receipt: opts.approval.receipt, action: opts.approval.action, claim: 'not_claimed' } };
      const v = await approvalVerdictFor(opts.approval, policy, view, { jwks: publicPresentationKeys(this.jwks), gate: { domain: this.domain, publicJwk: this.key.publicJwk }, nowSeconds: now });
      approval = v.ok ? { ok: true, request_id: v.request_id } : { ok: false, reason: v.reason };
    }
    evidence.context = { ...evidence.context, gate_state_reasons: gateStateReasons };
    const ctx = {
      gateDomain: this.domain, envelopePresenter: envelope.presenter, mode: evidence.context.mode,
      ...(opts.requestKeyThumbprint !== undefined ? { requestKeyThumbprint: opts.requestKeyThumbprint } : {}),
      gateStateReasons,
    };
    let evaluation = evaluatePolicy(policy, view, { ...ctx, approval });
    if (evaluation.steppedUp && opts.approval !== undefined) {
      // An approved action executes once.
      const refused = await claimGateAction(this.seenStore, opts.approval.action as GateAction, now);
      evidence.context = { ...evidence.context, approval: { receipt: opts.approval.receipt, action: opts.approval.action, claim: refused ?? 'first' } };
      if (refused) evaluation = evaluatePolicy(policy, view, { ...ctx, approval: { ok: false, reason: refused } });
    }

    // The challenge is answered: it cannot be answered again (the presentation id is separately
    // one-shot in the seen-store).
    if (issued) {
      if (issued.consumedAt !== null) return this.block(policy, ['challenge: already answered'], null, [], null, null);
      issued.consumedAt = now;
    }

    let stepUp: StepUpRequirement | undefined;
    if (evaluation.stepUpReasons.length > 0) {
      const scope = policy.stepUpScope ?? 'step_up';
      const written = policy.stepUpAction?.(view, evaluation.stepUpReasons) ?? {
        text: `${policy.action} at ${this.domain}, for ${view.presenterAddress}, with the narrower scope "${scope}". The presenter's record did not meet: ${evaluation.stepUpReasons.join('; ')}.`,
        fields: { presenter: view.presenterAddress, objections: [...evaluation.stepUpReasons] },
      };
      const action = view.presenterWalletId ? buildGateAction({
        gate: this.domain, key: this.key, action_class: actionClassOf(policy), nowSeconds: now,
        text: written.text, fields: { ...written.fields, policy: policy.slug, scope },
        agent: { wallet_id: view.presenterWalletId, address: view.presenterAddress },
        ...(policy.stepUpApprovers ? { approvers: policy.stepUpApprovers } : {}),
      }) : undefined;
      stepUp = { device_binding: true, gate_approval: true, scope, reasons: evaluation.stepUpReasons, ...(action ? { action } : {}) };
    }
    return this.render(policy, now, {
      decision: evaluation.decision, would_have: evaluation.would_have, reasons: evaluation.reasons,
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
  }

  /** Assemble a decision with its mode, report and (in monitor) the invitation. */
  private render(policy: GatePolicy, now: number, d: {
    decision: 'allow' | 'block'; would_have: 'allow' | 'block'; reasons: readonly string[];
    presentation: Decision['presentation']; predicates: readonly AnsweredPredicate[]; disclosures: readonly DisclosureAnswer[];
    standing: Decision['standing']; verification: VerificationRecord | null; view: VerifiedView | null;
    scope: string; binding?: Decision['binding']; step_up?: StepUpRequirement;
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
  private async relayVerifyToken(token: string, envelope: ChallengeEnvelope): Promise<{ status: 'valid' | 'invalid' | 'unreachable'; body: RelayVerifyResponse | null }> {
    let res: Response;
    try {
      res = await this.fetchFn(`${this.relayUrl}/v1/present/verify`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ token, challenge_envelope: envelope }),
      });
    } catch {
      return { status: 'unreachable', body: null };
    }
    let body: RelayVerifyResponse | null = null;
    try { body = (await res.json()) as RelayVerifyResponse; } catch { body = null; }
    if (res.status >= 500 || body === null) return { status: 'unreachable', body };
    return { status: body.valid === true ? 'valid' : 'invalid', body };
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

  /** Forget expired and answered challenges. */
  private prune(): void {
    const now = this.now();
    for (const [nonce, c] of this.issued) {
      const exp = typeof c.envelope.expiresAt === 'number' ? c.envelope.expiresAt : 0;
      // An answered challenge is kept until its deadline so the requester's page can read the decision.
      if (now > exp + CLOCK_SKEW_SECONDS) this.issued.delete(nonce);
    }
  }
}
