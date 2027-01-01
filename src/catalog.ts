import { randomUUID } from 'node:crypto';
import type { PresentationSeenStore } from '@provian/agent-sdk';
import { AgentBindings, type AgentBinding } from './agent-binding.js';
import { canonicalJson, isRecord } from './canonical.js';
import { definePolicy } from './policy.js';
import { requestHeader, type SignedRequest } from './http-signature.js';
import { verifyWebBotAuth, type BotAuth } from './web-bot-auth.js';
import type { GatePolicy, Decision } from './types.js';
import type { Gate } from './gate.js';
import type { GateStateStore } from './state-store.js';
import type { PublicDecision, PublicReceipts } from './public-receipt.js';
import { CONSOLE_HALTED } from './sessions.js';
import { DEFAULT_RULES, type EffectiveRules } from './rules.js';
import type { Forwarded } from './upstream.js';

export const catalogPolicy = definePolicy({
  slug: 'catalog', revision: 'catalog@1', name: 'Catalog',
  action: 'Raise the daily catalog limit from 10 to 100 reads',
  description: '30 active days, 25 witnessed financial actions and no adverse events.',
  predicates: [
    { field: 'continuity.active_days', op: 'gte', threshold: 30 },
    { field: 'money.witnessed_financial', op: 'gte', threshold: 25 },
    { field: 'standing.adverse_events', op: 'in', set: [0] },
  ],
  standing: view => [
    ...(view.standing['standing.adverse_events'] === 0 ? [] : ['adverse standing']),
    ...(view.extensions?.requestKeyThumbprint && view.extensions.standingHandle ? [] : ['request binding missing']),
  ],
});

export interface WorkRequirement {
  clientApproval: boolean;
  /** The verifier must establish the evidence, subject and client independently. */
  verify(evidence: unknown, subject: { keyid: string; address: string | null }):
    Promise<{ valid: boolean; clientApproved: boolean }>;
}
export interface CatalogOptions {
  gate: Gate;
  policy?: GatePolicy;
  state: GateStateStore;
  nonces: PresentationSeenStore;
  receipts: PublicReceipts;
  directory?: (url: URL) => Promise<Response>;
  work?: WorkRequirement;
  webOnly?: boolean;
  /** The rules as they stand now, when they can differ from 10 reads and 100 with a record. */
  rules?: () => EffectiveRules;
}
/** Serve the operator's own service instead of the sample items. */
export interface CatalogForward {
  route: string;
  /** Fires when the caller leaves. */
  gone: AbortSignal;
  open(receipt: string): Promise<Forwarded>;
}

const items = [{ id: '01', name: 'Granite' }, { id: '02', name: 'Quartz' }, { id: '03', name: 'Slate' }];
type Verified = Extract<BotAuth, { ok: true }>;

export class Catalog {
  private readonly bindings: AgentBindings;
  private derived: GatePolicy | undefined;
  constructor(private o: CatalogOptions) {
    this.bindings = new AgentBindings(o.gate, o.directory);
  }

  get requiresWork(): boolean { return !!this.o.work; }

  private get rules(): EffectiveRules { return this.o.rules?.() ?? DEFAULT_RULES; }

  /** The policy with the thresholds in force. It does not name the limits, so changing one keeps the
   *  grants already made. */
  get policy(): GatePolicy {
    const base = this.o.policy ?? catalogPolicy;
    if (!this.o.rules) return base;
    const { min_active_days: days, min_acts: acts } = this.rules.record;
    const least: Record<string, number> = { 'continuity.active_days': days, 'money.witnessed_financial': acts };
    const predicates = base.predicates.map(p => least[p.field] === undefined ? p : { ...p, threshold: least[p.field]! });
    if (!this.derived || canonicalJson(this.derived.predicates) !== canonicalJson(predicates)) this.derived = { ...base, predicates,
      action: 'Raise the daily read limit',
      description: `${days} active days, ${acts} witnessed financial actions and no adverse events.` };
    return this.derived;
  }

  private slots(id: string, now: number): string { return JSON.stringify(['catalog', Math.floor(now / 86400), id]); }
  private async used(id: string, now: number): Promise<number> {
    return (await this.o.state.getSessionRecord(this.slots(id, now), now))?.version ?? 0;
  }

  /** A slot can be claimed by exactly one process. The high water mark just saves reads. */
  private async count(id: string, now: number, limit: number) {
    const key = this.slots(id, now);
    const end = (Math.floor(now / 86400) + 1) * 86400;
    for (let n = await this.used(id, now) + 1; n <= limit; n++) {
      if (await this.o.nonces.claim(key + ':' + n, end, now)) {
        await this.o.state.putSessionRecord(key, { version: n, forget_after: end, value: n });
        return n;
      }
    }
    return null;
  }

  async session(keyid: string) {
    const { gate } = this.o;
    return gate.sessions.find(keyid, 'catalog', gate.nowSeconds(), gate.policyFingerprint(this.policy));
  }

  async read(req: SignedRequest, forward?: CatalogForward) {
    const { gate, nonces, receipts, webOnly } = this.o;
    const id = randomUUID();
    let asked: Promise<Forwarded | null> | undefined;
    const ask = forward && (() => asked ??= forward.open(id).catch(() => null));
    const mode = gate.modeOf(this.policy);
    const monitor = mode === 'monitor';
    let auth: BotAuth = { ok: false, reason: 'wrong_authority' };
    if (req.authority.toLowerCase().replace(/:443$/, '') === gate.domain)
      auth = await verifyWebBotAuth(req, nonces, this.o.directory, () => gate.nowSeconds());
    let result: { status: number; reason: string; limit?: number; used?: number; session?: string; record?: boolean };
    let statement: AgentBinding | null = null;
    let haltUnknown = false;
    try {
      if (auth.ok && !webOnly) statement = await this.bindings.lookup(auth.origin, auth.keyid);
      result = auth.ok ? await this.evaluate(req, auth, statement, ask, forward?.gone) : this.mayBeUnsigned(req) ? { status: 200, reason: 'unsigned' }
        : { status: 401, reason: auth.reason };
    } catch { result = { status: 503, reason: 'verification_unavailable' }; }
    // Watching lets a refused request through, so ask whether the caller it names is halted.
    const recheck = async (): Promise<void> => {
      const { console } = gate.sessions;
      if (!monitor || !console || !auth.keyid || !auth.origin || result.status === 200 || result.reason === CONSOLE_HALTED) return;
      try {
        if (!webOnly) statement ??= await this.bindings.lookup(auth.origin, auth.keyid).catch(() => null);
        const prior = (await this.o.state.getSessionRecord('catalog-binding:' + auth.keyid, gate.nowSeconds()))?.value;
        const halt = await gate.sessions.consoleHalt(true, auth.keyid, statement?.handle, typeof prior === 'string' ? prior : null);
        if (halt) result = { status: 403, reason: halt };
      } catch {
        if (console.watch) return;
        haltUnknown = true;
        result = { status: 503, reason: 'verification_unavailable' };
      }
    };
    const passes = (): boolean => result.status === 200 || (monitor && result.reason !== CONSOLE_HALTED && !haltUnknown);
    await recheck();
    const got = passes() ? await ask?.() : undefined;
    // The halt may have come while the upstream worked.
    if (got) await recheck();
    const allowed = passes();
    const answer = allowed ? got : undefined;
    if (!allowed) void asked?.then(a => a?.body.destroy());
    const { status, record, ...detail } = result;
    const decision: PublicDecision = {
      ...detail, policy: 'catalog', mode,
      decision: allowed ? 'allow' : 'block',
      would_have: status === 200 ? 'allow' : 'block',
      keyid: auth.ok ? auth.keyid : null, ...(auth.ok ? { request_hash: auth.request_hash } : {}),
      ...(record ? { checks: this.policy.predicates } : {}),
      ...(forward ? { route: forward.route } : {}), ...(answer === null ? { upstream: 'unavailable' as const } : {}),
    };
    const links = await receipts.issue(decision, id).catch((err: unknown) => { answer?.body.destroy(); throw err; });
    const challenge = !answer && !webOnly && record === false ? await gate.issueChallenge(this.policy) : null;
    const served = answer === null ? 502 : answer?.status ?? (allowed ? 200 : status);
    return { status: served, ...(answer ? { answer } : {}), body: { ...decision, ...links, ...(challenge ? { challenge } : {}),
      ...(allowed && !forward ? { items } : {}) } };
  }

  /** Only a caller that claims no identity. A bad signature is never taken for a missing one. */
  private mayBeUnsigned(req: SignedRequest): boolean {
    const { require_signature, allowed } = this.rules;
    return require_signature === false && !allowed &&
      !['signature', 'signature-input', 'signature-agent', 'provian-presentation'].some(h => requestHeader(req, h));
  }

  private async evaluate(req: SignedRequest, bot: Verified, statement: AgentBinding | null, ask?: () => Promise<Forwarded | null>, gone?: AbortSignal) {
    const { gate, state, work } = this.o;
    const { keyid, key } = bot;
    const now = gate.nowSeconds();
    const policy = this.policy;
    const { limits, blocked, allowed } = this.rules;
    const fingerprint = gate.policyFingerprint(policy);
    const mode = gate.modeOf(policy);
    const sessions = gate.sessions;
    const day = Math.floor(now / 86400);
    const binding = 'catalog-binding:' + keyid;
    const grant = JSON.stringify(['catalog-grant', fingerprint, day, keyid]);
    const prior = await state.getSessionRecord(binding, now);
    const deny = (reason: string) => ({ status: 403, reason });
    const refusal = async (reason: string) => ({
      ...deny(reason), session: await sessions.catalogSessionState(keyid, gate.nowSeconds(), fingerprint),
    });
    const stop = await sessions.consoleHalt(mode === 'monitor', keyid, statement?.handle, typeof prior?.value === 'string' ? prior.value : null);
    if (stop) return refusal(stop);
    if (prior && typeof prior.value !== 'string') return deny('standing_binding_invalid');
    // Remember negative standing even if a later request omits its binding. A grant
    // always needs the current statement from the host named in Signature-Agent.
    const handle = statement?.handle ?? (typeof prior?.value === 'string' ? prior.value : 'web:' + keyid);
    if (statement && prior?.value !== handle) {
      if (prior && (typeof prior.value !== 'string' || !await sessions.rotated(prior.value, now)))
        return deny('request_key_already_bound');
      await state.putSessionRecord(binding, { version: statement.issued, value: handle, forget_after: Number.MAX_SAFE_INTEGER });
      if ((await state.getSessionRecord(binding, now))?.value !== handle) return deny('request_key_already_bound');
    }
    if (statement?.status === 'halted') {
      await sessions.observeHaltedBinding(handle, statement.issued, statement.expires, now);
      return refusal('presenter_halted');
    }
    const halted = async () => {
      const reasons = await sessions.refusalsFor(handle, null, gate.nowSeconds(), keyid);
      if (!reasons.length) return null;
      return refusal(reasons[0]!);
    };
    const refused = await halted();
    if (refused) return refused;
    const named = (list: readonly string[]) => list.includes(keyid) || list.includes(handle);
    if (blocked && named(blocked)) return deny('blocked');
    if (allowed && !named(allowed)) return deny('not_allowed');
    if (sessions.windowsBlockedBy(now) && sessions.feedHealth().state !== 'none') return deny('standing_feed_unavailable');
    let data: unknown = {};
    if (req.body?.length) {
      try { data = JSON.parse(Buffer.from(req.body).toString('utf8')); } catch { return deny('invalid_body'); }
    }
    if (!isRecord(data)) return deny('invalid_body');
    const header = requestHeader(req, 'provian-presentation');
    if ((header !== undefined && data.token !== undefined) ||
        (data.token !== undefined && typeof data.token !== 'string')) return deny('invalid_presentation');
    const token = header ?? data.token;
    let record = false;
    let id = 'web:' + keyid;
    let address: string | null = null;
    let device: string | null = null;
    let decision: Decision | undefined;
    if (work && !data.work_receipt) return deny('work_receipt_required');
    if (token !== undefined) {
      if (!token || this.o.webOnly) return deny('invalid_presentation');
      if (!statement) return deny('standing_binding_required');
      const recorded = await gate.recordedDecision(policy, token);
      decision = recorded ?? await gate.decide(policy, token, { requestKeyThumbprint: keyid });
      if (decision.reasons.includes(CONSOLE_HALTED)) return deny(CONSOLE_HALTED);
      if (decision.reasons.some(r => r === 'presenter_halted' || r === 'relay verify: presenter_halted'))
        return deny('presenter_halted');
      if (decision.decision !== 'allow' || decision.would_have !== 'allow' || decision.scope !== 'full' ||
          !decision.presentation || decision.binding?.request_key_thumbprint !== keyid ||
          decision.binding.standing_handle !== handle || decision.verification?.local !== 'valid' ||
          decision.verification.replay !== 'first') return deny('presentation_refused');
      address = decision.presentation.presenter.address;
      device = decision.binding.device?.bound ? decision.binding.device.device_ref : null;
      const at = Math.floor(Date.parse(decision.at) / 1000);
      if (!Number.isFinite(at) || (await sessions.refusalsFor(handle, device, now, keyid, at)).length ||
          await sessions.rerunRequiredFor(handle, at, now))
        return deny('presentation_no_longer_valid');
      id = decision.presentation.id;
      record = true;
    } else if (statement) {
      const previous = await state.getSessionRecord(grant, now);
      if (!sessions.windowsBlockedBy(now) && previous && isRecord(previous.value) && previous.value.handle === handle &&
          typeof previous.value.id === 'string' && typeof previous.value.address === 'string') {
        device = typeof previous.value.device === 'string' ? previous.value.device : null;
        if (!(await sessions.refusalsFor(handle, device, now, keyid, previous.version)).length &&
            !await sessions.rerunRequiredFor(handle, previous.version, now)) {
          record = true;
          id = previous.value.id;
          address = previous.value.address;
        }
      }
    }
    // A record never lowers a caller's limit.
    const limit = record ? Math.max(limits.signed_per_day, limits.record_per_day) : limits.signed_per_day;
    // The SDK retries a 401 with a presentation. Never trigger a burn on the
    // ordinary read, an unknown caller or a key that already has a valid grant.
    if (!ask && req.query === 'limit=100' && !record) {
      if (!statement) return deny('standing_binding_required');
      return { status: 401, reason: 'presentation_required', limit, record };
    }
    if (work) {
      const checked = await work.verify(data.work_receipt, { keyid, address });
      if (checked.valid !== true) return deny('work_receipt_invalid');
      if (work.clientApproval && checked.clientApproved !== true) return deny('client_approval_required');
    }
    const admitted = { status: 200, reason: record ? 'record_verified' : 'signature_verified', limit, record };
    const spent = { status: 429, reason: 'daily_limit', limit, used: limit, record };
    if (ask) {
      // Read the upstream before spending anything, so its failure costs neither a read nor a presentation.
      // A caller that leaves while it works is charged, or leaving early would be free.
      if (await this.used(mode + ':' + keyid, now) >= limit) return spent;
      const answer = await ask();
      if (!gone?.aborted && (!answer || answer.status >= 500)) return await halted() ?? admitted;
    }
    // Standing may have changed while the verifier waited for the relay, Base or the upstream.
    const checkedAt = gate.nowSeconds();
    if (Math.floor(checkedAt / 86400) !== day || (statement && statement.expires <= checkedAt))
      return deny('request_expired');
    if (sessions.windowsBlockedBy(checkedAt) && sessions.feedHealth().state !== 'none') return deny('standing_feed_unavailable');
    const stopped = await halted();
    if (stopped) return stopped;
    if (record && ((await sessions.refusalsFor(handle, device, checkedAt, keyid, now)).length ||
        await sessions.rerunRequiredFor(handle, now, checkedAt))) return deny('presentation_no_longer_valid');
    if (decision && token && !await gate.claimResourceReuse(policy, token, decision)) return deny('presentation_no_longer_valid');
    if (record && token && !sessions.windowsBlockedBy(now)) await state.putSessionRecord(grant, {
      version: now, forget_after: (day + 1) * 86400, value: { handle, device, id, address },
    });
    const used = await this.count(mode + ':' + keyid, now, limit);
    if (used === null) return spent;
    const window = await sessions.open({ thumbprint: keyid, jwk: key, handle, device_ref: device, policy: 'catalog',
      presentation_id: id }, now, { policyFingerprint: fingerprint });
    return await halted() ?? { ...admitted, used, session: window ? 'open' : 'none' };
  }
}
