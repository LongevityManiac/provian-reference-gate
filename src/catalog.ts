import type { PresentationSeenStore } from '@provian/agent-sdk';
import { AgentBindings } from './agent-binding.js';
import { isRecord } from './canonical.js';
import { definePolicy } from './policy.js';
import { requestHeader, type SignedRequest } from './http-signature.js';
import { verifyWebBotAuth, type BotAuth } from './web-bot-auth.js';
import type { GatePolicy, Decision } from './types.js';
import type { Gate } from './gate.js';
import type { GateStateStore } from './state-store.js';
import type { PublicDecision, PublicReceipts } from './public-receipt.js';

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
}

const items = [{ id: '01', name: 'Granite' }, { id: '02', name: 'Quartz' }, { id: '03', name: 'Slate' }];
type Verified = Extract<BotAuth, { ok: true }>;

export class Catalog {
  private readonly bindings: AgentBindings;
  private readonly policy: GatePolicy;
  constructor(private o: CatalogOptions) {
    this.policy = o.policy ?? catalogPolicy;
    this.bindings = new AgentBindings(o.gate, o.directory);
  }

  get requiresWork(): boolean { return !!this.o.work; }

  /** A slot can be claimed by exactly one process. The high water mark just saves reads. */
  private async count(id: string, now: number, limit: number) {
    const day = Math.floor(now / 86400);
    const key = JSON.stringify(['catalog', day, id]);
    const end = (day + 1) * 86400;
    const used = (await this.o.state.getSessionRecord(key, now))?.version ?? 0;
    for (let n = used + 1; n <= limit; n++) {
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

  async read(req: SignedRequest) {
    const { gate, nonces, receipts, webOnly } = this.o;
    const mode = gate.modeOf(this.policy);
    const monitor = mode === 'monitor';
    let auth: BotAuth = { ok: false, reason: 'wrong_authority' };
    if (req.authority.toLowerCase().replace(/:443$/, '') === gate.domain)
      auth = await verifyWebBotAuth(req, nonces, this.o.directory, () => gate.nowSeconds());
    let result: { status: number; reason: string; limit?: number; used?: number; session?: string };
    try {
      result = auth.ok ? await this.evaluate(req, auth) : { status: 401, reason: auth.reason };
    } catch { result = { status: 503, reason: 'verification_unavailable' }; }
    const { status, ...detail } = result;
    const decision: PublicDecision = {
      ...detail, policy: 'catalog', mode,
      decision: monitor || status === 200 ? 'allow' : 'block',
      would_have: status === 200 ? 'allow' : 'block',
      keyid: auth.ok ? auth.keyid : null, ...(auth.ok ? { request_hash: auth.request_hash } : {}),
      ...(result.limit === 100 ? { checks: this.policy.predicates } : {}),
    };
    const links = await receipts.issue(decision);
    const challenge = !webOnly && result.limit === 10 ? await gate.issueChallenge(this.policy) : null;
    return { status: monitor ? 200 : status, body: { ...decision, ...links, ...(challenge ? { challenge } : {}),
      ...(decision.decision === 'allow' ? { items } : {}) } };
  }

  private async evaluate(req: SignedRequest, bot: Verified) {
    const { gate, state, work } = this.o;
    const { keyid, key } = bot;
    const now = gate.nowSeconds();
    const policy = this.policy;
    const fingerprint = gate.policyFingerprint(policy);
    const mode = gate.modeOf(policy);
    const sessions = gate.sessions;
    const day = Math.floor(now / 86400);
    const binding = 'catalog-binding:' + keyid;
    const grant = JSON.stringify(['catalog-grant', fingerprint, day, keyid]);
    const statement = this.o.webOnly ? null : await this.bindings.lookup(bot.origin, keyid);
    const prior = await state.getSessionRecord(binding, now);
    const deny = (reason: string) => ({ status: 403, reason });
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
    const refusal = async (reason: string) => ({
      ...deny(reason), session: await sessions.catalogSessionState(keyid, gate.nowSeconds(), fingerprint),
    });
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
    let limit = 10;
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
      limit = 100;
    } else if (statement) {
      const previous = await state.getSessionRecord(grant, now);
      if (!sessions.windowsBlockedBy(now) && previous && isRecord(previous.value) && previous.value.handle === handle &&
          typeof previous.value.id === 'string' && typeof previous.value.address === 'string') {
        device = typeof previous.value.device === 'string' ? previous.value.device : null;
        if (!(await sessions.refusalsFor(handle, device, now, keyid, previous.version)).length &&
            !await sessions.rerunRequiredFor(handle, previous.version, now)) {
          limit = 100;
          id = previous.value.id;
          address = previous.value.address;
        }
      }
    }
    // The SDK retries a 401 with a presentation. Never trigger a burn on the
    // ordinary read, an unknown caller or a key that already has a valid grant.
    if (req.query === 'limit=100' && limit === 10) {
      if (!statement) return deny('standing_binding_required');
      return { status: 401, reason: 'presentation_required', limit };
    }
    if (work) {
      const checked = await work.verify(data.work_receipt, { keyid, address });
      if (checked.valid !== true) return deny('work_receipt_invalid');
      if (work.clientApproval && checked.clientApproved !== true) return deny('client_approval_required');
    }
    // Standing may have changed while the verifier waited for the relay or Base.
    const checkedAt = gate.nowSeconds();
    if (Math.floor(checkedAt / 86400) !== day || (statement && statement.expires <= checkedAt))
      return deny('request_expired');
    if (sessions.windowsBlockedBy(checkedAt) && sessions.feedHealth().state !== 'none') return deny('standing_feed_unavailable');
    const stopped = await halted();
    if (stopped) return stopped;
    if (limit === 100 && ((await sessions.refusalsFor(handle, device, checkedAt, keyid, now)).length ||
        await sessions.rerunRequiredFor(handle, now, checkedAt))) return deny('presentation_no_longer_valid');
    if (decision && token && !await gate.claimResourceReuse(policy, token, decision)) return deny('presentation_no_longer_valid');
    if (limit === 100 && token && !sessions.windowsBlockedBy(now)) await state.putSessionRecord(grant, {
      version: now, forget_after: (day + 1) * 86400, value: { handle, device, id, address },
    });
    const used = await this.count(mode + ':' + keyid, now, limit);
    if (used === null) return { status: 429, reason: 'daily_limit', limit, used: limit };
    const window = await sessions.open({ thumbprint: keyid, jwk: key, handle, device_ref: device, policy: 'catalog',
      presentation_id: id }, now, { policyFingerprint: fingerprint });
    return await halted() ?? { status: 200, reason: limit === 100 ? 'record_verified' : 'signature_verified',
      limit, used, session: window ? 'open' : 'none' };
  }
}
