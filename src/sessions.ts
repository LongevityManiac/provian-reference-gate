/**
 * After a request-bound allow, the request key can open a short window scoped to the gate's
 * policy. Each subsequent request still needs a valid signature and a fresh nonce. Windows and
 * feed invalidations live in the same store as decisions. Feed freshness is checked per instance.
 */
import { parseEd25519PublicJwk, type Ed25519PublicJwk } from './http-signature.js';
import { isRecord } from './canonical.js';
import { createMemoryGateStateStore, GateStateError, type GateStateStore } from './state-store.js';

const EXPIRED_WINDOW_RETENTION_SECONDS = 60;
/** The one refusal that also stops a gate that is only watching: a console halt is a deliberate act. */
export const CONSOLE_HALTED = 'console_halted';

export interface SessionWindow {
  readonly thumbprint: string;
  readonly jwk: Ed25519PublicJwk;
  readonly presentation_id: string;
  readonly handle: string;
  readonly device_ref: string | null;
  readonly policy: string;
  readonly opened_at: number;
  readonly expires_at: number;
}

export type FeedHealth =
  | { readonly state: 'none' }
  | { readonly state: 'fresh'; readonly head_generated_at: number }
  | { readonly state: 'stale'; readonly reason: string }
  | { readonly state: 'broken'; readonly reason: string };

export type WindowRefusal =
  | 'session_none' | 'session_expired' | 'session_rerun_required' | 'session_feed_stale' | 'session_feed_broken'
  | 'session_feed_absent' | typeof CONSOLE_HALTED;

export interface SessionRegistryOptions {
  readonly onHalt?: (event: HaltEvent) => Promise<void>;
  /** Window lifetime. Default 900 s; at most one day. */
  readonly ttlSeconds?: number;
  /** Windows open only while a standing feed is attached and fresh. Default true. */
  readonly requireFeed?: boolean;
  readonly maxHeadAgeSeconds?: number;
  /** Retention of device revocations and requests to re-evaluate standing. Default one day. */
  readonly memorySeconds?: number;
  /** Share the same store as the gate's decisions. The default is in memory. */
  readonly stateStore?: GateStateStore;
}

export type FeedEventKind = 'key_rotated' | 'device_revoked' | 'adverse_event' | 'adverse_outcome' | 'outcome_withdrawn' | 'owner_halted' | 'owner_lifted';

export interface HaltEvent {
  source: 'owner' | 'operator' | 'console';
  target: string;
  halted: boolean;
  version: number;
  at: number;
}

export class SessionRegistry {
  private readonly onHalt: SessionRegistryOptions['onHalt'];
  readonly ttlSeconds: number;
  readonly requireFeed: boolean;
  private readonly memorySeconds: number;
  private readonly maxHeadAgeSeconds: number;
  private readonly store: GateStateStore;
  private health: FeedHealth = { state: 'none' };
  /** Set while a console is connected. Its halts are kept per epoch, so a local disconnect drops them
   *  all. `watch`: they only block while the gate enforces. */
  console: { readonly epoch: number; readonly watch: boolean } | null = null;

  constructor(o: SessionRegistryOptions = {}) {
    const ttl = o.ttlSeconds ?? 900;
    if (!Number.isInteger(ttl) || ttl <= 0 || ttl > 86_400) throw new Error('session ttlSeconds must be 1..86400');
    this.onHalt = o.onHalt;
    this.ttlSeconds = ttl;
    this.requireFeed = o.requireFeed !== false;
    this.maxHeadAgeSeconds = o.maxHeadAgeSeconds ?? 900;
    this.memorySeconds = Math.max(o.memorySeconds ?? 86_400, ttl);
    this.store = o.stateStore ?? createMemoryGateStateStore();
  }

  feedHealth(): FeedHealth { return this.health; }
  setFeedHealth(h: FeedHealth): void { this.health = h; }

  /** Whether a window may be opened or used right now; null when it may. */
  windowsBlockedBy(nowSeconds?: number): WindowRefusal | null {
    switch (this.health.state) {
      case 'fresh': return nowSeconds !== undefined && nowSeconds - this.health.head_generated_at > this.maxHeadAgeSeconds
        ? 'session_feed_stale' : null;
      case 'stale': return 'session_feed_stale';
      case 'broken': return 'session_feed_broken';
      case 'none': return this.requireFeed ? 'session_feed_absent' : null;
    }
  }

  private static key(thumbprint: string, policy: string, policyFingerprint: string): string {
    return JSON.stringify(['window', thumbprint, policy, policyFingerprint]);
  }

  /** Open at the decision time so retrying a decided presentation never extends its window. */
  async open(
    w: Omit<SessionWindow, 'opened_at' | 'expires_at'>,
    now: number,
    { policyFingerprint = '', decidedAt = now }: { policyFingerprint?: string; decidedAt?: number } = {},
  ): Promise<SessionWindow | null> {
    if (this.windowsBlockedBy(now) !== null || !w.handle) return null;
    const window: SessionWindow = { ...w, opened_at: decidedAt, expires_at: decidedAt + this.ttlSeconds };
    if (window.expires_at <= now || await this.invalidated(window, now)) return null;
    const key = SessionRegistry.key(w.thumbprint, w.policy, policyFingerprint);
    // An upgrade can replace a Web Bot Auth window within the same second.
    const version = w.policy === 'catalog' ? decidedAt * 2 + (w.handle.startsWith('web:') ? 0 : 1) : decidedAt;
    await this.store.putSessionRecord(key, { version, forget_after: window.expires_at + EXPIRED_WINDOW_RETENTION_SECONDS, value: window });
    const stored = await this.readWindow(w.thumbprint, w.policy, now, policyFingerprint);
    return stored?.presentation_id === w.presentation_id ? stored : null;
  }

  private async readWindow(thumbprint: string, policy: string, now: number, policyFingerprint: string): Promise<SessionWindow | null> {
    const record = await this.store.getSessionRecord(SessionRegistry.key(thumbprint, policy, policyFingerprint), now);
    if (!record) return null;
    const w = record.value;
    if (!isRecord(w) || w.thumbprint !== thumbprint || w.policy !== policy || typeof w.presentation_id !== 'string' ||
        typeof w.handle !== 'string' || (w.device_ref !== null && typeof w.device_ref !== 'string') ||
        typeof w.opened_at !== 'number' || (policy === 'catalog' ? Math.floor(record.version / 2) : record.version) !== w.opened_at || w.expires_at !== record.forget_after - EXPIRED_WINDOW_RETENTION_SECONDS) {
      throw new GateStateError('a stored session window is malformed');
    }
    const jwk = parseEd25519PublicJwk(w.jwk);
    if (!jwk) throw new GateStateError('a stored request key is malformed');
    return { thumbprint, policy, jwk, presentation_id: w.presentation_id, handle: w.handle, device_ref: w.device_ref,
      opened_at: w.opened_at, expires_at: record.forget_after - EXPIRED_WINDOW_RETENTION_SECONDS };
  }

  async keyFor(thumbprint: string, policy: string, now: number, policyFingerprint = ''): Promise<Ed25519PublicJwk | null> {
    return (await this.readWindow(thumbprint, policy, now, policyFingerprint))?.jwk ?? null;
  }

  async find(thumbprint: string, policy: string, now: number, policyFingerprint = ''): Promise<{ ok: true; window: SessionWindow } | { ok: false; reason: WindowRefusal }> {
    const w = await this.readWindow(thumbprint, policy, now, policyFingerprint);
    if (!w) return { ok: false, reason: 'session_none' };
    if (now >= w.expires_at) return { ok: false, reason: 'session_expired' };
    const reason = await this.invalidated(w, now) ?? this.windowsBlockedBy(now);
    return reason ? { ok: false, reason } : { ok: true, window: w };
  }

  /** A refusal alone is no evidence that this key had a usable window. */
  async catalogSessionState(thumbprint: string, now: number, fingerprint: string): Promise<'open' | 'ended' | 'none'> {
    const window = await this.readWindow(thumbprint, 'catalog', now, fingerprint);
    if (!window || now >= window.expires_at) return 'none';
    return await this.invalidated(window, now) ? 'ended' : 'open';
  }

  private async invalidated(w: SessionWindow, now: number): Promise<WindowRefusal | null> {
    const [ended, rerun, binding] = await Promise.all([
      this.refusalsFor(w.handle, w.device_ref, now, w.thumbprint, w.opened_at),
      this.store.getSessionRecord(JSON.stringify(['rerun', w.handle]), now),
      w.policy === 'catalog' ? this.store.getSessionRecord('catalog-binding:' + w.thumbprint, now) : null,
    ]);
    if (binding && binding.value !== w.handle) return 'session_none';
    if (ended.length > 0) return ended.includes(CONSOLE_HALTED) ? CONSOLE_HALTED : 'session_none';
    if (rerun === null) return null;
    if (typeof rerun.value !== 'number' || !Number.isSafeInteger(rerun.value)) throw new GateStateError('a session invalidation is malformed');
    return rerun.value >= w.opened_at ? 'session_rerun_required' : null;
  }

  private haltKey(source: HaltEvent['source'], target: string): string {
    return JSON.stringify(['halt', source === 'console' ? 'console:' + (this.console?.epoch ?? 0) : source, target]);
  }

  /** An operator cannot clear an owner halt, nor can a later lift revive old windows. */
  private async setHalt(event: HaltEvent, notify = true): Promise<boolean> {
    const key = this.haltKey(event.source, event.target);
    const current = await this.store.getSessionRecord(key, 0);
    if (current && current.version >= event.version) return false;
    await this.store.putSessionRecord(key, { version: event.version, forget_after: Number.MAX_SAFE_INTEGER, value: event });
    const saved = await this.store.getSessionRecord(key, 0);
    if (saved?.version !== event.version || !isRecord(saved.value) || saved.value.halted !== event.halted) return false;
    if (notify) await this.onHalt?.(event);
    return true;
  }

  /** A cold retry may already have written part of an older snapshot. Retain
   * the lift sequence so that neither it nor a delayed replica can revive the halt. */
  async rememberLift(handle: string, seq: number, now: number): Promise<void> {
    await this.setHalt({ source: 'owner', target: handle, version: seq, halted: false, at: now }, false);
  }

  async operatorHalt(target: string, halted: boolean, version: number, now: number): Promise<boolean> {
    return this.setHalt({ source: 'operator', target, halted, version, at: now });
  }

  /** Apply a console's halts and lifts, or return why some are refused. Then the good halts still apply
   *  and the lifts do not. `lifts`: whether the rest of the document was accepted. */
  async consoleHalts(halts: readonly { target: string; halted: boolean; version: number }[], now: number, lifts: boolean): Promise<string | null> {
    const held = await Promise.all(halts.map(h => this.store.getSessionRecord(this.haltKey('console', h.target), 0)));
    const due = halts.filter((h, i) => (held[i]?.version ?? -1) < h.version);
    const reused = halts.some((h, i) => !due.includes(h) && !(isRecord(held[i]!.value) && held[i]!.value.halted === h.halted));
    // A target accepted once stays accepted, so that it can be lifted.
    const devices = await this.devicesAmong(halts.filter((h, i) => !held[i]).map(h => h.target));
    const why = reused ? 'halt_version_reused' : devices.length ? 'target_is_a_device' : null;
    await Promise.all(due.filter(h => !devices.includes(h.target) && (h.halted || (lifts && !why)))
      .map(h => this.setHalt({ source: 'console', target: h.target, halted: h.halted, version: h.version, at: now })));
    return why;
  }

  /** The console halt on any of these. `watching`: the gate only watches here, so a local opt-out counts. */
  async consoleHalt(watching: boolean, ...targets: readonly (string | null | undefined)[]): Promise<string | null> {
    if (!this.console || (watching && this.console.watch)) return null;
    for (const target of targets) if (target && await this.haltReason('console', target)) return CONSOLE_HALTED;
    return null;
  }

  /** A device reference looks exactly like a standing handle, so remember the ones presented here. */
  async rememberDevice(ref: string): Promise<void> {
    await this.store.putSessionRecord(JSON.stringify(['device', ref]), { version: 1, forget_after: Number.MAX_SAFE_INTEGER, value: true });
  }
  async devicesAmong(targets: readonly string[]): Promise<string[]> {
    const known = await Promise.all(targets.map(t => this.store.getSessionRecord(JSON.stringify(['device', t]), 0)));
    return targets.filter((_, i) => known[i]);
  }

  private async haltReason(source: HaltEvent['source'], target: string, opened?: number): Promise<string | null> {
    const record = await this.store.getSessionRecord(this.haltKey(source, target), 0);
    if (!record) return null;
    const e = record.value;
    if (!isRecord(e) || e.target !== target || e.source !== source || typeof e.halted !== 'boolean' ||
        typeof e.at !== 'number' || !Number.isSafeInteger(e.at)) throw new GateStateError('invalid halt record');
    if (e.halted) return source === 'owner' ? 'presenter_halted' : source === 'operator' ? 'operator_halted'
      : this.console?.watch ? 'console_halted_watch' : CONSOLE_HALTED;
    return opened !== undefined && opened <= e.at ? 'session_ended' : null;
  }

  /** The feed subscriber calls this only after verifying the signed feed segment. */
  async apply(event: { kind: string; handle: string; device_ref?: string | undefined; seq: number }, observedAt: number): Promise<void> {
    const ref = event.kind === 'device_revoked' ? event.device_ref : event.handle;
    if (!ref) return;
    if (event.kind === 'owner_halted' || event.kind === 'owner_lifted') {
      await this.setHalt({ source: 'owner', target: ref, halted: event.kind === 'owner_halted', version: event.seq, at: observedAt });
      return;
    }
    const group = event.kind === 'key_rotated' ? 'rotation' : event.kind === 'device_revoked' ? 'revocation' : 'rerun';
    await this.store.putSessionRecord(JSON.stringify([group, ref]), {
      // A retired handle can never be reused. Its directory key may return
      // under the new handle long after any previous window has expired.
      version: event.seq, forget_after: group === 'rotation' ? Number.MAX_SAFE_INTEGER : observedAt + this.memorySeconds,
      value: observedAt,
    });
  }

  /** True when an adverse event/outcome landed at or after `sinceSeconds`, requiring a fresh presentation. */
  async rerunRequiredFor(handle: string | null, sinceSeconds: number, now: number): Promise<boolean> {
    if (!handle) return false;
    const rerun = await this.store.getSessionRecord(JSON.stringify(['rerun', handle]), now);
    if (rerun === null) return false;
    if (typeof rerun.value !== 'number' || !Number.isSafeInteger(rerun.value)) throw new GateStateError('a session invalidation is malformed');
    return rerun.value >= sinceSeconds;
  }

  async rotated(handle: string, now: number): Promise<boolean> {
    return !!await this.store.getSessionRecord(JSON.stringify(['rotation', handle]), now);
  }

  // A live signed statement can arrive before its feed entry. Close existing windows
  // immediately. Only the ordered feed may change the durable owner halt.
  async observeHaltedBinding(handle: string, issued: number, expires: number, now: number): Promise<void> {
    await this.store.putSessionRecord(JSON.stringify(['binding-stop', handle]), {
      version: issued, forget_after: Math.max(expires, now + this.memorySeconds), value: { expires, at: now },
    });
  }

  private async bindingStop(handle: string, now: number, opened?: number): Promise<string | null> {
    const rec = await this.store.getSessionRecord(JSON.stringify(['binding-stop', handle]), now);
    if (!rec) return null;
    if (!isRecord(rec.value) || typeof rec.value.at !== 'number' || typeof rec.value.expires !== 'number')
      throw new GateStateError('invalid binding halt');
    if (opened !== undefined && opened <= rec.value.at) return 'session_ended';
    const feed = await this.store.getSessionRecord(JSON.stringify(['halt', 'owner', handle]), now);
    if (feed && isRecord(feed.value) && feed.value.halted === false &&
        typeof feed.value.at === 'number' && feed.value.at >= rec.value.at) return null;
    return rec.value.expires > now ? 'presenter_halted' : null;
  }

  /** Named refusals for a fresh presentation after its handle rotated or its device was revoked. */
  async refusalsFor(handle: string | null, deviceRef: string | null, now: number, key?: string | null, opened?: number): Promise<string[]> {
    const [rotation, revocation, owner, operator, localKey, statement, remote, remoteKey] = await Promise.all([
      handle && this.store.getSessionRecord(JSON.stringify(['rotation', handle]), now),
      deviceRef && this.store.getSessionRecord(JSON.stringify(['revocation', deviceRef]), now),
      handle && this.haltReason('owner', handle, opened),
      handle && this.haltReason('operator', handle, opened),
      key && this.haltReason('operator', key, opened),
      handle && this.bindingStop(handle, now, opened),
      this.console && handle && this.haltReason('console', handle, opened),
      this.console && key && this.haltReason('console', key, opened),
    ]);
    return [...new Set([remote, remoteKey, owner, operator, localKey, statement].filter((r): r is string => !!r)), ...(rotation ? ['standing_handle_rotated'] : []), ...(revocation ? ['device_revoked'] : [])];
  }
}
