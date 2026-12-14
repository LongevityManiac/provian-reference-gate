/**
 * BOUND SESSIONS — after one presentation, later requests need only a valid request signature.
 *
 * When the gate allows a request-bound presentation it opens a WINDOW keyed by the request key's
 * thumbprint (and the policy it was decided under):
 *
 *   { thumbprint, jwk, presentation_id, handle, device_ref, policy, opened_at, expires_at }
 *
 * A later request is admitted when it is signed by that key (fresh nonce), the window is live, and
 * the standing feed has not invalidated it. There is no session id: holding a window means holding
 * the request key. A window ends when it expires, when the feed reports the presenter's key rotated
 * (by handle) or the device revoked (by device_ref), or when an adverse event marks the handle for
 * a policy re-run (the next request is challenged for a fresh presentation). While the feed is
 * stale or broken every window is suspended: fresh presentations only.
 *
 * A presentation that carries no standing handle opens no window — the feed could never end it.
 */
import type { Ed25519PublicJwk } from './http-signature.js';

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
  | 'session_feed_absent';

export interface SessionRegistryOptions {
  /** Window lifetime. Default 900 s; at most one day. */
  readonly ttlSeconds?: number;
  /** Windows open only while a standing feed is attached and fresh. Default true. */
  readonly requireFeed?: boolean;
  /** How long ended handles and revoked device refs are remembered, to refuse fresh presentations
   *  issued before the event. Default 1 day. */
  readonly memorySeconds?: number;
}

export type FeedEventKind = 'key_rotated' | 'device_revoked' | 'adverse_event' | 'adverse_outcome' | 'outcome_withdrawn';

export class SessionRegistry {
  readonly ttlSeconds: number;
  readonly requireFeed: boolean;
  private readonly memorySeconds: number;
  private readonly windows = new Map<string, SessionWindow>();
  private readonly rerun = new Set<string>();
  private readonly rotatedHandles = new Map<string, number>();
  private readonly revokedDevices = new Map<string, number>();
  private health: FeedHealth = { state: 'none' };

  constructor(o: SessionRegistryOptions = {}) {
    const ttl = o.ttlSeconds ?? 900;
    if (!Number.isInteger(ttl) || ttl <= 0 || ttl > 86_400) throw new Error('session ttlSeconds must be 1..86400');
    this.ttlSeconds = ttl;
    this.requireFeed = o.requireFeed !== false;
    this.memorySeconds = o.memorySeconds ?? 86_400;
  }

  private static key(thumbprint: string, policy: string): string { return `${thumbprint}|${policy}`; }

  feedHealth(): FeedHealth { return this.health; }
  setFeedHealth(h: FeedHealth): void { this.health = h; }

  /** Whether a window may be opened or used right now; null when it may. */
  windowsBlockedBy(): WindowRefusal | null {
    switch (this.health.state) {
      case 'fresh': return null;
      case 'stale': return 'session_feed_stale';
      case 'broken': return 'session_feed_broken';
      case 'none': return this.requireFeed ? 'session_feed_absent' : null;
    }
  }

  /** Open a window after an allowed request-bound presentation. Returns null (and opens nothing)
   *  when windows are blocked or the presentation carries no standing handle. */
  open(w: Omit<SessionWindow, 'opened_at' | 'expires_at'>, nowSeconds: number): SessionWindow | null {
    if (this.windowsBlockedBy() !== null || !w.handle) return null;
    this.prune(nowSeconds);
    const window: SessionWindow = { ...w, opened_at: nowSeconds, expires_at: nowSeconds + this.ttlSeconds };
    this.windows.set(SessionRegistry.key(w.thumbprint, w.policy), window);
    return window;
  }

  /** The live window for (thumbprint, policy), or why there is none. */
  find(thumbprint: string, policy: string, nowSeconds: number): { ok: true; window: SessionWindow } | { ok: false; reason: WindowRefusal } {
    const k = SessionRegistry.key(thumbprint, policy);
    const w = this.windows.get(k);
    if (!w) return { ok: false, reason: 'session_none' };
    if (nowSeconds >= w.expires_at) { this.windows.delete(k); return { ok: false, reason: 'session_expired' }; }
    if (this.rerun.has(w.handle)) { this.windows.delete(k); this.forgetRerunIfDone(w.handle); return { ok: false, reason: 'session_rerun_required' }; }
    const blocked = this.windowsBlockedBy();
    if (blocked) return { ok: false, reason: blocked };
    return { ok: true, window: w };
  }

  /** The window's key, for verifying a later request's signature (only for a known keyid). */
  keyFor(thumbprint: string): Ed25519PublicJwk | null {
    for (const w of this.windows.values()) if (w.thumbprint === thumbprint) return w.jwk;
    return null;
  }

  end(thumbprint: string, policy?: string): number {
    let n = 0;
    for (const [k, w] of this.windows) if (w.thumbprint === thumbprint && (policy === undefined || w.policy === policy)) { this.windows.delete(k); n++; }
    return n;
  }

  endByHandle(handle: string): number {
    let n = 0;
    for (const [k, w] of this.windows) if (w.handle === handle) { this.windows.delete(k); n++; }
    return n;
  }

  endByDeviceRef(deviceRef: string): number {
    let n = 0;
    for (const [k, w] of this.windows) if (w.device_ref === deviceRef) { this.windows.delete(k); n++; }
    return n;
  }

  /** The next request on any live window of this handle must present afresh. */
  markForRerun(handle: string): void {
    if ([...this.windows.values()].some((w) => w.handle === handle)) this.rerun.add(handle);
  }

  private forgetRerunIfDone(handle: string): void {
    if (![...this.windows.values()].some((w) => w.handle === handle)) this.rerun.delete(handle);
  }

  /** Apply one standing-feed event. */
  apply(event: { kind: string; handle: string; device_ref?: string | undefined }, nowSeconds: number): void {
    this.prune(nowSeconds);
    switch (event.kind as FeedEventKind) {
      case 'key_rotated':
        this.endByHandle(event.handle);
        this.rotatedHandles.set(event.handle, nowSeconds + this.memorySeconds);
        break;
      case 'device_revoked':
        if (event.device_ref) {
          this.endByDeviceRef(event.device_ref);
          this.revokedDevices.set(event.device_ref, nowSeconds + this.memorySeconds);
        }
        break;
      case 'adverse_event':
      case 'adverse_outcome':
      case 'outcome_withdrawn':
        this.markForRerun(event.handle);
        break;
      default:
        // An event kind this gate does not know: the safe reading is that the presenter's state
        // changed. End its windows; a fresh presentation carries the current record.
        this.endByHandle(event.handle);
    }
  }

  /** Named refusals for a FRESH presentation whose handle or device the feed already ended. */
  refusalsFor(handle: string | null, deviceRef: string | null, nowSeconds: number): string[] {
    this.prune(nowSeconds);
    const out: string[] = [];
    if (handle && this.rotatedHandles.has(handle)) out.push('standing_handle_rotated');
    if (deviceRef && this.revokedDevices.has(deviceRef)) out.push('device_revoked');
    return out;
  }

  /** Live window count (diagnostics). */
  size(): number { return this.windows.size; }

  private prune(now: number): void {
    for (const [k, w] of this.windows) if (now >= w.expires_at) this.windows.delete(k);
    for (const [k, until] of this.rotatedHandles) if (now > until) this.rotatedHandles.delete(k);
    for (const [k, until] of this.revokedDevices) if (now > until) this.revokedDevices.delete(k);
  }
}
