/**
 * THE STANDING FEED — how a gate learns, without calling Provian, that a window it holds should end.
 *
 * Provian publishes a signed, hash-chained feed of standing events to a CDN. A gate polls it; it
 * never polls the relay. Events reference an opaque handle from a verified presentation or agent statement.
 *
 *   owner_halted      the owner halted the agent           → end windows and refuse this handle
 *   owner_lifted      a later sequence lifts that halt     → allow fresh checks
 *
 *   key_rotated       the presenter's key rotated          → end windows with that handle
 *   device_revoked    a device was revoked                  → end windows with that device_ref
 *   adverse_event     something adverse was recorded        → re-run the policy: the next request on
 *   adverse_outcome   a gate reported an adverse outcome      that handle's windows presents afresh
 *   outcome_withdrawn a gate withdrew an adverse outcome      (the policy runs on the current record)
 *
 * Files (each a Provian compact JWS, typ `provian-standing-feed+jwt`, verified with Provian's keys):
 *
 *   <base>/feed/v1/head.json                   { iss, v, latest_seq, latest_segment, segment_sha256, generated_at, next_by }
 *   <base>/feed/v1/segments/<first seq, 12 digits>.json
 *                                              { iss, v, segment, entries: [{ seq, at, handle, kind, device_ref?, prev }], prev_segment_sha256 }
 *
 * Every file body is the raw compact JWS; every payload carries `iss: 'https://provian.ai'` (a
 * missing or different issuer is refused). Until the feed has an event, segment 1 is published empty;
 * the first segment with events replaces it — segment 1 is the only file besides the head that changes.
 * Entries chain: `prev = sha256:<hex>(canonicalJson(previous entry))`, across segment boundaries;
 * the first entry ever has `prev = sha256:` followed by 64 zeros.
 * Segments chain: `prev_segment_sha256 = sha256:<hex>(canonicalJson(previous segment))`. The head
 * names the latest segment's hash. The subscriber verifies every signature and every link from its
 * persisted cursor forward; a break, a rollback or a bad signature marks the feed BROKEN (windows
 * suspended at once). A head older than `maxStalenessSeconds`, or no verified head at all, marks it
 * STALE (windows suspended: fresh presentations only) until a fresh head verifies.
 *
 * A fresh subscriber verifies feed/v1/halts.json (provian-standing-halts+jwt) first,
 * then checks the chain from genesis, skipping owner events covered by that snapshot.
 */
import { publicHttps } from './public-https.js';
import { mkdirSync, readFileSync, renameSync, writeFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import type { PresentationJwk } from '@provian/agent-sdk';
import { isRecord, sha256Tagged, SHA256_TAGGED_RE } from './canonical.js';
import { verifyProvianJws } from './provian-jws.js';
import type { SessionRegistry } from './sessions.js';
import { GateStateError, type GateStateStore } from './state-store.js';

export const STANDING_FEED_TYP = 'provian-standing-feed+jwt';
export const HALTS_PATH = 'feed/v1/halts.json';
export const HALTS_TYP = 'provian-standing-halts+jwt';
export const FEED_HEAD_PATH = 'feed/v1/head.json';
export const feedSegmentPath = (seqStart: number): string => `feed/v1/segments/${String(seqStart).padStart(12, '0')}.json`;
/** The `prev` of the first entry the feed ever carries. */
export const FEED_GENESIS_PREV = `sha256:${'0'.repeat(64)}`;
const MAX_FEED_FILE_BYTES = 4 * 1024 * 1024;
const FEED_FETCH_TIMEOUT_MS = 10_000;
const FUTURE_SKEW_SECONDS = 60;

export interface FeedEntry {
  readonly seq: number;
  readonly at: string | number;
  readonly handle: string;
  readonly kind: string;
  readonly device_ref?: string;
  readonly prev: string;
}
export interface FeedSegment {
  readonly v: 1;
  readonly segment: number;
  readonly entries: readonly FeedEntry[];
  readonly prev_segment_sha256: string | null;
}
export interface FeedHead {
  readonly v: 1;
  readonly latest_seq: number;
  readonly latest_segment: number;
  readonly segment_sha256: string;
  readonly generated_at: string | number;
  readonly next_by?: string | number;
}

/** Where the subscriber is: the last applied entry and the segment it sits in. */
export interface FeedCursor {
  readonly halts_through?: number;
  readonly seq: number;
  readonly segment: number;
  /** Hash of the last applied entry (null when the feed had no entries yet). */
  readonly entry_hash: string | null;
  /** The `prev_segment_sha256` of the cursor's segment (re-checked on every refetch). */
  readonly segment_prev: string | null;
}

export interface FeedCursorStore {
  load(): FeedCursor | null | Promise<FeedCursor | null>;
  save(cursor: FeedCursor): void | Promise<void>;
}

export function createMemoryFeedCursorStore(initial: FeedCursor | null = null): FeedCursorStore {
  let c = initial;
  return { load: () => c, save: (n) => { c = n; } };
}

/** Keep the feed checkpoint beside shared windows. Never advance it before applying its entries. */
export function createSharedFeedCursorStore(state: GateStateStore, feedUrl: string): FeedCursorStore {
  const key = JSON.stringify(['feed-cursor-owner-halts-v1', new URL(feedUrl).href.replace(/\/+$/, '')]);
  return {
    async load() {
      const record = await state.getSessionRecord(key, 0);
      if (!record) return null;
      if (!isCursor(record.value)) throw new GateStateError('the shared feed checkpoint is malformed');
      return record.value;
    },
    async save(cursor) {
      await state.putSessionRecord(key, { version: cursor.seq, forget_after: Number.MAX_SAFE_INTEGER, value: cursor });
    },
  };
}

/** The cursor as one JSON file, written atomically (temp file + rename). A corrupt file throws. */
export function createFileFeedCursorStore(file: string): FeedCursorStore {
  return {
    load() {
      if (!existsSync(file)) return null;
      const parsed = JSON.parse(readFileSync(file, 'utf8')) as unknown;
      if (!isCursor(parsed)) throw new Error('standing feed cursor file is corrupt');
      return parsed;
    },
    save(cursor) {
      mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
      const tmp = `${file}.${process.pid}.tmp`;
      writeFileSync(tmp, JSON.stringify(cursor), { mode: 0o600 });
      renameSync(tmp, file);
    },
  };
}

function isCursor(v: unknown): v is FeedCursor {
  return isRecord(v) && (v.halts_through === undefined || (typeof v.halts_through === 'number' && Number.isSafeInteger(v.halts_through) && v.halts_through >= 0)) && Number.isInteger(v.seq) && (v.seq as number) >= 0 && Number.isInteger(v.segment) && (v.segment as number) >= 0 &&
    (v.entry_hash === null || (typeof v.entry_hash === 'string' && SHA256_TAGGED_RE.test(v.entry_hash))) &&
    (v.segment_prev === null || (typeof v.segment_prev === 'string' && SHA256_TAGGED_RE.test(v.segment_prev)));
}

/** Unix seconds from an ISO-8601 string or an integer of seconds; null otherwise. */
export function feedTimeSeconds(v: unknown): number | null {
  if (typeof v === 'number') return Number.isInteger(v) && v > 0 ? v : null;
  if (typeof v === 'string') { const ms = Date.parse(v); return Number.isFinite(ms) ? Math.floor(ms / 1000) : null; }
  return null;
}

function parseHead(p: Record<string, unknown>): FeedHead | null {
  if (p.v !== 1 || !Number.isInteger(p.latest_seq) || (p.latest_seq as number) < 0 || !Number.isInteger(p.latest_segment) || (p.latest_segment as number) < 0) return null;
  if (typeof p.segment_sha256 !== 'string' || !SHA256_TAGGED_RE.test(p.segment_sha256)) return null;
  if (feedTimeSeconds(p.generated_at) === null) return null;
  return p as unknown as FeedHead;
}

function parseSegment(p: Record<string, unknown>): FeedSegment | null {
  if (p.v !== 1 || !Number.isInteger(p.segment) || (p.segment as number) < 0 || !Array.isArray(p.entries)) return null;
  if (p.prev_segment_sha256 !== null && (typeof p.prev_segment_sha256 !== 'string' || !SHA256_TAGGED_RE.test(p.prev_segment_sha256))) return null;
  for (const e of p.entries as unknown[]) {
    if (!isRecord(e) || !Number.isInteger(e.seq) || typeof e.handle !== 'string' || e.handle.length === 0 || typeof e.kind !== 'string' ||
      (e.device_ref !== undefined && (typeof e.device_ref !== 'string' || e.kind === 'owner_halted' || e.kind === 'owner_lifted')) || typeof e.prev !== 'string' || !SHA256_TAGGED_RE.test(e.prev) ||
      feedTimeSeconds(e.at) === null) return null;
  }
  return p as unknown as FeedSegment;
}

export type FeedPollResult =
  | { readonly status: 'fresh'; readonly applied: number; readonly cursor: FeedCursor }
  | { readonly status: 'stale'; readonly reason: string; readonly applied: number }
  | { readonly status: 'broken'; readonly reason: string; readonly applied: number };

class FeedIntegrityError extends Error {}

export interface StandingFeedOptions {
  /** The public HTTPS base URL of the feed. */
  readonly baseUrl: string;
  /** Provian's published keys (the same JWKS presentations verify against). */
  readonly jwks: () => readonly PresentationJwk[];
  /** Refresh Provian's JWKS when a head or segment carries a newly rotated kid. */
  readonly refreshJwks?: () => Promise<readonly PresentationJwk[]>;
  readonly registry: SessionRegistry;
  readonly cursorStore: FeedCursorStore;
  /** A head older than this suspends windows. */
  readonly maxStalenessSeconds: number;
  readonly fetchFn?: typeof fetch;
  readonly nowSeconds?: () => number;
  /** Bound on segments fetched in one poll (default 256). */
  readonly maxSegmentsPerPoll?: number;
}

export class StandingFeedSubscriber {
  private readonly base: string;
  private readonly now: () => number;
  private readonly maxSegments: number;
  private lastHeadAt: number | null = null;
  private brokenReason: string | null = null;
  private timer: NodeJS.Timeout | null = null;

  constructor(private readonly o: StandingFeedOptions) {
    const u = new URL(o.baseUrl);
    if (u.protocol !== 'https:' || u.username || u.password || u.hash || u.search)
      throw new Error('standing feed baseUrl must be https without credentials, query or fragment');
    if (!Number.isInteger(o.maxStalenessSeconds) || o.maxStalenessSeconds <= 0) throw new Error('maxStalenessSeconds must be a positive integer');
    this.base = o.baseUrl.replace(/\/+$/, '');
    this.now = o.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    this.maxSegments = o.maxSegmentsPerPoll ?? 256;
    // Until a head verifies, windows are suspended.
    o.registry.setFeedHealth({ state: 'stale', reason: 'feed_not_yet_read' });
  }

  private async fetchJws(rel: string, typ = STANDING_FEED_TYP): Promise<Record<string, unknown>> {
    let res: Response;
    try {
      const url = new URL(this.base + '/' + rel);
      const headers = { accept: 'application/jwt, application/jose, application/json, text/plain' };
      res = this.o.fetchFn
        ? await this.o.fetchFn(url.href, { headers, signal: AbortSignal.timeout(FEED_FETCH_TIMEOUT_MS), redirect: 'error' })
        : await publicHttps(url, { headers, maxBytes: MAX_FEED_FILE_BYTES, timeoutMs: FEED_FETCH_TIMEOUT_MS });
    } catch { throw new Error(`feed_unreachable:${rel}`); }
    if (!res.ok) throw new Error(`feed_unreachable:${rel}:${res.status}`);
    const text = (await res.text()).trim();
    if (text.length > MAX_FEED_FILE_BYTES) throw new FeedIntegrityError('feed_file_too_large');
    // The body is the raw compact JWS, nothing else.
    if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(text)) throw new FeedIntegrityError('feed_file_malformed');
    let v = verifyProvianJws(text, this.o.jwks(), typ, { requireIssuer: true });
    if (!v.ok && v.reason === 'jws_unknown_kid' && this.o.refreshJwks) {
      const refreshed = await this.o.refreshJwks().catch(() => null);
      if (refreshed && refreshed.length > 0) v = verifyProvianJws(text, refreshed, typ, { requireIssuer: true });
    }
    if (!v.ok) throw new FeedIntegrityError(`feed_${v.reason}`);
    return v.payload;
  }

  /** Health after a failure to read: keep `broken` latched until a verified head clears it. */
  private healthWithoutFreshHead(reason: string): FeedPollResult & { status: 'stale' | 'broken' } {
    if (this.brokenReason !== null) {
      this.o.registry.setFeedHealth({ state: 'broken', reason: this.brokenReason });
      return { status: 'broken', reason: this.brokenReason, applied: 0 };
    }
    const now = this.now();
    if (this.lastHeadAt !== null && now - this.lastHeadAt <= this.o.maxStalenessSeconds) {
      this.o.registry.setFeedHealth({ state: 'fresh', head_generated_at: this.lastHeadAt });
    } else {
      this.o.registry.setFeedHealth({ state: 'stale', reason });
    }
    return { status: 'stale', reason, applied: 0 };
  }

  /** A snapshot is authoritative through its sequence. Replaying older history
   * still matters for device revocations and rotations, never for owner status. */
  private async haltSnapshot(): Promise<{ seq: number; handles: string[] }> {
    const p = await this.fetchJws(HALTS_PATH, HALTS_TYP);
    if (typeof p.as_of_seq !== 'number' || !Number.isSafeInteger(p.as_of_seq) || p.as_of_seq < 0 ||
        feedTimeSeconds(p.at) === null || !Array.isArray(p.handles) ||
        p.handles.some(h => typeof h !== 'string' || !h) || new Set(p.handles).size !== p.handles.length ||
        (p.as_of_seq === 0 && p.handles.length)) throw new FeedIntegrityError('feed_halts_malformed');
    return { seq: p.as_of_seq, handles: p.handles };
  }

  /** One poll: read the head, verify and apply everything new, persist the cursor. */
  private pending: Promise<FeedPollResult> | undefined;

  poll(): Promise<FeedPollResult> {
    return this.pending ??= this.readFeed().finally(() => { this.pending = undefined; });
  }

  private async readFeed(): Promise<FeedPollResult> {
    let applied = 0;
    try {
      let cursor = await this.o.cursorStore.load();
      const snapshot = cursor ? null : await this.haltSnapshot();
      const head = parseHead(await this.fetchJws(FEED_HEAD_PATH));
      if (!head) throw new FeedIntegrityError('feed_head_malformed');
      const now = this.now();
      const generatedAt = feedTimeSeconds(head.generated_at) as number;
      if (generatedAt > now + FUTURE_SKEW_SECONDS) throw new FeedIntegrityError('feed_head_from_future');

      if (snapshot && snapshot.seq > head.latest_seq) throw new Error('feed_cdn_propagation_skew');
      if (snapshot) {
        for (const handle of snapshot.handles)
          await this.o.registry.apply({ kind: 'owner_halted', handle, seq: snapshot.seq }, now);
      }
      const haltFloor = snapshot?.seq ?? cursor?.halts_through ?? 0;
      const apply = async (e: FeedEntry) => {
        if (e.seq <= haltFloor && (e.kind === 'owner_halted' || e.kind === 'owner_lifted')) {
          // A newer snapshot omits lifted handles. Keep their verified lift sequences
          // to supersede partial or concurrent writes of an older snapshot.
          if (e.kind === 'owner_lifted') await this.o.registry.rememberLift(e.handle, e.seq, this.now());
          return;
        }
        await this.o.registry.apply(e, this.now());
        applied++;
      };
      if (cursor && head.latest_seq < cursor.seq) throw new FeedIntegrityError('feed_rollback');

      if (!cursor && head.latest_segment > 1) {
        cursor = { seq: 0, segment: 1, entry_hash: null, segment_prev: null };
      }
      if (!cursor) {
        // Empty feed or its first segment.
        const seg = await this.segment(head.latest_segment);
        const segLastBoot = seg.entries.length > 0 ? seg.entries[seg.entries.length - 1]!.seq : seg.segment - 1;
        if (segLastBoot > head.latest_seq) throw new Error('feed_cdn_propagation_skew');
        if (sha256Tagged(seg) !== head.segment_sha256) throw new FeedIntegrityError('feed_head_segment_mismatch');
        let lastHash: string | null = null;
        let lastSeq = head.latest_seq;
        for (const [i, e] of seg.entries.entries()) {
          if (e.seq !== seg.segment + i) throw new FeedIntegrityError('feed_seq_gap');
          if (e.seq === 1 && e.prev !== FEED_GENESIS_PREV) throw new FeedIntegrityError('feed_genesis_prev_invalid');
          if (lastHash !== null && e.prev !== lastHash) throw new FeedIntegrityError('feed_entry_chain_broken');
          lastHash = sha256Tagged(e);
          lastSeq = e.seq;
        }
        if (seg.entries.length > 0 && lastSeq !== head.latest_seq) throw new FeedIntegrityError('feed_head_seq_mismatch');
        for (const e of seg.entries) await apply(e);
        cursor = { ...(lastSeq < haltFloor ? { halts_through: haltFloor } : {}), seq: lastSeq, segment: seg.segment, entry_hash: lastHash, segment_prev: seg.prev_segment_sha256 };
        await this.o.cursorStore.save(cursor);
      }

      let segNo = cursor.segment;
      let expectPrev = cursor.segment_prev;
      for (let n = 0; cursor.seq < head.latest_seq; n++) {
        if (n >= this.maxSegments) return { ...this.healthWithoutFreshHead('feed_too_far_behind'), applied };
        const seg = await this.segment(segNo);
        if (seg.prev_segment_sha256 !== expectPrev) throw new FeedIntegrityError('feed_segment_chain_broken');
        if (seg.entries.length > 0 && seg.entries[0]!.seq !== seg.segment) throw new FeedIntegrityError('feed_seq_gap');
        const segLast = seg.entries.length > 0 ? seg.entries[seg.entries.length - 1]!.seq : seg.segment - 1;
        if (seg.segment === head.latest_segment) {
          if (segLast < head.latest_seq) throw new FeedIntegrityError('feed_head_seq_mismatch');
          if (segLast > head.latest_seq) throw new Error('feed_cdn_propagation_skew');
          if (sha256Tagged(seg) !== head.segment_sha256) throw new FeedIntegrityError('feed_head_segment_mismatch');
        }
        let lastHash: string | null = cursor.entry_hash;
        let lastSeq: number = cursor.seq;
        const fresh: FeedEntry[] = [];
        for (const [i, e] of seg.entries.entries()) {
          if (e.seq !== seg.segment + i) throw new FeedIntegrityError('feed_seq_gap');
          if (e.seq < cursor.seq) continue;
          if (e.seq === cursor.seq) {
            if (cursor.entry_hash !== null && sha256Tagged(e) !== cursor.entry_hash) throw new FeedIntegrityError('feed_history_rewritten');
            continue;
          }
          if (e.seq !== lastSeq + 1) throw new FeedIntegrityError('feed_seq_gap');
          if (e.seq === 1 && e.prev !== FEED_GENESIS_PREV) throw new FeedIntegrityError('feed_genesis_prev_invalid');
          if (lastHash !== null && e.prev !== lastHash) throw new FeedIntegrityError('feed_entry_chain_broken');
          lastHash = sha256Tagged(e);
          lastSeq = e.seq;
          fresh.push(e);
        }
        for (const e of fresh) await apply(e);
        cursor = { ...(lastSeq < haltFloor ? { halts_through: haltFloor } : {}), seq: lastSeq, segment: seg.segment, entry_hash: lastHash, segment_prev: seg.prev_segment_sha256 };
        if (lastSeq < head.latest_seq) {
          if (segLast !== lastSeq) throw new FeedIntegrityError('feed_seq_gap');
          // The next segment starts after this one and must name this one's hash.
          const nextNo = segLast + 1;
          if (nextNo <= seg.segment) throw new FeedIntegrityError('feed_seq_gap');
          expectPrev = sha256Tagged(seg);
          segNo = nextNo;
          cursor = { ...cursor, segment: nextNo, segment_prev: expectPrev };
        }
        await this.o.cursorStore.save(cursor);
      }

      this.brokenReason = null;
      this.lastHeadAt = generatedAt;
      if (this.now() - generatedAt > this.o.maxStalenessSeconds) {
        this.o.registry.setFeedHealth({ state: 'stale', reason: 'feed_head_stale' });
        return { status: 'stale', reason: 'feed_head_stale', applied };
      }
      this.o.registry.setFeedHealth({ state: 'fresh', head_generated_at: generatedAt });
      return { status: 'fresh', applied, cursor };
    } catch (err) {
      const reason = err instanceof Error ? err.message : 'feed_error';
      if (err instanceof FeedIntegrityError || err instanceof GateStateError) {
        this.brokenReason = reason;
        this.lastHeadAt = null;
        this.o.registry.setFeedHealth({ state: 'broken', reason });
        return { status: 'broken', reason, applied };
      }
      const r = this.healthWithoutFreshHead(reason);
      return { ...r, applied };
    }
  }

  private async segment(seqStart: number): Promise<FeedSegment> {
    const seg = parseSegment(await this.fetchJws(feedSegmentPath(seqStart)));
    if (!seg) throw new FeedIntegrityError('feed_segment_malformed');
    if (seg.segment !== seqStart) throw new FeedIntegrityError('feed_segment_misnamed');
    return seg;
  }

  /** Poll now and every `intervalSeconds` after. Returns a stop function. */
  start(intervalSeconds: number, onResult?: (r: FeedPollResult) => void): () => void {
    const tick = (): void => { void this.poll().then((r) => onResult?.(r)); };
    tick();
    this.timer = setInterval(tick, intervalSeconds * 1000);
    this.timer.unref();
    return () => { if (this.timer) clearInterval(this.timer); this.timer = null; };
  }
}
