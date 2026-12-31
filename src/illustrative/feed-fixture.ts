/**
 * ILLUSTRATIVE STANDING FEED — a local feed built the way Provian publishes one, signed by a test
 * issuer (not Provian's key), served by an injected fetch. The tests use it to drive the subscriber
 * through rotations, revocations, adverse events, staleness and every integrity failure.
 */
import { sha256Tagged } from '../canonical.js';
import { signCompactJws } from '../provian-jws.js';
import { HALTS_PATH, HALTS_TYP, FEED_GENESIS_PREV, FEED_HEAD_PATH, STANDING_FEED_TYP, feedSegmentPath, type FeedEntry, type FeedSegment } from '../standing-feed.js';
import type { Issuer } from './forge.js';

export { FEED_GENESIS_PREV };

/** A segment's payload exactly as signed (its hash is over this). */
export function signedSegment(s: FeedSegment): Record<string, unknown> {
  return { iss: 'https://provian.ai', ...s };
}

export class FeedFixture {
  readonly segments: FeedSegment[] = [];
  /** Files served, by path relative to the base URL. Tests may overwrite to tamper. */
  readonly files = new Map<string, string>();
  generatedAt: number;
  private lastHash = FEED_GENESIS_PREV;
  private seq = 0;

  constructor(private readonly issuer: Issuer, nowSeconds: number, readonly baseUrl = 'https://feed.example.net') {
    this.generatedAt = nowSeconds;
    this.snapshot(0, []);
    this.publish();
  }

  snapshot(seq: number, handles: readonly string[]): void {
    this.files.set(HALTS_PATH, signCompactJws({ iss: 'https://provian.ai', as_of_seq: seq, at: this.generatedAt * 1000, handles },
      this.issuer.privateKey, this.issuer.kid, HALTS_TYP));
  }

  /** Append events; `newSegment` starts a fresh segment first. Republishes the head. */
  append(events: ReadonlyArray<{ kind: string; handle: string; device_ref?: string }>, o: { newSegment?: boolean; at?: number } = {}): void {
    if (o.newSegment || this.segments.length === 0) {
      const prev = this.segments.length > 0 ? sha256Tagged(signedSegment(this.segments[this.segments.length - 1] as FeedSegment)) : null;
      this.segments.push({ v: 1, segment: this.seq + 1, entries: [], prev_segment_sha256: prev });
    }
    const seg = this.segments[this.segments.length - 1] as FeedSegment;
    const entries = [...seg.entries];
    for (const ev of events) {
      this.seq++;
      const entry: FeedEntry = { seq: this.seq, at: o.at ?? this.generatedAt, handle: ev.handle, kind: ev.kind, ...(ev.device_ref ? { device_ref: ev.device_ref } : {}), prev: this.lastHash };
      this.lastHash = sha256Tagged(entry);
      entries.push(entry);
    }
    this.segments[this.segments.length - 1] = { ...seg, entries };
    this.publish();
  }

  sign(payload: Record<string, unknown>): string {
    return signCompactJws({ iss: 'https://provian.ai', ...payload }, this.issuer.privateKey, this.issuer.kid, STANDING_FEED_TYP);
  }

  /** Re-sign every file from the current state (head generated now). */
  publish(generatedAt?: number): void {
    if (generatedAt !== undefined) this.generatedAt = generatedAt;
    if (this.segments.length === 0) this.segments.push({ v: 1, segment: 1, entries: [], prev_segment_sha256: null });
    for (const s of this.segments) this.files.set(feedSegmentPath(s.segment), this.sign({ ...s }));
    const latest = this.segments[this.segments.length - 1] as FeedSegment;
    this.files.set(FEED_HEAD_PATH, this.sign({
      v: 1, latest_seq: this.seq, latest_segment: latest.segment, segment_sha256: sha256Tagged(signedSegment(latest)),
      generated_at: new Date(this.generatedAt * 1000).toISOString(), next_by: new Date((this.generatedAt + 300) * 1000).toISOString(),
    }));
  }

  /** A fetch serving the files (404 for anything else). */
  fetch(): typeof fetch {
    return (async (input: string | URL | Request) => {
      const url = String(input instanceof Request ? input.url : input);
      const rel = url.startsWith(`${this.baseUrl}/`) ? url.slice(this.baseUrl.length + 1) : '';
      const body = this.files.get(rel);
      return body === undefined ? new Response('not found', { status: 404 }) : new Response(body, { status: 200 });
    }) as typeof fetch;
  }
}
