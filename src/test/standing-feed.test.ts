/**
 * The standing feed: verified, chained, persisted, applied — and every integrity failure suspends
 * the windows it protects. Each RED control tampers with exactly one file.
 */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createDirectoryGateStateStore } from '../state-store.js';
import { SessionRegistry } from '../sessions.js';
import { StandingFeedSubscriber, createFileFeedCursorStore, createMemoryFeedCursorStore, createSharedFeedCursorStore, FEED_HEAD_PATH, feedSegmentPath } from '../standing-feed.js';
import { FeedFixture, FEED_GENESIS_PREV, signedSegment } from '../illustrative/feed-fixture.js';
import { makeIssuer } from '../illustrative/forge.js';
import { generateRequestKey } from '../http-signature.js';
import { sha256Tagged } from '../canonical.js';
import { signCompactJws } from '../provian-jws.js';

const NOW = 1_800_000_000;
const dirs: string[] = [];
after(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));
const H = (n: number): string => `handle_${String(n).padStart(12, '0')}`;
const D = (n: number): string => `device_${String(n).padStart(12, '0')}`;

async function windowFor(reg: SessionRegistry, handle: string, device: string | null, policy = 'p'): Promise<string> {
  const k = generateRequestKey();
  await reg.open({ thumbprint: k.thumbprint, jwk: k.publicJwk, presentation_id: `pres_${handle}_${policy}`, handle, device_ref: device, policy }, NOW);
  return k.thumbprint;
}

function setup(o: { now?: () => number; staleness?: number; issuer?: ReturnType<typeof makeIssuer> } = {}) {
  const issuer = makeIssuer();
  const feed = new FeedFixture(issuer, NOW);
  const registry = new SessionRegistry();
  const cursorStore = createMemoryFeedCursorStore();
  const sub = new StandingFeedSubscriber({
    baseUrl: feed.baseUrl, jwks: () => (o.issuer ?? issuer).jwks, registry, cursorStore, maxStalenessSeconds: o.staleness ?? 600,
    fetchFn: feed.fetch(), nowSeconds: o.now ?? (() => NOW),
  });
  return { issuer, feed, registry, cursorStore, sub };
}

test('windows stay suspended until a head verifies; then rotation, revocation and adverse events apply', async () => {
  const s = setup();
  assert.equal(s.registry.windowsBlockedBy(), 'session_feed_stale');
  assert.equal((await s.sub.poll()).status, 'fresh');
  assert.equal(s.registry.windowsBlockedBy(), null);

  const rotated = await windowFor(s.registry, H(1), D(1));
  const revoked = await windowFor(s.registry, H(2), D(2));
  const adverse = await windowFor(s.registry, H(3), D(3));
  const untouched = await windowFor(s.registry, H(4), D(4));
  const withdrawn = await windowFor(s.registry, H(5), D(5));
  s.feed.append([{ kind: 'key_rotated', handle: H(1) }, { kind: 'device_revoked', handle: H(2), device_ref: D(2) }]);
  s.feed.append([{ kind: 'adverse_outcome', handle: H(3) }, { kind: 'outcome_withdrawn', handle: H(5) }], { newSegment: true });
  const r = await s.sub.poll();
  assert.equal(r.status, 'fresh', JSON.stringify(r));
  assert.equal(r.applied, 4);
  // A withdrawn outcome re-runs the policy on the current record; the handle is not refused.
  assert.deepEqual(await s.registry.find(withdrawn, 'p', NOW), { ok: false, reason: 'session_rerun_required' });
  assert.deepEqual(await s.registry.refusalsFor(H(5), D(5), NOW), []);
  assert.deepEqual(await s.registry.find(rotated, 'p', NOW), { ok: false, reason: 'session_none' });
  assert.deepEqual(await s.registry.find(revoked, 'p', NOW), { ok: false, reason: 'session_none' });
  assert.deepEqual(await s.registry.find(adverse, 'p', NOW), { ok: false, reason: 'session_rerun_required' });
  assert.equal((await s.registry.find(untouched, 'p', NOW)).ok, true);
  // A fresh presentation carrying the rotated handle or revoked device is refused by name.
  assert.deepEqual(await s.registry.refusalsFor(H(1), null, NOW), ['standing_handle_rotated']);
  assert.deepEqual(await s.registry.refusalsFor(H(9), D(2), NOW), ['device_revoked']);
  assert.deepEqual(await s.registry.refusalsFor(H(4), D(4), NOW), []);
  // Nothing new: nothing applied again.
  assert.equal((await s.sub.poll()).applied, 0);
});

test('the cursor persists: a restarted subscriber applies only what is new', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'feed-cursor-')); dirs.push(dir);
  const file = path.join(dir, 'cursor.json');
  const issuer = makeIssuer();
  const feed = new FeedFixture(issuer, NOW);
  feed.append([{ kind: 'adverse_event', handle: H(1) }]);
  const make = () => {
    const registry = new SessionRegistry();
    return { registry, sub: new StandingFeedSubscriber({ baseUrl: feed.baseUrl, jwks: () => issuer.jwks, registry, cursorStore: createFileFeedCursorStore(file), maxStalenessSeconds: 600, fetchFn: feed.fetch(), nowSeconds: () => NOW }) };
  };
  const a = make();
  assert.equal((await a.sub.poll()).applied, 1);
  feed.append([{ kind: 'key_rotated', handle: H(2) }], { newSegment: true });
  feed.append([{ kind: 'key_rotated', handle: H(3) }]);
  const b = make();
  const r = await b.sub.poll();
  assert.equal(r.status, 'fresh');
  assert.equal(r.applied, 2);
  assert.deepEqual(await b.registry.refusalsFor(H(1), null, NOW), []);
  assert.deepEqual(await b.registry.refusalsFor(H(2), null, NOW), ['standing_handle_rotated']);
});

test('a cold subscriber reads every intervening segment before reusing shared windows', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'shared-feed-')); dirs.push(dir);
  const issuer = makeIssuer();
  const feed = new FeedFixture(issuer, NOW);
  const make = (sharedCheckpoint: boolean) => {
    const state = createDirectoryGateStateStore(dir);
    const registry = new SessionRegistry({ stateStore: state });
    const cursorStore = sharedCheckpoint ? createSharedFeedCursorStore(state, feed.baseUrl) : createMemoryFeedCursorStore();
    const sub = new StandingFeedSubscriber({ baseUrl: feed.baseUrl, jwks: () => issuer.jwks,
      registry, cursorStore, maxStalenessSeconds: 600, fetchFn: feed.fetch(), nowSeconds: () => NOW });
    return { registry, sub };
  };
  const first = make(true);
  await first.sub.poll();
  const window = await windowFor(first.registry, H(1), D(1));
  assert.equal((await first.registry.find(window, 'p', NOW)).ok, true);
  feed.append([{ kind: 'device_revoked', handle: H(1), device_ref: D(1) }], { at: NOW - 100_000 });
  feed.append([{ kind: 'adverse_outcome', handle: H(2) }], { newSegment: true });
  // An empty checkpoint must replay the earlier revocation too.
  const isolated = make(false);
  assert.equal((await isolated.sub.poll()).applied, 2);
  assert.equal((await isolated.registry.find(window, 'p', NOW)).ok, false);
  const cold = make(true);
  assert.equal((await cold.sub.poll()).applied, 2);
  assert.deepEqual(await cold.registry.find(window, 'p', NOW), { ok: false, reason: 'session_none' });
});

test('RED — integrity failures break the feed and suspend every window at once', async () => {
  const cases: Array<[string, (s: ReturnType<typeof setup>) => void]> = [
    ['feed_jws_bad_signature', (s) => { const f = s.feed.files.get(FEED_HEAD_PATH)!; s.feed.files.set(FEED_HEAD_PATH, f.slice(0, -3) + (f.endsWith('AAA') ? 'BBB' : 'AAA')); }],
    ['feed_jws_unknown_kid', (s) => { s.feed.files.set(FEED_HEAD_PATH, new FeedFixture(makeIssuer('someone-else'), NOW).files.get(FEED_HEAD_PATH)!); }],
    ['feed_entry_chain_broken', (s) => {
      // An entry rewritten and the segment re-signed: the signature holds, the chain does not.
      const seg = s.feed.segments[0]!;
      const entries = seg.entries.map((e, i) => (i === 1 ? { ...e, prev: sha256Tagged({ forged: true }) } : e));
      s.feed.files.set(feedSegmentPath(seg.segment), s.feed.sign({ ...seg, entries }));
    }],
    ['feed_segment_chain_broken', (s) => {
      const seg = s.feed.segments[1]!;
      s.feed.files.set(feedSegmentPath(seg.segment), s.feed.sign({ ...seg, prev_segment_sha256: sha256Tagged({ other: 1 }) }));
    }],
    ['feed_head_segment_mismatch', (s) => {
      s.feed.files.set(FEED_HEAD_PATH, s.feed.sign({ v: 1, latest_seq: 3, latest_segment: 3, segment_sha256: sha256Tagged({ not: 'it' }), generated_at: new Date(NOW * 1000).toISOString() }));
    }],
    ['feed_jws_wrong_typ', (s) => {
      s.feed.files.set(FEED_HEAD_PATH, signCompactJws({ v: 1 }, s.issuer.privateKey, s.issuer.kid, 'provian-presentation+jwt'));
    }],
    ['feed_jws_issuer_mismatch', (s) => {
      // A head without `iss`, correctly signed and typed.
      s.feed.files.set(FEED_HEAD_PATH, signCompactJws({ v: 1, latest_seq: 3, latest_segment: 3, segment_sha256: sha256Tagged(signedSegment(s.feed.segments[1]!)), generated_at: new Date(NOW * 1000).toISOString() }, s.issuer.privateKey, s.issuer.kid, 'provian-standing-feed+jwt'));
    }],
    ['feed_jws_issuer_mismatch', (s) => { s.feed.files.set(FEED_HEAD_PATH, s.feed.sign({ iss: 'https://evil.example', v: 1 })); }],
    ['feed_file_malformed', (s) => { s.feed.files.set(FEED_HEAD_PATH, JSON.stringify({ jws: s.feed.files.get(FEED_HEAD_PATH) })); }],
  ];
  for (const [reason, tamper] of cases) {
    const s = setup();
    assert.equal((await s.sub.poll()).status, 'fresh');
    const w = await windowFor(s.registry, H(7), null);
    s.feed.append([{ kind: 'adverse_event', handle: H(1) }, { kind: 'adverse_event', handle: H(2) }]);
    s.feed.append([{ kind: 'adverse_event', handle: H(3) }], { newSegment: true });
    tamper(s);
    const r = await s.sub.poll();
    assert.equal(r.status, 'broken', `${reason}: ${JSON.stringify(r)}`);
    assert.equal((r as { reason: string }).reason, reason);
    assert.deepEqual(await s.registry.find(w, 'p', NOW), { ok: false, reason: 'session_feed_broken' }, reason);
  }
});

test('segment files are named by their first seq, zero-padded to 12 digits; empty segment 1 is replaced in place', async () => {
  assert.equal(feedSegmentPath(1), 'feed/v1/segments/000000000001.json');
  assert.equal(feedSegmentPath(1234), 'feed/v1/segments/000000001234.json');
  const s = setup();
  // The feed has never had an event: an empty segment 1 is valid.
  assert.deepEqual(s.feed.segments.map((x) => x.entries.length), [0]);
  assert.equal((await s.sub.poll()).status, 'fresh');
  // The first segment with events replaces segment 1.
  s.feed.append([{ kind: 'key_rotated', handle: H(1) }]);
  const r = await s.sub.poll();
  assert.equal(r.status, 'fresh');
  assert.equal(r.applied, 1);
  assert.equal(s.feed.segments[0]!.entries[0]!.prev, FEED_GENESIS_PREV);
});

test('RED — the first-ever entry must chain from the all-zero genesis', async () => {
  for (const bootstrap of [true, false]) {
    const s = setup();
    if (!bootstrap) assert.equal((await s.sub.poll()).status, 'fresh');
    s.feed.append([{ kind: 'adverse_event', handle: H(1) }]);
    const seg = s.feed.segments[0]!;
    const forged = { ...seg, entries: seg.entries.map((e) => ({ ...e, prev: sha256Tagged({ not: 'genesis' }) })) };
    s.feed.segments[0] = forged;
    s.feed.publish();
    assert.deepEqual(await s.sub.poll(), { status: 'broken', reason: 'feed_genesis_prev_invalid', applied: 0 }, `bootstrap=${bootstrap}`);
  }
});

test('RED — a rollback (head behind the cursor) is refused', async () => {
  const s = setup();
  s.feed.append([{ kind: 'adverse_event', handle: H(1) }, { kind: 'adverse_event', handle: H(2) }]);
  assert.equal((await s.sub.poll()).status, 'fresh');
  s.feed.files.set(FEED_HEAD_PATH, s.feed.sign({ v: 1, latest_seq: 1, latest_segment: 1, segment_sha256: sha256Tagged(signedSegment(s.feed.segments[0]!)), generated_at: new Date(NOW * 1000).toISOString() }));
  assert.deepEqual(await s.sub.poll(), { status: 'broken', reason: 'feed_rollback', applied: 0 });
});

test('staleness: an old head suspends windows; an unreachable CDN suspends them once the last head ages out', async () => {
  let now = NOW;
  const s = setup({ now: () => now, staleness: 600 });
  assert.equal((await s.sub.poll()).status, 'fresh');
  const w = await windowFor(s.registry, H(1), null);
  // The CDN goes away: still fresh while the last verified head is young enough.
  s.feed.files.delete(FEED_HEAD_PATH);
  now = NOW + 300;
  assert.equal((await s.sub.poll()).status, 'stale');
  assert.equal((await s.registry.find(w, 'p', now)).ok, true);
  // RED: past the staleness bound, windows are suspended (fresh presentations only).
  now = NOW + 601;
  await s.sub.poll();
  assert.deepEqual(await s.registry.find(w, 'p', now), { ok: false, reason: 'session_feed_stale' });
  // The CDN serves a head again, but an old one: still stale.
  s.feed.publish(NOW);
  assert.deepEqual(await s.sub.poll(), { status: 'stale', reason: 'feed_head_stale', applied: 0 });
  // A fresh head restores the windows.
  s.feed.publish(now);
  assert.equal((await s.sub.poll()).status, 'fresh');
  assert.equal((await s.registry.find(w, 'p', now)).ok, true);
});

test('the snapshot and feed use public HTTPS only', async () => {
  const registry = new SessionRegistry();
  const o = { jwks: () => [], registry, cursorStore: createMemoryFeedCursorStore(), maxStalenessSeconds: 60 };
  assert.throws(() => new StandingFeedSubscriber({ ...o, baseUrl: 'http://cdn.example.net' }), /https/);
  assert.throws(() => new StandingFeedSubscriber({ ...o, baseUrl: 'http://127.0.0.1:9999' }), /https/);
  assert.throws(() => new StandingFeedSubscriber({ ...o, baseUrl: 'https://user@feed.example.org' }), /credentials/);
  const subscriber = new StandingFeedSubscriber({ ...o, baseUrl: 'https://127.0.0.1' });
  assert.equal((await subscriber.poll()).status, 'stale');
  assert.equal(registry.windowsBlockedBy(NOW), 'session_feed_stale');
});

test('H-4, M-3, M-4: broken stays latched across fetch errors; CDN propagation skew never trips feed_rollback; JWKS rotates cleanly', async () => {
  // H-4: once broken, subsequent HTTP 5xx does NOT flip back to fresh.
  const s = setup();
  assert.equal((await s.sub.poll()).status, 'fresh');
  s.feed.files.set(FEED_HEAD_PATH, s.feed.sign({ iss: 'https://evil.example', v: 1 }));
  assert.equal((await s.sub.poll()).status, 'broken');
  s.feed.files.delete(FEED_HEAD_PATH);
  const afterError = await s.sub.poll();
  assert.equal(afterError.status, 'broken');
  assert.equal(s.registry.feedHealth().state, 'broken');

  // M-3: CDN propagation skew (segment already has seq 2 while head still says latest_seq 1) does not advance cursor past 1.
  const m3 = setup();
  m3.feed.append([{ kind: 'adverse_event', handle: H(1) }]);
  assert.equal((await m3.sub.poll()).status, 'fresh');
  const oldHead = m3.feed.files.get(FEED_HEAD_PATH)!;
  m3.feed.append([{ kind: 'adverse_event', handle: H(2) }]);
  // Simulate cached head still pointing to seq 1 while segment 1 already has seq 2.
  m3.feed.files.set(FEED_HEAD_PATH, oldHead);
  assert.equal((await m3.sub.poll()).status, 'fresh');
  m3.feed.files.set(FEED_HEAD_PATH, m3.feed.sign({ v: 1, latest_seq: 1, latest_segment: 1, segment_sha256: sha256Tagged(signedSegment(m3.feed.segments[0]!)), generated_at: new Date(NOW * 1000).toISOString() }));
  const skew = await m3.sub.poll();
  assert.notEqual(skew.status, 'broken');

  // M-4: JWKS rotation (new kid) refreshes keys cleanly without restarting subscriber or gate.
  const issuer2 = makeIssuer('provian-k2');
  let keys = makeIssuer('provian-k1').jwks;
  const feed4 = new FeedFixture({ ...issuer2, kid: issuer2.kid }, NOW);
  const reg4 = new SessionRegistry();
  const sub4 = new StandingFeedSubscriber({
    baseUrl: feed4.baseUrl,
    jwks: () => keys,
    refreshJwks: async () => { keys = issuer2.jwks; return keys; },
    registry: reg4,
    cursorStore: createMemoryFeedCursorStore(),
    maxStalenessSeconds: 600,
    fetchFn: feed4.fetch(),
    nowSeconds: () => NOW,
  });
  assert.equal((await sub4.poll()).status, 'fresh');
});

test('an owner halt in an earlier signed segment blocks new presentations and permanently ends old sessions', async () => {
  const s = setup();
  s.feed.append([{ kind: 'owner_halted', handle: H(1) }]);
  s.feed.append([{ kind: 'adverse_event', handle: H(2) }], { newSegment: true });
  s.registry.setFeedHealth({ state: 'fresh', head_generated_at: NOW });
  const key = await windowFor(s.registry, H(1), null);
  assert.equal((await s.registry.find(key, 'p', NOW)).ok, true);
  assert.equal((await s.sub.poll()).applied, 2);
  assert.deepEqual(await s.registry.refusalsFor(H(1), null, NOW), ['presenter_halted']);
  assert.equal((await s.registry.find(key, 'p', NOW)).ok, false);
  s.feed.append([{ kind: 'owner_lifted', handle: H(1) }], { newSegment: true });
  assert.equal((await s.sub.poll()).applied, 1);
  assert.deepEqual(await s.registry.refusalsFor(H(1), null, NOW), []);
  assert.equal((await s.registry.find(key, 'p', NOW)).ok, false);
});

test('a signed snapshot blocks a cold gate, supersedes old owner events and only a higher sequence lifts', async () => {
  const s = setup();
  s.feed.append([{ kind: 'owner_halted', handle: H(2) }, { kind: 'owner_lifted', handle: H(1) }]);
  s.feed.snapshot(2, [H(1)]);
  s.feed.append([{ kind: 'adverse_event', handle: H(3) }], { newSegment: true });
  assert.equal((await s.sub.poll()).status, 'fresh');
  assert.deepEqual(await s.registry.refusalsFor(H(1), null, NOW), ['presenter_halted']);
  assert.deepEqual(await s.registry.refusalsFor(H(2), null, NOW), []);
  s.feed.files.delete('feed/v1/halts.json');
  s.feed.append([{ kind: 'owner_lifted', handle: H(1) }], { newSegment: true, at: NOW - 86400 });
  assert.equal((await s.sub.poll()).applied, 1);
  assert.deepEqual(await s.registry.refusalsFor(H(1), null, NOW), []);
});

test('a different JWS type cannot seed halts, and owner events cannot target devices', async () => {
  const s = setup();
  s.feed.files.set('feed/v1/halts.json', s.feed.sign({ as_of_seq: 0, handles: [], at: NOW }));
  assert.equal((await s.sub.poll()).status, 'broken');
  s.feed.snapshot(0, []);
  s.feed.append([{ kind: 'owner_halted', handle: H(1), device_ref: D(1) }]);
  assert.equal((await s.sub.poll()).status, 'broken');
});

test('a cold retry after a missing segment cannot retain a halt absent from the newer snapshot', async () => {
  const s = setup();
  s.feed.append([{ kind: 'owner_halted', handle: H(1) }]);
  s.feed.snapshot(1, [H(1)]);
  s.feed.files.delete(feedSegmentPath(1));
  assert.equal((await s.sub.poll()).status, 'stale');
  assert.equal(await s.cursorStore.load(), null);
  assert.deepEqual(await s.registry.refusalsFor(H(1), null, NOW), ['presenter_halted']);
  s.feed.append([{ kind: 'owner_lifted', handle: H(1) }], { newSegment: true });
  s.feed.snapshot(2, []);
  assert.equal((await s.sub.poll()).status, 'fresh');
  assert.deepEqual(await s.registry.refusalsFor(H(1), null, NOW), []);
  // A replica that fetched the earlier snapshot late cannot reinstate it.
  await s.registry.apply({ kind: 'owner_halted', handle: H(1), seq: 1 }, NOW + 1);
  assert.deepEqual(await s.registry.refusalsFor(H(1), null, NOW + 2), []);
});

test('the old handle stays retired when a directory key returns more than a day after rotation', async () => {
  const s = setup();
  s.feed.append([{ kind: 'key_rotated', handle: H(1) }]);
  assert.equal((await s.sub.poll()).status, 'fresh');
  assert.equal(await s.registry.rotated(H(1), NOW + 90000), true);
  assert.deepEqual(await s.registry.refusalsFor(H(1), null, NOW + 90000), ['standing_handle_rotated']);
});
