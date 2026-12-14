/**
 * GATE STATE — what a gate remembers between the challenge it issues and the answer it gives, kept
 * where a restart or a second instance reads the same thing:
 *
 *   challenges   every challenge the gate issued, by nonce, until its deadline (plus clock skew) has
 *                passed. `decide` finds the challenge a token answers here, so a decision works after
 *                a restart, and on an instance other than the one that issued the challenge.
 *   answers      the ONE answer per challenge: the decision and the SHA-256 of the exact token that
 *                got it. The first writer wins, and recording the answer is what consumes the
 *                challenge. The requester's page polls it (`challengeStatus`); the same token sent
 *                again gets it back as a repeat (`priorAnswer`, the service's 409); a signed request
 *                that carries a token this gate already decided reuses it (`recordedDecision`).
 *
 * Three implementations, one contract:
 *
 *   createMemoryGateStateStore()                 one process (tests, the walkthrough)
 *   createDirectoryGateStateStore(dir)           a directory: several processes on one host, or on a
 *                                                shared POSIX volume (each record is written whole to a
 *                                                temporary file, then published with link(), which
 *                                                fails when the name exists: an atomic first-writer
 *                                                create that no reader can see half written)
 *   createGcsGateStateStore({ bucket, prefix })  Google Cloud Storage, for several instances (Cloud
 *                                                Run): one object per record, written with
 *                                                `ifGenerationMatch=0`, so the first writer wins
 *
 * The presentation seen-store and the request-nonce store have Cloud Storage implementations here as
 * well (`createGcsSeenStore`), so every instance of a gate shares one memory of what was accepted.
 *
 * A store that cannot be read or written THROWS `GateStateError`. Nothing reads an unreadable store
 * as "no such challenge" or "not answered": the service answers 503 and nothing is admitted.
 */
import { createHash, randomBytes } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { compactPresentationToken, type PresentationSeenStore } from '@provian/agent-sdk';
import { parseGateChallenge, type GateChallengeEnvelope } from './challenge-require.js';
import { isRecord } from './canonical.js';
import type { Decision } from './types.js';

/** An issued challenge as stored. */
export interface StoredChallenge {
  readonly v: 1;
  readonly policy: string;
  readonly envelope: GateChallengeEnvelope;
  /** Unix seconds after which the record may be forgotten (the deadline plus clock skew). */
  readonly forget_after: number;
}

/** The answer a challenge got, as stored. */
export interface StoredAnswer {
  readonly v: 1;
  readonly nonce: string;
  /** The token's identity (`tokenSha256`: SHA-256 of its compact form). The token itself is not kept here. */
  readonly token_sha256: string;
  /** The policy as it stood when the decision was made (`Gate.policyFingerprint`): reused only on a match. */
  readonly policy_sha256: string;
  readonly decision: Decision;
  readonly answered_at: number;
  readonly forget_after: number;
}

/** The newest record per signed-request key or standing-feed invalidation key. */
export interface SessionRecord {
  readonly version: number;
  readonly forget_after: number;
  readonly value: unknown;
}

export interface GateStateStore {
  getSessionRecord(key: string, nowSeconds: number): Promise<SessionRecord | null>;
  /** Advance a record only if this version is newer. An equal version is idempotent. */
  putSessionRecord(key: string, record: SessionRecord): Promise<void>;
  /** Record an issued challenge. A nonce already held is refused (throws): never overwritten. */
  putChallenge(nonce: string, record: StoredChallenge, nowSeconds: number): Promise<void>;
  /** The live challenge for a nonce, or null (never issued, or forgotten). */
  getChallenge(nonce: string, nowSeconds: number): Promise<StoredChallenge | null>;
  /** Record the challenge's answer if it has none. Returns the answer that stands and whether it is this one. */
  claimAnswer(nonce: string, answer: StoredAnswer): Promise<{ readonly first: boolean; readonly answer: StoredAnswer }>;
  /** The challenge's answer, or null. */
  getAnswer(nonce: string, nowSeconds: number): Promise<StoredAnswer | null>;
}

/** The gate's state store could not be read or written. The service answers 503; nothing is admitted. */
export class GateStateError extends Error {
  constructor(detail: string) { super(`gate state unavailable: ${detail}`); this.name = 'GateStateError'; }
}

/**
 * A token's identity: `sha256:<hex>` of its COMPACT form (`compactPresentationToken`). The full token
 * an app delivers to the return address and the compact one a signed request carries are the same
 * presentation — the same Provian signature over the same payload, the same disclosure proofs — and
 * hash the same. Any other difference is a different token.
 */
export function tokenSha256(token: string): string {
  return `sha256:${createHash('sha256').update(compactPresentationToken(token.trim()), 'utf8').digest('hex')}`;
}

/** Record names are a hash of the nonce: a nonce read from an untrusted token never becomes a path. */
const recordName = (nonce: string): string => `${createHash('sha256').update(nonce, 'utf8').digest('hex')}.json`;

function asStoredChallenge(raw: unknown, nonce: string): StoredChallenge {
  if (!isRecord(raw) || raw.v !== 1 || typeof raw.policy !== 'string' || typeof raw.forget_after !== 'number') throw new GateStateError('a stored challenge is malformed');
  const envelope = parseGateChallenge(raw.envelope);
  if (!envelope || envelope.challenge !== nonce) throw new GateStateError('a stored challenge is malformed');
  return { v: 1, policy: raw.policy, envelope, forget_after: raw.forget_after };
}

function asStoredAnswer(raw: unknown, nonce: string): StoredAnswer {
  if (!isRecord(raw) || raw.v !== 1 || raw.nonce !== nonce || typeof raw.token_sha256 !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(raw.token_sha256) ||
    typeof raw.policy_sha256 !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(raw.policy_sha256) ||
    typeof raw.answered_at !== 'number' || typeof raw.forget_after !== 'number' || !isRecord(raw.decision) ||
    (raw.decision.decision !== 'allow' && raw.decision.decision !== 'block') || typeof raw.decision.policy !== 'string' || !Array.isArray(raw.decision.reasons)) {
    throw new GateStateError('a stored answer is malformed');
  }
  return { v: 1, nonce, token_sha256: raw.token_sha256, policy_sha256: raw.policy_sha256, decision: raw.decision as unknown as Decision, answered_at: raw.answered_at, forget_after: raw.forget_after };
}

function asSessionRecord(raw: unknown): SessionRecord {
  if (!isRecord(raw) || typeof raw.version !== 'number' || !Number.isSafeInteger(raw.version) ||
      typeof raw.forget_after !== 'number' || !Number.isSafeInteger(raw.forget_after) || !('value' in raw)) {
    throw new GateStateError('a stored session record is malformed');
  }
  return { version: raw.version, forget_after: raw.forget_after, value: raw.value };
}

// ── One process ──────────────────────────────────────────────────────────────

/** In memory: one process. A restart forgets everything (use a directory or Cloud Storage store). */
export function createMemoryGateStateStore(): GateStateStore {
  const challenges = new Map<string, StoredChallenge>();
  const answers = new Map<string, StoredAnswer>();
  const sessions = new Map<string, SessionRecord>();
  const prune = (now: number): void => {
    for (const [k, c] of challenges) if (now > c.forget_after) challenges.delete(k);
    for (const [k, a] of answers) if (now > a.forget_after) answers.delete(k);
    for (const [k, v] of sessions) if (now > v.forget_after) sessions.delete(k);
  };
  return {
    async getSessionRecord(key, now) {
      prune(now);
      return structuredClone(sessions.get(key) ?? null);
    },
    async putSessionRecord(key, record) {
      const current = sessions.get(key);
      if (!current || current.version < record.version) sessions.set(key, structuredClone(record));
    },
    async putChallenge(nonce, record, now) {
      prune(now);
      if (challenges.has(nonce)) throw new GateStateError('challenge nonce collision');
      challenges.set(nonce, structuredClone(record));
    },
    async getChallenge(nonce, now) {
      prune(now);
      const c = challenges.get(nonce);
      return c ? structuredClone(c) : null;
    },
    async claimAnswer(nonce, answer) {
      const existing = answers.get(nonce);
      if (existing) return { first: false, answer: structuredClone(existing) };
      answers.set(nonce, structuredClone(answer));
      return { first: true, answer };
    },
    async getAnswer(nonce, now) {
      prune(now);
      const a = answers.get(nonce);
      return a ? structuredClone(a) : null;
    },
  };
}

// ── A directory ──────────────────────────────────────────────────────────────

const SWEEP_EVERY_SECONDS = 60;

/**
 * A directory of one JSON file per record: `<dir>/challenges/<sha256(nonce)>.json` and
 * `<dir>/answers/<sha256(nonce)>.json`. Safe for several processes on one host or on a shared POSIX
 * volume that supports hard links (local disks, NFS). Expired records are swept at most once a
 * minute when a challenge is issued.
 */
export function createDirectoryGateStateStore(directory: string): GateStateStore {
  const root = path.resolve(directory);
  const challengesDir = path.join(root, 'challenges');
  const answersDir = path.join(root, 'answers');
  const sessionsDir = path.join(root, 'sessions');
  let ready: Promise<void> | null = null;
  let lastSweep = 0;
  const ensure = (): Promise<void> => (ready ??= (async () => {
    for (const d of [root, challengesDir, answersDir, sessionsDir]) await fs.mkdir(d, { recursive: true, mode: 0o700 });
  })().catch((err: unknown) => { ready = null; throw err; }));

  /** Publish `value` at `target` only if nothing is there: written whole, then linked into place. */
  const publishExclusive = async (target: string, value: unknown): Promise<boolean> => {
    await ensure();
    const tmp = path.join(path.dirname(target), `.${path.basename(target)}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`);
    const fh = await fs.open(tmp, 'wx', 0o600);
    try { await fh.writeFile(`${JSON.stringify(value)}\n`); await fh.sync(); } finally { await fh.close(); }
    try {
      await fs.link(tmp, target);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'EEXIST') return false;
      throw err;
    } finally {
      await fs.rm(tmp, { force: true });
    }
    const dir = await fs.open(path.dirname(target), 'r');
    try { await dir.sync(); } catch { /* not every volume syncs a directory handle */ } finally { await dir.close(); }
    return true;
  };
  const read = async (target: string): Promise<unknown | null> => {
    let text: string;
    try { text = await fs.readFile(target, 'utf8'); } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
      throw err;
    }
    try { return JSON.parse(text) as unknown; } catch { throw new GateStateError('a stored record is not JSON'); }
  };
  const sweep = async (now: number): Promise<void> => {
    if (now - lastSweep < SWEEP_EVERY_SECONDS) return;
    lastSweep = now;
    const sessionKeys = await fs.readdir(sessionsDir);
    for (const dir of [challengesDir, answersDir, ...sessionKeys.map((key) => path.join(sessionsDir, key))]) {
      const names = await fs.readdir(dir).catch(() => []);
      for (const name of names) {
        if (!name.endsWith('.json')) continue;
        const file = path.join(dir, name);
        try {
          const raw = JSON.parse(await fs.readFile(file, 'utf8')) as unknown;
          if (isRecord(raw) && typeof raw.forget_after === 'number' && now > raw.forget_after) await fs.rm(file, { force: true });
        } catch { /* another process removed it, or it is not ours: leave it */ }
      }
    }
  };
  const wrap = async <T>(what: string, run: () => Promise<T>): Promise<T> => {
    try { return await run(); } catch (err) {
      if (err instanceof GateStateError) throw err;
      throw new GateStateError(`${what}: ${err instanceof Error ? err.message : String(err)}`);
    }
  };
  const sessionDir = (key: string): string => path.join(sessionsDir, recordName(key));
  return {
    getSessionRecord: (key, now) => wrap('read session', async () => {
      const dir = sessionDir(key);
      let names: string[];
      try { names = await fs.readdir(dir); } catch (err) {
        if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
        throw err;
      }
      // Version files are immutable. Two writers can publish in either order without an older
      // value replacing a newer one. A concurrent sweep can only remove expired versions.
      const newest = names.filter((name) => /^\d{16}\.json$/.test(name)).sort().at(-1);
      if (!newest) return null;
      const raw = await read(path.join(dir, newest));
      if (raw === null) return null;
      const record = asSessionRecord(raw);
      return now > record.forget_after ? null : record;
    }),
    putSessionRecord: (key, record) => wrap('write session', async () => {
      const dir = sessionDir(key);
      await ensure();
      await fs.mkdir(dir, { recursive: true, mode: 0o700 });
      const name = String(record.version).padStart(16, '0');
      await publishExclusive(path.join(dir, `${name}.json`), record);
    }),
    putChallenge: (nonce, record, now) => wrap('issue', async () => {
      await ensure();
      await sweep(now).catch(() => undefined);
      if (!(await publishExclusive(path.join(challengesDir, recordName(nonce)), record))) throw new GateStateError('challenge nonce collision');
    }),
    getChallenge: (nonce, now) => wrap('read challenge', async () => {
      const raw = await read(path.join(challengesDir, recordName(nonce)));
      if (raw === null) return null;
      const c = asStoredChallenge(raw, nonce);
      return now > c.forget_after ? null : c;
    }),
    claimAnswer: (nonce, answer) => wrap('record answer', async () => {
      const target = path.join(answersDir, recordName(nonce));
      if (await publishExclusive(target, answer)) return { first: true, answer };
      const raw = await read(target);
      if (raw === null) throw new GateStateError('an answer was claimed and then vanished');
      return { first: false, answer: asStoredAnswer(raw, nonce) };
    }),
    getAnswer: (nonce, now) => wrap('read answer', async () => {
      const raw = await read(path.join(answersDir, recordName(nonce)));
      if (raw === null) return null;
      const a = asStoredAnswer(raw, nonce);
      return now > a.forget_after ? null : a;
    }),
  };
}

// ── Google Cloud Storage ─────────────────────────────────────────────────────

export interface GcsLocation {
  readonly bucket: string;
  /** Object name prefix, no leading or trailing slash. */
  readonly prefix: string;
}

export interface GcsOptions extends GcsLocation {
  /** Injected fetch (tests). Default: the global fetch. */
  readonly fetchFn?: typeof fetch;
  /** An OAuth access token for the Cloud Storage JSON API. Default: the instance's service account,
   *  from the GCE metadata server (Cloud Run, GCE, GKE). */
  readonly accessToken?: () => Promise<string>;
  /** The JSON API origin. Default https://storage.googleapis.com. */
  readonly endpoint?: string;
}

/** `gs://<bucket>/<prefix>` → the bucket and prefix (default prefix `reference-gate`), or null. */
export function parseGcsUrl(url: string): GcsLocation | null {
  const m = /^gs:\/\/([a-z0-9][a-z0-9._-]{1,220}[a-z0-9])(?:\/(.*))?$/.exec(url.trim());
  if (!m) return null;
  const prefix = (m[2] ?? '').replace(/^\/+|\/+$/g, '');
  if (prefix.split('/').some((seg) => seg === '.' || seg === '..')) return null;
  return { bucket: m[1] as string, prefix: prefix || 'reference-gate' };
}

const METADATA_TOKEN_URL = 'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token';

/** The instance service account's access token from the GCE metadata server, cached until a minute before it expires. */
export function metadataServerToken(fetchFn: typeof fetch = fetch): () => Promise<string> {
  let cached: { token: string; until: number } | null = null;
  let inflight: Promise<string> | null = null;
  const fetchToken = async (): Promise<string> => {
    const now = Date.now();
    let res: Response;
    try { res = await fetchFn(METADATA_TOKEN_URL, { headers: { 'Metadata-Flavor': 'Google' } }); } catch (err) {
      throw new GateStateError(`metadata server unreachable: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (!res.ok) throw new GateStateError(`metadata server answered ${res.status}`);
    const body: unknown = await res.json().catch(() => null);
    if (!isRecord(body) || typeof body.access_token !== 'string' || typeof body.expires_in !== 'number') throw new GateStateError('metadata server token malformed');
    cached = { token: body.access_token, until: now + Math.max(0, body.expires_in - 60) * 1000 };
    return cached.token;
  };
  // One request at a time: concurrent callers share the fetch in flight.
  return async () => {
    if (cached && Date.now() < cached.until) return cached.token;
    inflight ??= fetchToken().finally(() => { inflight = null; });
    return inflight;
  };
}

/** Objects in one bucket under one prefix, through the JSON API with generation preconditions. */
class GcsObjects {
  private readonly fetchFn: typeof fetch;
  private readonly token: () => Promise<string>;
  private readonly endpoint: string;
  constructor(private readonly o: GcsOptions) {
    this.fetchFn = o.fetchFn ?? fetch;
    this.token = o.accessToken ?? metadataServerToken(this.fetchFn);
    this.endpoint = (o.endpoint ?? 'https://storage.googleapis.com').replace(/\/+$/, '');
  }

  name(...parts: string[]): string { return [this.o.prefix, ...parts].filter(Boolean).join('/'); }

  private async call(url: string, init: RequestInit): Promise<Response> {
    const headers = { ...(init.headers as Record<string, string> | undefined), authorization: `Bearer ${await this.token()}` };
    try { return await this.fetchFn(url, { ...init, headers }); } catch (err) {
      throw new GateStateError(`cloud storage unreachable: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  /** Write `value` at `name` only when its generation is `ifGeneration` (`0`: only when absent). */
  async writeIf(name: string, value: unknown, ifGeneration: string): Promise<boolean> {
    const url = `${this.endpoint}/upload/storage/v1/b/${encodeURIComponent(this.o.bucket)}/o?uploadType=media&name=${encodeURIComponent(name)}&ifGenerationMatch=${encodeURIComponent(ifGeneration)}`;
    const res = await this.call(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(value) });
    await res.arrayBuffer().catch(() => undefined);
    if (res.status === 412) return false;
    if (!res.ok) throw new GateStateError(`cloud storage write answered ${res.status}`);
    return true;
  }

  /** The object's JSON and generation, or null when absent. */
  async read(name: string): Promise<{ readonly body: unknown; readonly generation: string } | null> {
    const base = `${this.endpoint}/storage/v1/b/${encodeURIComponent(this.o.bucket)}/o/${encodeURIComponent(name)}`;
    const res = await this.call(`${base}?alt=media`, { method: 'GET' });
    if (res.status === 404) { await res.arrayBuffer().catch(() => undefined); return null; }
    if (!res.ok) { await res.arrayBuffer().catch(() => undefined); throw new GateStateError(`cloud storage read answered ${res.status}`); }
    let body: unknown = await res.json().catch(() => { throw new GateStateError('a stored object is not JSON'); });
    let generation = res.headers.get('x-goog-generation');
    if (generation === null) {
      const meta = await this.call(base, { method: 'GET' });
      const m: unknown = meta.ok ? await meta.json().catch(() => null) : null;
      if (meta.status === 404) return null;
      if (!isRecord(m) || typeof m.generation !== 'string') throw new GateStateError('cloud storage object generation unreadable');
      generation = m.generation;
      // A concurrent writer can change the object between the media and metadata reads.
      // Pair this generation only with media read from that generation.
      const pinned = await this.call(`${base}?alt=media&generation=${encodeURIComponent(generation)}`, { method: 'GET' });
      if (!pinned.ok) throw new GateStateError('cloud storage object changed while it was read');
      body = await pinned.json().catch(() => { throw new GateStateError('a stored object is not JSON'); });
    }
    return { body, generation };
  }
}

/** The gate's state in Cloud Storage. A lifecycle rule can clean the challenge, answer and nonce
 *  prefixes. Retain the sessions prefix, which also holds the feed checkpoint required on restart. */
export function createGcsGateStateStore(o: GcsOptions): GateStateStore {
  const objects = new GcsObjects(o);
  return {
    async getSessionRecord(key, now) {
      const r = await objects.read(objects.name('sessions', recordName(key)));
      if (!r) return null;
      const record = asSessionRecord(r.body);
      return now > record.forget_after ? null : record;
    },
    async putSessionRecord(key, record) {
      const name = objects.name('sessions', recordName(key));
      for (let attempt = 0; attempt < 5; attempt++) {
        const current = await objects.read(name);
        if (current && asSessionRecord(current.body).version >= record.version) return;
        if (await objects.writeIf(name, record, current?.generation ?? '0')) return;
      }
      throw new GateStateError('session update did not converge');
    },
    async putChallenge(nonce, record) {
      if (!(await objects.writeIf(objects.name('challenges', recordName(nonce)), record, '0'))) throw new GateStateError('challenge nonce collision');
    },
    async getChallenge(nonce, now) {
      const r = await objects.read(objects.name('challenges', recordName(nonce)));
      if (!r) return null;
      const c = asStoredChallenge(r.body, nonce);
      return now > c.forget_after ? null : c;
    },
    async claimAnswer(nonce, answer) {
      const name = objects.name('answers', recordName(nonce));
      if (await objects.writeIf(name, answer, '0')) return { first: true, answer };
      const r = await objects.read(name);
      if (!r) throw new GateStateError('an answer was claimed and then vanished');
      return { first: false, answer: asStoredAnswer(r.body, nonce) };
    },
    async getAnswer(nonce, now) {
      const r = await objects.read(objects.name('answers', recordName(nonce)));
      if (!r) return null;
      const a = asStoredAnswer(r.body, nonce);
      return now > a.forget_after ? null : a;
    },
  };
}

/**
 * The SDK's `PresentationSeenStore` in Cloud Storage: `<prefix>/<kind>/<sha256(id)>.json` holding the
 * claim's expiry. A claim creates the object only if absent; an existing claim that has expired is
 * replaced only at the generation that was read, so exactly one concurrent claimant wins. Used for the
 * presentation seen-store (`kind` `presentations-seen`) and the request-signature nonces
 * (`request-nonces`). Errors throw: the verifier then refuses.
 */
export function createGcsSeenStore(o: GcsOptions & { readonly kind: string }): PresentationSeenStore {
  if (!/^[a-z0-9-]+$/.test(o.kind)) throw new Error('seen-store kind must be lowercase letters, digits and dashes');
  const objects = new GcsObjects(o);
  return {
    async claim(id, expiresAtSeconds, nowSeconds) {
      const now = nowSeconds ?? Math.floor(Date.now() / 1000);
      const name = objects.name(o.kind, recordName(id));
      const value = { v: 1, expires_at: expiresAtSeconds };
      if (await objects.writeIf(name, value, '0')) return true;
      const current = await objects.read(name);
      // Deleted between the two calls (a lifecycle rule): one more exclusive create decides it.
      if (!current) return objects.writeIf(name, value, '0');
      const exp = isRecord(current.body) ? current.body.expires_at : undefined;
      if (typeof exp !== 'number') throw new GateStateError('a stored claim is malformed');
      if (exp >= now) return false;
      return objects.writeIf(name, value, current.generation);
    },
  };
}
