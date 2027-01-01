/**
 * THE CONSOLE CLIENT — `gate-console-v1` (docs/console.md). The gate calls out. Nothing calls in.
 *
 * The state store holds the pinned console key, the last verified rules and the console's halts, so
 * a restart or another replica carries on from them. A console that is down, or that sends something
 * this gate refuses, changes nothing.
 */
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { canonicalJson, isRecord, sha256Hex, sha256Tagged } from './canonical.js';
import { catalogPolicy } from './catalog.js';
import { CONSOLE_TYP, MAX_EVENTS, signConsoleMessage, signHalt, readDocument, verifyEnrolled,
  type ConsoleJwk, type EventBatch, type EnrolRequest, type SyncRequest } from './console-protocol.js';
import type { GateEvent } from './events.js';
import type { Gate } from './gate.js';
import { parseRules, tighten, type EffectiveRules, type GateRules } from './rules.js';
import { GateStateError, type GateStateStore } from './state-store.js';

const KEY = 'console';
const MAX_QUEUE = 10_000;
/** Longer than any round takes. Nothing heard for this long means the host froze the timers. */
const STALL_MS = 20_000;
const MAX_ANSWER_BYTES = 2 * 1024 * 1024;
const GATE_VERSION = (JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string }).version;

interface Enrolment {
  readonly status: 'active' | 'ended' | 'disconnected';
  /** Moves on at a local disconnect, which drops the halts kept under the old one. */
  readonly epoch: number;
  /** Every code used so far. None is used twice, so a restart never undoes a disconnect. */
  readonly codes_sha256: readonly string[];
  readonly gate_id: string;
  readonly console_jwk: ConsoleJwk;
  readonly poll_seconds: number;
  /** The last document applied. 0: none yet. */
  readonly version: number;
  readonly content_sha256: string;
  readonly rules: GateRules;
}

async function readEnrolment(state: GateStateStore): Promise<{ version: number; value: Enrolment } | null> {
  const record = await state.getSessionRecord(KEY, 0);
  if (!record) return null;
  if (!isRecord(record.value) || !parseRules(record.value.rules) || !Array.isArray(record.value.codes_sha256)) throw new GateStateError('the stored console enrolment is malformed');
  return { version: record.version, value: record.value as unknown as Enrolment };
}
/** Write the next version. False when another replica wrote it first. */
async function writeEnrolment(state: GateStateStore, previous: number, value: Enrolment): Promise<boolean> {
  await state.putSessionRecord(KEY, { version: previous + 1, forget_after: Number.MAX_SAFE_INTEGER, value });
  return canonicalJson((await readEnrolment(state))?.value) === canonicalJson(value);
}

const NEVER: Enrolment = { status: 'disconnected', epoch: 0, codes_sha256: [], gate_id: '', console_jwk: { kty: 'OKP', crv: 'Ed25519', x: '', kid: '' },
  poll_seconds: 15, version: 0, content_sha256: '', rules: {} };
/** Forget the console's rules and halts. The gate goes back to its local rules. False when none was
 *  connected. That is written too, because a gate may be enrolling right now. */
export async function disconnectConsole(state: GateStateStore): Promise<boolean> {
  for (;;) {
    const held = await readEnrolment(state);
    const { value, version } = held ?? { value: NEVER, version: 0 };
    if (await writeEnrolment(state, version, { ...value, status: 'disconnected', epoch: value.epoch + 1, rules: {} })) return value.status !== 'disconnected';
  }
}

/** Where a console is. Plain http only to this machine. */
export function consoleUrl(raw: string): string {
  const url = new URL(raw);
  if ((url.protocol !== 'https:' && !(url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))) ||
      url.username || url.password || url.search || url.hash) throw new Error('GATE_CONSOLE_URL must be https, with no credentials or query');
  return url.href.replace(/\/+$/, '');
}

export interface GateConsoleOptions {
  readonly gate: Gate;
  readonly state: GateStateStore;
  readonly url: string;
  /** The one-time code, needed until the gate is enrolled. */
  readonly code?: string;
  readonly floor: EffectiveRules;
  readonly routes: readonly string[];
  /** Record console halts without blocking while the gate is only watching. */
  readonly haltsWatch?: boolean;
  readonly fetchFn?: typeof fetch;
}

export class GateConsole {
  /** What applies now: the local floor, tightened by the last verified document. */
  rules: EffectiveRules;
  private held: { version: number; value: Enrolment } | null = null;
  /** The epoch this process began in. Its code is good for no other. */
  private epoch: number | undefined;
  private readonly url: string;
  private readonly queue: string[] = [];
  private dropped = 0;
  private problem: string | undefined;
  /** Why the gate is not yet in the mode the rules ask for, or empty. */
  private modeFailed = '';
  private noted = '';
  private codeRefused = false;
  /** When a round last started or ended. */
  private last = 0;
  private catchUp: Promise<void> | null = null;
  private cycle: Promise<void> | null = null;
  private flushing: Promise<void> | null = null;
  private stopped = false;
  private flushAfter = 0;
  private timers: { poll?: NodeJS.Timeout; flush?: NodeJS.Timeout } = {};

  constructor(private readonly o: GateConsoleOptions) {
    this.rules = o.floor;
    this.url = consoleUrl(o.url);
  }

  /** Apply what the store holds before the first request, then start talking to the console. */
  async start(): Promise<void> {
    await this.load();
    // Begin in the stored mode or not at all: the local one may be looser.
    if (this.modeFailed) throw new Error(this.modeFailed);
    const loop = (): void => {
      void this.sync().finally(() => { if (!this.stopped) this.timers.poll = setTimeout(loop, this.pollMs).unref(); });
    };
    loop();
  }
  stop(): void { this.stopped = true; clearTimeout(this.timers.poll); clearTimeout(this.timers.flush); }

  /** Send what is queued before the process ends, now and again once `requests` are done. False when
   *  something is left after `ms`. */
  async drain(ms: number, requests: Promise<unknown> = Promise.resolve()): Promise<boolean> {
    this.stop();
    const send = async (): Promise<boolean> => {
      await this.flushing;
      this.flushAfter = 0;
      await this.flush();
      return !this.queue.length;
    };
    return Promise.race([send().then(() => requests).then(send), sleep(ms, false, { ref: false })]);
  }

  /** A host may freeze timers between requests. Catch up, waiting one second at most. While the timers
   *  run, a request never waits, however slow the console is. */
  async refresh(): Promise<void> {
    if (!this.catchUp && Date.now() - this.last > Math.max(2 * this.pollMs, STALL_MS))
      this.catchUp = Promise.race([this.sync(), sleep(1000, undefined, { ref: false })]).finally(() => { this.catchUp = null; });
    await this.catchUp;
  }

  /** Queue a decision receipt or a halt. Never waits. */
  record(event: GateEvent, jws?: string): void {
    if (this.held && this.held.value.status !== 'active' && !this.newCode()) return;
    const item = event.event === 'halt' ? signHalt((({ event: _, ...halt }) => halt)(event), this.o.gate.key) : jws;
    if (!item) return;
    this.queue.push(item);
    this.trim();
    this.timers.flush ??= setTimeout(() => { delete this.timers.flush; void this.flush(); }, 1000).unref();
  }

  /** One round: read the store, enrol if needed, fetch the document. Events follow on their own, so a
   *  console that is slow to take them delays nothing. Never rejects. */
  sync(): Promise<void> {
    return this.cycle ??= this.round().catch((err: unknown) => this.note(err instanceof Error ? err.message : String(err)))
      .finally(() => { this.cycle = null; this.last = Date.now(); void this.flush(); });
  }

  private get pollMs(): number { return (this.held?.value.poll_seconds ?? 15) * 1000; }
  private newCode(): string | null {
    const { code } = this.o;
    return code && !this.codeRefused && !this.held?.value.codes_sha256.includes(sha256Hex(code)) ? code : null;
  }
  private trim(): void {
    const over = Math.max(0, this.queue.length - MAX_QUEUE);
    this.queue.splice(0, over);
    this.dropped += over;
  }
  /** Say a thing once, not on every poll. */
  private note(message: string): void {
    if (message && message !== this.noted) console.warn(`[reference-gate] console: ${message}`);
    this.noted = message;
  }

  private async load(): Promise<void> {
    const { gate, state, floor } = this.o;
    const held = await readEnrolment(state);
    const mine = held && held.value.status !== 'disconnected' ? held.value : null;
    this.epoch ??= held?.value.epoch ?? 0;
    gate.sessions.console = { epoch: held?.value.epoch ?? 0, watch: this.o.haltsWatch === true };
    const rules = mine ? tighten(floor, mine.rules) : floor;
    this.rules = rules;
    this.held = held;
    // A mode the admission log cannot take is tried again every round. Halts must not wait for it.
    const mode = rules.mode === 'watch' ? 'monitor' : 'enforce';
    this.modeFailed = gate.modeOf(catalogPolicy) === mode ? '' : await gate.setMode('catalog', mode, `console document ${mine?.version ?? 'none'}`)
      .then(() => '', (err: unknown) => `the mode stays as it was: ${err instanceof Error ? err.message : String(err)}`);
  }

  private async round(): Promise<void> {
    this.last = Date.now();
    await this.load();
    const code = this.newCode();
    if (code) await this.enrol(code).catch((err: unknown) => this.note(err instanceof Error ? err.message : String(err)));
    const status = this.held?.value.status;
    if (status === 'active') await this.fetchDocument();
    else if (status === 'ended') {
      this.note('THE CONSOLE ENDED THIS ENROLMENT. Its last rules and halts still apply. Set a new GATE_CONSOLE_CODE, or run `npm run control -- disconnect` to drop them');
    } else if (!code && !this.codeRefused) this.note('not connected. Set a new GATE_CONSOLE_CODE');
  }

  private async post(path: string, typ: string, message: object): Promise<{ status: number; body: string }> {
    const { key } = this.o.gate;
    const response = await (this.o.fetchFn ?? fetch)(this.url + path, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(6000), headers: { 'content-type': 'application/jwt' },
      body: signConsoleMessage(typ, message, { kid: key.kid, privateKey: key.privateKeyPem }),
    });
    const chunks: Uint8Array[] = [];
    let bytes = 0;
    for await (const chunk of (response.body ?? []) as AsyncIterable<Uint8Array>) {
      if ((bytes += chunk.length) > MAX_ANSWER_BYTES) throw new Error('the console answered too much');
      chunks.push(chunk);
    }
    return { status: response.status, body: Buffer.concat(chunks).toString('utf8') };
  }

  private async enrol(code: string): Promise<void> {
    const { gate, state } = this.o;
    const nonce = randomBytes(24).toString('base64url');
    const message: EnrolRequest = { v: 1, code, gate: gate.domain, jwk: gate.key.publicJwk, nonce, at: gate.nowSeconds() };
    const { status, body } = await this.post('/enrol', CONSOLE_TYP.enrol, message);
    if (status !== 200) {
      this.codeRefused = status >= 400 && status < 500 && status !== 429;
      this.note(`enrolment refused (${status}): ${body.slice(0, 200)}`);
      return;
    }
    const answer = verifyEnrolled(body, nonce);
    if (!answer) { this.note('the enrolment answer does not verify'); return; }
    const epoch = this.epoch!;
    const used = sha256Hex(code);
    for (;;) {
      const held = await readEnrolment(state);
      const before = held?.value;
      if (before?.codes_sha256.includes(used)) break;
      const codes_sha256 = [...before?.codes_sha256 ?? [], used];
      // A disconnect since this process began stands, and the code is spent. Otherwise rules and halts from
      // before stay until the new console replaces them.
      if (await writeEnrolment(state, held?.version ?? 0, before && before.epoch !== epoch ? { ...before, codes_sha256 } : {
        status: 'active', epoch, codes_sha256, gate_id: answer.gate_id, console_jwk: answer.console_jwk,
        poll_seconds: answer.poll_seconds ?? 15, version: 0, content_sha256: '', rules: before?.rules ?? {},
      })) break;
    }
    await this.load();
    this.note(this.modeFailed);
    if (this.held?.value.status !== 'active') return;
    console.log(`[reference-gate] console: enrolled at ${this.url} as ${this.held?.value.gate_id}, console key ${this.held?.value.console_jwk.x}`);
  }

  private async fetchDocument(): Promise<void> {
    const { gate, state, floor, routes } = this.o;
    const { version: previous, value: held } = this.held!;
    const problem = this.problem ?? (this.modeFailed ? 'mode_change_failed' : undefined);
    const nonce = randomBytes(24).toString('base64url');
    const message: SyncRequest = {
      v: 1, gate_id: held.gate_id, nonce, at: gate.nowSeconds(), console_kid: held.console_jwk.kid, version_applied: held.version,
      gate_version: GATE_VERSION, mode: gate.modeOf(catalogPolicy) === 'monitor' ? 'watch' : 'enforce', floor, routes: [...routes],
      halts: this.o.haltsWatch ? 'watch' : 'enforce', dropped_events: this.dropped, ...(problem ? { problem } : {}),
    };
    const { status, body } = await this.post('/sync', CONSOLE_TYP.sync, message);
    if (status !== 200) { this.note(`sync refused (${status}): ${body.slice(0, 200)}`); return; }
    const refuse = (why: string): void => { this.problem = why; this.note(`document refused (${why}). The last good one still applies`); };
    const read = readDocument(body, held.console_jwk, held.gate_id, nonce);
    if (typeof read === 'string') return refuse(read);
    const { doc } = read;
    const content = sha256Tagged({ rules: doc.rules, halts: doc.halts });
    if (doc.version < held.version) return refuse('older_version');
    if (doc.version === held.version && (read.problem || content !== held.content_sha256)) return refuse(read.problem ?? 'version_reused');
    if (doc.version > held.version) {
      const named = (r: GateRules): string[] => [...r.blocked ?? [], ...r.allowed ?? []];
      const before = named(held.rules);
      const why = read.problem ?? ((await gate.sessions.devicesAmong(named(doc.rules).filter(t => !before.includes(t)))).length ? 'target_is_a_device' : null);
      // Halts first: the version counts as applied only once every halt in it is stored. They cannot
      // wait for the console to correct its rules.
      const halts = await gate.sessions.consoleHalts(doc.halts, gate.nowSeconds(), !why);
      if (why ?? halts) return refuse((why ?? halts)!);
    }
    this.problem = undefined;
    if (doc.version !== held.version || doc.next_jwk || doc.end) {
      await writeEnrolment(state, previous, { ...held, version: doc.version, content_sha256: content, rules: doc.rules,
        ...(doc.next_jwk ? { console_jwk: doc.next_jwk } : {}), ...(doc.end ? { status: 'ended' } : {}) });
      await this.load();
    }
    this.note(this.modeFailed);
  }

  private async flush(): Promise<void> {
    if (this.flushing || Date.now() < this.flushAfter) return;
    await (this.flushing = this.send().finally(() => { this.flushing = null; }));
  }
  private async send(): Promise<void> {
    while (this.queue.length && this.held?.value.status === 'active') {
      const events = this.queue.splice(0, MAX_EVENTS);
      const message: EventBatch = { v: 1, gate_id: this.held.value.gate_id, at: this.o.gate.nowSeconds(), events };
      const status = await this.post('/events', CONSOLE_TYP.events, message).then(r => r.status, () => 0);
      // A batch the console calls malformed would be refused forever.
      if (status === 400 || status === 413) this.dropped += events.length;
      else if (status < 200 || status > 299) {
        this.queue.unshift(...events);
        this.trim();
        this.flushAfter = Date.now() + this.pollMs / 2;
        return;
      }
    }
  }
}
