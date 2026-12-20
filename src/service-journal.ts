/** Run in the independent runtime witness, never inside the worker. A private
 * journal spans all services on this witness so one turn has one attribution.
 * The receiver must pin its current checkpoint independently of submitted proofs. */
import { createHash, createPublicKey, randomBytes, sign, verify, type KeyObject } from 'node:crypto';
import { statSync, closeSync, fsyncSync, linkSync, mkdirSync, openSync, readFileSync, readdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { verifyMessage, type Hex } from 'viem';
import { PE_V2_SCHEMA, peHashOf, type PeStore } from '@provian/agent-sdk';
import { canonicalJson, isRecord, sha256Tagged } from './canonical.js';
import type { Ed25519PublicJwk as Key } from './http-signature.js';
import { checkAssignedGrants, evidenceDigest, verifyEvidenceChallenge, type EvidenceRule,
  type Measurements, type RequestEvidence } from './receiver-evidence.js';
import { checkOrder, fields, type Disclosure, type RuntimeTurn, disclosureMessage, presenterCommitment, attestService, checkSignature, configurationId, digest, ensure, publicId, registrationId,
  type Assignment, type Attested, type Counts, type CustomerResult, type HistoryStatement,
  type ServiceCheckpoint, type ServiceFacts, type ServiceRegistration, type Succession } from './service-proof.js';

export function newServiceRef(): string { return sha256Tagged(randomBytes(32).toString('hex')); }

type Event =
  | { kind: 'register'; registration: ServiceRegistration; continuity: string; operator: string }
  | { kind: 'disclose'; task: string; scope: Disclosure }
  | { kind: 'rotate'; registration: string; old: Attested<Succession>; next: Attested<Succession> }
  | { kind: 'assign'; order: Attested<Assignment>; runtime: string; device: string; start: number;
      config: string; customer: Key | null; grants: RequestEvidence['grants'] }
  | { kind: 'turn'; observation: Attested<RuntimeTurn>; task: string; turn: string; pe: string; reference: string }
  | { kind: 'result'; task: string; receipt: Attested<CustomerResult> }
  | { kind: 'failed' | 'revoked'; task: string }
  | { kind: 'gap'; registration: string };
interface Entry { seq: number; previous: string; at: number; event: Event }
type Task = Extract<Event, { kind: 'assign' }> & {
  at: number; generation: number; epoch: number; turns: number;
  prior?: Disclosure; reference?: string; end?: 'accepted' | 'rejected' | 'disputed' | 'failed' | 'revoked';
};
interface Service {
  registration: ServiceRegistration; continuity: string; key: Key; head: string; generation: number;
  config?: string; changes: number; gaps: number; tasks: Task[];
}

function counts(tasks: Task[], gaps: number, now: number): Counts {
  const result = { assigned: tasks.length, observed: 0, failed: 0, accepted: 0, rejected: 0,
    disputed: 0, unresolved: 0, revoked: 0, gaps };
  for (const t of tasks) {
    if (t.turns) result.observed++;
    if (!t.turns && (t.end || t.order.value.expires <= now)) result.gaps++;
    result[t.end ?? 'unresolved']++;
  }
  return result;
}

// Same response boundary as the SDK transcript observer. A response with
// several tool calls gives one turn, independent of order or duplicate IDs.
export function observedTurn(order: Attested<Assignment>, execution: string, callIds: readonly string[],
  measurements: Measurements, at: number): RuntimeTurn {
  const ids = [...new Set(callIds.map(id => id.trim()))].sort();
  ensure(ids.length && ids.every(id => id && !id.includes('\x1f')), 'turn_identity');
  const turn = 'tc:' + createHash('sha256').update(ids.join('\x1f')).digest('hex');
  return { assignment: sha256Tagged(order), execution: sha256Tagged(execution), turn,
    configuration: configurationId(measurements), at };
}

function entryBytes(entry: Entry): Buffer {
  return Buffer.from('provian.service-journal.v1\n' + canonicalJson(entry));
}

/** Supply a trusted, owner-private directory. Create explicitly once. An
 * unavailable or truncated log is never silently initialized on restart. */
export class ServiceJournal {
  private readonly services = new Map<string, Service>();
  private readonly tasks = new Map<string, Task>();
  private readonly used = new Set<string>();
  private readonly owners = new Map<string, string>();
  private readonly retired = new Set<string>();
  private readonly witness: Key;
  private seq = 0;
  private lastTime = 0;
  private previous = sha256Tagged('provian.service-journal.v1');

  constructor(private readonly directory: string, private readonly key: KeyObject,
    private readonly now: () => number, mode: 'create' | { resume: string }) {
    const jwk = createPublicKey(key).export({format:'jwk'});
    ensure(jwk.crv === 'Ed25519' && jwk.x, 'journal_key');
    this.witness = { kty: 'OKP', crv: 'Ed25519', x: jwk.x };
    if (mode === 'create') mkdirSync(directory, { mode: 0o700 });
    else {
      for (const name of readdirSync(directory).filter(n => n.endsWith('.record')).sort()) {
        const { entry, signature }: { entry: Entry; signature: string } = JSON.parse(readFileSync(join(directory, name), 'utf8'));
        ensure(name === this.filename() && entry.seq === this.seq && entry.previous === this.previous
          && entry.at >= this.lastTime && verify(null, entryBytes(entry), createPublicKey(key),
            Buffer.from(signature, 'base64url')), 'journal_integrity');
        this.apply(entry);
      }
      ensure(this.previous === mode.resume, 'journal_checkpoint');
    }
  }

  /** Retain this independently, outside the log, after every acknowledged write. */
  get checkpoint(): string { this.readable(); return this.previous; }
  private filename(): string { return String(this.seq).padStart(16, '0') + '.record'; }
  private readable(): void {
    // A stale writer cannot keep serving cached positive status after a
    // different process advances (or removes) the private journal.
    ensure(!statSync(join(this.directory, this.filename()), { throwIfNoEntry: false })
      && (!this.seq || statSync(join(this.directory, String(this.seq - 1).padStart(16, '0') + '.record'),
        { throwIfNoEntry: false })?.isFile()), 'journal_stale');
  }
  private time(): number {
    this.readable();
    const t = this.now();
    ensure(Number.isSafeInteger(t) && t >= this.lastTime, 'journal_time');
    return t;
  }
  private append(event: Event): void {
    const entry: Entry = structuredClone({ seq: this.seq, previous: this.previous, at: this.time(), event });
    const signature = sign(null, entryBytes(entry), this.key).toString('base64url');
    const temp = join(this.directory, newServiceRef().slice(7) + '.tmp');
    const fd = openSync(temp, 'wx', 0o600);
    try { writeFileSync(fd, canonicalJson({ entry, signature })); fsyncSync(fd); }
    finally { closeSync(fd); }
    // Publication fails atomically if a concurrent writer won this sequence.
    try { linkSync(temp, join(this.directory, this.filename())); }
    finally { unlinkSync(temp); }
    if (process.platform !== 'win32') {
      const dir = openSync(this.directory, 'r');
      try { fsyncSync(dir); } finally { closeSync(dir); }
    }
    this.apply(entry);
  }
  private service(id: string): Service {
    const s = this.services.get(id);
    ensure(s, 'service_unknown');
    return s;
  }
  private task(id: string): Task {
    const t = this.tasks.get(id);
    ensure(t, 'task_unknown');
    return t;
  }
  private apply(entry: Entry): void {
    const e = entry.event;
    this.previous = sha256Tagged(entry);
    this.seq++;
    this.lastTime = entry.at;
    if (e.kind === 'register') {
      const r = e.registration;
      this.services.set(registrationId(r), { registration: r, continuity: e.continuity, key: r.initialKey, generation: 0,
        head: this.previous, changes: 0, gaps: 0, tasks: [] });
      this.used.add(r.service);
      this.owners.set(registrationId(r), e.operator);
      return;
    }
    const id = e.kind === 'assign' ? e.order.value.registration :
      'registration' in e ? e.registration : this.task(e.task).order.value.registration;
    const s = this.service(id);
    s.head = this.previous;
    switch (e.kind) {
      case 'disclose': this.task(e.task).prior = e.scope; break;
      case 'rotate':
        this.retired.add(publicId(s.key));
        s.key = e.next.value.next;
        s.generation++;
        break;
      case 'assign': {
        if (s.config && s.config !== e.config) s.changes++;
        s.config = e.config;
        const t = { ...e, at: entry.at, generation: s.generation, epoch: s.changes, turns: 0 };
        this.tasks.set(e.order.value.task, t);
        s.tasks.push(t);
        this.used.add(e.runtime);
        break;
      }
      case 'turn': {
        const t = this.task(e.task);
        t.turns++;
        t.reference = e.reference;
        this.used.add(e.turn);
        this.used.add(e.pe);
        break;
      }
      case 'gap': s.gaps++; break;
      case 'result': this.task(e.task).end = e.receipt.value.outcome; break;
      case 'failed': case 'revoked': this.task(e.task).end = e.kind; break;
    }
  }

  /** Enroll only after independently resolving the operator, presenter and
   * trusted delegation root. A change of operator requires a new service. */
  register(r: ServiceRegistration, trustedRuntime: { identity: string; operator: string }): string {
    // These opaque handles come from the independent runtime's enrollment records.
    // They are never supplied by the worker or disclosed to either receiver.
    ensure(digest(trustedRuntime.identity) && digest(trustedRuntime.operator), 'runtime_enrollment');
    const continuity = sha256Tagged([trustedRuntime.identity, trustedRuntime.operator]);
    ensure(![...this.services.values()].some(s => s.continuity === continuity
      && s.registration.audience === r.audience), 'use_key_succession');
    const id = registrationId(r);
    ensure(!this.used.has(r.service) && publicId(r.witness) === publicId(this.witness), 'service_enrollment');
    this.freshKey(r.initialKey, r);
    this.append({ kind: 'register', registration: r, continuity, operator: trustedRuntime.operator });
    return id;
  }
  private freshKey(key: Key, r: ServiceRegistration): void {
    const id = publicId(key);
    ensure(!this.retired.has(id) && id !== publicId(r.root) && id !== publicId(r.witness) && id !== publicId(r.receiver) && id !== publicId(r.runtime)
      && ![...this.services.values()].some(s => publicId(s.key) === id), 'service_key_reuse');
  }
  rotate(old: Attested<Succession>, next: Attested<Succession>): void {
    const v = old.value;
    const s = this.service(v.registration);
    checkSignature('succession', old, s.key);
    checkSignature('succession', next, v.next);
    ensure(v.previous === publicId(s.key) && s.head === v.head && sha256Tagged(v) === sha256Tagged(next.value), 'succession_link');
    this.freshKey(v.next, s.registration);
    this.append({ kind: 'rotate', registration: v.registration, old, next });
  }
  /** The runtime, not the worker, supplies the actual execution handle, store,
   * current measurements and independently vetted third-party receipt key. */
  async assign(order: Attested<Assignment>, source: {
    execution: string; store: PeStore; measurements: Measurements;
    independentCustomer?: { key: Key; operator: string }; grants?: RequestEvidence['grants']; status: EvidenceRule['status'];
  }): Promise<void> {
    const signed = structuredClone(order);
    const a = signed.value;
    const store = source.store;
    const device = sha256Tagged(store.deviceId);
    const runtime = sha256Tagged(source.execution);
    const config = configurationId(source.measurements);
    const customer = structuredClone(source.independentCustomer?.key ?? null);
    const customerOwner = source.independentCustomer?.operator;
    const grants = structuredClone(source.grants ?? []);
    const start = (await store.head()).count;
    const s = this.service(a.registration);
    checkOrder(signed);
    checkSignature('assignment', signed, s.key);
    const now = this.time();
    ensure(digest(a.task) && !this.tasks.has(a.task) && source.execution && !this.used.has(runtime)
      && Number.isSafeInteger(a.expires) && a.expires > now && digest(a.action.digest)
      && a.action.operation && a.action.resource && /^[a-zA-Z0-9_-]{43}$/.test(a.caller), 'assignment_invalid');
    const parties = [s.key, s.registration.root, s.registration.runtime, this.witness, ...grants.map(g => g.statement.delegate)].map(publicId);
    if (customer) ensure(digest(customerOwner) && customerOwner !== this.owners.get(a.registration)
      && !parties.includes(publicId(customer)) && publicId(customer) !== a.caller, 'customer_not_independent');
    if (a.role === 'direct') {
      ensure(grants.length && publicId(grants[0]!.statement.delegate) === publicId(s.key)
        && !grants.some(g => [publicId(this.witness), publicId(s.registration.runtime)].includes(publicId(g.statement.delegate)))
        && a.grant === evidenceDigest(grants[grants.length - 1]!)
        && a.expires <= grants[grants.length - 1]!.statement.expires, 'assignment_grant');
      checkAssignedGrants(grants, s.registration.root, a.caller, a.action, s.registration.audience, now, source.status);
    } else ensure(a.role === 'internal' && !customer && !grants.length && a.grant === null, 'internal_scope');
    this.append({ kind: 'assign', order: signed, runtime, device, start, config, customer, grants });
  }

  /** Match independently observed call IDs from the assigned runtime against
   * the SDK's transcript turn, not a title, model label or caller-selected PE.
   * This is local observation, not a claim of settlement or chain inclusion. */
  async observe(task: string, store: PeStore, signed: Attested<RuntimeTurn>, peId: string): Promise<string> {
    const observation = structuredClone(signed);
    const t = this.task(task);
    const device = sha256Tagged(store.deviceId);
    const s = this.service(t.order.value.registration);
    fields(observation.value, 'assignment execution turn configuration at');
    checkSignature('turn', observation, s.registration.runtime);
    const observed = observation.value;
    ensure(t.device === device && t.runtime === observed.execution
      && observed.assignment === sha256Tagged(t.order), 'execution_mismatch');
    ensure(observed.configuration === t.config && Number.isSafeInteger(observed.at)
      && observed.at >= t.at && observed.at <= this.time(), 'runtime_changed');
    const turn = observed.turn;
    const row = await store.findPe(peId);
    const now = this.time();
    ensure(row && row.index >= t.start && row.recorded_at_ms >= t.at * 1000, 'prior_or_missing_turn');
    const pe = row.pe;
    ensure(pe.schema === PE_V2_SCHEMA && pe.device_id === store.deviceId && pe.pe_id === peId
      && pe.pe_hash === peHashOf(pe) && pe.timestamp >= t.at * 1000 && pe.timestamp < (now + 1) * 1000
      && pe.action_type === 'agent_tool_orchestration' && isRecord(pe.metadata)
      && pe.metadata.source === 'transcript' && pe.metadata.capture_unit === 'model_response'
      && pe.metadata.turn_id === turn, 'turn_mismatch');
    const peRef = sha256Tagged([device, pe.pe_hash]);
    const turnRef = sha256Tagged(turn);
    ensure(!this.used.has(peRef) && !this.used.has(turnRef), 'turn_already_attributed');
    ensure(this.live(t, now), 'task_inactive');
    const reference = sha256Tagged([newServiceRef(), task, t.order.value.action, peRef]);
    this.append({ kind: 'turn', observation, task, turn: turnRef, pe: peRef, reference });
    return reference;
  }

  /** Signed customer response to the exact latest observation. The customer
   * must validate the actual task and delivered effect before signing. */
  outcome(task: string, receipt: Attested<CustomerResult>): void {
    const t = this.task(task);
    ensure(t.customer && t.reference && t.order.value.role === 'direct', 'external_outcome_required');
    fields(receipt.value, 'reference outcome');
    checkSignature('result', receipt, t.customer);
    ensure(receipt.value.reference === t.reference && ['accepted','rejected','disputed'].includes(receipt.value.outcome)
      && (!t.end || (t.end === 'accepted' && receipt.value.outcome === 'disputed')), 'outcome_invalid');
    this.append({ kind: 'result', task, receipt });
  }

  close(task: string, kind: 'failed' | 'revoked'): void {
    ensure((kind === 'failed' || kind === 'revoked') && !this.task(task).end, 'task_closed');
    this.append({ kind, task });
  }

  /** Record known coverage loss even when no individual job could be recovered. */
  gap(registration: string): void {
    this.service(registration);
    this.append({ kind: 'gap', registration });
  }

  private live(t: Task, now: number): boolean {
    const s = this.service(t.order.value.registration);
    return !t.end && now >= t.at && now < t.order.value.expires && s.generation === t.generation && t.epoch === s.changes;
  }
  head(registration: string): ServiceCheckpoint {
    this.readable();
    const s = this.service(registration);
    return { head: s.head, serviceKey: publicId(s.key) };
  }
  /** For receivers with independent access to this witness. A remote
   * integration must also check freshness and known withdrawal state. */
  current = (registration: string, task: string, now: number): ServiceCheckpoint | null => {
    const t = this.tasks.get(task);
    if (!t || t.order.value.registration !== registration || t.order.value.role !== 'direct'
      || !this.live(t, now) || !this.live(t, this.time())) return null;
    if (t.prior && this.service(t.prior.from).head !== t.prior.fromHead) return null;
    return this.scopeHead(t, this.summary(t));
  };

  /** Never combine internal coordination with direct external activity. */
  facts(registration: string, operation: string, role: Assignment['role']): ServiceFacts {
    const s = this.service(registration);
    const tasks = s.tasks.filter(t => t.order.value.role === role && t.order.value.action.operation === operation);
    const now = this.time();
    const lifetime = counts(tasks, s.gaps, now);
    return { lifetime, currentConfiguration: counts(tasks.filter(t => t.epoch === s.changes), s.gaps, now),
      changes: s.changes, coverage: lifetime.gaps ? 'partial' : 'no_known_gaps' };
  }

  // Expiry of a missing task can change coverage even without a new write.
  private scopeHead(t: Task, facts: ServiceFacts): ServiceCheckpoint {
    const original = this.head(t.order.value.registration);
    return { head: sha256Tagged([original.head, t.order.value.task, facts]), serviceKey: original.serviceKey };
  }

  private summary(t: Task): ServiceFacts {
    const a = t.order.value;
    const facts = this.facts(a.registration, a.action.operation, 'direct');
    if (t.prior) {
      const source = this.service(t.prior.from);
      ensure(source.head === t.prior.fromHead, 'prior_history_changed');
      const prior = this.facts(t.prior.from, a.action.operation, 'direct');
      facts.priorAudience = { lifetime: prior.lifetime, changes: prior.changes,
        latestConfigurationMatches: source.config === t.config };
      if (prior.coverage === 'partial') facts.coverage = 'partial';
    }
    return facts;
  }

  /** Scope the review to one task. No prior audience credential is portable. */
  disclosure(from: string, task: string): Disclosure {
    const t = this.task(task);
    const a = t.order.value;
    const source = this.service(from);
    const target = this.service(a.registration);
    ensure(source.continuity === target.continuity && source.registration.audience !== target.registration.audience
      && a.role === 'direct' && !t.prior && this.live(t, this.time()), 'continuity_missing');
    const operation = a.action.operation;
    ensure(this.facts(from, operation, 'direct').lifetime.observed > 0, 'prior_evidence_missing');
    return { from, to: a.registration, fromHead: source.head, toHead: target.head,
      audience: target.registration.audience, operation, task, expires: a.expires };
  }

  /** Require consent from the original service and the same current presenter.
   * Re-read both heads after async verification. No owner directory or durable
   * signature is placed in a proof, PE, presentation or admission record. */
  async authorizeDisclosure(consent: Attested<Disclosure>, wallet: string, address: Hex, signature: Hex): Promise<void> {
    const signed = structuredClone(consent);
    const d = signed.value;
    const source = this.service(d.from);
    const target = this.service(d.to);
    ensure(sha256Tagged(this.disclosure(d.from, d.task)) === sha256Tagged(d), 'disclosure_changed');
    checkSignature('disclosure', signed, source.key);
    for (const s of [source, target]) {
      ensure(s.registration.presenter === presenterCommitment(s.registration.audience, wallet, address), 'disclosure_presenter');
    }
    ensure(await verifyMessage({ address, message: disclosureMessage(d), signature }), 'disclosure_consent');
    ensure(sha256Tagged(this.disclosure(d.from, d.task)) === sha256Tagged(d), 'disclosure_changed');
    this.append({ kind: 'disclose', task: d.task, scope: d });
  }

  /** The witness answers a pinned receiver's signed challenge. It receives
   * no wallet secret, grant-signing key, raw presentation or PVT. */
  present(task: string, challenge: RequestEvidence['challenge']): Attested<HistoryStatement> {
    const t = this.task(task);
    const a = t.order.value;
    const s = this.service(a.registration);
    const now = this.time();
    ensure(a.role === 'direct' && a.grant && this.live(t, now), 'task_inactive');
    ensure(challenge.statement.issued >= t.at && verifyEvidenceChallenge(challenge,
      s.registration.audience, s.registration.receiver, a.caller, a.action, now), 'service_challenge');
    const facts = this.summary(t);
    return attestService('history', { registration: a.registration, task, order: t.order, ...this.scopeHead(t, facts),
      challenge: evidenceDigest(challenge), grant: a.grant, configuration: t.config,
      facts,
      issued: now, expires: Math.min(a.expires, challenge.statement.expires) }, this.key);
  }
}
