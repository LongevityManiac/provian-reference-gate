/** Private, audience-specific evidence. Nothing in this format is a PE, an
 * authorization to spend, or a substitute for the gate's wallet presentation. */
import { createPublicKey, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalJson, isRecord, SHA256_TAGGED_RE, sha256Tagged } from './canonical.js';
import { jwkThumbprint, parseEd25519PublicJwk, type Ed25519PublicJwk as Key } from './http-signature.js';
import { EvidenceRefusal, evidenceDigest, type Principal, type ReceiverAction, type RequestEvidence,
  type EvidenceRule, type Measurements } from './receiver-evidence.js';

export interface ServiceRegistration {
  /** Opaque receiver-local identifier. The operator and presenter are independently enrolled. */
  service: string;
  audience: string;
  operator: Principal;
  presenter: string;
  root: Key;
  initialKey: Key;
  witness: Key;
  runtime: Key;
  receiver: Key;
}

export function presenterCommitment(audience: string, wallet: string, address: string): string {
  ensure(wallet && /^0x[0-9a-f]{40}$/i.test(address), 'service_presenter');
  return sha256Tagged(['presenter', audience, wallet, address.toLowerCase()]);
}

export interface Assignment {
  registration: string;
  task: string;
  caller: string;
  role: 'internal' | 'direct';
  action: ReceiverAction;
  /** Digest of the leaf grant, which commits recursively to every ancestor. */
  grant: string | null;
  expires: number;
}
export type Outcome = 'accepted' | 'rejected' | 'disputed';
export interface CustomerResult {
  /** Random, single-task receipt reference issued only after an observed turn. */
  reference: string;
  outcome: Outcome;
}
export interface Succession {
  registration: string;
  previous: string;
  next: Key;
  head: string;
}
export interface Counts {
  assigned: number;
  observed: number;
  failed: number;
  unresolved: number;
  revoked: number;
  accepted: number;
  rejected: number;
  disputed: number;
  gaps: number;
}
/** Observed assignments in this operation class only. Never a universal success rate. */
export interface ServiceFacts {
  /** A single, separately authorized prior audience. Never pooled or a universal denominator. */
  priorAudience?: { lifetime: Counts; latestConfigurationMatches: boolean; changes: number };
  lifetime: Counts;
  currentConfiguration: Counts;
  changes: number;
  coverage: 'partial' | 'no_known_gaps';
}
export interface ServiceCheckpoint {
  head: string;
  serviceKey: string;
}
export interface HistoryStatement extends ServiceCheckpoint {
  registration: string;
  task: string;
  order: Attested<Assignment>;
  challenge: string;
  grant: string;
  configuration: string;
  facts: ServiceFacts;
  issued: number;
  expires: number;
}
export interface Attested<T> { value: T; signature: string }
export interface Disclosure {
  from: string;
  to: string;
  fromHead: string;
  toHead: string;
  audience: string;
  operation: string;
  task: string;
  expires: number;
}
/** Local, off-chain consent. Never sent to the second receiver. */
export function disclosureMessage(value: Disclosure): string {
  return 'Provian service history disclosure v1\nShare aggregate observations, adverse outcomes, gaps and configuration comparison for one operation. No spending or access.\n' + canonicalJson(value);
}
export interface RuntimeTurn {
  assignment: string;
  execution: string;
  turn: string;
  configuration: string;
  at: number;
}
type Statements = { turn: RuntimeTurn; disclosure: Disclosure; assignment: Assignment; result: CustomerResult; succession: Succession; history: HistoryStatement };
function bytes(kind: keyof Statements, value: unknown): Buffer {
  return Buffer.from('provian.service.v1/' + kind + '\n' + canonicalJson(value));
}
export function attestService<K extends keyof Statements>(kind: K, value: Statements[K], key: KeyObject): Attested<Statements[K]> {
  const copy = structuredClone(value);
  return { value: copy, signature: sign(null, bytes(kind, copy), key).toString('base64url') };
}
export function ensure(ok: unknown, reason: string): asserts ok {
  if (!ok) throw new EvidenceRefusal(reason);
}
export function digest(s: unknown): s is string {
  return typeof s === 'string' && SHA256_TAGGED_RE.test(s);
}
export function publicId(key: Key): string {
  const parsed = parseEd25519PublicJwk(key);
  ensure(parsed && ['crv,kty,x', 'crv,kid,kty,x'].includes(Object.keys(key).sort().join(','))
    && Buffer.from(parsed.x, 'base64url').toString('base64url') === parsed.x, 'service_key');
  return jwkThumbprint(parsed);
}
export function checkSignature<K extends keyof Statements>(kind: K, proof: Attested<Statements[K]>, key: Key): void {
  publicId(key);
  ensure(typeof proof.signature === 'string' && /^[a-zA-Z0-9_-]{86}$/.test(proof.signature)
    && verify(null, bytes(kind, proof.value), createPublicKey({ key: { ...key }, format: 'jwk' }),
      Buffer.from(proof.signature, 'base64url')), 'service_signature');
}
export function registrationId(r: ServiceRegistration): string {
  ensure(digest(r.service) && digest(r.presenter) && typeof r.operator.ref === 'string' && r.operator.ref && ['person','organization'].includes(r.operator.kind)
    && r.audience && new Set([r.root, r.initialKey, r.witness, r.receiver, r.runtime].map(publicId)).size === 5, 'service_registration');
  return sha256Tagged(['registration', r]);
}
export function configurationId(facts: Measurements): string {
  ensure(digest(facts.software) && digest(facts.tools) && digest(facts.configuration), 'service_configuration');
  return sha256Tagged(facts);
}

export interface ServiceRequirement {
  registration: ServiceRegistration;
  /** Receiver's own expected assignment, never taken from the submitted proof. */
  task: string;
  /** Read the currently authorized assignment and witness checkpoint independently
   * of the caller. Return null on withdrawal, rollback, staleness or missing coverage. */
  current(registration: string, task: string, now: number): ServiceCheckpoint | null;
  /** Evaluate adverse and missing evidence too. Receivers decide their own thresholds. */
  accept(facts: ServiceFacts): boolean;
}
export interface ServiceAdmission {
  registration: string;
  task: string;
  facts: ServiceFacts;
}

export function fields(value: unknown, names: string): void {
  ensure(isRecord(value) && Object.keys(value).sort().join(',') === names.split(' ').sort().join(','), 'service_shape');
}
export function checkOrder(order: Attested<Assignment>): void {
  fields(order, 'value signature');
  fields(order.value, 'registration task caller role action grant expires');
  fields(order.value.action, 'operation resource digest');
  ensure(typeof order.value.action.operation === 'string' && typeof order.value.action.resource === 'string'
    && typeof order.value.caller === 'string', 'service_shape');
}

function checkCounts(counts: Counts): void {
  ensure(isRecord(counts) && Object.keys(counts).sort().join(',') ===
    'accepted,assigned,disputed,failed,gaps,observed,rejected,revoked,unresolved'
    && Object.values(counts).every(n => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0)
    && counts.observed <= counts.assigned && counts.accepted + counts.rejected + counts.disputed <= counts.observed
    && counts.accepted + counts.rejected + counts.disputed + counts.failed + counts.revoked + counts.unresolved === counts.assigned,
  'service_counts');
}

/** Called only after the usual request evidence has verified. The grant root,
 * ordered service, final signer, measured configuration and exact action must
 * describe a single assignment. A customer's grant to some other service fails. */
export function verifyService(rule: EvidenceRule, e: RequestEvidence, proof: Attested<HistoryStatement>,
  requirement: ServiceRequirement, now: number): ServiceAdmission {
  const r = requirement.registration;
  const registration = registrationId(r);
  ensure(proof && e.grants?.length && rule.delegation && rule.configuration && e.configuration, 'service_required');
  fields(proof, 'value signature');
  fields(proof.value, 'registration task order challenge grant configuration facts issued expires head serviceKey');
  checkOrder(proof.value.order);
  checkSignature('history', proof, r.witness);
  const s = proof.value;
  ensure(s.registration === registration && r.audience === e.challenge.statement.audience
    && (!rule.operator || sha256Tagged(rule.operator.principal) === sha256Tagged(r.operator))
    && publicId(r.root) === publicId(rule.delegation.root), 'service_registration');
  ensure(digest(s.task) && s.task === requirement.task && s.challenge === evidenceDigest(e.challenge)
    && s.grant === evidenceDigest(e.grants[e.grants.length - 1]!)
    && s.configuration === configurationId(e.configuration.statement.facts), 'service_assignment');
  ensure(Number.isSafeInteger(s.issued) && Number.isSafeInteger(s.expires) && s.issued >= e.challenge.statement.issued
    && s.issued <= now && now < s.expires && s.expires <= e.challenge.statement.expires, 'service_expired');
  const delegates = e.grants.map(g => publicId(g.statement.delegate));
  ensure(delegates[0] === s.serviceKey && !delegates.includes(publicId(r.witness)) && !delegates.includes(publicId(r.runtime)), 'service_delegation');
  checkSignature('assignment', s.order, e.grants[0]!.statement.delegate);
  const a = s.order.value;
  ensure(a.role === 'direct' && a.registration === registration && a.task === s.task && a.grant === s.grant
    && a.caller === e.challenge.statement.subject && sha256Tagged(a.action) === e.challenge.statement.action
    && Number.isSafeInteger(a.expires) && s.expires <= a.expires, 'service_order');
  const current = requirement.current(registration, s.task, now);
  ensure(current && digest(s.head) && current.head === s.head && current.serviceKey === s.serviceKey, 'service_stale');
  const facts = s.facts;
  fields(facts, 'lifetime currentConfiguration changes coverage' + (facts.priorAudience === undefined ? '' : ' priorAudience'));
  if (facts.priorAudience !== undefined) {
    fields(facts.priorAudience, 'lifetime changes latestConfigurationMatches');
    const prior = facts.priorAudience;
    checkCounts(prior.lifetime);
    ensure(typeof prior.latestConfigurationMatches === 'boolean' && Number.isSafeInteger(prior.changes)
      && prior.changes >= 0 && prior.lifetime.observed > 0, 'service_prior');
  }
  checkCounts(facts.lifetime);
  checkCounts(facts.currentConfiguration);
  ensure(Number.isSafeInteger(facts.changes) && facts.changes >= 0
    && facts.coverage === (facts.lifetime.gaps || facts.priorAudience?.lifetime.gaps ? 'partial' : 'no_known_gaps')
    && facts.currentConfiguration.assigned <= facts.lifetime.assigned, 'service_coverage');
  ensure(requirement.accept(structuredClone(facts)) === true, 'service_policy');
  return { registration, task: s.task, facts: structuredClone(facts) };
}
