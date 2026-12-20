/**
 * Optional receiver-side evidence. The receiver supplies trusted keys, the action
 * it will perform and current status. No lookups at a presenter-supplied URL.
 * None of these statements grants admission, substitutes for a human approval,
 * creates a PE or changes the actor's earnings.
 */
import { createPublicKey, randomBytes, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalJson, isRecord, sha256Tagged, SHA256_TAGGED_RE } from './canonical.js';
import { jwkThumbprint, parseEd25519PublicJwk, readRequestSignature, signatureBase,
  type Ed25519PublicJwk, type SignedRequest } from './http-signature.js';
import type { Gate } from './gate.js';
import type { GatePolicy } from './types.js';

type Key = Ed25519PublicJwk;
export interface Principal {
  readonly kind: 'person' | 'organization';
  /** Receiver-local opaque reference. No name, address or contact information required. */
  readonly ref: string;
}
export interface ReceiverAction {
  readonly operation: string;
  readonly resource: string;
  /** Commitment to all material parameters, including the exact artifact where applicable. */
  readonly digest: string;
}
interface Validity {
  readonly audience: string;
  readonly issued: number;
  readonly expires: number;
}
export interface OperatorEvidence extends Validity {
  readonly kind: 'operator';
  readonly principal: Principal;
  readonly subject: string; // request key thumbprint
}
export interface Delegation extends Validity {
  readonly kind: 'delegation';
  readonly issuer: string; // signing key thumbprint
  readonly delegate: Key;
  readonly resource: string;
  readonly operations: readonly string[];
  readonly onward: boolean;
  readonly parent: string | null; // exact signed parent statement digest
}
export interface ActionAuthorization extends Validity {
  readonly kind: 'authorization';
  readonly principal: Principal;
  readonly challenge: string;
}
export type Measurements = Readonly<Partial<Record<'software' | 'tools' | 'configuration', string>>>;
export interface ConfigurationEvidence extends Validity {
  readonly kind: 'configuration';
  readonly challenge: string;
  readonly measured: number;
  readonly facts: Measurements;
}
export interface ReceiverChallenge extends Validity {
  readonly kind: 'challenge';
  readonly nonce: string;
  readonly policy: string;
  readonly subject: string;
  readonly request: string;
  readonly action: string;
}
export type ReceiverStatement = Delegation | OperatorEvidence | ActionAuthorization | ConfigurationEvidence;
export interface SignedEvidence<T extends ReceiverStatement | ReceiverChallenge | StatusStatement> {
  readonly statement: T;
  readonly signature: string;
}
export interface RequestEvidence {
  readonly challenge: SignedEvidence<ReceiverChallenge>;
  readonly operator?: SignedEvidence<OperatorEvidence>;
  readonly authorization?: SignedEvidence<ActionAuthorization>;
  readonly grants?: readonly SignedEvidence<Delegation>[];
  readonly configuration?: SignedEvidence<ConfigurationEvidence>;
}
export interface EvidenceRequirements {
  /** Independent issuer attesting a relationship to the request key. */
  readonly operator?: { readonly principal: Principal; readonly witness: Key };
  /** Receiver-pinned signing key for this principal and action. */
  readonly authorizer?: { readonly principal: Principal; readonly key: Key };
  readonly delegation?: { readonly root: Key };
  readonly configuration?: { readonly witness: Key; readonly expected: Measurements; readonly maxAgeSeconds: number };
}
export interface EvidenceReference {
  readonly kind: ReceiverStatement['kind'];
  readonly issuer: string;
  readonly digest: string;
}
export interface EvidenceRule extends EvidenceRequirements {
  /**
   * Receiver-controlled current status, indexed by issuer and exact statement digest.
   * Consult a local authoritative snapshot. Return unknown for missing, stale or
   * unreachable sources. Read again at dispatch, even on an ordinary session hit.
   */
  status(reference: EvidenceReference, now: number): 'active' | 'revoked' | 'unknown';
}
export interface VerifiedRoles {
  readonly service?: import('./service-proof.js').ServiceAdmission;
  readonly operator?: Principal;
  readonly authorizer?: Principal;
  readonly delegationDepth: number;
  readonly measuredAt?: number;
  readonly expires: number;
}

export class EvidenceRefusal extends Error {}
function requireFact(ok: unknown, code: string): asserts ok {
  if (!ok) throw new EvidenceRefusal(code);
}
function exact(value: unknown, keys: string): void {
  requireFact(isRecord(value) && Object.keys(value).sort().join(' ') === keys.split(' ').sort().join(' ')
    && Object.keys(value).every(k => /^[a-zA-Z]+$/.test(k)), 'evidence_shape');
}
function id(s: string): boolean {
  return typeof s === 'string' && s.trim().length > 0 && !/[\x00-\x1f\x7f]/.test(s);
}
function keyId(key: Key): string {
  exact(key, 'kty crv x');
  const parsed = parseEd25519PublicJwk(key);
  requireFact(parsed && Buffer.from(parsed.x, 'base64url').toString('base64url') === parsed.x, 'evidence_key');
  return jwkThumbprint(parsed);
}
function timestamp(n: number): boolean { return Number.isSafeInteger(n) && n >= 0; }
function live(s: Validity, audience: string, now: number): void {
  requireFact(s.audience === audience, 'evidence_audience');
  requireFact(timestamp(now) && timestamp(s.issued) && timestamp(s.expires) && s.issued <= now && now < s.expires, 'evidence_expired');
}
function bytes(s: ReceiverStatement | ReceiverChallenge | StatusStatement): Buffer {
  return Buffer.from('provian.receiver-evidence.v1\n' + canonicalJson(s));
}
export function signEvidence<T extends ReceiverStatement | StatusStatement>(statement: T, privateKey: KeyObject): SignedEvidence<T> {
  const snapshot = structuredClone(statement);
  return { statement: snapshot, signature: sign(null, bytes(snapshot), privateKey).toString('base64url') };
}
export function evidenceDigest(e: SignedEvidence<ReceiverStatement | ReceiverChallenge>): string {
  return sha256Tagged({ kind: 'provian.receiver-evidence.v1', evidence: e });
}
function authenticate<T extends ReceiverStatement | ReceiverChallenge | StatusStatement>(
  e: SignedEvidence<T>, kind: T['kind'], fields: string, key: Key, domain: string, now: number,
): T {
  exact(e, 'statement signature');
  const s = e.statement;
  exact(s, 'kind audience issued expires ' + fields);
  requireFact(s.kind === kind, 'evidence_kind');
  live(s, domain, now);
  requireFact(typeof e.signature === 'string' && /^[A-Za-z0-9_-]{86}$/.test(e.signature), 'evidence_signature');
  const sig = Buffer.from(e.signature, 'base64url');
  requireFact(sig.toString('base64url') === e.signature && verify(null, bytes(s),
    createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: key.x }, format: 'jwk' }), sig), 'evidence_signature');
  return s;
}

function binding(fingerprint: string, req: SignedRequest, action: ReceiverAction) {
  exact(action, 'operation resource digest');
  requireFact(id(action.operation) && id(action.resource) && typeof action.digest === 'string'
    && SHA256_TAGGED_RE.test(action.digest), 'evidence_action');
  const read = readRequestSignature(req);
  requireFact(read.ok, 'evidence_signed_request_required');
  const base = signatureBase(req, read.list);
  requireFact(base !== null, 'evidence_request');
  return { subject: read.params.keyid, policy: fingerprint, action: sha256Tagged(action),
    request: sha256Tagged({ base, signature: read.signature.toString('base64url') }), expires: read.params.expires };
}

/** Additional nonce for this already signed HTTP request. Issuance grants nothing.
 * The underlying single-use request signature is consumed by authorizeRequest. */
export function issueEvidenceChallenge(gate: Gate, policy: GatePolicy, request: SignedRequest, action: ReceiverAction): SignedEvidence<ReceiverChallenge> {
  const b = binding(gate.policyFingerprint(policy), request, action);
  const now = gate.nowSeconds();
  requireFact(timestamp(now) && now < b.expires, 'evidence_expired');
  const statement: ReceiverChallenge = { kind: 'challenge', issued: now, audience: gate.domain,
    nonce: randomBytes(32).toString('base64url'), ...b };
  return { statement, signature: sign(null, bytes(statement), gate.key.privateKeyPem).toString('base64url') };
}

/** Check the pinned receiver's challenge before disclosing anything. The witness must
 * independently establish what it observed and whose request key it measured. */
export function verifyEvidenceChallenge(envelope: SignedEvidence<ReceiverChallenge>, domain: string,
  publicKey: Key, subject: string, action: ReceiverAction, now: number): boolean {
  try {
    const c = authenticate(envelope, 'challenge', 'nonce subject policy request action', publicKey, domain, now);
    return c.subject === subject && c.action === sha256Tagged(action) && SHA256_TAGGED_RE.test(c.request)
      && SHA256_TAGGED_RE.test(c.policy) && typeof c.nonce === 'string' && /^[A-Za-z0-9_-]{43}$/.test(c.nonce);
  } catch { return false; }
}

function matchPrincipal(actual: Principal, expected: Principal): void {
  exact(actual, 'kind ref');
  requireFact((actual.kind === 'person' || actual.kind === 'organization') && id(actual.ref)
    && actual.kind === expected.kind && actual.ref === expected.ref, 'evidence_principal');
}
function checkFacts(actual: Measurements, expected: Measurements): void {
  requireFact(isRecord(expected) && Object.keys(expected).length > 0 && isRecord(actual), 'configuration_required');
  for (const [k, value] of Object.entries(expected)) {
    requireFact(['software', 'tools', 'configuration'].includes(k) && typeof value === 'string'
      && SHA256_TAGGED_RE.test(value) && actual[k as keyof Measurements] === value, 'configuration_mismatch');
  }
  requireFact(Object.keys(actual).length === Object.keys(expected).length, 'configuration_extra_fields');
}

function checkGrantChain(chain: RequestEvidence['grants'], root: Key, subject: string, action: ReceiverAction,
  agents: Set<string>, accept: (e: SignedEvidence<Delegation>, kind: 'delegation', fields: string, key: Key) => Delegation): number {
  let depth = 0;
  requireFact(Array.isArray(chain) && chain.length > 0, 'delegation_required');
  let key = root;
  let parent: Delegation | undefined;
  let previous: string | null = null;
  const seen = new Set([keyId(key)]);
  for (const item of chain as readonly SignedEvidence<Delegation>[]) {
    const grant = accept(item, 'delegation', 'issuer delegate resource operations onward parent', key);
    requireFact(grant.issuer === keyId(key) && grant.parent === previous, 'delegation_link');
    requireFact(grant.resource === action.resource && Array.isArray(grant.operations) && grant.operations.every(id)
      && grant.operations.includes(action.operation) && typeof grant.onward === 'boolean', 'delegation_scope');
    if (parent) {
      const prior = parent;
      requireFact(prior.onward === true, 'delegation_onward');
      requireFact(grant.issued >= prior.issued && grant.expires <= prior.expires
        && grant.operations.every(op => prior.operations.includes(op)), 'delegation_widened');
    }
    const next = keyId(grant.delegate);
    requireFact(!seen.has(next), 'delegation_cycle');
    seen.add(next);
    agents.add(next);
    key = grant.delegate;
    previous = evidenceDigest(item);
    parent = grant;
    depth++;
  }
  requireFact(keyId(key) === subject && !agents.has(keyId(root)), 'delegation_subject');
  return depth;
}

/** The observer checks the same chain when it witnesses an assignment. No admission is granted. */
export function checkAssignedGrants(chain: RequestEvidence['grants'], root: Key, subject: string,
  action: ReceiverAction, domain: string, now: number, status: EvidenceRule['status']): void {
  checkGrantChain(chain, root, subject, action, new Set([subject]), (e, kind, fields, key) => {
    const grant = authenticate(e, kind, fields, key, domain, now);
    requireFact(status({ kind, issuer: keyId(key), digest: evidenceDigest(e) }, now) === 'active', 'delegation_inactive');
    return grant;
  });
}

/** Internal precondition. Only the execution adapter also checks the gate, HTTP signature and nonce. */
export function checkEvidence(gate: Gate, policy: GatePolicy, req: SignedRequest, action: ReceiverAction,
  rule: EvidenceRule, evidence: RequestEvidence): VerifiedRoles {
  const now = gate.nowSeconds();
  const b = binding(gate.policyFingerprint(policy), req, action);
  const c = authenticate(evidence.challenge, 'challenge', 'nonce subject policy request action', gate.key.publicJwk, gate.domain, now);
  requireFact(c.subject === b.subject && c.policy === b.policy && c.request === b.request && c.action === b.action
    && c.expires === b.expires, 'evidence_binding');
  const challenge = evidenceDigest(evidence.challenge);
  const refs: EvidenceReference[] = [];
  let expires = c.expires;
  const accept = <T extends ReceiverStatement>(e: SignedEvidence<T>, kind: T['kind'], keys: string, key: Key): T => {
    const issuer = keyId(key);
    const s = authenticate(e, kind, keys, key, gate.domain, now);
    refs.push({ kind: s.kind, issuer, digest: evidenceDigest(e) });
    expires = Math.min(expires, s.expires);
    return s;
  };
  requireFact(rule.operator || rule.authorizer || rule.delegation || rule.configuration, 'evidence_rule_empty');
  requireFact(Object.keys(rule).every(key => ['operator', 'authorizer', 'delegation', 'configuration', 'status'].includes(key)),
    'evidence_rule_invalid');
  for (const role of ['operator', 'authorizer', 'delegation', 'configuration'] as const) {
    if (role in rule) requireFact(isRecord(rule[role]), 'evidence_rule_invalid');
  }
  const wanted = ['challenge'];
  const agents = new Set([b.subject]);
  let depth = 0;
  if (rule.delegation) {
    wanted.push('grants');
    depth = checkGrantChain(evidence.grants, rule.delegation.root, b.subject, action, agents, accept);
  }
  if (rule.operator) {
    wanted.push('operator');
    requireFact(evidence.operator, 'operator_required');
    const op = accept(evidence.operator, 'operator', 'principal subject', rule.operator.witness);
    matchPrincipal(op.principal, rule.operator.principal);
    requireFact(op.subject === b.subject && !agents.has(keyId(rule.operator.witness)), 'operator_binding');
  }
  if (rule.authorizer) {
    wanted.push('authorization');
    requireFact(evidence.authorization, 'authorization_required');
    const auth = accept(evidence.authorization, 'authorization', 'principal challenge', rule.authorizer.key);
    matchPrincipal(auth.principal, rule.authorizer.principal);
    requireFact(auth.challenge === challenge && auth.issued >= c.issued && !agents.has(keyId(rule.authorizer.key)), 'authorization_binding');
  }
  if (rule.configuration) {
    wanted.push('configuration');
    const { witness, expected, maxAgeSeconds } = rule.configuration;
    requireFact(evidence.configuration, 'configuration_required');
    const att = accept(evidence.configuration, 'configuration', 'challenge measured facts', witness);
    const observer = keyId(witness);
    requireFact(!agents.has(observer) && (!rule.delegation || observer !== keyId(rule.delegation.root))
      && (!rule.authorizer || observer !== keyId(rule.authorizer.key)), 'configuration_independence');
    requireFact(att.challenge === challenge && timestamp(att.measured) && c.issued <= att.measured && att.measured <= att.issued
      && timestamp(maxAgeSeconds) && now < att.measured + maxAgeSeconds, 'configuration_freshness');
    expires = Math.min(expires, att.measured + maxAgeSeconds);
    checkFacts(att.facts, expected);
  }
  exact(evidence, wanted.join(' '));
  for (const ref of refs) {
    let status;
    try { status = rule.status(ref, now); } catch { throw new EvidenceRefusal('evidence_status_unknown'); }
    requireFact(status === 'active', status === 'revoked' ? 'evidence_revoked' : 'evidence_status_unknown');
  }
  requireFact(gate.nowSeconds() < expires, 'evidence_expired');
  return { ...(rule.operator ? { operator: { ...rule.operator.principal } } : {}),
    ...(rule.authorizer ? { authorizer: { ...rule.authorizer.principal } } : {}),
    ...(evidence.configuration ? { measuredAt: evidence.configuration.statement.measured } : {}),
    delegationDepth: depth, expires };
}

/** Short-lived responses from the status authority selected by the receiver for
 * this issuer. The digest is both the reference and the unit of revocation. */
export interface StatusStatement extends Validity {
  readonly kind: 'status';
  readonly reference: EvidenceReference;
  readonly state: 'active' | 'revoked';
}

/**
 * Optional local adapter. No remote service, polling or discovery. Import only
 * from the receiver's own current source. On restart restore withdrawals before
 * accepting active answers. An offline or unsynchronised source must return null.
 */
export class EvidenceStatusBook {
  private readonly entries = new Map<string, { key: string; status: StatusStatement }>();
  constructor(private readonly audience: string, private readonly maxAgeSeconds: number,
    private readonly source: (ref: EvidenceReference) => Key | null) {
    requireFact(timestamp(maxAgeSeconds) && maxAgeSeconds > 0, 'status_age_invalid');
  }

  update(envelope: SignedEvidence<StatusStatement>, now: number): void {
    const snapshot = structuredClone(envelope);
    const ref = snapshot.statement.reference;
    exact(ref, 'kind issuer digest');
    requireFact(['operator', 'authorization', 'delegation', 'configuration'].includes(ref.kind)
      && typeof ref.issuer === 'string' && /^[A-Za-z0-9_-]{43}$/.test(ref.issuer)
      && typeof ref.digest === 'string' && SHA256_TAGGED_RE.test(ref.digest), 'status_reference');
    const key = this.source({ ...ref });
    requireFact(key, 'status_source_missing');
    const entry = authenticate(snapshot, 'status', 'reference state', key, this.audience, now);
    requireFact(entry.state === 'active' || entry.state === 'revoked', 'status_invalid');
    const id = sha256Tagged(ref);
    const old = this.entries.get(id)?.status;
    if (entry.state === 'active') {
      requireFact(now - entry.issued < this.maxAgeSeconds, 'status_stale');
      requireFact(!old || (old.state !== 'revoked' && old.issued <= entry.issued), 'status_rollback');
    }
    this.entries.set(id, { key: keyId(key), status: entry });
  }

  readonly status: EvidenceRule['status'] = (ref, now) => {
    const item = this.entries.get(sha256Tagged(ref));
    if (!item) return 'unknown';
    if (item.status.state === 'revoked') return 'revoked';
    const { issued, expires } = item.status;
    const current = this.source({ ...ref });
    if (!current || keyId(current) !== item.key || !timestamp(now) || now < issued
        || now >= expires || now - issued >= this.maxAgeSeconds) return 'unknown';
    return 'active';
  };
}

export interface ConfigurationWitness {
  readonly receiver: { readonly domain: string; readonly key: Key };
  /** Resolve this key from the independently observed workload, never from the challenge alone. */
  readonly subject: string;
  readonly privateKey: KeyObject;
  nowSeconds(): number;
  /** Read only the approved facts from the witness's own measurement source. */
  measure(): Measurements;
}

/** Run inside the independent witness. Only commitments leave the observer. */
export function witnessConfiguration(witness: ConfigurationWitness, challenge: SignedEvidence<ReceiverChallenge>,
  action: ReceiverAction): SignedEvidence<ConfigurationEvidence> {
  const snapshot = structuredClone(challenge);
  const measured = witness.nowSeconds();
  requireFact(verifyEvidenceChallenge(snapshot, witness.receiver.domain, witness.receiver.key,
    witness.subject, action, measured), 'configuration_challenge');
  const facts = structuredClone(witness.measure());
  checkFacts(facts, facts);
  const issued = witness.nowSeconds();
  requireFact(timestamp(issued) && measured <= issued && issued < snapshot.statement.expires, 'configuration_expired');
  return signEvidence({ kind: 'configuration', issued, expires: snapshot.statement.expires,
    audience: witness.receiver.domain, measured, facts, challenge: evidenceDigest(snapshot) }, witness.privateKey);
}
