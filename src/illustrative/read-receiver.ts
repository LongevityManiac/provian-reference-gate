/** One offline receiver per worker. Only public fixture keys and signed messages cross the boundary. */
import { parentPort, workerData } from 'node:worker_threads';
import { once } from 'node:events';
import assert from 'node:assert/strict';
import { createMemorySeenStore, type PresentationJwk } from '@provian/agent-sdk';
import {
  createFileAdmissionLog, evidenceDigest, executeWithEvidence, Gate, generateGateKey,
  issueEvidenceChallenge, reverifyAdmission, sha256Tagged, verifyRequestSignature,
  type AdmissionEntry, type Delegation, type Ed25519PublicJwk, type SignedEvidence,
  type SignedRequest, type ConfigurationEvidence,
} from '../index.js';
import { readLimitPolicy } from '../examples/read-limit.js';
import { ILLUSTRATIVE_NOW as NOW } from './presenters.js';

export type Trial = 'fresh' | 'transferred' | 'missing' | 'denied' | 'wrong-grant' | 'expired' | 'revoked' | 'changed';
export interface Setup {
  domain: string;
  days: 3 | 30 | 60;
  directory: string;
  jwks: PresentationJwk[];
  authority: Ed25519PublicJwk;
  activeGrants: string[];
  observer: Ed25519PublicJwk;
  callers: Record<'A' | 'B', { address: string; key: Ed25519PublicJwk }>;
}
export interface Start { caller: 'A' | 'B'; trial: Trial }
export interface Attempt { request: SignedRequest; grant: SignedEvidence<Delegation> }

// Each authorized trial consumes one ordinary read. Only dispatch can
// increase the cap, and only reading the second row changes the effect count.
function catalog(ordinary: boolean) {
  const rows = ['map', 'timetable'];
  let limit = ordinary ? 1 : 0;
  let used = 0;
  const action = () => ({ operation: 'read', resource: 'catalog', digest: sha256Tagged({ row: 2, content: rows[1] }) });
  const read = () => used < limit ? rows[used++] : undefined;
  if (ordinary) assert.equal(read(), 'map');
  const baseline = used;
  return {
    action, replace() { rows[1] = 'revised timetable'; },
    read,
    extra(digest: string) {
      assert.equal(digest, action().digest);
      limit = 2;
      return read();
    },
    outcome() { return { limit, extraRows: used - baseline }; },
  };
}

async function serve(setup: Setup) {
  const port = parentPort!;
  const key = generateGateKey();
  const policy = readLimitPolicy(setup.days);
  const log = createFileAdmissionLog(setup.directory);
  const localNonces = createMemorySeenStore();
  const nonceStore = createMemorySeenStore();
  let now = NOW;
  const revoked = new Set<string>();
  let afterAdmission: (entry: AdmissionEntry) => void;
  const gate = await Gate.create({
    key, domain: setup.domain, jwks: setup.jwks, relayVerify: false, nowSeconds: () => now,
    fetchFn: async () => { throw new Error('offline exercise'); },
    admissionLog: { ...log, async append(entry) {
      await log.append(entry);
      if ('token' in entry.record) afterAdmission(entry as AdmissionEntry);
    } },
  });
  gate.sessions.setFeedHealth({ state: 'fresh', head_generated_at: NOW });
  port.postMessage(key.publicJwk);

  for (;;) {
    const [{ caller, trial }] = await once(port, 'message') as [Start];
    const account = setup.callers[caller];
    const receipts: AdmissionEntry[] = [];

    port.postMessage(await gate.issueChallenge(policy, { presenter: account.address }));
    const [{ request, grant }] = await once(port, 'message') as [Attempt];
    const authenticated = await verifyRequestSignature(request, {
      nonceStore: localNonces, nowSeconds: now, resolveKey: () => account.key,
    });
    assert.equal(authenticated.ok, true);
    assert.equal(request.authority, setup.domain);
    assert.equal(request.method, 'GET');
    assert.equal(request.path, '/catalog/2');
    const ordinary = trial !== 'denied';
    const store = catalog(ordinary);
    afterAdmission = entry => {
      receipts.push(entry);
      // Faults happen after the real signed decision and before final dispatch.
      if (trial === 'expired') now += 2;
      if (trial === 'revoked') revoked.add(evidenceDigest(grant));
      if (trial === 'changed') store.replace();
    };
    // Local-only comparison. A valid request cannot read past the ordinary cap.
    if (ordinary) assert.equal(store.read(), undefined);
    const local = ordinary ? 'standard' : 'denied';
    if (!ordinary || !request.headers['provian-presentation']) {
      port.postMessage({ local, admission: 'none', result: ordinary ? 'missing' : 'denied', ...store.outcome() });
      continue;
    }
    const challenge = issueEvidenceChallenge(gate, policy, request, store.action());
    port.postMessage(challenge);
    const [configuration] = await once(port, 'message') as [SignedEvidence<ConfigurationEvidence>];
    // Grants come from the receiver's preloaded registry. This fresh measurement
    // comes directly from the test witness over its trusted fixture channel.
    const active = new Set([...setup.activeGrants, evidenceDigest(configuration)]);
    const result = await executeWithEvidence(gate, policy, request, {
      nonceStore, action: store.action,
      evidence: { challenge, grants: [grant], configuration },
      rule: () => ({
        delegation: { root: setup.authority },
        configuration: { witness: setup.observer, expected: { software: sha256Tagged('catalog-reader-v1') }, maxAgeSeconds: 5 },
        status: ref => !active.has(ref.digest) ? 'unknown' : revoked.has(ref.digest) ? 'revoked' : 'active',
      }),
    }, action => store.extra(action.digest));
    if (result.executed) {
      assert.equal(result.via, 'presentation');
      assert.equal(result.result, 'timetable');
      assert.equal(store.read(), undefined, 'no third read');
    }
    if (trial === 'wrong-grant') {
      assert.ok(!result.executed);
      assert.equal(receipts.length, 0, 'a grant to a different key must fail before admission');
      port.postMessage({ local, admission: 'none', result: result.reason, ...store.outcome() });
      continue;
    }
    assert.equal(receipts.length, 1);
    const entry = receipts[0]!;
    const decision = entry.record.decision;
    if (trial === 'transferred') {
      assert.equal(decision.decision, 'block');
      assert.ok(decision.reasons.some(reason => reason.startsWith('challenge:')));
    } else {
      const verified = await reverifyAdmission(entry, key.publicJwk, policy);
      assert.equal(verified.receipt_valid, true);
      assert.equal(verified.verification_matches, true);
      assert.equal(verified.presentation?.valid, true);
      assert.equal(verified.policy_check, 'matches');
      assert.equal(decision.presentation?.presenter.address.toLowerCase(), account.address);
    }
    const reason = result.executed ? 'returned' : result.reason;
    const outcome = reason.startsWith('challenge:') ? 'wrong-challenge'
      : reason.startsWith('false: continuity.active_days gte ') ? 'below-minimum' : reason;
    port.postMessage({ local, admission: decision.decision, result: outcome, ...store.outcome() });
  }
}

if (parentPort) await serve(workerData);
