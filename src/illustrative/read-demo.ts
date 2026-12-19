/** Offline caller harness. The shared fixture issuer attests only synthetic histories. */
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Worker } from 'node:worker_threads';
import {
  evidenceDigest, generateRequestKey, sha256Tagged, signEvidence, signRequest, verifyGateChallenge, witnessConfiguration,
  type GateChallengeEnvelope, type GateKey, type ReceiverChallenge, type SignedEvidence, type SignedRequest,
} from '../index.js';
import { forgeReputationToken, makeIssuer, makePresenter, STANDING_ALWAYS_PRESENT } from './forge.js';
import { ILLUSTRATIVE_NOW as NOW } from './presenters.js';
import type { Attempt, Setup, Start, Trial } from './read-receiver.js';

function caller(name: 'A' | 'B', days: number) {
  const key = generateRequestKey();
  const presenter = makePresenter('wallet_catalog_' + name);
  return {
    name, days, account: { address: presenter.address, key: key.publicJwk }, subject: key.thumbprint,
    present(issuer: ReturnType<typeof makeIssuer>, domain: string, c: GateChallengeEnvelope) {
      return forgeReputationToken({
        issuer, presenter, nowSeconds: NOW,
        challenge: { audience: c.audience, challenge: c.challenge, expiresAt: Number(c.expiresAt),
          requester: { type: 'domain', id: domain }, predicates: c.predicates ?? [] },
        facts: { ...STANDING_ALWAYS_PRESENT, 'continuity.active_days': days },
        extraPayload: { request_key_thumbprint: key.thumbprint, standing_handle: 'handle_catalog_000' + name,
          device: { bound: true, scheme: 'secure_enclave_p256', non_exportability: 'asserted',
            device_ref: 'devref_catalog_000' + name, continuity_days: days, witnessed_share_bps: 10000, bound_via: 'registration' } },
      });
    },
    request(domain: string, token: string | null): SignedRequest {
      const req: SignedRequest = { method: 'GET', authority: domain, path: '/catalog/2',
        headers: token ? { 'Provian-Presentation': token,
          'Provian-Request-Key': Buffer.from(JSON.stringify(key.publicJwk)).toString('base64url') } : {} };
      return { ...req, headers: signRequest(req, { privateKey: key.privateKey, keyid: key.thumbprint, created: NOW }) };
    },
  };
}

export async function demonstrateReads() {
  const issuer = makeIssuer(), authority = generateRequestKey(), observer = generateRequestKey();
  const A = caller('A', 4), B = caller('B', 42);
  const directory = mkdtempSync(join(tmpdir(), 'fictional-catalog-'));
  const workers: Worker[] = [];
  const rows: Array<Start & { receiver: string; days: number; active: number; local: string;
    admission: string; result: string; limit: number; extraRows: number }> = [];
  async function receiver(label: string, days: Setup['days']) {
    const domain = label + '.example.org';
    const grantFor = (client: typeof A, lifetime = 2) => signEvidence({
      kind: 'delegation', issuer: authority.thumbprint, delegate: client.account.key, audience: domain,
      issued: NOW, expires: NOW + lifetime, parent: null, resource: 'catalog', operations: ['read'], onward: false,
    }, authority.privateKey);
    // Revoking one grant must never reactivate it in a subsequent trial.
    const grants = { A: grantFor(A), B: grantFor(B), revocable: grantFor(B, 3) };
    const setup: Setup = { domain, days, directory: join(directory, label), jwks: issuer.jwks,
      activeGrants: Object.values(grants).map(g => evidenceDigest(g)),
      authority: authority.publicJwk, observer: observer.publicJwk, callers: { A: A.account, B: B.account } };
    const worker = new Worker(new URL('./read-receiver.js', import.meta.url), { workerData: setup });
    workers.push(worker);
    const [publicJwk] = await once(worker, 'message') as [GateKey['publicJwk']];
    async function run(client: typeof A, trial: Trial, previous?: string) {
      worker.postMessage({ caller: client.name, trial } satisfies Start);
      const [c] = await once(worker, 'message') as [GateChallengeEnvelope];
      assert.equal((await verifyGateChallenge(c, { domain, publicJwk }, NOW)).status, 'verified');
      const token = trial === 'missing' ? null : previous ?? client.present(issuer, domain, c);
      const grant = trial === 'wrong-grant' ? grants.A : trial === 'revoked' ? grants.revocable : grants[client.name];
      worker.postMessage({ request: client.request(domain, token), grant } satisfies Attempt);
      if (trial !== 'missing' && trial !== 'denied') {
        const [challenge] = await once(worker, 'message') as [SignedEvidence<ReceiverChallenge>];
        const action = { operation: 'read', resource: 'catalog', digest: sha256Tagged({ row: 2, content: 'timetable' }) };
        worker.postMessage(witnessConfiguration({
          receiver: { domain, key: publicJwk }, subject: client.subject, privateKey: observer.privateKey,
          nowSeconds: () => NOW, measure: () => ({ software: sha256Tagged('catalog-reader-v1') }),
        }, challenge, action));
      }
      const [result] = await once(worker, 'message');
      rows.push({ receiver: label, days, caller: client.name, active: client.days, trial, ...result });
      return token;
    }
    return { run, publicJwk };
  }
  try {
    const one = await receiver('one', 30);
    const two = await receiver('two', 60);
    assert.notEqual(one.publicJwk.x, two.publicJwk.x);
    const comparison = await receiver('comparison', 3);
    for (const client of [A, B]) await comparison.run(client, 'fresh');
    await one.run(A, 'fresh');
    const token = await one.run(B, 'fresh');
    assert.ok(token);
    await two.run(B, 'transferred', token);
    await two.run(A, 'fresh');
    assert.notEqual(await two.run(B, 'fresh'), token);
    for (const trial of ['missing', 'denied', 'wrong-grant', 'revoked', 'changed', 'expired'] as const) await one.run(B, trial);
    return rows;
  } finally {
    await Promise.all(workers.map(worker => worker.terminate()));
    rmSync(directory, { recursive: true, force: true });
  }
}

// Stable output across runs. Nonces, keys, signed messages and raw receipts stay local.
export async function readTranscript() {
  const rows = await demonstrateReads();
  return [
    'Offline simulation | synthetic signed evidence | no live reads or payments',
    'receiver    min  caller days trial       local    gate  outcome             cap extra rows',
    ...rows.map(r => [
      r.receiver.padEnd(11), String(r.days).padStart(3), r.caller.padStart(6), String(r.active).padStart(4),
      r.trial.padEnd(11), r.local.padEnd(8), r.admission.padEnd(5), r.result.padEnd(19),
      String(r.limit).padStart(3), String(r.extraRows).padStart(10),
    ].join(' ')),
  ].join('\n') + '\n';
}
