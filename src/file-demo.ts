/** One local release. Only demo identities and an in-memory stand-in for Base. */
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createMemorySeenStore, normalizeOutputDigests, type ChallengeEnvelope } from '@provian/agent-sdk';
import { type AdmissionEntry, type AdmissionLog } from './admission.js';
import { executeWithEvidence } from './execute-with-evidence.js';
import { Gate, generateGateKey } from './gate.js';
import { generateRequestKey, signRequest } from './http-signature.js';
import { signGateOutcome } from './outcome.js';
import { evidenceDigest, issueEvidenceChallenge, signEvidence, verifyEvidenceChallenge } from './receiver-evidence.js';
import { DOMAIN, KEY_ID, fileDigest, filePolicy, releaseDetail, verifyFileReceipt } from './illustrative/file-receipt.js';
import { forgeReputationToken, makeIssuer, makePresenter, STANDING_ALWAYS_PRESENT } from './illustrative/forge.js';
import { ILLUSTRATIVE_NOW as now } from './illustrative/presenters.js';

// A synthetic inclusion answer for this demo only. Never contact a node, even on error.
const rpcUrl = 'https://anchor.invalid';
const fixture: typeof fetch = async (url, init) => {
  if (url !== rpcUrl || typeof init?.body !== 'string' || JSON.parse(init.body).method !== 'eth_call')
    throw Error('Unexpected RPC in offline demo');
  return Response.json({ jsonrpc: '2.0', id: 1, result: '0x' + '1'.padStart(64, '0') });
};

async function run(path: string, directory: string) {
  const digest = fileDigest(readFileSync(path));
  const outputs = normalizeOutputDigests([{ kind: 'file', hash: digest }]) ?? [];
  assert.equal(outputs[0]?.hash, digest);
  console.log('OUTPUT', digest);
  const key = generateGateKey(KEY_ID), issuer = makeIssuer(), presenter = makePresenter();
  const actor = generateRequestKey(), authorizer = generateRequestKey();
  const principal = { kind: 'person', ref: 'demo-reviewer' } as const;
  const policy = filePolicy(digest);
  const target = { operation: 'release', resource: 'demo-file', digest };
  // A fresh gate and request for each trial. The replay alone repeats a request byte for byte.
  mkdirSync(join(directory, 'journal'), { mode: 0o700 });
  let releases = 0;
  async function trial(mode: 'missing' | 'substituted' | 'exact') {
    const challenges = new Map<string, ChallengeEnvelope>();
    const journal = join(directory, 'journal', mode + '.json');
    const admissionLog: AdmissionLog = {
      rememberChallenge: c => { challenges.set(c.challenge, c); },
      findChallenge: nonce => challenges.get(nonce) ?? null,
      async append(entry) {
        writeFileSync(journal, JSON.stringify(entry), { flag: 'wx', mode: 0o600, flush: true });
      },
    };
    const gate = await Gate.create({ domain: DOMAIN, key, admissionLog, nowSeconds: () => now,
      jwks: issuer.jwks, relayVerify: false, rpcUrl, fetchFn: fixture });
    gate.sessions.setFeedHealth({ state: 'fresh', head_generated_at: now });
    const c = await gate.issueChallenge(policy);
    const token = forgeReputationToken({
      issuer, presenter, nowSeconds: now, facts: STANDING_ALWAYS_PRESENT,
      held: mode === 'missing' ? [] : [{ pe_id: 'pe_offline_file', timestamp: (now - 1) * 1000,
        action_type: 'compute_session', description: 'Offline example', metadata: {}, output_digests: outputs }],
      challenge: { audience: c.audience, challenge: c.challenge, expiresAt: Number(c.expiresAt),
        predicates: c.predicates ?? [], disclosures: c.disclosures ?? [], requester: { type: 'domain', id: DOMAIN } },
      extraPayload: { request_key_thumbprint: actor.thumbprint, standing_handle: 'handle_file_example_01' },
    });
    const raw = { method: 'POST', authority: DOMAIN, path: '/release', body: JSON.stringify(target),
      headers: { 'Provian-Presentation': token,
        'Provian-Request-Key': Buffer.from(JSON.stringify(actor.publicJwk)).toString('base64url') } };
    const request = { ...raw, headers: signRequest(raw, { privateKey: actor.privateKey, keyid: actor.thumbprint, created: now }) };
    const challenge = issueEvidenceChallenge(gate, policy, request, target);
    assert(verifyEvidenceChallenge(challenge, DOMAIN, key.publicJwk, actor.thumbprint, target, now));
    const authorization = signEvidence({ kind: 'authorization', principal, challenge: evidenceDigest(challenge),
      audience: DOMAIN, issued: now, expires: now + 60 }, authorizer.privateKey);
    const nonceStore = createMemorySeenStore();
    let reads = 0;
    let bytes: Buffer;
    const execute = () => executeWithEvidence(gate, policy, request, {
      nonceStore, evidence: { challenge, authorization },
      rule: () => ({ authorizer: { principal, key: authorizer.publicJwk },
        status: ref => ref.digest === evidenceDigest(authorization) ? 'active' : 'unknown' }),
      action: () => {
        // Only the in-memory copy changes. The second read is the final check before dispatch.
        bytes = readFileSync(path);
        if (++reads === 2 && mode === 'substituted') bytes = Buffer.concat([bytes, Buffer.from([0])]);
        return { ...target, digest: fileDigest(bytes) };
      },
    }, checked => {
      // Use those exact bytes, never reopen the path after the last check.
      assert.equal(fileDigest(bytes), checked.digest);
      assert.equal(checked.digest, digest);
      writeFileSync(join(directory, 'released.bin'), bytes, { flag: 'wx', mode: 0o600, flush: true });
      releases++;
    });
    const result = await execute();
    const admission: AdmissionEntry = JSON.parse(readFileSync(journal, 'utf8'));
    if (mode !== 'exact') {
      assert(!result.executed && releases === 0);
      assert.equal(result.reason, mode === 'missing' ? 'missing_file_proof' : 'evidence_binding');
      assert.equal(admission.record.decision.decision, mode === 'missing' ? 'block' : 'allow');
      console.log('REFUSED', mode === 'missing' ? '· no file proof' : '· substituted after admission');
      return;
    }
    assert(result.executed && releases === 1);
    const presentation = admission.record.verification.local;
    assert(presentation?.valid);
    const outcome = signGateOutcome({ gate: DOMAIN, key, presentation_id: presentation.presentationId,
      outcome: 'completed', occurred_at: now, detail_sha256: releaseDetail(digest, admission) });
    const receipt = { digest, admission, outcome };
    await verifyFileReceipt(receipt, key.publicJwk.x, readFileSync(join(directory, 'released.bin')));
    console.log('RELEASED · exact bytes, once');
    const replay = await execute();
    assert(!replay.executed && replay.reason === 'signature_nonce_replayed' && releases === 1);
    console.log('REFUSED · replayed request');
    writeFileSync(join(directory, 'receipt.json'), JSON.stringify(receipt, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
  }
  await trial('missing');
  await trial('substituted');
  await trial('exact');
  console.log('Keep this public key separately:', key.publicJwk.x);
  console.log('Verify in a new process:');
  console.log('node dist/verify-file.js ' + directory + '/receipt.json ' + key.publicJwk.x + ' ' + directory + '/released.bin');
}

const [file] = process.argv.slice(2);
if (!file || process.argv.length !== 3) {
  console.error('Usage: node dist/file-demo.js FILE');
  process.exitCode = 1;
} else {
  console.log('Offline simulation · test signatures and synthetic anchor · no PVT');
  try {
    if (!statSync(file).isFile()) throw Error('Choose a regular file');
    mkdirSync('data', { recursive: true, mode: 0o700 });
    const directory = mkdtempSync('data/file-');
    try {
      await run(file, directory);
    } catch (error) {
      rmSync(directory, { recursive: true, force: true });
      throw error;
    }
  } catch (error) {
    const reason = error instanceof Error && 'code' in error ? error.code : 'check input';
    console.error('File demo failed. Use a readable regular file and a writable checkout.', reason);
    process.exitCode = 1;
  }
}
