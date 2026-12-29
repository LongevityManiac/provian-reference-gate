/** Offline example only. The receiver and the separate verifier use this same public rule. */
import { reverifyAdmission, type AdmissionEntry } from '../admission.js';
import { isRecord, sha256Hex, sha256Tagged, SHA256_TAGGED_RE } from '../canonical.js';
import { verifyGateOutcome, type GateOutcomeRecord } from '../outcome.js';
import { definePolicy } from '../policy.js';
import type { GatePolicy } from '../types.js';

export const DOMAIN = 'files.example.org';
export const KEY_ID = 'offline-files';
export const fileDigest = (bytes: Uint8Array) => 'sha256:' + sha256Hex(bytes);

export function filePolicy(digest: string): GatePolicy {
  if (!SHA256_TAGGED_RE.test(digest)) throw Error('Expected a SHA-256 file digest');
  // The challenge uses the bare hex digest. The file artifact retains the SDK's algorithm tag.
  const hex = digest.slice('sha256:'.length);
  return definePolicy({
    slug: 'release-file', revision: 'release-file@1:' + digest,
    name: 'Offline file release', action: 'Release a file once',
    description: 'Require a witnessed file output matching the exact bytes requested.',
    predicates: [{ field: 'standing.invalidation_active', op: 'eq', threshold: 0 }],
    disclosures: [{ kind: 'pe', output_digest: hex, content: ['artifacts'] }],
    standing: () => [],
    disclosed(view) {
      const answer = view.disclosures[0];
      const record = answer?.records?.[0];
      const artifacts = record?.content?.artifacts;
      return answer?.election === 'disclosed' && answer.records?.length === 1
        && record?.output_digest === hex && record.witness.kind === 'device'
        && Array.isArray(artifacts) && artifacts.some(a => isRecord(a) && a.kind === 'file' && a.hash === digest)
        ? [] : ['missing_file_proof'];
    },
  });
}

export interface FileReceipt {
  digest: string;
  admission: AdmissionEntry;
  outcome: GateOutcomeRecord;
}

// Bind the completion to this specific signed admission, even for two releases of identical bytes.
export function releaseDetail(digest: string, admission: AdmissionEntry): string {
  return sha256Tagged({ operation: 'offline-file-release', digest, admission: admission.sha256 });
}

function signature(value: unknown): boolean {
  return typeof value === 'string' && /^[A-Za-z0-9_-]{86}$/.test(value)
    && Buffer.from(value, 'base64url').toString('base64url') === value;
}

/** Audits the demonstration at receipt time. Never grants permission or reads a path from the receipt. */
export async function verifyFileReceipt(value: unknown, pin: string, file?: Uint8Array): Promise<string> {
  if (!/^[A-Za-z0-9_-]{43}$/.test(pin) || Buffer.from(pin, 'base64url').toString('base64url') !== pin)
    throw Error('Expected the separately retained public key');
  if (!isRecord(value) || Object.keys(value).sort().join() !== 'admission,digest,outcome'
    || typeof value.digest !== 'string' || !isRecord(value.admission) || !isRecord(value.outcome)
    || Object.keys(value.admission).sort().join() !== 'record,sha256,signature'
    || !signature(value.admission.signature) || !signature(value.outcome.sig))
    throw Error('Malformed file receipt');
  const { digest, admission, outcome } = value as unknown as FileReceipt;
  const key = { kty: 'OKP', crv: 'Ed25519', x: pin, kid: KEY_ID } as const;
  const result = await reverifyAdmission(admission, key, filePolicy(digest));
  if (result.kind !== 'admission' || !result.receipt_valid || result.challenge !== 'verified'
    || !result.presentation?.valid || !result.verification_matches || result.anchor_check !== 'valid'
    || result.policy_check !== 'matches' || result.recorded_decision !== 'allow'
    || result.recorded_replay?.replay !== 'first' || admission.record.decision.gate !== DOMAIN
    || admission.record.context?.mode !== 'enforce') throw Error('File admission did not verify');
  if (!verifyGateOutcome(outcome, key).ok || outcome.gate !== DOMAIN || outcome.outcome !== 'completed'
    || outcome.presentation_id !== result.presentation.presentationId
    || outcome.detail_sha256 !== releaseDetail(digest, admission)
    || outcome.occurred_at !== admission.record.verified_at_seconds) throw Error('Completion did not verify');
  if (file && fileDigest(file) !== digest) throw Error('File differs from the signed output');
  return digest;
}
