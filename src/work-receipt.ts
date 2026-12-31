import { verifyReceipt, type ReceiptReport } from '@provian/agent-sdk';
import type { WorkRequirement } from './catalog.js';
import { isRecord } from './canonical.js';
import type { PublicDecision, PublicReceipts } from './public-receipt.js';

export type WorkPolicy = 'required' | 'approved';
export interface WorkResult {
  valid: boolean;
  clientApproved: boolean;
  verdict: ReceiptReport['verdict'];
  hidden_count: number;
  digest?: string;
}

const failed: WorkResult = { valid: false, clientApproved: false, verdict: 'failed', hidden_count: 0 };

/** Only use answers decoded and verified by the trusted SDK, never assertions from the caller. */
export function workResult(evidence: unknown, report: ReceiptReport, expectedAddress?: string): WorkResult {
  if (!isRecord(evidence) || !isRecord(evidence.receipt) || !isRecord(evidence.receipt.issuer) ||
      typeof evidence.digest !== 'string' || typeof evidence.receipt.issuer.address !== 'string' ||
      (expectedAddress !== undefined && evidence.receipt.issuer.address !== expectedAddress.toLowerCase())) return failed;
  if (report.verdict !== 'verified') return { ...failed, verdict: report.verdict };
  if (report.hidden_count === null) return failed;
  const receipt = evidence.receipt;
  const clientApproved = report.answers.some(answer => answer.answer === 'approved' &&
    answer.receipt_id === receipt.receipt_id && answer.digest === evidence.digest);
  return { valid: true, clientApproved, verdict: report.verdict, hidden_count: report.hidden_count, digest: evidence.digest };
}

export async function checkWorkReceipt(evidence: unknown, rpcUrl?: string, expectedAddress?: string): Promise<WorkResult> {
  // Refuse bad signatures and unpublished evidence before spending any Base reads.
  const preliminary = await verifyReceipt(evidence, { offline: true });
  if (preliminary.verdict === 'failed') return failed;
  const checked = await verifyReceipt(evidence, rpcUrl ? { rpcUrl } : {});
  return workResult(evidence, checked, expectedAddress);
}

export function requireWorkReceipt(policy: WorkPolicy, rpcUrl?: string): WorkRequirement {
  return {
    clientApproval: policy === 'approved',
    async verify(evidence, subject) {
      if (!subject.address) return failed;
      return checkWorkReceipt(evidence, rpcUrl, subject.address);
    },
  };
}

/** A public evidence check. This makes no claim that the submitter is the worker. */
export async function decideWork(policy: WorkPolicy, evidence: unknown, receipts: PublicReceipts, rpcUrl?: string) {
  let result: WorkResult | undefined;
  try { result = await checkWorkReceipt(evidence, rpcUrl); } catch { /* no verifiable verdict */ }
  return issueWorkDecision(policy, result, receipts);
}

/** Internal policy step after the SDK verification, independent of HTTP transport. */
export async function issueWorkDecision(policy: WorkPolicy, result: WorkResult | undefined, receipts: PublicReceipts) {
  const allow = result?.valid === true && (policy === 'required' || result.clientApproved);
  const outcome = allow ? 'allow' : 'block';
  const decision: PublicDecision = {
    policy: 'work-' + policy, mode: 'enforce', decision: outcome, would_have: outcome, keyid: null,
    reason: !result ? 'verification_unavailable' : !result.valid ? 'work_receipt_' + result.verdict :
      !allow ? 'client_approval_required' : result.clientApproved ? 'client_approved' : 'work_receipt_verified',
    ...(result?.valid ? { work_digest: result.digest!, hidden_count: result.hidden_count, client_approved: result.clientApproved } : {}),
  };
  return { status: allow ? 200 : result ? 403 : 503, body: { ...decision, ...await receipts.issue(decision) } };
}
