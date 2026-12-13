/**
 * ILLUSTRATIVE APPROVAL RECEIPTS — a receipt shaped the way Provian issues one, signed by a test
 * issuer (not Provian's key), with approver signatures from local test accounts.
 */
import type { PrivateKeyAccount } from 'viem/accounts';
import { actionSha256, approvalMessage, APPROVAL_RECEIPT_TYP, type GateAction } from '../gate-action.js';
import { signCompactJws } from '../provian-jws.js';
import type { Issuer } from './forge.js';

export interface ReceiptOptions {
  readonly request_id?: string;
  readonly decision?: string;
  readonly required?: number;
  readonly satisfied?: boolean;
  /** Sign over this action hash instead of the action's (an approval of something else). */
  readonly actionSha256Override?: string;
  readonly gateOverride?: string;
  readonly typ?: string;
}

export async function forgeApprovalReceipt(issuer: Issuer, action: GateAction, approvers: readonly PrivateKeyAccount[], o: ReceiptOptions = {}): Promise<string> {
  const request_id = o.request_id ?? 'apr_illustrative_0001';
  const decision = o.decision ?? 'approved';
  const hash = o.actionSha256Override ?? actionSha256(action);
  const gate = o.gateOverride ?? action.gate;
  const approvals = await Promise.all(approvers.map(async (a) => ({
    approver_address: a.address.toLowerCase(), decision, sig: await a.signMessage({ message: approvalMessage(gate, hash, request_id, decision) }),
  })));
  return signCompactJws({
    iss: 'https://provian.ai', request_id, gate, action_sha256: hash, required: o.required ?? action.approvers.required,
    approvals, satisfied: o.satisfied ?? true,
  }, issuer.privateKey, issuer.kid, o.typ ?? APPROVAL_RECEIPT_TYP);
}
