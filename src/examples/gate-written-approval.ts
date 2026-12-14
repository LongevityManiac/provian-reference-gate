/**
 * CAPABILITY EXAMPLE — a gate-written, two-person approval.
 *
 * A treasury releases a payment an agent asked for. The agent's record clears the baseline, but no
 * record releases money on its own: every release steps up to a gate-written approval. The GATE
 * writes the exact action — amount, currency, recipient, invoice — from its own state and signs it.
 * Two people approve that action (the agent's linked human and the operator's treasurer), each
 * seeing the gate's words under the gate's verified domain, never the agent's. The payment executes
 * only when Provian's receipt approves exactly the action the gate is about to run
 * (`executeIfApproved`). An action the agent altered fails: the gate's signature no longer holds,
 * and a receipt for one action never executes another.
 */
import { definePolicy } from '../policy.js';
import { sha256Tagged } from '../canonical.js';
import type { GatePolicy, VerifiedView } from '../types.js';
import { BASELINE_PREDICATES, baselineStanding } from './capability-common.js';

export interface PaymentRelease {
  readonly amount: string;
  readonly currency: string;
  readonly recipient: string;
  readonly recipient_name: string;
  readonly invoice: string;
}

/** The illustrative payment the treasury holds for the agent (an invoice, not a real party). */
export const ILLUSTRATIVE_PAYMENT: PaymentRelease = {
  amount: '1250.00', currency: 'USDC', recipient: '0x5a1e5a1e5a1e5a1e5a1e5a1e5a1e5a1e5a1e5a1e',
  recipient_name: 'Northwind Freight (illustrative)', invoice: 'INV-2026-0412',
};

/** The second approver: the operator's treasurer (an illustrative wallet id). */
export const ILLUSTRATIVE_TREASURER_WALLET = 'wallet_h_illustrative_treasurer';

export function gateWrittenApproval(payment: PaymentRelease = ILLUSTRATIVE_PAYMENT): GatePolicy {
  return definePolicy({
    slug: 'gate-written-approval',
    // The rules close over `payment`: it is part of the revision.
    revision: `gate-written-approval@1:${sha256Tagged(payment)}`,
    name: 'Gate-written two-person approval',
    action: 'Release a payment an agent requested',
    description:
      'Release a payment only on a two-person approval of an action the gate wrote itself: amount, currency, recipient and invoice. The agent carries the action; it cannot change a word of it.',
    actionClass: 'payment-release',
    stepUpScope: 'release_this_payment_once',
    stepUpApprovers: { required: 2, from: ['linked_human', `wallet:${ILLUSTRATIVE_TREASURER_WALLET}`] },
    predicates: [
      { field: 'money.promises_defaulted', op: 'eq', threshold: 0 },
      { field: 'accountability.human_beneficiary', op: 'eq', threshold: 1 },
      ...BASELINE_PREDICATES,
    ],
    standing: baselineStanding,
    stepUp: () => ['every payment release is approved by two people'],
    stepUpAction: (view: VerifiedView) => ({
      text: `Pay ${payment.amount} ${payment.currency} to ${payment.recipient_name} (${payment.recipient}) for invoice ${payment.invoice}, at the request of agent ${view.presenterAddress}.`,
      fields: { amount: payment.amount, currency: payment.currency, recipient: payment.recipient, invoice: payment.invoice },
    }),
  });
}
