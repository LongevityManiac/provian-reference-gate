/**
 * CAPABILITY EXAMPLE — graduated enforcement.
 *
 * A gate rarely switches from "admit everyone" to "block strangers" in one step. One action class,
 * three modes, each change sealed into the admission log as a `mode_change` record:
 *
 *   monitor   admit; record what enforcement would have done (`would_have`) and send the invitation
 *             `Link: <https://provian.ai/gates>; rel="provian-earn-record"`
 *   step_up   a policy objection asks for a device-bound presentation and a gate-written approval,
 *             and admits only the narrower scope
 *   enforce   a policy objection blocks
 */
import { definePolicy } from '../policy.js';
import type { GatePolicy } from '../types.js';
import { BASELINE_PREDICATES, baselineStanding } from './capability-common.js';

export const graduatedEnforcement: GatePolicy = definePolicy({
  slug: 'graduated-enforcement',
  revision: 'graduated-enforcement@1',
  name: 'Graduated enforcement',
  action: 'Change where an agent’s earnings pay out',
  description:
    'The same payout-change class moved from monitor to step-up to enforce, each move sealed in the admission log; what monitor admitted is recorded with the decision enforcement would have made.',
  actionClass: 'payout-change',
  stepUpScope: 'one_payout_change_held_for_review',
  predicates: [
    { field: 'accountability.human_beneficiary', op: 'eq', threshold: 1 },
    ...BASELINE_PREDICATES,
  ],
  standing: baselineStanding,
});
