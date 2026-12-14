/**
 * CAPABILITY EXAMPLE — the gate as a witness.
 *
 * After an admitted agent finishes, the gate says how it went: it signs an outcome record under
 * its own domain key (`completed` or `paid`; or `violated_policy`, `exceeded_scope`,
 * `harmful_output`, `security_incident`) and posts it to the relay's outcome route. Provian accepts
 * one record per presentation per group, only from the gate the presentation was issued to, and
 * records it on the presenter's record; an adverse outcome also enters the standing feed. The gate
 * keeps its own detail and sends only its hash.
 */
import { definePolicy } from '../policy.js';
import type { GatePolicy } from '../types.js';
import { BASELINE_PREDICATES, baselineStanding } from './capability-common.js';

export const gateOutcome: GatePolicy = definePolicy({
  slug: 'gate-outcome',
  revision: 'gate-outcome@1',
  name: 'Gate outcome',
  action: 'Let an agent run a delivery job, then report how it went',
  description:
    'Admit on the baseline, then sign and post what happened: a favorable outcome when the job completed, an adverse one when it went beyond what was asked.',
  predicates: [...BASELINE_PREDICATES],
  standing: baselineStanding,
});
