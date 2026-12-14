/**
 * CAPABILITY EXAMPLE — the session-content check.
 *
 * An agent that read a web page, an email or a tool description nobody witnessed may be carrying
 * someone else's instructions. The device's observer stamps each session: `clean` when every input
 * it read was witnessed and every tool description came from a known server, `tainted` when it read
 * anything unwitnessed, `unknown` when the observer had no coverage (or there is no device
 * statement at all). The reference rule, `sessionContentStepUp`: clean passes; tainted or unknown
 * steps up to a gate-written approval — a person approves the exact change before it lands.
 *
 * The rule is the default for every policy (a policy opts out with `sessionContent: 'off'`). This
 * example adds only the narrower scope a step-up admits: this one change, once.
 */
import { definePolicy } from '../policy.js';
import type { GatePolicy } from '../types.js';
import { BASELINE_PREDICATES, baselineStanding } from './capability-common.js';

export const sessionContentCheck: GatePolicy = definePolicy({
  slug: 'session-content-step-up',
  revision: 'session-content-step-up@1',
  name: 'Session-content step-up',
  action: 'Apply a change an agent drafted in a session',
  description:
    'Apply the change when the session read only witnessed input; when it read anything unwitnessed, or nothing says what it read, apply it only on a person’s approval of the change the gate wrote.',
  stepUpScope: 'apply_this_change_once',
  predicates: [...BASELINE_PREDICATES],
  standing: baselineStanding,
  sessionContent: 'step_up',
});
