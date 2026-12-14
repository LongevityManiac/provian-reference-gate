/**
 * CAPABILITY EXAMPLE — the standing feed ends what a presentation opened.
 *
 * A long-lived session is only as good as the presenter's standing now. The gate polls Provian's
 * signed, hash-chained standing feed from a CDN (never the relay) and acts on what it names:
 *
 *   key_rotated      the presenter's key rotated   → its windows end; the old handle is refused
 *   device_revoked   the binding device revoked    → that device's windows end; it is refused
 *   adverse_event    something adverse recorded    → the next request presents afresh, so the
 *                                                    policy runs again on the current record
 *   a stale feed     no fresh head                 → every window suspended; fresh presentations only
 */
import { definePolicy } from '../policy.js';
import type { GatePolicy } from '../types.js';
import { BASELINE_PREDICATES, baselineStanding } from './capability-common.js';

export const standingFeedRevocation: GatePolicy = definePolicy({
  slug: 'standing-feed-revocation',
  revision: 'standing-feed-revocation@1',
  name: 'Standing-feed revocation',
  action: 'Keep an agent’s long-lived session open only while its standing holds',
  description:
    'Open a bound window on a device-bound presentation, and end it when the standing feed reports the key rotated, the device revoked, or something adverse; suspend every window while the feed is stale.',
  requireDeviceBinding: true,
  predicates: [...BASELINE_PREDICATES],
  standing: baselineStanding,
});
