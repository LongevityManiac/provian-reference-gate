/**
 * Shared pieces of the seven capability examples: the questions every one of them also asks, and
 * its rule over Standing. Each capability example adds exactly one new capability on top.
 */
import type { Predicate, VerifiedView } from '../types.js';
import { standingValue } from '../policy.js';

/** A month under witness, recent witnessed work, nothing adverse in 90 days, no invalidation. */
export const BASELINE_PREDICATES: readonly Predicate[] = [
  { field: 'continuity.active_days', op: 'gte', threshold: 30 },
  { field: 'work.witnessed_90d', op: 'gte', threshold: 25 },
  { field: 'standing.adverse_events_90d', op: 'in', set: [0] },
  { field: 'standing.invalidation_active', op: 'eq', threshold: 0 },
];

export function baselineStanding(view: VerifiedView): string[] {
  return standingValue(view.standing, 'standing.reputation_slashed') > 0 ? ['this presenter’s reputation has been slashed'] : [];
}
