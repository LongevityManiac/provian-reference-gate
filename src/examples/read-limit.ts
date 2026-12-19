import { definePolicy } from '../policy.js';
import type { GatePolicy, Decision } from '../types.js';

// An optional read-limit experiment. Never registered as a service route.
// Each threshold is a distinct policy so a cached answer cannot move across rules.
export function readLimitPolicy(days: 3 | 30 | 60): GatePolicy {
  if (![3, 30, 60].includes(days)) throw new RangeError('unexpected day threshold');
  return definePolicy({
    slug: 'extra-reads', revision: 'extra-reads@1-' + days,
    name: 'Extra reads', action: 'Consider extra reads of an already authorized resource',
    description: 'Illustration only. Active days may include sessions without output.',
    predicates: [{ field: 'continuity.active_days', op: 'gte', threshold: days }],
    requireDeviceBinding: true,
    standing(view) {
      return view.standing['standing.invalidation_active'] === 0 ? [] : ['invalidation check failed'];
    },
  });
}

// Run in the observer of a copied event. A monitor's allow is never permission.
// No raw request, subject, proof or exception is returned to analytics.
export async function observeRead(check: (() => Promise<Decision>) | null) {
  if (!check) return 'missing' as const;
  try {
    const result = await check();
    if (result.mode !== 'monitor' || result.verification?.relay === 'unreachable') return 'unavailable' as const;
    if (!result.verification) return result.would_have === 'block' ? 'invalid' as const : 'missing' as const;
    if (result.verification.local !== 'valid' || result.verification.relay === 'invalid'
        || result.verification.replay !== 'first') return 'invalid' as const;
    return result.would_have === 'allow' ? 'would_raise' as const : 'would_keep' as const;
  } catch {
    return 'unavailable' as const;
  }
}

// Local demonstration only. The customer authenticates and binds the caller to
// a wallet first. This function neither changes a limit nor serves a request.
export async function readTier(ordinary: boolean, address: string, days: 3 | 30 | 60,
    gate: import('../gate.js').Gate, proof: string | null, timeoutMs: number) {
  if (ordinary !== true) return 'denied';
  if (!proof || !Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) return 'standard';
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const result = await Promise.race([
      gate.decide(readLimitPolicy(days), proof),
      new Promise<null>(resolve => { timer = setTimeout(() => resolve(null), timeoutMs); }),
    ]);
    if (result?.mode === 'enforce' && result.decision === 'allow' && result.would_have === 'allow'
        && result.scope === 'full' && result.verification?.local === 'valid'
        && result.verification.replay === 'first' && result.binding?.device?.bound
        && result.presentation?.presenter.address.toLowerCase() === address.toLowerCase()) return 'extra';
  } catch { /* The customer already authorized ordinary access. */ }
  finally { clearTimeout(timer); }
  return 'standard';
}
