/**
 * CAPABILITY EXAMPLE — device-bound access.
 *
 * A control plane lets an agent operate production only from a machine whose key cannot leave it.
 * The challenge requires a device-bound presentation (`require: { device_binding: true }`, under the
 * gate's signature): a registered device of the presenter signed the presentation binding, and
 * Provian states what that device is. The gate then asks of the device itself:
 *
 *   device.bound eq 1                 a registered device bound this presentation
 *   device.non_exportability eq 2     the key's non-exportability is ATTESTED by the platform (a TPM
 *                                     quote chaining to a pinned root, Android key attestation, App
 *                                     Attest). A Mac Secure Enclave key is `asserted` (1): the device
 *                                     says so, no verifiable platform attestation backs it, and this
 *                                     gate does not accept that. Another gate may.
 *   device.continuity_days gte 30     the device has carried this actor's work for a month
 *
 * plus the baseline every capability example asks. Continuity is computed by the relay from
 * registration and witnessed batches, never supplied by the presenter.
 */
import { definePolicy } from '../policy.js';
import type { GatePolicy } from '../types.js';
import { BASELINE_PREDICATES, baselineStanding } from './capability-common.js';

export const deviceBoundAccess: GatePolicy = definePolicy({
  slug: 'device-bound-access',
  revision: 'device-bound-access@1',
  name: 'Device-bound access',
  action: 'Let an agent operate a production control plane from one known machine',
  description:
    'Admit only a presentation bound to a registered device whose key the platform attests cannot be exported, with a month of continuity on that device. A device that merely asserts non-exportability is shown as such and refused.',
  requireDeviceBinding: true,
  predicates: [
    { field: 'device.bound', op: 'eq', threshold: 1 },
    { field: 'device.non_exportability', op: 'eq', threshold: 2 },
    { field: 'device.continuity_days', op: 'gte', threshold: 30 },
    ...BASELINE_PREDICATES,
  ],
  standing: baselineStanding,
});
