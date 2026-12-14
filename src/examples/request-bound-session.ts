/**
 * CAPABILITY EXAMPLE — a request-bound presentation and a bound session.
 *
 * An API serves an agent many requests. The first request answers the gate's 401 challenge with a
 * presentation that committed the agent's Ed25519 request key, inside an RFC 9421 signed request
 * (`tag="web-bot-auth"`). The gate checks the signature, that the presentation committed that same
 * key, and decides; an allow opens a window keyed by the key. Later requests carry only a fresh
 * signature. Nothing else opens the window: a presentation id, a standing handle or any other
 * "session id" copied from the first request gets a fresh challenge.
 */
import { definePolicy } from '../policy.js';
import type { GatePolicy } from '../types.js';
import { BASELINE_PREDICATES, baselineStanding } from './capability-common.js';

export const requestBoundSession: GatePolicy = definePolicy({
  slug: 'request-bound-session',
  revision: 'request-bound-session@1',
  name: 'Request-bound session',
  action: 'Serve an agent an API session over many signed requests',
  description:
    'Present once inside a signed request, bound to the request key; then serve later requests on the signature alone while the window is live. A copied session identifier without the key gets nothing.',
  predicates: [...BASELINE_PREDICATES],
  standing: baselineStanding,
});
