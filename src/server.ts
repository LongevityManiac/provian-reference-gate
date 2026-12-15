/**
 * THE STANDALONE SERVICE — the gate as an HTTP server, no framework. The routes are in service.ts.
 *
 * Environment: GATE_DOMAIN (required), PORT (8080), GATE_DATA_DIR (./data: the key, the admission
 * log and, unless GATE_STATE_URL is set, the gate's state), GATE_KEY_JSON (the key as one JSON string,
 * for containers), GATE_STATE_URL (gs://<bucket>/<prefix>: challenges, answers, accepted presentations
 * and request nonces in Cloud Storage, shared by every instance), PROVIAN_RELAY_URL
 * (https://api.provian.ai), GATE_RELAY_VERIFY (true), MISSION_ISSUER_ROOT + MISSION_LAUNCH_MEASUREMENT +
 * MISSION_REGION (the mission-critical example's fleet), SENSITIVE_CREDENTIAL_DIGEST +
 * SENSITIVE_CREDENTIAL_ISSUER (the sensitive-site example's credential), BASE_RPC_URL (anchor reads).
 * Hardening: GATE_MODES, GATE_REQUIRE_DEVICE_BINDING, GATE_SESSION_CONTENT_OPT_OUT, GATE_FEED_URL,
 * GATE_FEED_MAX_STALENESS_SECONDS, GATE_FEED_POLL_SECONDS, GATE_SESSION_TTL_SECONDS,
 * GATE_PAYMENT_REQUIREMENTS_JSON + GATE_X402_FACILITATOR_URL (see config.ts).
 *
 * Put it behind TLS on the domain it names: the relay fetches the well-known document over HTTPS
 * from exactly that hostname.
 */
import { createServer } from 'node:http';
import { REQUESTER_WELL_KNOWN_PATH } from '@provian/agent-sdk';
import { Gate } from './gate.js';
import { createFileAdmissionLog } from './admission.js';
import path from 'node:path';
import { allExamplePolicies } from './examples/index.js';
import { gateStores, hardenPolicy, loadOrCreateKey, readEnv } from './config.js';
import type { GatePolicy } from './types.js';
import { SessionRegistry } from './sessions.js';
import { StandingFeedSubscriber, createSharedFeedCursorStore } from './standing-feed.js';
import { x402FacilitatorVerifier, type PaymentConfig } from './challenge-response.js';
import { createGateService } from './service.js';

export async function main(): Promise<void> {
  const env = readEnv();
  const { key, created } = loadOrCreateKey(env.dataDir);
  const h = env.hardening;
  const stores = gateStores(env.dataDir, env.stateUrl);
  // Bound-session windows need the standing feed; without one, every request presents afresh.
  const sessions = new SessionRegistry({ ttlSeconds: h.sessionTtlSeconds, requireFeed: true, maxHeadAgeSeconds: h.feedMaxStalenessSeconds, stateStore: stores.state });
  const gate = await Gate.create({
    sessions,
    modes: h.modes,
    ...(env.admissionLog ? { admissionLog: createFileAdmissionLog(path.join(env.dataDir, 'admissions')) } : {}),
    domain: env.domain,
    key,
    relayUrl: env.relayUrl,
    relayVerify: env.relayVerify,
    seenStore: stores.seen,
    stateStore: stores.state,
    ...(env.rpcUrl !== undefined ? { rpcUrl: env.rpcUrl } : {}),
  });
  const policies: Record<string, GatePolicy> = Object.fromEntries(
    Object.entries(allExamplePolicies(env.examples)).map(([slug, p]) => [slug, hardenPolicy(p, h)]));
  for (const slug of Object.keys(h.payments)) if (!policies[slug]) throw new Error(`GATE_PAYMENT_REQUIREMENTS_JSON names unknown policy ${slug}`);
  const verifyPayment = h.facilitatorUrl ? x402FacilitatorVerifier(h.facilitatorUrl) : undefined;
  const payments: Record<string, PaymentConfig> = Object.fromEntries(Object.entries(h.payments).map(([slug, p]) => [slug, {
    accepts: p.accepts, ...(p.resource ? { resource: p.resource } : {}), ...(verifyPayment ? { verify: verifyPayment } : {}),
  }]));
  let feedStatus = 'no standing feed configured: bound-session windows are off, every request presents afresh';
  if (h.feedUrl) {
    const feed = new StandingFeedSubscriber({
      baseUrl: h.feedUrl, jwks: () => gate.presentationKeys(), refreshJwks: () => gate.refreshPresentationKeys(),
      registry: sessions, cursorStore: createSharedFeedCursorStore(stores.state, h.feedUrl),
      maxStalenessSeconds: h.feedMaxStalenessSeconds,
    });
    feed.start(h.feedPollSeconds, (r) => { if (r.status !== 'fresh') console.warn(`[reference-gate] standing feed ${r.status}: ${r.reason}`); });
    feedStatus = `standing feed ${h.feedUrl} (poll ${h.feedPollSeconds}s, windows suspended past ${h.feedMaxStalenessSeconds}s)`;
  }

  const server = createServer(createGateService({ gate, policies, payments, nonceStore: stores.nonces }));
  server.listen(env.port, () => {
    console.log(`[reference-gate] ${gate.domain} listening on :${env.port}`);
    console.log(`[reference-gate] identity: serve GET ${REQUESTER_WELL_KNOWN_PATH} at ${gate.wellKnownUrl()}${created ? ' (key generated now)' : ''}`);
    console.log(`[reference-gate] relay: ${gate.relayUrl} (relay verify ${env.relayVerify ? 'on' : 'off'})`);
    console.log(`[reference-gate] state: ${stores.where}`);
    console.log(`[reference-gate] ${feedStatus}`);
    for (const p of Object.values(policies)) console.log(`[reference-gate] policy ${p.slug}: ${p.predicates.length} predicates${p.disclosures?.length ? `, ${p.disclosures.length} named disclosure(s)` : ''}, mode ${gate.modeOf(p)}${p.requireDeviceBinding ? ', device binding required' : ''}${p.sessionContent && p.sessionContent !== 'off' ? `, session-content ${p.sessionContent}` : ''}${payments[p.slug] ? ', paid' : ''}`);
  });
}

main().catch((err) => {
  console.error(`[reference-gate] ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
