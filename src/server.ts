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
 * Rules and console (docs/console.md): GATE_RULES, GATE_CONSOLE_URL, GATE_CONSOLE_CODE, GATE_CONSOLE_HALTS.
 * Upstream: GATE_UPSTREAM_URL, GATE_UPSTREAM_PATH, GATE_UPSTREAM_AUTH, GATE_UPSTREAM_MAX_BYTES, GATE_UPSTREAM_TIMEOUT_SECONDS.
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
import { Catalog, catalogPolicy, type WorkRequirement } from './catalog.js';
import { PublicReceipts } from './public-receipt.js';
import { eventStream, type EventSink } from './events.js';
import { GateConsole } from './console.js';
import { localRules } from './rules.js';
import { upstreamFromEnv } from './upstream.js';
import { parseEd25519PublicJwk } from './http-signature.js';
import { requireWorkReceipt } from './work-receipt.js';
import { pathToFileURL } from 'node:url';
import { createGateService } from './service.js';

export async function main(): Promise<void> {
  const env = readEnv();
  const webOnly = process.env.GATE_WEB_ONLY === 'true';
  const monitor = process.env.GATE_WATCH === 'true';
  if (monitor && !webOnly) throw new Error('Use GATE_MODES for individual presentation policies');
  const stream = eventStream(process.env);
  let gateConsole: GateConsole | undefined;
  const emit: EventSink = async (event, jws) => { gateConsole?.record(event, jws); await stream(event); };
  const upstream = upstreamFromEnv(process.env);
  if (upstream && process.env.GATE_WORK_RECEIPT) throw new Error('GATE_WORK_RECEIPT needs a request body, which the upstream routes do not take');
  const operator = process.env.GATE_OPERATOR_JWK ? parseEd25519PublicJwk(JSON.parse(process.env.GATE_OPERATOR_JWK)) : null;
  if (process.env.GATE_OPERATOR_JWK && !operator) throw new Error('Invalid gate operator key');
  let work: WorkRequirement | undefined;
  if (process.env.GATE_WORK_RECEIPT) {
    const policy = process.env.GATE_WORK_RECEIPT;
    if (policy !== 'required' && policy !== 'approved') throw new Error('Set GATE_WORK_RECEIPT=required or approved');
    const verifier = process.env.GATE_WORK_VERIFIER;
    if (verifier) {
      const { verify } = await import(pathToFileURL(path.resolve(verifier)).href);
      if (typeof verify !== 'function') throw new Error('A work receipt verifier is required');
      work = { verify, clientApproval: policy === 'approved' };
    } else {
      if (webOnly) throw new Error('The built-in catalog work check needs the presenter identity');
      work = requireWorkReceipt(policy, env.rpcUrl);
    }
  }
  const { key, created } = loadOrCreateKey(env.dataDir);
  const h = env.hardening;
  const stores = gateStores(env.dataDir, env.stateUrl);
  // Bound-session windows need the standing feed; without one, every request presents afresh.
  if (webOnly && h.feedUrl) throw new Error('The standing feed needs presentation trust roots');
  const sessions = new SessionRegistry({ onHalt: e => emit({ event: 'halt', gate: env.domain, ...e }), ttlSeconds: h.sessionTtlSeconds, requireFeed: true, maxHeadAgeSeconds: h.feedMaxStalenessSeconds, stateStore: stores.state });
  const create = webOnly ? Gate.webOnly : Gate.create;
  const gate = await create({
    sessions,
    modes: monitor ? { catalog: 'monitor' } : h.modes,
    ...(env.admissionLog ? { admissionLog: createFileAdmissionLog(path.join(env.dataDir, 'admissions')) } : {}),
    domain: env.domain,
    key,
    relayUrl: env.relayUrl,
    relayVerify: env.relayVerify,
    seenStore: stores.seen,
    stateStore: stores.state,
    ...(env.rpcUrl !== undefined ? { rpcUrl: env.rpcUrl } : {}),
  });
  const policies: Record<string, GatePolicy> = webOnly ? {} : Object.fromEntries(
    Object.entries(allExamplePolicies(env.examples)).map(([slug, p]) => [slug, hardenPolicy(p, h)]));
  const policy = hardenPolicy(catalogPolicy, h);
  const rules = localRules(process.env.GATE_RULES, gate.modeOf(policy) === 'monitor' ? 'watch' : 'enforce');
  if (h.payments.catalog || gate.modeOf(catalogPolicy) === 'step_up') throw new Error('The catalog supports monitor and enforce only');
  for (const slug of Object.keys(h.payments)) if (!policies[slug]) throw new Error(`GATE_PAYMENT_REQUIREMENTS_JSON names unknown policy ${slug}`);
  const verifyPayment = h.facilitatorUrl ? x402FacilitatorVerifier(h.facilitatorUrl) : undefined;
  const payments: Record<string, PaymentConfig> = Object.fromEntries(Object.entries(h.payments).map(([slug, p]) => [slug, {
    accepts: p.accepts, ...(p.resource ? { resource: p.resource } : {}), ...(verifyPayment ? { verify: verifyPayment } : {}),
  }]));
  let feedStatus = 'no standing feed configured: bound-session windows are off, every request presents afresh';
  let refreshFeed: (() => Promise<void>) | undefined;
  if (h.feedUrl) {
    const feed = new StandingFeedSubscriber({
      baseUrl: h.feedUrl, jwks: () => gate.presentationKeys(), refreshJwks: () => gate.refreshPresentationKeys(),
      registry: sessions, cursorStore: createSharedFeedCursorStore(stores.state, h.feedUrl),
      maxStalenessSeconds: h.feedMaxStalenessSeconds,
    });
    let last = 0;
    let pending: Promise<void> | undefined;
    refreshFeed = async () => {
      if (Date.now() - last < h.feedPollSeconds * 1000 && !sessions.windowsBlockedBy(gate.nowSeconds())) return;
      pending ??= feed.poll().then(() => { last = Date.now(); }).finally(() => { pending = undefined; });
      await pending;
    };
    feed.start(h.feedPollSeconds, (r) => { last = Date.now(); if (r.status !== 'fresh') console.warn(`[reference-gate] standing feed ${r.status}: ${r.reason}`); });
    feedStatus = `standing feed ${h.feedUrl} (poll ${h.feedPollSeconds}s, windows suspended past ${h.feedMaxStalenessSeconds}s)`;
  }

  const { GATE_CONSOLE_URL: consoleAt, GATE_CONSOLE_CODE: code, GATE_CONSOLE_HALTS: halts } = process.env;
  if (halts && halts !== 'watch' && halts !== 'enforce') throw new Error('GATE_CONSOLE_HALTS must be enforce or watch');
  if (consoleAt) {
    gateConsole = new GateConsole({ gate, state: stores.state, url: consoleAt, floor: rules, haltsWatch: halts === 'watch',
      routes: ['/catalog', ...(upstream ? [upstream.path] : [])], ...(code ? { code } : {}) });
  }
  const receipts = new PublicReceipts(gate, stores.state, emit);
  const catalog = new Catalog({ gate, policy, state: stores.state, nonces: stores.nonces, receipts, webOnly, ...(gateConsole || process.env.GATE_RULES ? { rules: () => gateConsole?.rules ?? rules } : {}), ...(work ? { work } : {}) });
  // A getter, because a console can change the thresholds while the gate runs.
  if (!webOnly) Object.defineProperty(policies, 'catalog', { enumerable: true, get: () => catalog.policy });
  await gateConsole?.start();
  const server = createServer(createGateService({ gate, policies, payments, nonceStore: stores.nonces, operator, receipts, catalog,
    ...(!webOnly ? { workChecks: { rpcUrl: env.rpcUrl } } : {}),
    ...(upstream ? { upstream } : {}),
    ...(refreshFeed || gateConsole ? { refreshFeed: async () => { await Promise.all([refreshFeed?.(), gateConsole?.refresh()]); } } : {}),
    ...(process.env.GATE_SIGNED_DIRECTORY ? { directory: JSON.parse(process.env.GATE_SIGNED_DIRECTORY) } : {}),
  }));
  // Events for the console wait in memory. Requests under way and the events share five seconds.
  if (gateConsole) process.once('SIGTERM', () => void (async () => {
    const finished = new Promise(done => server.close(done));
    // A connection kept alive would hold the server open after its last answer.
    setInterval(() => server.closeIdleConnections(), 50);
    if (!await gateConsole.drain(5000, finished)) console.warn('[reference-gate] stopped with requests unfinished or console events unsent');
    process.exit(0);
  })());
  server.listen(env.port, () => {
    console.log(`[reference-gate] ${gate.domain} listening on :${env.port}`);
    console.log(`[reference-gate] identity: serve GET ${REQUESTER_WELL_KNOWN_PATH} at ${gate.wellKnownUrl()}${created ? ' (key generated now)' : ''}`);
    if (!webOnly) console.log(`[reference-gate] relay: ${gate.relayUrl} (relay verify ${env.relayVerify ? 'on' : 'off'})`);
    console.log(`[reference-gate] state: ${stores.where}`);
    console.log(`[reference-gate] ${feedStatus}`);
    if (upstream) console.log(`[reference-gate] upstream: ${process.env.GATE_UPSTREAM_URL} at ${upstream.path}`);
    if (consoleAt) console.log(`[reference-gate] console: ${consoleAt}`);
    for (const p of Object.values(policies)) console.log(`[reference-gate] policy ${p.slug}: ${p.predicates.length} predicates${p.disclosures?.length ? `, ${p.disclosures.length} named disclosure(s)` : ''}, mode ${gate.modeOf(p)}${p.requireDeviceBinding ? ', device binding required' : ''}${p.sessionContent && p.sessionContent !== 'off' ? `, session-content ${p.sessionContent}` : ''}${payments[p.slug] ? ', paid' : ''}`);
  });
}

main().catch((err) => {
  console.error(`[reference-gate] ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
