/**
 * THE STANDALONE SERVICE — the gate as an HTTP server, no framework.
 *
 *   GET  /.well-known/provian-requester.json   the gate's identity (STEP 0)
 *   GET  /                                     the policies this gate runs, with their predicates
 *   POST /gates/<policy>/challenge             { presenter? }  →  { challenge, link, decide, status }  (STEP 1)
 *   POST /gates/<policy>/decide                { token, approval? } → Decision (200 allow / 403 block)
 *                                              also the challenge's return address: the presenter's
 *                                              app POSTs { token } here after the burn
 *   GET  /gates/<policy>/status?challenge=<n>  waiting | the decision, for the requester's page
 *   GET  /gates/<policy>/present               a page: the challenge as a QR code, updated with the
 *                                              decision once the presenter's app sends the token
 *   ANY  /gates/<policy>/resource              the request-signed flow: 401/402 with a challenge,
 *                                              then a request-bound presentation, then a bound window
 *
 * Environment: GATE_DOMAIN (required), PORT (8080), GATE_DATA_DIR (./data: the key and the
 * seen-store), GATE_KEY_JSON (the key as one JSON string, for containers), PROVIAN_RELAY_URL
 * (https://api.provian.ai), GATE_RELAY_VERIFY (true), MISSION_ISSUER_ROOT + MISSION_LAUNCH_MEASUREMENT +
 * MISSION_REGION (the mission-critical example's fleet), SENSITIVE_CREDENTIAL_DIGEST +
 * SENSITIVE_CREDENTIAL_ISSUER (the sensitive-site example's credential), BASE_RPC_URL (anchor reads).
 * Hardening: GATE_MODES, GATE_REQUIRE_DEVICE_BINDING, GATE_SESSION_CONTENT_STEP_UP, GATE_FEED_URL,
 * GATE_FEED_MAX_STALENESS_SECONDS, GATE_FEED_POLL_SECONDS, GATE_SESSION_TTL_SECONDS,
 * GATE_PAYMENT_REQUIREMENTS_JSON + GATE_X402_FACILITATOR_URL (see config.ts).
 *
 * Put it behind TLS on the domain it names: the relay fetches the well-known document over HTTPS
 * from exactly that hostname.
 */
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { REQUESTER_WELL_KNOWN_PATH, challengeLink, createFileSeenStore } from '@provian/agent-sdk';
import QRCode from 'qrcode';
import { presentPage } from './present-page.js';
import { Gate } from './gate.js';
import { createFileAdmissionLog, AdmissionLogError } from './admission.js';
import path from 'node:path';
import { allExamplePolicies } from './examples/index.js';
import { fileSeenStore, hardenPolicy, loadOrCreateKey, readEnv } from './config.js';
import type { GatePolicy } from './types.js';
import { SessionRegistry } from './sessions.js';
import { StandingFeedSubscriber, createFileFeedCursorStore } from './standing-feed.js';
import { authorizeRequest, x402FacilitatorVerifier, type PaymentConfig } from './challenge-response.js';
import type { SignedRequest } from './http-signature.js';

const MAX_BODY_BYTES = 256 * 1024;

function json(res: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body, null, 2);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(text) });
  res.end(text);
}

function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (c: Buffer) => {
      total += c.length;
      if (total > MAX_BODY_BYTES) { reject(new Error('body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const raw = await readBody(req);
  if (raw.length === 0) return {};
  let parsed: unknown;
  try { parsed = JSON.parse(raw.toString('utf8')); } catch { throw new Error('body is not JSON'); }
  return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {};
}

export async function main(): Promise<void> {
  const env = readEnv();
  const { key, created } = loadOrCreateKey(env.dataDir);
  const h = env.hardening;
  // Bound-session windows need the standing feed; without one, every request presents afresh.
  const sessions = new SessionRegistry({ ttlSeconds: h.sessionTtlSeconds, requireFeed: true });
  const gate = await Gate.create({
    sessions,
    modes: h.modes,
    ...(env.admissionLog ? { admissionLog: createFileAdmissionLog(path.join(env.dataDir, 'admissions')) } : {}),
    domain: env.domain,
    key,
    relayUrl: env.relayUrl,
    relayVerify: env.relayVerify,
    seenStore: fileSeenStore(env.dataDir),
    ...(env.rpcUrl !== undefined ? { rpcUrl: env.rpcUrl } : {}),
  });
  const policies: Record<string, GatePolicy> = Object.fromEntries(
    Object.entries(allExamplePolicies(env.examples)).map(([slug, p]) => [slug, hardenPolicy(p, h)]));
  for (const slug of Object.keys(h.payments)) if (!policies[slug]) throw new Error(`GATE_PAYMENT_REQUIREMENTS_JSON names unknown policy ${slug}`);
  const verifyPayment = h.facilitatorUrl ? x402FacilitatorVerifier(h.facilitatorUrl) : undefined;
  const payments: Record<string, PaymentConfig> = Object.fromEntries(Object.entries(h.payments).map(([slug, p]) => [slug, {
    accepts: p.accepts, ...(p.resource ? { resource: p.resource } : {}), ...(verifyPayment ? { verify: verifyPayment } : {}),
  }]));
  const nonceStore = createFileSeenStore(path.join(env.dataDir, 'request-nonces.json'));
  let feedStatus = 'no standing feed configured: bound-session windows are off, every request presents afresh';
  if (h.feedUrl) {
    const feed = new StandingFeedSubscriber({
      baseUrl: h.feedUrl, jwks: () => gate.presentationKeys(), registry: sessions,
      cursorStore: createFileFeedCursorStore(path.join(env.dataDir, 'standing-feed-cursor.json')),
      maxStalenessSeconds: h.feedMaxStalenessSeconds,
    });
    feed.start(h.feedPollSeconds, (r) => { if (r.status !== 'fresh') console.warn(`[reference-gate] standing feed ${r.status}: ${r.reason}`); });
    feedStatus = `standing feed ${h.feedUrl} (poll ${h.feedPollSeconds}s, windows suspended past ${h.feedMaxStalenessSeconds}s)`;
  }

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
    try {
      if (req.method === 'GET' && url.pathname === REQUESTER_WELL_KNOWN_PATH) {
        json(res, 200, gate.wellKnownDocument());
        return;
      }
      if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/gates')) {
        json(res, 200, {
          gate: gate.domain,
          identity: gate.wellKnownUrl(),
          relay: gate.relayUrl,
          policies: Object.values(policies).map((p) => ({
            slug: p.slug, name: p.name, action: p.action, description: p.description, predicates: p.predicates,
            ...(p.disclosures && p.disclosures.length > 0 ? { disclosures: p.disclosures } : {}),
            mode: gate.modeOf(p),
            ...(p.requireDeviceBinding ? { require_device_binding: true } : {}),
            ...(payments[p.slug] ? { payment: true } : {}),
            challenge: `POST /gates/${p.slug}/challenge`, decide: `POST /gates/${p.slug}/decide`, resource: `/gates/${p.slug}/resource`,
            present: `GET /gates/${p.slug}/present`, status: `GET /gates/${p.slug}/status?challenge=<nonce>`,
          })),
        });
        return;
      }
      const m = /^\/gates\/([a-z0-9-]+)\/(challenge|decide|resource|status|present)$/.exec(url.pathname);
      if (m) {
        const policy = policies[m[1] as string];
        if (!policy) { json(res, 404, { error: 'unknown policy' }); return; }
        if (m[2] === 'resource') {
          const body = await readBody(req);
          const signed: SignedRequest = {
            method: req.method ?? 'GET', authority: req.headers.host ?? gate.domain, path: url.pathname,
            query: url.search.startsWith('?') ? url.search.slice(1) : '', headers: req.headers, body,
          };
          const payment = payments[policy.slug];
          const r = await authorizeRequest(gate, policy, signed, { nonceStore, ...(payment ? { payment } : {}) });
          if (r.outcome === 'respond') {
            const text = JSON.stringify(r.response.body, null, 2);
            res.writeHead(r.response.status, { 'content-type': 'application/json; charset=utf-8', 'content-length': Buffer.byteLength(text), ...r.response.headers });
            res.end(text);
            return;
          }
          // The protected resource itself is the operator's; the reference service reports the admission.
          const text = JSON.stringify({ admitted: true, via: r.via, scope: r.decision?.scope ?? 'full',
            window: r.window ? { expires_at: r.window.expires_at } : null, ...(r.windowNotOpened ? { window_not_opened: r.windowNotOpened } : {}),
            ...(r.decision ? { decision: r.decision } : {}) }, null, 2);
          res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(text), ...r.headers });
          res.end(text);
          return;
        }
        if (m[2] === 'status') {
          if (req.method !== 'GET') { json(res, 405, { error: 'GET only' }); return; }
          const status = gate.challengeStatus(policy, url.searchParams.get('challenge') ?? '');
          json(res, status ? 200 : 404, status ?? { error: 'unknown or expired challenge' });
          return;
        }
        if (m[2] === 'present') {
          if (req.method !== 'GET') { json(res, 405, { error: 'GET only' }); return; }
          const challenge = gate.issueChallenge(policy);
          const link = challengeLink(challenge);
          const qrSvg = await QRCode.toString(link, { type: 'svg', errorCorrectionLevel: 'L', margin: 2 });
          const html = presentPage({ gate: gate.domain, policy, link, qrSvg, nonce: challenge.challenge, expiresAt: challenge.expiresAt ?? null });
          res.writeHead(200, {
            'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(html),
            'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
          });
          res.end(html);
          return;
        }
        if (req.method !== 'POST') { json(res, 405, { error: 'POST only' }); return; }
        const body = await readJson(req);
        if (m[2] === 'challenge') {
          const presenter = typeof body.presenter === 'string' && body.presenter.trim() ? body.presenter.trim() : undefined;
          const challenge = gate.issueChallenge(policy, presenter ? { presenter } : {});
          json(res, 201, { challenge, link: challengeLink(challenge), decide: `/gates/${policy.slug}/decide`, status: `/gates/${policy.slug}/status?challenge=${challenge.challenge}` });
          return;
        }
        const token = typeof body.token === 'string' ? body.token : '';
        const approval = typeof body.approval === 'object' && body.approval !== null ? body.approval as { receipt?: unknown; action?: unknown } : undefined;
        // The same token delivered again (the presenter's app never got the first answer): 409 with
        // the decision already made. Nothing is admitted a second time.
        const prior = gate.priorAnswer(policy, token);
        if (prior) { json(res, 409, { already_decided: true, decision: prior.decision, reasons: prior.reasons, scope: prior.scope ?? null }); return; }
        const decision = await gate.decide(policy, token, approval ? { approval: { receipt: approval.receipt, action: approval.action } } : {});
        if (decision.link) res.setHeader('link', decision.link);
        json(res, decision.decision === 'allow' ? 200 : 403, decision);
        return;
      }
      json(res, 404, { error: 'not found' });
    } catch (err) {
      json(res, err instanceof AdmissionLogError ? 503 : 400, { error: err instanceof Error ? err.message : 'bad request' });
    }
  });

  server.listen(env.port, () => {
    console.log(`[reference-gate] ${gate.domain} listening on :${env.port}`);
    console.log(`[reference-gate] identity: serve GET ${REQUESTER_WELL_KNOWN_PATH} at ${gate.wellKnownUrl()}${created ? ' (key generated now)' : ''}`);
    console.log(`[reference-gate] relay: ${gate.relayUrl} (relay verify ${env.relayVerify ? 'on' : 'off'})`);
    console.log(`[reference-gate] ${feedStatus}`);
    for (const p of Object.values(policies)) console.log(`[reference-gate] policy ${p.slug}: ${p.predicates.length} predicates${p.disclosures?.length ? `, ${p.disclosures.length} named disclosure(s)` : ''}, mode ${gate.modeOf(p)}${p.requireDeviceBinding ? ', device binding required' : ''}${payments[p.slug] ? ', paid' : ''}`);
  });
}

main().catch((err) => {
  console.error(`[reference-gate] ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
