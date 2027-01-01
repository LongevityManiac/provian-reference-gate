/**
 * THE SERVICE'S ROUTES — one request handler, no framework. `server.ts` wires it to the environment
 * and listens; a test (or an operator's own server) can mount it as is.
 *
 *   GET  /.well-known/provian-requester.json   the gate's identity (STEP 0)
 *   GET  /                                     the policies this gate runs, with their predicates
 *   POST /gates/<policy>/challenge             { presenter? }  →  { challenge, link, decide, status }  (STEP 1)
 *   POST /gates/<policy>/decide                { token, approval? } → Decision (200 allow / 403 block)
 *                                              also the challenge's return address: the presenter's
 *                                              app POSTs { token } here after the burn. The same token
 *                                              again → 409 with the challenge's recorded answer.
 *   GET  /gates/<policy>/status?challenge=<n>  waiting | the decision, for the requester's page
 *   GET  /gates/<policy>/present               a page: the challenge as a QR code, updated with the
 *                                              decision once the presenter's app sends the token
 *   ANY  /gates/<policy>/resource              the request-signed flow: 401/402 with a challenge,
 *                                              then a request-bound presentation, then a bound window
 *   GET, HEAD <GATE_UPSTREAM_PATH>…            the operator's own read-only service, under the catalog's rules
 *
 * A state store or admission log that cannot be read or written answers 503: nothing is admitted.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import { REQUESTER_WELL_KNOWN_PATH, challengeLink, type PresentationSeenStore } from '@provian/agent-sdk';
import QRCode from 'qrcode';
import { presentPage } from './present-page.js';
import type { Gate } from './gate.js';
import { AdmissionLogError } from './admission.js';
import { GateStateError } from './state-store.js';
import type { GatePolicy } from './types.js';
import { authorizeRequest, encodeChallengeHeader, PROVIAN_CHALLENGE_HEADER, type PaymentConfig } from './challenge-response.js';
import { isRecord } from './canonical.js';
import { decideWork } from './work-receipt.js';
import { applyCommand } from './operator.js';
import { DIRECTORY_PATH, DIRECTORY_TYPE, directoryKey } from './web-bot-auth.js';
import { receiptPage, type PublicReceipts } from './public-receipt.js';
import type { Catalog } from './catalog.js';
import type { Upstream } from './upstream.js';
import type { Ed25519PublicJwk, SignedRequest } from './http-signature.js';

// The SDK accepts 24 MiB evidence files. Allow room for a presentation alongside one.
const WORK_BYTES = 24 * 1024 * 1024;
const MAX_BODY_BYTES = 256 * 1024;

export interface GateServiceOptions {
  readonly gate: Gate;
  readonly catalog?: Catalog;
  readonly receipts?: PublicReceipts;
  readonly upstream?: Upstream;
  readonly workChecks?: { rpcUrl: string | undefined };
  readonly operator?: Ed25519PublicJwk | null;
  readonly refreshFeed?: () => Promise<void>;
  readonly directory?: { body: string; input: string; signature: string; digest: string; kid: string };
  readonly policies: Readonly<Record<string, GatePolicy>>;
  /** Payment requirements by policy slug. */
  readonly payments?: Readonly<Record<string, PaymentConfig>>;
  /** Single-use request-signature nonces (shared by every instance that shares the gate's state). */
  readonly nonceStore: PresentationSeenStore;
}

function json(res: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body, null, 2);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(text) });
  res.end(text);
}

function readBody(req: IncomingMessage, max = MAX_BODY_BYTES): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (c: Buffer) => {
      total += c.length;
      if (total > max) { reject(new Error('body too large')); req.destroy(); return; }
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

/** The request handler for every route above. */
export function createGateService(o: GateServiceOptions): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  const { gate, policies, nonceStore } = o;
  const payments = o.payments ?? {};
  return async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
      if (o.catalog && (url.pathname === REQUESTER_WELL_KNOWN_PATH || url.pathname === '/catalog' ||
          url.pathname.startsWith('/receipts/') || url.pathname.startsWith('/work/') || url.pathname === '/gates/catalog/challenge' || url.pathname === '/')) {
        res.setHeader('access-control-allow-origin', '*');
        if (req.method === 'OPTIONS') {
          res.writeHead(204, { 'access-control-allow-methods': 'GET,POST,OPTIONS',
            'access-control-allow-headers': 'content-type,signature-agent,signature,signature-input,content-digest,provian-presentation,provian-request-key' });
          res.end();
          return;
        }
      }
      if (req.method === 'GET' && url.pathname === DIRECTORY_PATH && o.directory) {
        const d = o.directory;
        const headers = { 'content-type': DIRECTORY_TYPE, 'signature-input': d.input, signature: d.signature, 'content-digest': d.digest, 'cache-control': 'no-store' };
        if (await directoryKey(gate.domain, new Response(d.body, { headers }), d.kid, gate.nowSeconds())) {
          res.writeHead(200, headers);
          res.end(d.body);
        } else json(res, 404, { error: 'directory expired' });
        return;
      }
      if (req.method === 'GET' && url.pathname === REQUESTER_WELL_KNOWN_PATH) {
        json(res, 200, gate.wellKnownDocument());
        return;
      }
      if (o.catalog && o.upstream && url.pathname.startsWith(o.upstream.path)) {
        const { upstream } = o;
        if (req.method !== 'GET' && req.method !== 'HEAD') { res.setHeader('allow', 'GET, HEAD'); json(res, 405, { error: 'GET and HEAD only' }); return; }
        const to = upstream.target(url);
        if (!to) { json(res, 400, { error: 'bad path' }); return; }
        const left = new AbortController();
        res.on('close', () => { if (!res.writableFinished) left.abort(); });
        await o.refreshFeed?.();
        const r = await o.catalog.read({ method: req.method, authority: req.headers.host ?? '', path: url.pathname,
          query: url.search.slice(1), headers: req.headers }, { route: upstream.path, gone: left.signal, open: id => upstream.open(req, to, id, left.signal) });
        if (r.answer) await upstream.send(r.answer, res);
        else json(res, r.status, r.body);
        return;
      }
      if (o.catalog && o.receipts) {
        if (req.method === 'POST' && o.workChecks && (url.pathname === '/work/required' || url.pathname === '/work/approved')) {
          const body = await readBody(req, WORK_BYTES);
          let evidence: unknown;
          try { evidence = JSON.parse(body.toString('utf8')); } catch { evidence = null; }
          const result = await decideWork(url.pathname === '/work/approved' ? 'approved' : 'required',
            evidence, o.receipts, o.workChecks.rpcUrl);
          json(res, result.status, result.body);
          return;
        }
        const match = /^\/receipts\/([a-f0-9-]{36})(\.json)?$/.exec(url.pathname);
        if (req.method === 'GET' && match) {
          const receipt = await o.receipts.read(match[1]!);
          if (!receipt) { json(res, 404, { error: 'receipt not found' }); return; }
          if (match[2]) json(res, 200, receipt);
          else {
            res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store',
              'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'" });
            res.end(receiptPage);
          }
          return;
        }
        if (req.method === 'POST' && url.pathname === '/operator/halt' && o.operator) {
          const result = await applyCommand(gate, o.catalog, o.operator, await readJson(req));
          if (!result) { json(res, 403, { error: 'invalid or repeated command' }); return; }
          const links = await o.receipts.issue({ policy: 'operator', decision: 'allow', would_have: 'allow',
            mode: 'enforce', keyid: /^[\w-]{43}$/.test(result.target) ? result.target : null,
            reason: result.halted ? 'halt_applied' : 'halt_lifted',
            session: result.session_was_open && !result.session_is_open ? 'ended' : result.session_is_open ? 'open' : 'none' });
          json(res, 200, { ...result, ...links });
          return;
        }
        if (url.pathname === '/catalog' && (req.method === 'GET' || req.method === 'POST')) {
          await o.refreshFeed?.();
          const r = await o.catalog.read({ method: req.method, authority: req.headers.host ?? '', path: url.pathname,
            query: url.search.slice(1), headers: req.headers, body: await readBody(req, o.catalog.requiresWork ? WORK_BYTES + MAX_BODY_BYTES : MAX_BODY_BYTES) });
          if (r.status === 401 && r.body.reason === 'presentation_required' && r.body.challenge) {
            const encoded = encodeChallengeHeader(r.body.challenge);
            res.setHeader(PROVIAN_CHALLENGE_HEADER, encoded);
            res.setHeader('www-authenticate', 'Provian challenge="' + encoded + '"');
            res.setHeader('access-control-expose-headers', 'provian-challenge,www-authenticate');
          }
          json(res, r.status, r.body);
          return;
        }
      }
      if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/gates')) {
        json(res, 200, {
          gate: gate.domain,
          identity: gate.wellKnownUrl(),
          relay: gate.relayUrl,
          ...(o.workChecks ? { work: { required: 'POST /work/required', approved: 'POST /work/approved' } } : {}),
          ...(o.catalog ? { catalog: '/catalog', ...(!policies.catalog ? {} : { upgrade: '/catalog?limit=100' }), receipts: '/receipts/{id}.json' } : {}),
          ...(o.upstream ? { upstream: o.upstream.path } : {}),
          policies: Object.values(policies).map((p) => ({
            slug: p.slug, name: p.name, action: p.action, description: p.description, predicates: p.predicates,
            ...(p.disclosures && p.disclosures.length > 0 ? { disclosures: p.disclosures } : {}),
            mode: gate.modeOf(p),
            session_content: p.sessionContent ?? 'off',
            ...(p.requireDeviceBinding ? { require_device_binding: true } : {}),
            ...(payments[p.slug] ? { payment: true } : {}),
            challenge: `POST /gates/${p.slug}/challenge`, decide: `POST /gates/${p.slug}/decide`, resource: p.slug === 'catalog' ? '/catalog' : `/gates/${p.slug}/resource`,
            present: `GET /gates/${p.slug}/present`, status: `GET /gates/${p.slug}/status?challenge=<nonce>`,
          })),
        });
        return;
      }
      const m = /^\/gates\/([a-z0-9-]+)\/(challenge|decide|resource|status|present)$/.exec(url.pathname);
      if (m) {
        const policy = policies[m[1] as string];
        if (!policy) { json(res, 404, { error: 'unknown policy' }); return; }
        if (m[2] === 'decide' || m[2] === 'resource') await o.refreshFeed?.();
        if (m[2] === 'resource') {
          if (policy.slug === 'catalog') { json(res, 400, { error: 'use /catalog' }); return; }
          const body = await readBody(req);
          const signed: SignedRequest = {
            method: req.method ?? 'GET', authority: req.headers.host ?? gate.domain, path: url.pathname,
            query: url.search.startsWith('?') ? url.search.slice(1) : '', headers: req.headers, body,
          };
          const payment = payments[policy.slug];
          const r = await authorizeRequest(gate, policy, signed, { nonceStore, ...(payment ? { payment } : {}) });
          const admitted = r.outcome === 'admit';
          const links = await o.receipts?.issue({ policy: policy.slug, mode: gate.modeOf(policy),
            decision: admitted ? 'allow' : 'block', would_have: admitted ? r.decision?.would_have ?? 'allow' : 'block',
            reason: admitted ? r.via : 'resource_refused', keyid: admitted ? r.window?.thumbprint ?? null : null });
          if (r.outcome === 'respond') {
            const text = JSON.stringify(isRecord(r.response.body) ? { ...r.response.body, ...links } : r.response.body, null, 2);
            res.writeHead(r.response.status, { 'content-type': 'application/json; charset=utf-8', 'content-length': Buffer.byteLength(text), ...r.response.headers });
            res.end(text);
            return;
          }
          // The protected resource itself is the operator's; the reference service reports the admission.
          const text = JSON.stringify({ ...links, admitted: true, via: r.via, scope: r.decision?.scope ?? 'full',
            window: r.window ? { expires_at: r.window.expires_at } : null, ...(r.windowNotOpened ? { window_not_opened: r.windowNotOpened } : {}),
            ...(r.decision ? { decision: r.decision } : {}) }, null, 2);
          res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(text), ...r.headers });
          res.end(text);
          return;
        }
        if (m[2] === 'status') {
          if (req.method !== 'GET') { json(res, 405, { error: 'GET only' }); return; }
          const status = await gate.challengeStatus(policy, url.searchParams.get('challenge') ?? '');
          json(res, status ? 200 : 404, status ?? { error: 'unknown or expired challenge' });
          return;
        }
        if (m[2] === 'present') {
          if (req.method !== 'GET') { json(res, 405, { error: 'GET only' }); return; }
          const challenge = await gate.issueChallenge(policy);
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
          const challenge = await gate.issueChallenge(policy, presenter ? { presenter } : {});
          json(res, 201, { challenge, link: challengeLink(challenge), decide: `/gates/${policy.slug}/decide`, status: `/gates/${policy.slug}/status?challenge=${challenge.challenge}` });
          return;
        }
        const token = typeof body.token === 'string' ? body.token : '';
        const approval = typeof body.approval === 'object' && body.approval !== null ? body.approval as { receipt?: unknown; action?: unknown } : undefined;
        // The same token delivered again (the presenter's app never got the first answer): 409 with
        // the challenge's recorded answer, from the state store — so after a restart and on any
        // instance sharing it. Nothing is decided or admitted a second time.
        const prior = await gate.priorAnswer(policy, token);
        if (prior) { json(res, 409, { already_decided: true, decision: prior.decision, reasons: prior.reasons, scope: prior.scope ?? null }); return; }
        const decision = await gate.decide(policy, token, approval ? { approval: { receipt: approval.receipt, action: approval.action } } : {});
        if (decision.link) res.setHeader('link', decision.link);
        const links = await o.receipts?.issue({ policy: policy.slug, mode: gate.modeOf(policy),
          decision: decision.decision, would_have: decision.would_have ?? decision.decision,
          reason: 'presentation_' + decision.decision, keyid: decision.binding?.request_key_thumbprint ?? null });
        json(res, decision.decision === 'allow' ? 200 : 403, { ...decision, ...links });
        return;
      }
      json(res, 404, { error: 'not found' });
    } catch (err) {
      if (res.headersSent) { res.destroy(); return; }
      const unavailable = err instanceof AdmissionLogError || err instanceof GateStateError;
      json(res, unavailable ? 503 : 400, { error: err instanceof Error ? err.message : 'bad request' });
    }
  };
}
