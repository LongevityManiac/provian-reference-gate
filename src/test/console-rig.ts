/** A gate, a signed bot and the example console, wired together without a network. */
import { sign } from 'node:crypto';
import { createMemorySeenStore } from '@provian/agent-sdk';
import { AGENT_BINDING_PATH } from '../agent-binding.js';
import { Catalog, catalogPolicy } from '../catalog.js';
import { GateConsole } from '../console.js';
import type { EventSink, GateEvent } from '../events.js';
import { ExampleConsole } from '../examples/console.js';
import { Gate, generateGateKey } from '../gate.js';
import { contentDigest, generateRequestKey, signRequest, type SignedRequest } from '../http-signature.js';
import { DOMAIN, forgeReputationToken, makeIssuer, makePresenter } from '../illustrative/forge.js';
import { establishedPresenter } from '../illustrative/presenters.js';
import { signCompactJws } from '../provian-jws.js';
import { PublicReceipts } from '../public-receipt.js';
import { localRules } from '../rules.js';
import { SessionRegistry } from '../sessions.js';
import { createMemoryGateStateStore, type GateStateStore } from '../state-store.js';
import { DIRECTORY_TYPE } from '../web-bot-auth.js';
import type { GateKey } from '../types.js';

export const HANDLE = 'standing_123456789012345';
export const bot = generateRequestKey();
const now = () => Math.floor(Date.now() / 1000);

function directory(): Response {
  const body = JSON.stringify({ keys: [bot.publicJwk] });
  const input = `("@authority";req "content-digest");created=${now()};expires=${now() + 900};keyid="${bot.thumbprint}";tag="http-message-signatures-directory"`;
  const digest = contentDigest(body);
  const base = `"@authority";req: bot.example\n"content-digest": ${digest}\n"@signature-params": ${input}`;
  return new Response(body, { headers: { 'content-type': DIRECTORY_TYPE, 'content-digest': digest, 'signature-input': 'sig1=' + input,
    signature: 'sig1=:' + sign(null, Buffer.from(base), bot.privateKey).toString('base64') + ':' } });
}

/** A fresh Web Bot Auth request from the bot. */
export function signed(path = '/catalog', o: { method?: string; headers?: Record<string, string>; query?: string } = {}): SignedRequest {
  const req = { authority: DOMAIN, path, query: o.query ?? '', method: o.method ?? 'GET', headers: { 'signature-agent': '"https://bot.example"', ...o.headers } };
  return { ...req, headers: signRequest(req, { keyid: bot.thumbprint, privateKey: bot.privateKey, created: now() }) };
}
export const unsigned = (path = '/catalog'): SignedRequest => ({ authority: DOMAIN, path, query: '', method: 'GET', headers: {} });

/** `fetch` to the console. `down` refuses, `hang` never answers. */
export function wire(app: ExampleConsole) {
  const net = { state: 'up' as 'up' | 'down' | 'hang', calls: [] as string[], tamper: (body: string): string => body };
  const fetchFn = (async (url: string, init: RequestInit) => {
    const path = new URL(url).pathname;
    net.calls.push(path);
    if (net.state === 'down') throw new Error('connection refused');
    if (net.state === 'hang') return new Promise((_, reject) => init.signal!.addEventListener('abort', () => reject(new Error('timeout'))));
    const [status, body] = app.answer(path, String(init.body));
    return new Response(path === '/sync' && status === 200 ? net.tamper(body) : body, { status });
  }) as unknown as typeof fetch;
  return { net, fetchFn };
}

export interface RigOptions {
  app?: ExampleConsole; state?: GateStateStore; key?: GateKey; code?: string | null; watch?: boolean; haltsWatch?: boolean; rules?: string;
  fetchFn?: typeof fetch;
}
export async function rig(o: RigOptions = {}) {
  const app = o.app ?? new ExampleConsole();
  const state = o.state ?? createMemoryGateStateStore();
  const key = o.key ?? generateGateKey();
  const issuer = makeIssuer();
  const events: GateEvent[] = [];
  let client: GateConsole | undefined;
  const emit: EventSink = async (event, jws) => { events.push(event); client?.record(event, jws); };
  const sessions = new SessionRegistry({ stateStore: state, requireFeed: false, onHalt: e => emit({ event: 'halt', gate: DOMAIN, ...e }) });
  const gate = await Gate.create({ domain: DOMAIN, key, jwks: issuer.jwks, sessions, stateStore: state, relayVerify: false,
    modes: { catalog: o.watch ? 'monitor' : 'enforce' } });
  const floor = localRules(o.rules, o.watch ? 'watch' : 'enforce');
  const { net, fetchFn } = wire(app);
  const code = o.code === undefined ? app.newCode() : o.code;
  client = new GateConsole({ gate, state, url: 'https://console.example', floor, routes: ['/catalog'], fetchFn: o.fetchFn ?? fetchFn,
    ...(code ? { code } : {}), ...(o.haltsWatch ? { haltsWatch: true } : {}) });
  const nonces = createMemorySeenStore();
  const receipts = new PublicReceipts(gate, state, emit);
  const catalog = new Catalog({ gate, state, nonces, receipts, rules: () => client!.rules, directory: async url => url.pathname !== AGENT_BINDING_PATH ? directory()
    : new Response(signCompactJws({ iss: 'https://provian.ai', host: 'bot.example', standing_handle: HANDLE, status: 'active', keys: [bot.thumbprint],
      iat: now(), exp: now() + 900 }, issuer.privateKey, issuer.kid, 'provian-agent-binding+jwt'), { headers: { 'content-type': 'application/jwt' } }) });
  const row = () => [...app.gates.values()].find(g => g.jwk.x === key.publicJwk.x)!;
  return {
    app, state, key, gate, sessions, client, catalog, net, events, receipts, nonces, row,
    /** Tell the gate something through the console. */
    async tell(change: Parameters<ExampleConsole['set']>[1]) { app.set(row().id, change); await client!.sync(); },
    async token(facts: Record<string, number> = {}, extra: Record<string, unknown> = {}) {
      const e = await gate.issueChallenge(catalog.policy);
      return forgeReputationToken({ issuer, presenter: makePresenter(), nowSeconds: now(),
        facts: { ...establishedPresenter().facts, 'standing.adverse_events': 0, 'money.witnessed_financial': 25, 'continuity.active_days': 30, ...facts },
        challenge: { audience: e.audience, challenge: e.challenge, expiresAt: e.expiresAt!, predicates: e.predicates ?? [], requester: { type: 'domain', id: DOMAIN } },
        extraPayload: { standing_handle: HANDLE, request_key_thumbprint: bot.thumbprint, session_content: 'clean', ...extra } });
    },
  };
}
export { DOMAIN, catalogPolicy };
