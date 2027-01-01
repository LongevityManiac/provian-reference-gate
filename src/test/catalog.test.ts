import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sign } from 'node:crypto';
import { createMemorySeenStore } from '@provian/agent-sdk';
import { Gate, generateGateKey } from '../gate.js';
import { Catalog, catalogPolicy, type WorkRequirement } from '../catalog.js';
import { checkReceipt, PublicReceipts } from '../public-receipt.js';
import { SessionRegistry } from '../sessions.js';
import { createMemoryGateStateStore } from '../state-store.js';
import { signRequest, contentDigest, generateRequestKey, type SignedRequest } from '../http-signature.js';
import { DIRECTORY_TYPE, directoryKey, verifyWebBotAuth } from '../web-bot-auth.js';
import { DOMAIN, forgeReputationToken, makeIssuer, makePresenter } from '../illustrative/forge.js';
import { establishedPresenter, ILLUSTRATIVE_NOW as NOW } from '../illustrative/presenters.js';
import { haltCommand, applyCommand } from '../operator.js';
import { eventStream, type GateEvent } from '../events.js';
import { AgentBindings, AGENT_BINDING_PATH } from '../agent-binding.js';
import { signCompactJws } from '../provian-jws.js';
import { publicHttps } from '../public-https.js';

const bot = generateRequestKey();
function directory(host = 'bot.example', altered = false) {
  const body = JSON.stringify({ keys: [bot.publicJwk] });
  const input = '("@authority";req "content-digest");created=' + NOW + ';expires=' + (NOW + 900)
    + ';keyid="' + bot.thumbprint + '";tag="http-message-signatures-directory"';
  const digest = contentDigest(body);
  const base = '"@authority";req: ' + host + '\n"content-digest": ' + digest + '\n"@signature-params": ' + input;
  const signature = sign(null, Buffer.from(base), bot.privateKey).toString('base64');
  return new Response(body + (altered ? ' ' : ''), { headers: { 'content-type': DIRECTORY_TYPE,
    'content-digest': digest, 'signature-input': 'sig1=' + input, signature: 'sig1=:' + signature + ':' } });
}
function signed(body?: unknown): SignedRequest {
  const req = { authority: DOMAIN, path: '/catalog', method: body ? 'POST' : 'GET',
    headers: { 'signature-agent': '"https://bot.example"' }, ...(body ? { body: JSON.stringify(body) } : {}) };
  return { ...req, headers: signRequest(req, { keyid: bot.thumbprint, privateKey: bot.privateKey, created: NOW }) };
}
const handle = 'standing_123456789012345';
async function fixture(monitor = false, work?: WorkRequirement, fields: Record<string, unknown> | null = {}) {
  const issuer = makeIssuer();
  const state = createMemoryGateStateStore();
  const sessions = new SessionRegistry({ stateStore: state, requireFeed: false });
  const gate = await Gate.create({ domain: DOMAIN, key: generateGateKey(), jwks: issuer.jwks,
    nowSeconds: () => NOW, sessions, stateStore: state, relayVerify: false, modes: { catalog: monitor ? 'monitor' : 'enforce' } });
  const events: GateEvent[] = [];
  const receipts = new PublicReceipts(gate, state, async e => { events.push(e); });
  const options = { gate, state, nonces: createMemorySeenStore(), receipts,
    directory: async (url: URL) => {
      if (url.pathname !== AGENT_BINDING_PATH) return directory();
      if (!fields) return new Response(null, { status: 404 });
      return new Response(signCompactJws({ iss: 'https://provian.ai', host: 'bot.example', standing_handle: handle,
        status: 'active', keys: [bot.thumbprint], iat: NOW, exp: NOW + 900, ...fields },
        issuer.privateKey, issuer.kid, 'provian-agent-binding+jwt'), { headers: { 'content-type': 'application/jwt' } });
    }, ...(work ? { work } : {}) };
  const catalog = new Catalog(options);
  const token = async (changes: Record<string, number> = {}, kid = bot.thumbprint) => {
    const e = await gate.issueChallenge(catalogPolicy);
    return forgeReputationToken({ issuer, presenter: makePresenter(), nowSeconds: NOW,
      facts: { ...establishedPresenter().facts, 'standing.adverse_events': 0, 'money.witnessed_financial': 25,
        'continuity.active_days': 30, ...changes },
      challenge: { audience: e.audience, challenge: e.challenge, expiresAt: e.expiresAt!, predicates: e.predicates ?? [], requester: { type: 'domain', id: DOMAIN } },
      extraPayload: { standing_handle: handle, request_key_thumbprint: kid, session_content: 'clean' } });
  };
  return { catalog, gate, sessions, events, receipts, token, other: new Catalog(options) };
}

test('directory signatures cover the authority, matching key and digest; no private egress', async () => {
  assert.ok(await directoryKey('bot.example', directory(), bot.thumbprint, NOW));
  assert.equal(await directoryKey('other.example', directory(), bot.thumbprint, NOW), null);
  assert.equal(await directoryKey('bot.example', directory(undefined, true), bot.thumbprint, NOW), null);
  assert.equal(await directoryKey('bot.example', directory(), bot.thumbprint, NOW + 901), null);
  assert.equal(await directoryKey('bot.example', directory(), generateRequestKey().thumbprint, NOW), null);
  for (const host of ['127.0.0.1', '169.254.169.254', '10.1.1.1', '[::1]', '[::ffff:127.0.0.1]'])
    await assert.rejects(publicHttps(new URL('https://' + host)), /refused/);
});

test('minimal Cloudflare read, no nonce or alg, is single-use and cannot carry an unsigned proof', async () => {
  const input = '("@authority" "signature-agent");created=' + NOW + ';keyid="' + bot.thumbprint + '";expires=' + (NOW + 3600) + ';tag="web-bot-auth"';
  const base = '"@authority": ' + DOMAIN + '\n"signature-agent": "https://bot.example"\n"@signature-params": ' + input;
  const req = { ...signed(), headers: { 'signature-agent': '"https://bot.example"', 'signature-input': 'sig2=' + input,
    signature: 'sig2=:' + sign(null, Buffer.from(base), bot.privateKey).toString('base64') + ':' } };
  const nonces = createMemorySeenStore();
  const check = (r: SignedRequest) => verifyWebBotAuth(r, nonces, async () => directory(), () => NOW);
  assert.equal((await check({ ...req, body: 'extra' })).ok, false);
  assert.equal((await check({ ...req, authority: 'elsewhere.example' })).ok, false);
  assert.equal((await check(req)).ok, true);
  assert.equal((await check(req)).ok, false);
});

test('unsigned, replay, changed bytes, public verification, wrong receipt and tamper controls', async () => {
  const { catalog, receipts, gate } = await fixture();
  const req = signed();
  const denied = await catalog.read({ ...req, headers: {} });
  assert.equal(denied.status, 401);
  const id = denied.body.receipt_url.split('/').pop()!;
  const r = (await receipts.read(id))!;
  assert.equal(checkReceipt(r.jws, gate.key.publicJwk, DOMAIN, id)?.decision, 'block');
  assert.equal(checkReceipt(r.jws, gate.key.publicJwk, DOMAIN, 'another'), null);
  assert.equal(checkReceipt(r.jws + 'AA', gate.key.publicJwk, DOMAIN, id), null);
  assert.equal((await catalog.read(req)).body.limit, 10);
  assert.equal((await catalog.read(req)).status, 401);
  assert.equal((await catalog.read({ ...signed({ token: 'a' }), body: '{}' })).status, 401);
  assert.equal((await (await fixture(true)).catalog.read({ ...req, headers: {} })).body.decision, 'allow');
});

test('parallel replicas consume exactly ten reads, then exactly ninety more with a bound presentation', async () => {
  const { catalog, other, token } = await fixture();
  const reads = (n: number) => Promise.all(Array.from({ length: n }, (_, i) => (i % 2 ? catalog : other).read(signed())));
  assert.equal((await reads(12)).filter(r => r.status === 200).length, 10);
  const proof = await token();
  const upgraded = await catalog.read(signed({ token: proof }));
  assert.equal(upgraded.body.limit, 100, JSON.stringify(upgraded.body));
  assert.equal(upgraded.body.used, 11);
  assert.equal((await other.read(signed({ token: proof }))).status, 403);
  assert.equal((await reads(93)).filter(r => r.status === 200).length, 89);
  assert.equal((await catalog.read(signed())).status, 429);
});

test('all three checks and same-key binding are required', async () => {
  for (const change of [{ 'continuity.active_days': 29 }, { 'money.witnessed_financial': 24 }, { 'standing.adverse_events': 1 }]) {
    const { catalog, token } = await fixture();
    assert.equal((await catalog.read(signed({ token: await token(change) }))).status, 403);
  }
  const { catalog, token } = await fixture();
  assert.equal((await catalog.read(signed({ token: await token({}, generateRequestKey().thumbprint) }))).status, 403);
});

test('operator command is signed, scoped, single-use and closes a live window across replicas', async () => {
  const { catalog, gate, other } = await fixture();
  const op = generateRequestKey();
  const cmd = haltCommand(DOMAIN, bot.thumbprint, true, op.privateKey, NOW * 1000);
  assert.equal((await catalog.read(signed())).body.session, 'open');
  assert.equal(await applyCommand(gate, catalog, bot.publicJwk, cmd), null);
  assert.equal(await applyCommand(gate, catalog, op.publicJwk, { ...cmd, command: { ...cmd.command, halted: false } }), null);
  const result = await applyCommand(gate, catalog, op.publicJwk, cmd);
  assert.ok(result?.session_was_open && !result.session_is_open);
  assert.equal(await applyCommand(gate, catalog, op.publicJwk, cmd), null);
  assert.equal((await other.read(signed())).body.reason, 'operator_halted');
  assert.equal((await other.session(bot.thumbprint)).ok, false);
});

test('owner halt survives a local resume, a restart and out-of-order feed entries', async () => {
  const { catalog, other, sessions, token } = await fixture();
  assert.equal((await catalog.read(signed({ token: await token() }))).body.limit, 100);
  await sessions.apply({ kind: 'owner_halted', handle, seq: 2 }, NOW);
  await sessions.apply({ kind: 'owner_lifted', handle, seq: 1 }, NOW);
  await sessions.operatorHalt(bot.thumbprint, false, 2, NOW);
  assert.equal((await other.read(signed())).body.reason, 'presenter_halted');
  assert.equal((await other.session(bot.thumbprint)).ok, false);
  assert.deepEqual(await sessions.refusalsFor(handle, null, NOW + 90000), ['presenter_halted']);
  await sessions.apply({ kind: 'owner_lifted', handle, seq: 3 }, NOW);
  assert.equal((await other.session(bot.thumbprint)).ok, false);
  assert.equal((await other.read(signed())).body.limit, 10);
});

test('required work and client approval fail closed on missing, unverified and self-asserted evidence', async () => {
  const { catalog } = await fixture(false, { clientApproval: true,
    verify: async (e, subject) => ({ valid: subject.keyid === bot.thumbprint && ['one', 'two'].includes(String(e)), clientApproved: e === 'two' }) });
  assert.equal((await catalog.read(signed())).status, 403);
  assert.equal((await catalog.read(signed({ work_receipt: { valid: true, clientApproved: true } }))).status, 403);
  assert.equal((await catalog.read(signed({ work_receipt: 'one' }))).status, 403);
  assert.equal((await catalog.read(signed({ work_receipt: 'two' }))).status, 200);
});

test('both event types use the three vendor envelopes', async () => {
  const env: NodeJS.ProcessEnv = {};
  for (const name of ['SPLUNK', 'DATADOG', 'SENTINEL']) {
    env['GATE_' + name + '_URL'] = 'https://' + name + '.example/api';
    env['GATE_' + name + '_TOKEN'] = 'token';
  }
  const sent: string[] = [];
  const stream = eventStream(env, async (url, options) => {
    sent.push(url.host + ':' + JSON.stringify(options));
    return Response.json({ code: 0 });
  });
  await stream({ event: 'halt', gate: DOMAIN, at: NOW, version: 1, source: 'owner', target: handle, halted: true });
  await stream({ event: 'decision', at: NOW, gate: DOMAIN, receipt_url: 'https://example.org', reason: 'test', keyid: null, policy: 'catalog', decision: 'block', would_have: 'block' });
  assert.equal(sent.length, 6);
  for (const pattern of [/Splunk token/, /DD-API-KEY/, /Bearer token/]) assert.equal(sent.filter(s => pattern.test(s)).length, 2);
});

test('a corrected work receipt can redeem the original presentation once', async () => {
  const { catalog, token } = await fixture(false, { clientApproval: true,
    verify: async e => ({ valid: true, clientApproved: e === 'approved' }) });
  const proof = await token();
  assert.equal((await catalog.read(signed({ token: proof, work_receipt: 'pending' }))).status, 403);
  assert.equal((await catalog.read(signed({ token: proof, work_receipt: 'approved' }))).body.limit, 100);
  assert.equal((await catalog.read(signed({ token: proof, work_receipt: 'approved' }))).status, 403);
});

test('a failed threshold cannot detach an authenticated key from a standing halt', async () => {
  const { catalog, sessions, token } = await fixture();
  assert.equal((await catalog.read(signed())).body.session, 'open');
  const proof = await token({ 'continuity.active_days': 2 });
  assert.equal((await catalog.read(signed({ token: proof }))).status, 403);
  await sessions.apply({ kind: 'owner_halted', handle, seq: 1 }, NOW);
  assert.equal((await catalog.session(bot.thumbprint)).ok, false);
  assert.equal((await catalog.read(signed())).body.reason, 'presenter_halted');
});

test('verified directory alone allows ten but an absent or invalid signed binding never grants a record upgrade', async () => {
  for (const fields of [null, { iss: 'elsewhere' }, { host: 'wrong.example' }, { exp: NOW },
    { keys: [generateRequestKey().thumbprint] }, { standing_handle: 'another_valid_handle' }]) {
    const { catalog, token } = await fixture(false, undefined, fields);
    assert.equal((await catalog.read(signed())).body.limit, 10);
    assert.equal((await catalog.read(signed({ token: await token() }))).status, 403);
  }
});

test('a signed-only caller inherits owner halts without first presenting', async () => {
  const { catalog, sessions, other } = await fixture();
  assert.equal((await catalog.read(signed())).body.session, 'open');
  await sessions.apply({ kind: 'owner_halted', handle, seq: 41 }, NOW);
  assert.equal((await other.session(bot.thumbprint)).ok, false);
  const refused = await other.read(signed());
  assert.equal(refused.body.reason, 'presenter_halted');
  assert.equal(refused.body.session, 'ended');
  await sessions.apply({ kind: 'owner_lifted', handle, seq: 42 }, NOW);
  assert.equal((await catalog.read(signed())).body.limit, 10);
  const halted = await fixture(false, undefined, { status: 'halted' });
  const first = await halted.catalog.read(signed());
  assert.equal(first.body.reason, 'presenter_halted');
  assert.equal(first.body.session, 'none');
});

test('an owner halt arriving during a work check blocks the read before it consumes quota', async () => {
  const { catalog, sessions } = await fixture(false, { clientApproval: true, verify: async () => {
    await sessions.apply({ kind: 'owner_halted', handle, seq: 1 }, NOW);
    return { valid: true, clientApproved: true };
  } });
  const result = await catalog.read(signed({ work_receipt: 'checked' }));
  assert.equal(result.status, 403);
  assert.equal(result.body.reason, 'presenter_halted');
  assert.equal(result.body.session, 'none');
  assert.equal(result.body.used, undefined);
});

test('a cached binding refreshes on rotation or a newly selected key, never on a cache hit', async () => {
  const { gate, sessions } = await fixture();
  const issuer = makeIssuer();
  const client = await Gate.create({ domain: DOMAIN, key: gate.key, jwks: issuer.jwks,
    nowSeconds: () => NOW, sessions, relayVerify: false });
  const next = generateRequestKey().thumbprint;
  const rotated = 'standing_rotated_123456789012345';
  let calls = 0;
  const bindings = new AgentBindings(client, async url => {
    assert.equal(url.href, 'https://bot.example' + AGENT_BINDING_PATH);
    calls++;
    return new Response(signCompactJws({ iss: 'https://provian.ai', host: 'bot.example',
      standing_handle: calls > 2 ? rotated : handle, status: 'active', iat: NOW, exp: NOW + 60,
      keys: calls === 1 ? [bot.thumbprint] : [next] }, issuer.privateKey, issuer.kid, 'provian-agent-binding+jwt'),
    { headers: { 'content-type': 'application/jwt' } });
  });
  const lookup = (key: string) => bindings.lookup('https://bot.example', key);
  assert.equal((await lookup(bot.thumbprint))?.handle, handle);
  assert.equal((await lookup(bot.thumbprint))?.handle, handle);
  assert.equal(calls, 1);
  assert.equal((await lookup(next))?.handle, handle);
  assert.equal(calls, 2);
  await sessions.apply({ kind: 'key_rotated', handle, seq: 41 }, NOW);
  await sessions.apply({ kind: 'owner_halted', handle: rotated, seq: 42 }, NOW);
  assert.equal((await lookup(next))?.handle, rotated);
  assert.equal(calls, 3);
  assert.deepEqual(await sessions.refusalsFor(rotated, null, NOW), ['presenter_halted']);
});
