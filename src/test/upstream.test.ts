/** The gate in front of a real HTTP service: what is forwarded, what is not, and what a read costs. */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { sign } from 'node:crypto';
import { createServer, request, type IncomingHttpHeaders, type IncomingMessage, type RequestListener, type Server } from 'node:http';
import { once } from 'node:events';
import { setTimeout as sleep } from 'node:timers/promises';
import type { AddressInfo } from 'node:net';
import { createGateService } from '../service.js';
import { upstreamFromEnv } from '../upstream.js';
import { bot, DOMAIN, rig, signed, type RigOptions } from './console-rig.js';

const servers: Server[] = [];
after(() => { for (const s of servers) { s.closeAllConnections(); s.close(); } });
async function listen(handler: RequestListener): Promise<number> {
  const server = createServer(handler);
  servers.push(server);
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r));
  return (server.address() as AddressInfo).port;
}

async function front(o: RigOptions = {}, env: NodeJS.ProcessEnv = {}, during = async (): Promise<void> => undefined) {
  const seen: IncomingMessage[] = [];
  const port = await listen((req, res) => {
    seen.push(req);
    const url = new URL(req.url!, 'http://x');
    if (url.pathname === '/v2/work') { void during().then(() => res.writeHead(Number(url.searchParams.get('status'))).end('secret')); return; }
    if (url.pathname === '/v2/moved') { res.writeHead(302, { location: '/v2/items?page=1' }).end(); return; }
    if (url.pathname === '/v2/to') { res.writeHead(302, { location: url.searchParams.get('at')!.replace('PORT', String(port)) }).end(); return; }
    if (url.pathname === '/v2/101') { req.socket.write('HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n'); return; }
    if (url.pathname === '/v2/099') { req.socket.end('HTTP/1.1 099 Odd\r\nContent-Length: 2\r\n\r\nhi'); return; }
    if (url.pathname === '/v2/304' || url.pathname === '/v2/204') { res.writeHead(Number(url.pathname.slice(4)), { 'content-length': 5000 }).end(); return; }
    if (url.pathname === '/v2/inside') { res.writeHead(302, { location: '/admin' }).end(); return; }
    if (url.pathname === '/v2/broken') { res.writeHead(503).end('down'); return; }
    if (url.pathname === '/v2/cut') { req.socket.destroy(); return; }
    if (url.pathname === '/v2/slow') return;
    if (url.pathname === '/v2/large') { res.writeHead(200, { 'content-length': 8_000_000 }).end('x'.repeat(8_000_000)); return; }
    if (url.pathname === '/v2/huge') { res.writeHead(200, { 'content-length': 5000 }).end('x'.repeat(5000)); return; }
    if (url.pathname === '/v2/endless') { res.writeHead(200); res.write('x'.repeat(3000)); setTimeout(() => res.end('x'.repeat(2000)), 50); return; }
    res.writeHead(200, { 'content-type': 'text/plain', 'set-cookie': 'a=b', 'x-kept': 'yes', connection: 'x-dropped', 'x-dropped': 'no', 'provian-gate-decision': 'forged' }).end(`${req.method} ${req.url}`);
  });
  const g = await rig(o);
  const upstream = upstreamFromEnv({ GATE_UPSTREAM_URL: `http://127.0.0.1:${port}/v2`, GATE_UPSTREAM_MAX_BYTES: '4000', GATE_UPSTREAM_TIMEOUT_SECONDS: '1', ...env })!;
  const service = createGateService({ gate: g.gate, policies: {}, nonceStore: g.nonces, catalog: g.catalog, receipts: g.receipts, upstream });
  const at = await listen((req, res) => void service(req, res));
  const call = (path: string, headers: Record<string, string> = {}, method = 'GET') =>
    new Promise<{ status: number; headers: IncomingHttpHeaders; body: string; cut: boolean }>((resolve, reject) => {
      request({ host: '127.0.0.1', port: at, method, path, headers: { host: DOMAIN, ...headers }, agent: false }, res => {
        let body = '';
        res.on('data', c => body += c);
        res.on('error', () => undefined);
        res.on('close', () => resolve({ status: res.statusCode!, headers: res.headers, body, cut: !res.complete }));
      }).on('error', reject).end();
    });
  /** A signed request for `path`, query included. */
  const read = (path: string, extra: Record<string, string> = {}, method = 'GET') => {
    const [pathname, query = ''] = path.split('?');
    return call(path, signed(pathname, { method, query, headers: extra }).headers as Record<string, string>, method);
  };
  const receipt = async (headers: IncomingHttpHeaders) => (await g.receipts.read(headers['provian-gate-decision'] as string))!.claims;
  return { ...g, seen, at, call, read, receipt };
}

test('a signed read is forwarded without the caller’s credentials, and the receipt id travels both ways', async () => {
  const f = await front({}, { GATE_UPSTREAM_AUTH: 'Bearer internal' });
  const r = await f.read('/api/items/a%20b?x=1&y=2', { authorization: 'Bearer caller', cookie: 'c=1', 'provian-gate-decision': 'forged',
    'provian-request-key': 'k', 'x-app': 'kept', connection: 'x-secret', 'x-secret': '1' });
  assert.equal(r.status, 200);
  assert.equal(r.body, 'GET /v2/items/a%20b?x=1&y=2');
  const got = f.seen[0]!.headers;
  for (const name of ['signature', 'signature-input', 'signature-agent', 'cookie', 'provian-request-key', 'x-secret']) assert.equal(got[name], undefined, name);
  assert.equal(got.authorization, 'Bearer internal');
  assert.equal(got['x-app'], 'kept');
  assert.notEqual(got.host, DOMAIN);
  assert.equal(r.headers['set-cookie'], undefined);
  assert.equal(r.headers['x-dropped'], undefined);
  assert.equal(r.headers['x-kept'], 'yes');
  assert.equal(got['provian-gate-decision'], r.headers['provian-gate-decision']);
  const claims = await f.receipt(r.headers);
  assert.deepEqual([claims.decision, claims.keyid, claims.used, claims.route], ['allow', bot.thumbprint, 1, '/api/']);
  // Without a configured credential the caller's is still dropped.
  const plain = await front();
  await plain.read('/api/items', { authorization: 'Bearer caller' });
  assert.equal(plain.seen[0]!.headers.authorization, undefined);
});

test('unsigned callers and other methods never reach the upstream in enforce; in watch the unsigned are forwarded and recorded', async () => {
  const f = await front();
  const refused = await f.call('/api/items');
  assert.deepEqual([refused.status, JSON.parse(refused.body).reason], [401, 'signature_agent_missing']);
  assert.equal((await f.read('/api/items', {}, 'POST')).status, 405);
  assert.equal((await f.read('/api/items', {}, 'DELETE')).status, 405);
  assert.equal(f.seen.length, 0);
  const head = await f.read('/api/huge', {}, 'HEAD');
  assert.deepEqual([head.status, head.headers['content-length'], head.body], [200, '5000', '']);
  const w = await front({ watch: true });
  const passed = await w.call('/api/items');
  assert.deepEqual([passed.status, passed.body], [200, 'GET /v2/items']);
  const claims = await w.receipt(passed.headers);
  assert.deepEqual([claims.decision, claims.would_have, claims.mode], ['allow', 'block', 'monitor']);
});

test('a path cannot climb out of the prefix, and the address is checked at start', async () => {
  const f = await front();
  for (const path of ['/api/..%2fadmin', '/api/a%2f..%2f..%2fadmin', '/api/..%5cadmin', '/api/%zz']) assert.equal((await f.read(path)).status, 400, path);
  assert.equal((await f.read('/api/../admin')).status, 404);
  assert.equal(f.seen.length, 0);
  assert.equal((await f.read('/api//other.example/x')).body, 'GET /v2//other.example/x');
  for (const env of [{ GATE_UPSTREAM_URL: 'ftp://h/' }, { GATE_UPSTREAM_URL: 'https://u:p@h/' }, { GATE_UPSTREAM_URL: 'https://h/', GATE_UPSTREAM_PATH: '/' },
    { GATE_UPSTREAM_URL: 'https://h/', GATE_UPSTREAM_PATH: '/gates/' }, { GATE_UPSTREAM_URL: 'https://h/', GATE_UPSTREAM_PATH: 'api' }])
    assert.throws(() => upstreamFromEnv(env), /GATE_UPSTREAM/);
  assert.equal(upstreamFromEnv({}), undefined);
});

test('a redirect is handed back, never followed, and never names another internal path', async () => {
  const f = await front();
  const r = await f.read('/api/moved');
  assert.deepEqual([r.status, r.headers.location], [302, '/api/items?page=1']);
  const inside = await f.read('/api/inside');
  assert.deepEqual([inside.status, inside.headers.location], [302, undefined]);
  assert.deepEqual(f.seen.map(s => s.url), ['/v2/moved', '/v2/inside']);
});

test('an upstream that fails answers 502 and costs no read; one that sends too much is cut off', async () => {
  const f = await front();
  for (const path of ['/api/cut', '/api/slow', '/api/huge']) {
    const started = Date.now();
    const r = await f.read(path);
    assert.ok(Date.now() - started < 5000, 'the time limit');
    assert.equal(r.status, 502, path);
    const claims = await f.receipt({ 'provian-gate-decision': JSON.parse(r.body).receipt_url.split('/').pop() });
    assert.deepEqual([claims.decision, claims.upstream, claims.used], ['allow', 'unavailable', undefined]);
  }
  const broken = await f.read('/api/broken');
  assert.deepEqual([broken.status, broken.body], [503, 'down']);
  const good = await f.read('/api/items');
  assert.equal((await f.receipt(good.headers)).used, 1);
  const endless = await f.read('/api/endless');
  assert.ok(endless.cut && endless.body.length === 3000, `${endless.body.length}`);
});

test('a failed upstream does not cost the presentation either', async () => {
  const f = await front();
  const proof = await f.token();
  assert.equal((await f.read('/api/cut', { 'provian-presentation': proof })).status, 502);
  const r = await f.read('/api/items', { 'provian-presentation': proof });
  assert.equal(r.status, 200);
  assert.equal(f.seen.at(-1)!.headers['provian-presentation'], undefined);
  assert.deepEqual([(await f.receipt(r.headers)).reason, (await f.receipt(r.headers)).limit], ['record_verified', 100]);
  assert.equal((await f.read('/api/items', { 'provian-presentation': proof })).status, 403);
});

test('the daily limit stops before the upstream is asked, and parallel reads never exceed it', async () => {
  const f = await front({ rules: '{"limits":{"signed_per_day":3}}' });
  const answers = await Promise.all(Array.from({ length: 6 }, () => f.read('/api/items')));
  assert.equal(answers.filter(r => r.status === 200).length, 3);
  assert.equal(answers.filter(r => r.status === 429).length, 3);
  const before = f.seen.length;
  const over = await f.read('/api/items');
  assert.deepEqual([over.status, JSON.parse(over.body).reason], [429, 'daily_limit']);
  assert.equal(f.seen.length, before);
  // The upstream's own query is not the catalog's upgrade request.
  const g = await front();
  assert.equal((await g.read('/api/items?limit=100')).body, 'GET /v2/items?limit=100');
});

test('a console halt stops the upstream even while watching', async () => {
  const f = await front({ watch: true });
  await f.client.sync();
  assert.equal((await f.read('/api/items')).status, 200);
  await f.tell({ halts: [{ target: bot.thumbprint, halted: true }] });
  const r = await f.read('/api/items');
  assert.deepEqual([r.status, JSON.parse(r.body).reason], [403, 'console_halted']);
  assert.equal(f.seen.length, 1);
  await f.tell({ halts: [{ target: bot.thumbprint, halted: false }] });
  assert.equal((await f.read('/api/items')).status, 200);
});

test('a location the gate cannot read, or on another port or scheme of the same host, is dropped', async () => {
  const f = await front();
  for (const at of ['http://[', '//', 'https://127.0.0.1:PORT/v2/items', 'http://127.0.0.1:1/v2/items']) {
    const r = await f.read('/api/to?at=' + encodeURIComponent(at));
    assert.deepEqual([r.status, r.headers.location], [302, undefined], at);
  }
  for (const [at, location] of [['http://127.0.0.1:PORT/v2/items', '/api/items'], ['https://other.example/x', 'https://other.example/x']])
    assert.equal((await f.read('/api/to?at=' + encodeURIComponent(at!))).headers.location, location);
});

test('an upstream that switches protocols or closes early answers 502; an answer with no body keeps its length', async () => {
  const f = await front({}, { GATE_UPSTREAM_TIMEOUT_SECONDS: '20' });
  for (const path of ['/api/101', '/api/099', '/api/cut']) {
    const r = await Promise.race([f.read(path), sleep(5000, null, { ref: false })]);
    assert.equal(r?.status, 502, path);
  }
  const unchanged = await f.read('/api/304');
  assert.deepEqual([unchanged.status, unchanged.headers['content-length']], [304, '5000']);
  const empty = await f.read('/api/204');
  assert.deepEqual([empty.status, empty.headers['content-length']], [204, undefined]);
});

test('a caller that leaves stops the upstream request and still pays for it', async () => {
  const f = await front({ rules: '{"limits":{"signed_per_day":2}}' }, { GATE_UPSTREAM_TIMEOUT_SECONDS: '20' });
  const req = request({ host: '127.0.0.1', port: f.at, path: '/api/slow', headers: { host: DOMAIN, ...signed('/api/slow').headers } as Record<string, string>, agent: false });
  req.on('error', () => undefined).end();
  while (!f.seen.length) await sleep(10);
  const closed = once(f.seen[0]!.socket, 'close');
  req.destroy();
  assert.ok(await Promise.race([closed, sleep(3000, null, { ref: false })]), 'the upstream request goes on');
  while (!f.events.length) await sleep(10);
  assert.equal((await f.receipt((await f.read('/api/items')).headers)).used, 2);
});

test('a path parameter cannot hide a climb, and an underscore cannot hide a header', async () => {
  const f = await front();
  for (const path of ['/api/..;/admin', '/api/%2e%2e;/admin', '/api/..%3b/admin', '/api/a/..;x=1/admin', '/api/.;/admin'])
    assert.equal((await f.read(path)).status, 400, path);
  assert.equal(f.seen.length, 0);
  assert.equal((await f.read('/api/a;x=1/b..;c')).body, 'GET /v2/a;x=1/b..;c');
  await f.read('/api/items', { provian_gate_decision: 'forged', Signature_Agent: 'forged', x_kept: 'yes' });
  const got = f.seen.at(-1)!.headers;
  assert.deepEqual([got['provian_gate_decision'], got['signature_agent'], got['x_kept']], [undefined, undefined, 'yes']);
});

/** A signature over the authority and the agent alone, which is enough for a read. */
function minimal(nonce: string): Record<string, string> {
  const now = Math.floor(Date.now() / 1000);
  const params = `("@authority" "signature-agent");created=${now};expires=${now + 60};nonce="${nonce}";keyid="${bot.thumbprint}";alg="ed25519";tag="web-bot-auth"`;
  const base = `"@authority": ${DOMAIN}\n"signature-agent": "https://bot.example"\n"@signature-params": ${params}`;
  return { 'signature-agent': '"https://bot.example"', 'signature-input': 'sig1=' + params, signature: 'sig1=:' + sign(null, Buffer.from(base), bot.privateKey).toString('base64') + ':' };
}

test('only /catalog gives ?limit=100 a meaning', async () => {
  const f = await front();
  assert.equal((await f.call('/api/items?limit=100', minimal('a'.repeat(22)))).status, 200);
  const r = await f.call('/catalog?limit=100', minimal('b'.repeat(22)));
  assert.deepEqual([r.status, JSON.parse(r.body).reason], [401, 'signature_coverage_invalid']);
});

test('a caller halted while the service works gets nothing of its answer, whatever the status', async () => {
  for (const o of [{}, { watch: true }, { watch: true, rules: '{"limits":{"signed_per_day":0}}' }]) for (const status of [200, 500]) {
    let halt = false;
    const f = await front(o, {}, async () => { if (halt) await f.tell({ halts: [{ target: bot.thumbprint, halted: true }] }); });
    await f.client.sync();
    // Over its limit the caller is only forwarded because the gate watches.
    if (!('rules' in o)) assert.deepEqual([(await f.read(`/api/work?status=${status}`)).status], [status]);
    halt = true;
    const r = await f.read(`/api/work?status=${status}`);
    assert.deepEqual([r.status, JSON.parse(r.body).reason], [403, 'console_halted'], JSON.stringify([o, status]));
    assert.equal((await f.receipt({ 'provian-gate-decision': JSON.parse(r.body).receipt_url.split('/').pop() })).decision, 'block');
  }
});

test('the signature that is enough for GET is enough for HEAD, and a halt stops both', async () => {
  const f = await front();
  assert.equal((await f.call('/api/items', minimal('c'.repeat(22)), 'HEAD')).status, 200);
  const post = await f.call('/catalog', minimal('e'.repeat(22)), 'POST');
  assert.deepEqual([post.status, JSON.parse(post.body).reason], [401, 'signature_coverage_invalid']);
  const w = await front({ watch: true });
  await w.client.sync();
  await w.tell({ halts: [{ target: bot.thumbprint, halted: true }] });
  assert.equal((await w.call('/api/items', minimal('d'.repeat(22)), 'HEAD')).status, 403);
  assert.equal(w.seen.length, 0);
});

test('headers that claim an address, a path or a method never reach the service', async () => {
  const f = await front();
  const claims = ['X-Forwarded-For', 'X-Forwarded-Host', 'X-Forwarded-Proto', 'Forwarded', 'X-Real-IP', 'X-Original-URL', 'X-Rewrite-URL', 'X-HTTP-Method-Override',
    'X-Forwarded-Prefix', 'X-Forwarded-User', 'X-HTTP-Method', 'X-Method-Override', 'X-Client-IP', 'True-Client-IP', 'Provian-Gate-Decision', 'Signature-Agent', 'X-Named'];
  const all = [...claims, ...['_', '.', '~'].flatMap(c => claims.filter(h => h.includes('-')).map(h => h.replaceAll('-', c)))];
  await f.call('/api/items', { ...signed('/api/items').headers as Record<string, string>, ...Object.fromEntries(all.filter(h => h !== 'Signature-Agent').map(h => [h, 'forged'])),
    connection: 'x.named', 'x-forwarded': 'kept', 'x.kept': 'kept' });
  const got = f.seen[0]!.headers;
  assert.deepEqual(Object.keys(got).filter(h => got[h] === 'forged'), []);
  assert.deepEqual([got['x-forwarded'], got['x.kept']], ['kept', 'kept']);
});

test('a receipt that cannot be stored closes the service’s answer', async () => {
  const f = await front({ watch: true }, { GATE_UPSTREAM_TIMEOUT_SECONDS: '20', GATE_UPSTREAM_MAX_BYTES: '9000000' });
  const { issue } = f.receipts;
  f.receipts.issue = async () => { throw new Error('storage unavailable'); };
  assert.notEqual((await f.call('/api/large')).status, 200);
  const { socket } = f.seen[0]!;
  assert.ok(socket.destroyed || await Promise.race([once(socket, 'close'), sleep(3000, null, { ref: false })]), 'the answer is still open');
  f.receipts.issue = issue;
  assert.equal((await f.call('/api/large')).body.length, 8_000_000);
});
