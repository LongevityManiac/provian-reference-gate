/** The gate in front of a real HTTP service: what is forwarded, what is not, and what a read costs. */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, request, type IncomingHttpHeaders, type IncomingMessage, type RequestListener, type Server } from 'node:http';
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

async function front(o: RigOptions = {}, env: NodeJS.ProcessEnv = {}) {
  const seen: IncomingMessage[] = [];
  const port = await listen((req, res) => {
    seen.push(req);
    const url = new URL(req.url!, 'http://x');
    if (url.pathname === '/v2/moved') { res.writeHead(302, { location: '/v2/items?page=1' }).end(); return; }
    if (url.pathname === '/v2/inside') { res.writeHead(302, { location: '/admin' }).end(); return; }
    if (url.pathname === '/v2/broken') { res.writeHead(503).end('down'); return; }
    if (url.pathname === '/v2/cut') { req.socket.destroy(); return; }
    if (url.pathname === '/v2/slow') return;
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
  return { ...g, seen, call, read, receipt };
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
