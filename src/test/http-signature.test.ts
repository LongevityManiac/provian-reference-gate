/**
 * Request signatures: the RFC 9421 ed25519 test vector (Appendix B.2.6), the structured-field
 * parser, and the gate's verifier — each refusal shown by changing exactly one thing.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { createMemorySeenStore } from '@provian/agent-sdk';
import {
  generateRequestKey, jwkThumbprint, parseSfDictionary, serializeInnerList, signRequest, signatureBase, verifyRequestSignature,
  readRequestSignature, contentDigest, type SignedRequest, type SfInnerList,
} from '../http-signature.js';

// RFC 9421 Appendix B.1.4 (test-key-ed25519) and B.2.6.
const RFC_PRIVATE = '-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF\n-----END PRIVATE KEY-----\n';
const RFC_PUBLIC_SPKI = 'MCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=';
const RFC_REQUEST: SignedRequest = {
  method: 'POST', authority: 'example.com', path: '/foo', query: 'param=Value&Pet=dog',
  headers: {
    Host: 'example.com', Date: 'Tue, 20 Apr 2021 02:07:55 GMT', 'Content-Type': 'application/json',
    'Content-Digest': 'sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:',
    'Content-Length': '18',
    'Signature-Input': 'sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"',
    Signature: 'sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:',
  },
  body: '{"hello": "world"}',
};
const RFC_BASE = [
  '"date": Tue, 20 Apr 2021 02:07:55 GMT', '"@method": POST', '"@path": /foo', '"@authority": example.com',
  '"content-type": application/json', '"content-length": 18',
  '"@signature-params": ("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"',
].join('\n');

function rfcParts(): { list: SfInnerList; sig: Buffer } {
  const input = parseSfDictionary(RFC_REQUEST.headers['Signature-Input'] as string)!.get('sig-b26')!;
  const sig = parseSfDictionary(RFC_REQUEST.headers.Signature as string)!.get('sig-b26')!;
  assert.equal(input.kind, 'list'); assert.equal(sig.kind, 'item');
  return { list: input as SfInnerList, sig: (sig as { item: { value: Buffer } }).item.value };
}

test('RFC 9421 B.2.6: the signature base is byte-identical and the published signature verifies', () => {
  const { list, sig } = rfcParts();
  const base = signatureBase(RFC_REQUEST, list);
  assert.equal(base, RFC_BASE);
  const pub = createPublicKey({ key: Buffer.from(RFC_PUBLIC_SPKI, 'base64'), format: 'der', type: 'spki' });
  assert.equal(verify(null, Buffer.from(base as string), pub, sig), true);
  // Ed25519 is deterministic: signing the base reproduces the RFC's signature exactly.
  assert.deepEqual(sign(null, Buffer.from(base as string), createPrivateKey(RFC_PRIVATE)), sig);
  // RED: one covered component changed — the same signature no longer verifies.
  const tampered = signatureBase({ ...RFC_REQUEST, method: 'GET' }, list) as string;
  assert.equal(verify(null, Buffer.from(tampered), pub, sig), false);
});

test('structured fields: dictionaries parse and re-serialize; malformed input is refused', () => {
  const d = parseSfDictionary('a=("x" "y");created=1;keyid="k\\"q", b=:AAEC:, c=?0, d=tok;p');
  assert.ok(d);
  assert.equal(serializeInnerList(d.get('a') as SfInnerList), '("x" "y");created=1;keyid="k\\"q"');
  const b = d.get('b'); assert.equal(b?.kind === 'item' && b.item.type, 'bytes');
  const c = d.get('c'); assert.ok(c?.kind === 'item' && c.item.type === 'boolean' && c.item.value === false);
  for (const bad of ['a=("x"', 'a=("x");created=', 'A=1', 'a=1,', 'a="unterminated', 'a=:not base64!:', 'a=1 b=2']) {
    assert.equal(parseSfDictionary(bad), null, bad);
  }
});

test('JWK thumbprint matches RFC 8037 Appendix A.3', () => {
  assert.equal(jwkThumbprint({ kty: 'OKP', crv: 'Ed25519', x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo' }), 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k');
});

const NOW = 1_800_000_000;
function signed(over: Partial<SignedRequest> = {}, sign: Partial<Parameters<typeof signRequest>[1]> = {}) {
  const key = generateRequestKey();
  const req: SignedRequest = { method: 'POST', authority: 'gate.example.com', path: '/gates/payment-rail/resource', query: 'a=1', headers: { 'Provian-Presentation': 'tok' }, body: '{"x":1}', ...over };
  const headers = signRequest(req, { privateKey: key.privateKey, keyid: key.thumbprint, created: NOW, ...sign });
  return { key, req: { ...req, headers } as SignedRequest };
}
async function check(req: SignedRequest, jwk: ReturnType<typeof generateRequestKey>['publicJwk'] | null, store = createMemorySeenStore(), now = NOW) {
  return verifyRequestSignature(req, { nowSeconds: now, nonceStore: store, resolveKey: () => jwk });
}

test('a signed request verifies once; the same nonce again is refused', async () => {
  const { key, req } = signed();
  const store = createMemorySeenStore();
  const first = await check(req, key.publicJwk, store);
  assert.equal(first.ok, true, JSON.stringify(first));
  if (first.ok) {
    assert.equal(first.params.keyid, key.thumbprint);
    assert.deepEqual([...first.params.covered], ['@method', '@authority', '@path', '@query', 'content-digest', 'provian-presentation']);
  }
  assert.deepEqual(await check(req, key.publicJwk, store), { ok: false, reason: 'signature_nonce_replayed' });
});

test('RED — every refusal is named', async () => {
  const cases: Array<[string, () => Promise<unknown>]> = [];
  {
    const { key, req } = signed();
    cases.push(['signature_invalid', () => check({ ...req, path: '/other' }, key.publicJwk)]);
    cases.push(['content_digest_mismatch', () => check({ ...req, body: '{"x":2}' }, key.publicJwk)]);
    cases.push(['signature_key_thumbprint_mismatch', () => check(req, generateRequestKey().publicJwk)]);
    cases.push(['signature_key_unknown', () => check(req, null)]);
    cases.push(['signature_expired', () => check(req, key.publicJwk, createMemorySeenStore(), NOW + 120)]);
    cases.push(['signature_not_yet_valid', () => check(req, key.publicJwk, createMemorySeenStore(), NOW - 120)]);
    const noSig = { ...req, headers: { ...req.headers } } as SignedRequest & { headers: Record<string, string> };
    delete noSig.headers['signature'];
    cases.push(['signature_missing', () => check(noSig, key.publicJwk)]);
  }
  {
    const { key, req } = signed({}, { expires: NOW + 61 });
    cases.push(['signature_window_too_long', () => check(req, key.publicJwk)]);
  }
  {
    const { key, req } = signed({}, { components: ['@method', '@authority', '@path', 'content-digest', 'provian-presentation'] });
    cases.push(['signature_component_uncovered', () => check(req, key.publicJwk)]); // @query left out
  }
  {
    const { key, req } = signed({}, { components: ['@method', '@authority', '@path', '@query', 'content-digest'] });
    cases.push(['signature_component_uncovered', () => check(req, key.publicJwk)]); // the presentation left out
  }
  {
    const { key, req } = signed({}, { tag: 'something-else' });
    cases.push(['signature_label_missing', () => check(req, key.publicJwk)]);
  }
  {
    const { key, req } = signed();
    const h = req.headers as Record<string, string>;
    cases.push(['signature_alg_unsupported', () => check({ ...req, headers: { ...h, 'signature-input': h['signature-input']!.replace('alg="ed25519"', 'alg="rsa-pss-sha512"') } }, key.publicJwk)]);
    cases.push(['signature_nonce_missing', () => check({ ...req, headers: { ...h, 'signature-input': h['signature-input']!.replace(/;nonce="[^"]+"/, '') } }, key.publicJwk)]);
    cases.push(['content_digest_missing', () => { const x = { ...h }; delete x['content-digest']; return check({ ...req, headers: x }, key.publicJwk); }]);
    cases.push(['signature_input_malformed', () => check({ ...req, headers: { ...h, 'signature-input': 'sig1=("@method"' } }, key.publicJwk)]);
  }
  for (const [reason, run] of cases) assert.deepEqual(await run(), { ok: false, reason }, reason);
});

test('a request with no query and no body needs neither @query nor content-digest', async () => {
  const { key, req } = signed({ query: '', body: '', headers: {} });
  const r = readRequestSignature(req);
  assert.ok(r.ok);
  if (r.ok) assert.deepEqual([...r.params.covered], ['@method', '@authority', '@path']);
  assert.equal((await check(req, key.publicJwk)).ok, true);
  assert.equal(contentDigest('{"x":1}').startsWith('sha-256=:'), true);
});
