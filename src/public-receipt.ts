import { createPublicKey, randomUUID, sign, verify } from 'node:crypto';
import { canonicalJson, isRecord } from './canonical.js';
import type { Gate } from './gate.js';
import type { GateKey } from './types.js';
import type { GateStateStore } from './state-store.js';
import type { EventSink } from './events.js';

export interface PublicDecision {
  policy: string;
  decision: 'allow' | 'block';
  would_have: 'allow' | 'block';
  mode: string;
  reason: string;
  keyid: string | null;
  request_hash?: string;
  work_digest?: string;
  hidden_count?: number;
  client_approved?: boolean;
  limit?: number;
  used?: number;
  session?: string;
  checks?: readonly unknown[];
  /** The path prefix, when the read is forwarded to the operator's own service. */
  route?: string;
  upstream?: 'unavailable';
}
const encode = (value: unknown) => Buffer.from(canonicalJson(value)).toString('base64url');
const header = (kid: string) => encode({ alg: 'EdDSA', typ: 'gate-decision+jwt', kid });

export function checkReceipt(jws: string, publicKey: GateKey['publicJwk'], gate: string, id: string) {
  const [h, b, sig, ...extra] = jws.split('.');
  if (h !== header(publicKey.kid) || !b || !sig || extra.length ||
      Buffer.from(sig, 'base64url').toString('base64url') !== sig ||
      !verify(null, Buffer.from(h + '.' + b), createPublicKey({ key: publicKey, format: 'jwk' }), Buffer.from(sig, 'base64url'))) return null;
  const claims: unknown = JSON.parse(Buffer.from(b, 'base64url').toString());
  return isRecord(claims) && claims.gate === gate && claims.id === id ? claims : null;
}

export class PublicReceipts {
  constructor(private gate: Gate, private store: GateStateStore, private emit: EventSink) {}

  async issue(decision: PublicDecision, id: string = randomUUID()) {
    const { key, domain: gate } = this.gate;
    const at = this.gate.nowSeconds();
    const base = header(key.kid) + '.' + encode({ ...decision, at, id, gate });
    const jws = base + '.' + sign(null, Buffer.from(base), key.privateKeyPem).toString('base64url');
    const receipt_url = 'https://' + gate + '/receipts/' + id;
    await this.store.putSessionRecord('public-receipt:' + id, { version: at, value: jws, forget_after: Number.MAX_SAFE_INTEGER });
    const { policy, reason, keyid, would_have } = decision;
    await this.emit({ event: 'decision', gate, policy, reason, keyid, would_have, decision: decision.decision, receipt_url, at }, jws);
    return { receipt_url, receipt_json: receipt_url + '.json' };
  }

  async read(id: string) {
    const jws = (await this.store.getSessionRecord('public-receipt:' + id, 0))?.value;
    if (typeof jws !== 'string') return null;
    const claims = checkReceipt(jws, this.gate.key.publicJwk, this.gate.domain, id);
    if (!claims) throw new Error('invalid receipt');
    return { jws, claims, identity: this.gate.wellKnownUrl() };
  }
}

// No request-derived markup. Independently verify the compact JWS in the browser.
export const receiptPage = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Gate decision · Provian</title>
<style>
body{background:#f4f6f8;color:#172636;margin:8vh auto;max-width:680px;padding:0 20px;font:17px/1.5 system-ui}
h1{letter-spacing:-.04em;font-size:2.7rem;margin:.3em 0}a{color:#2359a1}
article{padding:clamp(16px,4vw,36px);background:white;border-radius:16px;border:1px solid #dee4ea}
pre{font-size:.87rem;white-space:pre-wrap;overflow-wrap:anywhere}strong{color:#975214}strong.ok{color:#09664b}
</style></head><body><header>PROVIAN / GATE RECEIPT</header><h1 id="title">Decision</h1>
<article><strong id="status">Checking signature…</strong><p id="summary"></p><pre id="claims"></pre>
<a id="file">Signed JSON</a> · <a href="/.well-known/provian-requester.json">Gate key</a></article>
<p>This signature proves which gate issued the decision. It does not grant access.</p>
<script type="module">
const el = id => document.getElementById(id);
const decode = s => Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')), c=>c.charCodeAt(0));
const parse = s => JSON.parse(new TextDecoder().decode(decode(s)));
try {
  const url = location.pathname + '.json';
  el('file').href = url;
  const [receipt, identity] = await Promise.all([url,'/.well-known/provian-requester.json'].map(u=>fetch(u).then(r=>r.json())));
  const [h,b,s,...extra] = receipt.jws.split('.');
  const header = parse(h);
  const jwk = identity.keys.find(k=>k.kid===header.kid);
  const key = await crypto.subtle.importKey('jwk',jwk,'Ed25519',false,['verify']);
  if(extra.length || header.alg!=='EdDSA' || header.typ!=='gate-decision+jwt' ||
      !await crypto.subtle.verify('Ed25519',key,decode(s),new TextEncoder().encode(h+'.'+b))) throw Error();
  const c = parse(b);
  if(c.gate!==location.host || '/receipts/'+c.id!==location.pathname) throw Error();
  const operation = c.policy==='operator' && c.decision==='allow';
  el('title').textContent = operation && c.reason==='halt_applied' ? 'Agent halted'
    : operation && c.reason==='halt_lifted' ? 'Agent halt lifted'
    : (c.mode==='monitor'?'Monitor · ':'')+(c.decision==='allow'?'Allowed':'Refused');
  el('summary').textContent = c.policy+' · '+new Date(c.at*1000).toUTCString()+(c.limit?' · '+c.used+' of '+c.limit+' reads':'');
  el('claims').textContent = JSON.stringify(c,null,2);
  el('status').textContent = 'Signature verified by your browser';
  el('status').className = 'ok';
} catch { el('status').textContent='Could not verify this receipt. Check the signature and browser support for Ed25519.'; }
</script></body></html>`;
