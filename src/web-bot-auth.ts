import { createPublicKey, verify } from 'node:crypto';
import type { PresentationSeenStore } from '@provian/agent-sdk';
import { isRecord, sha256Hex } from './canonical.js';
import { digestMatches, jwkThumbprint, parseEd25519PublicJwk, parseSfDictionary, requestHeader,
  serializeInnerList, signatureBase, type Ed25519PublicJwk, type SfInnerList, type SignedRequest } from './http-signature.js';
import { publicHttps } from './public-https.js';

export const DIRECTORY_PATH = '/.well-known/http-message-signatures-directory';
export const DIRECTORY_TYPE = 'application/http-message-signatures-directory+json';

function valid(key: Ed25519PublicJwk, base: string, sig: Buffer): boolean {
  return sig.length === 64 && verify(null, Buffer.from(base), createPublicKey({ format: 'jwk', key: { ...key } }), sig);
}

function signatures(input: string, signature: string, tag: string, now: number) {
  const inputs = parseSfDictionary(input);
  const sigs = parseSfDictionary(signature);
  const out: { label: string; list: SfInnerList; bytes: Buffer; kid: string; expires: number; nonce?: string }[] = [];
  if (!inputs || !sigs) return out;
  for (const [label, list] of inputs) {
    const s = sigs.get(label);
    if (list.kind !== 'list' || s?.kind !== 'item' || s.item.type !== 'bytes' || s.params.length) continue;
    const p = Object.fromEntries(list.params);
    if (p.tag?.type !== 'string' || p.tag.value !== tag || p.created?.type !== 'integer' ||
        p.expires?.type !== 'integer' || p.created.value > now || p.expires.value <= now ||
        p.keyid?.type !== 'string' || !/^[\w-]{43}$/.test(p.keyid.value) ||
        (p.alg && (p.alg.type !== 'string' || p.alg.value !== 'ed25519')) ||
        (p.nonce && (p.nonce.type !== 'string' || !p.nonce.value))) continue;
    out.push({ label, list, bytes: s.item.value, kid: p.keyid.value, expires: p.expires.value,
      ...(p.nonce?.type === 'string' ? { nonce: p.nonce.value } : {}) });
  }
  return out;
}

/** Verify the signature of the requested key, including any covered response digest. */
export async function directoryKey(authority: string, response: Response, kid: string, now: number): Promise<Ed25519PublicJwk | null> {
  const h = (k: string) => response.headers.get(k) ?? '';
  if (response.status !== 200 || h('content-type').split(';')[0]?.trim().toLowerCase() !== DIRECTORY_TYPE) return null;
  const body = Buffer.from(await response.arrayBuffer());
  const doc: unknown = JSON.parse(body.toString('utf8'));
  if (!isRecord(doc) || !Array.isArray(doc.keys)) return null;
  const matches = doc.keys.filter(raw => {
    const k = parseEd25519PublicJwk(raw);
    return k && Buffer.from(k.x, 'base64url').toString('base64url') === k.x && jwkThumbprint(k) === kid;
  });
  const raw: unknown = matches[0];
  const key = parseEd25519PublicJwk(raw);
  if (!key || matches.length !== 1 || !isRecord(raw) || (raw.use !== undefined && raw.use !== 'sig') ||
      (raw.nbf !== undefined && !(typeof raw.nbf === 'number' && raw.nbf <= now)) ||
      (raw.exp !== undefined && !(typeof raw.exp === 'number' && raw.exp > now))) return null;
  for (const s of signatures(h('signature-input'), h('signature'), 'http-message-signatures-directory', now)) {
    if (s.kid !== kid) continue;
    const lines: string[] = [];
    for (const { item, params } of s.list.items) {
      if (item.type !== 'string') break;
      if (item.value === '@authority' && params.length === 1 && params[0]?.[0] === 'req' && params[0][1].value === true) {
        lines.push('"@authority";req: ' + authority);
      } else if (!params.length && item.value === 'content-digest') {
        const digest = h('content-digest');
        if (digestMatches({ method: 'GET', path: DIRECTORY_PATH, authority, body, headers: { 'content-digest': digest } })) break;
        lines.push('"content-digest": ' + digest);
      } else if (!params.length && item.value === 'content-type') lines.push('"content-type": ' + h('content-type'));
      else if (!params.length && item.value === '@status') lines.push('"@status": 200');
      else break;
    }
    if (lines.length !== s.list.items.length || !lines.includes('"@authority";req: ' + authority)) continue;
    lines.push('"@signature-params": ' + serializeInnerList(s.list));
    if (valid(key, lines.join('\n'), s.bytes)) return key;
  }
  return null;
}

function agentOrigin(header: string, label: string): URL | null {
  const member = parseSfDictionary(header)?.get(label);
  const raw = member?.kind === 'item' && !member.params.length && member.item.type === 'string'
    ? member.item.value : /^"(https:\/\/[^"\\]+)"$/.exec(header)?.[1];
  if (!raw) return null;
  const url = new URL(raw);
  if (url.protocol !== 'https:' || url.port || ![url.origin, url.origin + '/', url.origin + DIRECTORY_PATH].includes(raw)) return null;
  return new URL(DIRECTORY_PATH, url);
}

/** A refusal names the key only when its signature verified: a request sent again, or a failed store. */
export type BotAuth = { ok: false; reason: string; keyid?: string; origin?: string } |
  { ok: true; keyid: string; origin: string; key: Ed25519PublicJwk; request_hash: string };

/** Authority-only signatures are useful for a read. A proof submission always binds its bytes and route. */
export async function verifyWebBotAuth(req: SignedRequest, nonces: PresentationSeenStore,
  getDirectory: (url: URL) => Promise<Response> = publicHttps, clock = () => Math.floor(Date.now() / 1000)): Promise<BotAuth> {
  const header = (k: string) => requestHeader(req, k) ?? '';
  const agent = header('signature-agent');
  if (!agent) return { ok: false, reason: 'signature_agent_missing' };
  const now = clock();
  const candidates = signatures(header('signature-input'), header('signature'), 'web-bot-auth', now);
  const s = candidates[0];
  if (!s || candidates.length !== 1) return { ok: false, reason: 'signature_missing_or_invalid' };
  const covered = s.list.items.map(i => i.item.value);
  const base = signatureBase(req, s.list);
  const target = covered.includes('@target-uri');
  if (!base || !covered.includes('signature-agent') || !(target || covered.includes('@authority')) ||
      (header('provian-presentation') && !covered.includes('provian-presentation')) ||
      ((!['GET', 'HEAD'].includes(req.method) || (req.path === '/catalog' && req.query === 'limit=100') || req.body?.length || header('provian-presentation')) &&
        (!covered.includes('@method') || !(target || (covered.includes('@path') && (!req.query || covered.includes('@query')))))) ||
      ((req.body?.length || covered.includes('content-digest')) && (!covered.includes('content-digest') || digestMatches(req)))) {
    return { ok: false, reason: 'signature_coverage_invalid' };
  }
  let signer = {};
  try {
    const url = agentOrigin(agent, s.label);
    if (!url) return { ok: false, reason: 'signature_agent_invalid' };
    const response = await getDirectory(url);
    const key = await directoryKey(url.host, response, s.kid, clock());
    if (!key || !valid(key, base, s.bytes) || clock() >= s.expires) return { ok: false, reason: 'signature_invalid' };
    signer = { keyid: s.kid, origin: url.origin };
    const hash = sha256Hex(base);
    if (!await nonces.claim('rsig:' + s.kid + ':' + (s.nonce ?? hash), s.expires, clock()))
      return { ok: false, reason: 'signature_nonce_replayed', ...signer };
    return { ok: true, keyid: s.kid, origin: url.origin, key, request_hash: hash };
  } catch { return { ok: false, reason: 'signature_verification_unavailable', ...signer }; }
}
