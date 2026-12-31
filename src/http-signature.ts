/**
 * REQUEST SIGNATURES — HTTP Message Signatures (RFC 9421) with Ed25519, as Web Bot Auth uses them.
 *
 * A presenter commits a request key in its presentation (the token carries the key's RFC 7638
 * JWK thumbprint, under Provian's signature). Every request it sends to the gate is then signed by
 * that key:
 *
 *   Signature-Input: sig1=("@method" "@authority" "@path" "@query" "content-digest" "provian-presentation");
 *                    created=…;expires=…;nonce="…";keyid="<thumbprint>";alg="ed25519";tag="web-bot-auth"
 *   Signature:       sig1=:<base64 Ed25519 signature>:
 *
 * The gate requires `@method`, `@authority` and `@path` always; `@query` when the request has a
 * query; `content-digest` (and a matching Content-Digest, RFC 9530) when it has a body;
 * `provian-presentation` when that header is sent; `signature-agent` when that header is sent.
 * `expires - created` is at most 60 seconds, the nonce is single-use, and `keyid` is the thumbprint
 * of the key that verifies. Everything else is refused with a named reason.
 *
 * Implemented here without dependencies: the Structured Field (RFC 8941) dictionary subset the
 * Signature-Input and Signature headers use, the signature base, Ed25519 sign and verify, and the
 * JWK thumbprint.
 */
import { createHash, createPrivateKey, createPublicKey, randomBytes, sign, verify, type KeyObject } from 'node:crypto';
import type { PresentationSeenStore } from '@provian/agent-sdk';

// ── Structured Fields (RFC 8941), the subset a signature header needs ─────────────────────────

export type BareItem =
  | { readonly type: 'integer'; readonly value: number }
  | { readonly type: 'decimal'; readonly value: number }
  | { readonly type: 'string'; readonly value: string }
  | { readonly type: 'token'; readonly value: string }
  | { readonly type: 'bytes'; readonly value: Buffer }
  | { readonly type: 'boolean'; readonly value: boolean };
export type SfParams = ReadonlyArray<readonly [string, BareItem]>;
export interface SfItem { readonly kind: 'item'; readonly item: BareItem; readonly params: SfParams }
export interface SfInnerList { readonly kind: 'list'; readonly items: readonly SfItem[]; readonly params: SfParams }
export type SfMember = SfItem | SfInnerList;

class SfParser {
  private i = 0;
  constructor(private readonly s: string) {}
  private peek(): string | undefined { return this.s[this.i]; }
  private ows(): void { while (this.peek() === ' ' || this.peek() === '\t') this.i++; }
  private sp(): void { while (this.peek() === ' ') this.i++; }
  private fail(): never { throw new Error('structured field malformed'); }
  key(): string {
    const c = this.peek();
    if (c === undefined || !/[a-z*]/.test(c)) this.fail();
    const start = this.i;
    while (this.peek() !== undefined && /[a-z0-9_\-.*]/.test(this.peek() as string)) this.i++;
    return this.s.slice(start, this.i);
  }
  bare(): BareItem {
    const c = this.peek();
    if (c === undefined) this.fail();
    if (c === '-' || /[0-9]/.test(c)) {
      const m = /^-?[0-9]{1,15}(\.[0-9]{1,3})?/.exec(this.s.slice(this.i));
      if (!m) this.fail();
      this.i += m[0].length;
      return m[1] ? { type: 'decimal', value: Number(m[0]) } : { type: 'integer', value: Number(m[0]) };
    }
    if (c === '"') {
      this.i++;
      let out = '';
      for (;;) {
        const ch = this.s[this.i++];
        if (ch === undefined) this.fail();
        if (ch === '\\') {
          const nx = this.s[this.i++];
          if (nx !== '"' && nx !== '\\') this.fail();
          out += nx;
        } else if (ch === '"') return { type: 'string', value: out };
        else if (ch < ' ' || ch > '~') this.fail();
        else out += ch;
      }
    }
    if (c === ':') {
      this.i++;
      const end = this.s.indexOf(':', this.i);
      if (end < 0) this.fail();
      const b64 = this.s.slice(this.i, end);
      if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) this.fail();
      this.i = end + 1;
      return { type: 'bytes', value: Buffer.from(b64, 'base64') };
    }
    if (c === '?') {
      this.i++;
      const b = this.s[this.i++];
      if (b !== '0' && b !== '1') this.fail();
      return { type: 'boolean', value: b === '1' };
    }
    if (/[A-Za-z*]/.test(c)) {
      const start = this.i;
      while (this.peek() !== undefined && /[A-Za-z0-9!#$%&'*+\-.^_`|~:/]/.test(this.peek() as string)) this.i++;
      return { type: 'token', value: this.s.slice(start, this.i) };
    }
    this.fail();
  }
  params(): SfParams {
    const out: Array<[string, BareItem]> = [];
    while (this.peek() === ';') {
      this.i++;
      this.sp();
      const k = this.key();
      let v: BareItem = { type: 'boolean', value: true };
      if (this.peek() === '=') { this.i++; v = this.bare(); }
      const existing = out.findIndex(([name]) => name === k);
      if (existing >= 0) out.splice(existing, 1);
      out.push([k, v]);
    }
    return out;
  }
  member(): SfMember {
    if (this.peek() === '(') {
      this.i++;
      const items: SfItem[] = [];
      for (;;) {
        this.sp();
        if (this.peek() === ')') { this.i++; return { kind: 'list', items, params: this.params() }; }
        const item = this.bare();
        items.push({ kind: 'item', item, params: this.params() });
        const nx = this.peek();
        if (nx !== ' ' && nx !== ')') this.fail();
      }
    }
    const item = this.bare();
    return { kind: 'item', item, params: this.params() };
  }
  dictionary(): Map<string, SfMember> {
    const out = new Map<string, SfMember>();
    this.sp();
    if (this.i >= this.s.length) return out;
    for (;;) {
      const k = this.key();
      let m: SfMember;
      if (this.peek() === '=') { this.i++; m = this.member(); }
      else m = { kind: 'item', item: { type: 'boolean', value: true }, params: this.params() };
      out.delete(k);
      out.set(k, m);
      this.ows();
      if (this.i >= this.s.length) return out;
      if (this.peek() !== ',') this.fail();
      this.i++;
      this.ows();
      if (this.i >= this.s.length) this.fail();
    }
  }
}

/** Parse a Structured Field dictionary; null when it is not one. */
export function parseSfDictionary(value: string): Map<string, SfMember> | null {
  try { return new SfParser(value).dictionary(); } catch { return null; }
}

function serializeBare(b: BareItem): string {
  switch (b.type) {
    case 'integer': return String(b.value);
    case 'decimal': return String(b.value);
    case 'string': return `"${b.value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
    case 'token': return b.value;
    case 'bytes': return `:${b.value.toString('base64')}:`;
    case 'boolean': return b.value ? '?1' : '?0';
  }
}
function serializeParams(params: SfParams): string {
  return params.map(([k, v]) => (v.type === 'boolean' && v.value ? `;${k}` : `;${k}=${serializeBare(v)}`)).join('');
}
/** Serialize an inner list with its parameters (the `@signature-params` value). */
export function serializeInnerList(list: SfInnerList): string {
  return `(${list.items.map((it) => serializeBare(it.item) + serializeParams(it.params)).join(' ')})${serializeParams(list.params)}`;
}

// ── Keys ──────────────────────────────────────────────────────────────────────────────────

export interface Ed25519PublicJwk { readonly kty: 'OKP'; readonly crv: 'Ed25519'; readonly x: string; readonly kid?: string }

/** RFC 7638 JWK SHA-256 thumbprint of an Ed25519 public key (base64url, no padding). */
export function jwkThumbprint(jwk: Pick<Ed25519PublicJwk, 'crv' | 'kty' | 'x'>): string {
  return createHash('sha256').update(`{"crv":"${jwk.crv}","kty":"${jwk.kty}","x":"${jwk.x}"}`, 'utf8').digest('base64url');
}

/** Read an Ed25519 public JWK from untrusted input; null when it is not exactly one. */
export function parseEd25519PublicJwk(value: unknown): Ed25519PublicJwk | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null;
  const v = value as Record<string, unknown>;
  if (v.kty !== 'OKP' || v.crv !== 'Ed25519' || typeof v.x !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(v.x)) return null;
  if ('d' in v) return null; // a private key never travels
  return { kty: 'OKP', crv: 'Ed25519', x: v.x };
}

/** A fresh Ed25519 request key: the private key, its public JWK and its thumbprint (the keyid). */
export function generateRequestKey(): { privateKey: KeyObject; publicJwk: Ed25519PublicJwk; thumbprint: string } {
  const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), randomBytes(32)]), format: 'der', type: 'pkcs8' });
  const x = (createPublicKey(privateKey).export({ format: 'jwk' }) as { x: string }).x;
  const publicJwk: Ed25519PublicJwk = { kty: 'OKP', crv: 'Ed25519', x };
  return { privateKey, publicJwk, thumbprint: jwkThumbprint(publicJwk) };
}

// ── The request and its signature base ────────────────────────────────────────────────────

export const WEB_BOT_AUTH_TAG = 'web-bot-auth';
export const PRESENTATION_HEADER = 'provian-presentation';
export const REQUEST_KEY_HEADER = 'provian-request-key';
/** `expires - created` may not exceed this. */
export const MAX_SIGNATURE_WINDOW_SECONDS = 60;
/** Tolerated clock skew on `created` / `expires`. */
export const SIGNATURE_CLOCK_SKEW_SECONDS = 5;

export interface SignedRequest {
  readonly method: string;
  /** Host and port as the client addressed it, e.g. `gate.example.com`. */
  readonly authority: string;
  /** Absolute path, e.g. `/gates/payment-rail/resource`. */
  readonly path: string;
  /** The raw query without `?`; empty or absent when the request has none. */
  readonly query?: string;
  /** Header names in any case; repeated headers as an array. */
  readonly headers: Readonly<Record<string, string | readonly string[] | undefined>>;
  readonly body?: Uint8Array | string;
}

function headerValue(req: SignedRequest, name: string): string | undefined {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(req.headers)) {
    if (k.toLowerCase() !== lower || v === undefined) continue;
    const values = (typeof v === 'string' ? [v] : [...v]).map((x) => x.replace(/\r?\n[ \t]+/g, ' ').trim());
    return values.join(', ');
  }
  return undefined;
}

function normalizedAuthority(authority: string): string {
  const a = authority.trim().toLowerCase();
  return a.replace(/:443$/, '').replace(/:80$/, '');
}

function bodyBytes(req: SignedRequest): Buffer {
  if (req.body === undefined) return Buffer.alloc(0);
  return typeof req.body === 'string' ? Buffer.from(req.body, 'utf8') : Buffer.from(req.body);
}

/** One component's value, or null when the request cannot supply it. */
function componentValue(req: SignedRequest, name: string): string | null {
  switch (name) {
    case '@method': return req.method.toUpperCase();
    case '@authority': return normalizedAuthority(req.authority);
    case '@path': return req.path === '' ? '/' : req.path;
    case '@query': return `?${req.query ?? ''}`;
    case '@target-uri': return `https://${normalizedAuthority(req.authority)}${req.path}${req.query ? `?${req.query}` : ''}`;
    case '@scheme': return 'https';
    case '@request-target': return `${req.path}${req.query ? `?${req.query}` : ''}`;
    default:
      if (name.startsWith('@')) return null;
      return headerValue(req, name) ?? null;
  }
}

/** The RFC 9421 signature base for `components` and the exact `@signature-params` value. */
export function signatureBase(req: SignedRequest, params: SfInnerList): string | null {
  const lines: string[] = [];
  const seen = new Set<string>();
  for (const c of params.items) {
    if (c.item.type !== 'string' || c.params.length > 0) return null;
    const name = c.item.value;
    if (name !== name.toLowerCase() || seen.has(name)) return null;
    seen.add(name);
    const v = componentValue(req, name);
    if (v === null) return null;
    lines.push(`"${name}": ${v}`);
  }
  lines.push(`"@signature-params": ${serializeInnerList(params)}`);
  return lines.join('\n');
}

/** RFC 9530 `Content-Digest` for a body (sha-256). */
export function contentDigest(body: Uint8Array | string): string {
  return `sha-256=:${createHash('sha256').update(typeof body === 'string' ? Buffer.from(body, 'utf8') : body).digest('base64')}:`;
}

// ── Signing (the presenter's side; the gate's tests and the walkthrough use it) ───────────────

export interface SignRequestOptions {
  readonly privateKey: KeyObject | string;
  /** The request key's thumbprint (`jwkThumbprint(publicJwk)`). */
  readonly keyid: string;
  readonly created: number;
  /** Default `created + 60`. */
  readonly expires?: number;
  /** Default 32 random bytes, base64url. */
  readonly nonce?: string;
  readonly label?: string;
  /** Default: the components the gate requires for this request. */
  readonly components?: readonly string[];
  readonly tag?: string;
}

/** Components a gate requires for this request (in signing order). */
export function requiredComponents(req: SignedRequest): string[] {
  const out = ['@method', '@authority', '@path'];
  if (req.query) out.push('@query');
  if (bodyBytes(req).length > 0) out.push('content-digest');
  if (headerValue(req, PRESENTATION_HEADER) !== undefined) out.push(PRESENTATION_HEADER);
  if (headerValue(req, 'signature-agent') !== undefined) out.push('signature-agent');
  return out;
}

/**
 * Sign a request. Adds `Content-Digest` when the request has a body and none is set, then returns
 * the headers to send (the given headers plus Content-Digest, Signature-Input and Signature).
 */
export function signRequest(req: SignedRequest, o: SignRequestOptions): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(req.headers)) if (v !== undefined) headers[k.toLowerCase()] = typeof v === 'string' ? v : v.join(', ');
  const body = bodyBytes(req);
  if (body.length > 0 && headers['content-digest'] === undefined) headers['content-digest'] = contentDigest(body);
  const withDigest: SignedRequest = { ...req, headers };
  const label = o.label ?? 'sig1';
  const params: SfInnerList = {
    kind: 'list',
    items: (o.components ?? requiredComponents(withDigest)).map((c) => ({ kind: 'item' as const, item: { type: 'string' as const, value: c }, params: [] })),
    params: [
      ['created', { type: 'integer', value: o.created }],
      ['expires', { type: 'integer', value: o.expires ?? o.created + MAX_SIGNATURE_WINDOW_SECONDS }],
      ['nonce', { type: 'string', value: o.nonce ?? randomBytes(32).toString('base64url') }],
      ['keyid', { type: 'string', value: o.keyid }],
      ['alg', { type: 'string', value: 'ed25519' }],
      ['tag', { type: 'string', value: o.tag ?? WEB_BOT_AUTH_TAG }],
    ],
  };
  const base = signatureBase(withDigest, params);
  if (base === null) throw new Error('cannot build the signature base for this request');
  const key = typeof o.privateKey === 'string' ? createPrivateKey(o.privateKey) : o.privateKey;
  const sig = sign(null, Buffer.from(base, 'utf8'), key);
  headers['signature-input'] = `${label}=${serializeInnerList(params)}`;
  headers['signature'] = `${label}=:${sig.toString('base64')}:`;
  return headers;
}

// ── Verification (the gate's side) ────────────────────────────────────────────────────────

export type RequestSignatureRefusal =
  | 'signature_missing' | 'signature_input_malformed' | 'signature_malformed' | 'signature_label_missing'
  | 'signature_label_ambiguous' | 'signature_alg_unsupported' | 'signature_component_uncovered'
  | 'signature_component_unsupported' | 'signature_created_missing' | 'signature_expires_missing'
  | 'signature_window_too_long' | 'signature_not_yet_valid' | 'signature_expired' | 'signature_nonce_missing'
  | 'signature_nonce_replayed' | 'signature_nonce_store_unavailable' | 'signature_keyid_missing'
  | 'signature_key_unknown' | 'signature_key_thumbprint_mismatch' | 'signature_invalid'
  | 'content_digest_missing' | 'content_digest_unsupported' | 'content_digest_mismatch';

/** The parsed parameters of the web-bot-auth signature, before verification. */
export interface RequestSignatureParams {
  readonly label: string;
  readonly keyid: string;
  readonly created: number;
  readonly expires: number;
  readonly nonce: string;
  readonly covered: readonly string[];
}

export type RequestSignatureVerdict =
  | { readonly ok: true; readonly params: RequestSignatureParams; readonly jwk: Ed25519PublicJwk }
  | { readonly ok: false; readonly reason: RequestSignatureRefusal };

/** Read the web-bot-auth signature's parameters without verifying it (to choose the key). */
export function readRequestSignature(req: SignedRequest): { ok: true; params: RequestSignatureParams; list: SfInnerList; signature: Buffer } | { ok: false; reason: RequestSignatureRefusal } {
  const inputHeader = headerValue(req, 'signature-input');
  const sigHeader = headerValue(req, 'signature');
  if (inputHeader === undefined || sigHeader === undefined) return { ok: false, reason: 'signature_missing' };
  const inputs = parseSfDictionary(inputHeader);
  if (!inputs) return { ok: false, reason: 'signature_input_malformed' };
  const sigs = parseSfDictionary(sigHeader);
  if (!sigs) return { ok: false, reason: 'signature_malformed' };
  const tagged = [...inputs.entries()].filter(([, m]) => m.kind === 'list' && m.params.some(([k, v]) => k === 'tag' && v.type === 'string' && v.value === WEB_BOT_AUTH_TAG));
  if (tagged.length === 0) return { ok: false, reason: 'signature_label_missing' };
  if (tagged.length > 1) return { ok: false, reason: 'signature_label_ambiguous' };
  const [label, member] = tagged[0] as [string, SfMember];
  if (member.kind !== 'list') return { ok: false, reason: 'signature_input_malformed' };
  const sigMember = sigs.get(label);
  if (!sigMember || sigMember.kind !== 'item' || sigMember.item.type !== 'bytes') return { ok: false, reason: 'signature_malformed' };
  const param = (name: string): BareItem | undefined => member.params.find(([k]) => k === name)?.[1];
  const alg = param('alg');
  if (!alg || alg.type !== 'string' || alg.value !== 'ed25519') return { ok: false, reason: 'signature_alg_unsupported' };
  const keyid = param('keyid');
  if (!keyid || keyid.type !== 'string' || keyid.value.length === 0) return { ok: false, reason: 'signature_keyid_missing' };
  const created = param('created');
  if (!created || created.type !== 'integer') return { ok: false, reason: 'signature_created_missing' };
  const expires = param('expires');
  if (!expires || expires.type !== 'integer') return { ok: false, reason: 'signature_expires_missing' };
  const nonce = param('nonce');
  if (!nonce || nonce.type !== 'string' || nonce.value.length < 16 || nonce.value.length > 256) return { ok: false, reason: 'signature_nonce_missing' };
  const covered: string[] = [];
  for (const it of member.items) {
    if (it.item.type !== 'string' || it.params.length > 0) return { ok: false, reason: 'signature_component_unsupported' };
    covered.push(it.item.value);
  }
  return {
    ok: true, list: member, signature: sigMember.item.value,
    params: { label, keyid: keyid.value, created: created.value, expires: expires.value, nonce: nonce.value, covered },
  };
}

export function digestMatches(req: SignedRequest): RequestSignatureRefusal | null {
  const header = headerValue(req, 'content-digest');
  if (header === undefined) return 'content_digest_missing';
  const dict = parseSfDictionary(header);
  if (!dict) return 'content_digest_unsupported';
  const body = bodyBytes(req);
  let checked = 0;
  for (const [alg, m] of dict) {
    const hash = alg === 'sha-256' ? 'sha256' : alg === 'sha-512' ? 'sha512' : null;
    if (hash === null) continue;
    if (m.kind !== 'item' || m.item.type !== 'bytes') return 'content_digest_unsupported';
    if (!createHash(hash).update(body).digest().equals(m.item.value)) return 'content_digest_mismatch';
    checked++;
  }
  return checked > 0 ? null : 'content_digest_unsupported';
}

export interface VerifyRequestOptions {
  /** The key for this keyid, or null when the gate has none. The thumbprint must equal the keyid. */
  readonly resolveKey: (keyid: string) => Ed25519PublicJwk | null | Promise<Ed25519PublicJwk | null>;
  /** Single-use nonces (the SDK's seen-store interface; a file store makes it process-safe). */
  readonly nonceStore: PresentationSeenStore;
  /** Unix seconds. */
  readonly nowSeconds: number;
}

/**
 * Verify the web-bot-auth signature on a request. On success the nonce has been consumed; a second
 * request with the same nonce is `signature_nonce_replayed`.
 */
export async function verifyRequestSignature(req: SignedRequest, o: VerifyRequestOptions): Promise<RequestSignatureVerdict> {
  const read = readRequestSignature(req);
  if (!read.ok) return read;
  const { params, list, signature } = read;
  for (const c of requiredComponents(req)) {
    if (!params.covered.includes(c)) return { ok: false, reason: 'signature_component_uncovered' };
  }
  if (params.covered.includes('content-digest') || bodyBytes(req).length > 0) {
    const bad = digestMatches(req);
    if (bad) return { ok: false, reason: bad };
  }
  if (params.expires <= params.created) return { ok: false, reason: 'signature_window_too_long' };
  if (params.expires - params.created > MAX_SIGNATURE_WINDOW_SECONDS) return { ok: false, reason: 'signature_window_too_long' };
  if (params.created > o.nowSeconds + SIGNATURE_CLOCK_SKEW_SECONDS) return { ok: false, reason: 'signature_not_yet_valid' };
  if (params.expires <= o.nowSeconds - SIGNATURE_CLOCK_SKEW_SECONDS) return { ok: false, reason: 'signature_expired' };
  const jwk = await o.resolveKey(params.keyid);
  if (!jwk) return { ok: false, reason: 'signature_key_unknown' };
  if (jwkThumbprint(jwk) !== params.keyid) return { ok: false, reason: 'signature_key_thumbprint_mismatch' };
  const base = signatureBase(req, list);
  if (base === null) return { ok: false, reason: 'signature_component_unsupported' };
  let good = false;
  try {
    good = signature.length === 64 && verify(null, Buffer.from(base, 'utf8'), createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, format: 'jwk' }), signature);
  } catch { good = false; }
  if (!good) return { ok: false, reason: 'signature_invalid' };
  let first: boolean;
  try { first = await o.nonceStore.claim(`rsig:${params.keyid}:${params.nonce}`, params.expires + SIGNATURE_CLOCK_SKEW_SECONDS, o.nowSeconds); }
  catch { return { ok: false, reason: 'signature_nonce_store_unavailable' }; }
  if (!first) return { ok: false, reason: 'signature_nonce_replayed' };
  return { ok: true, params, jwk };
}

/** Read a header value from the request (case-insensitive). */
export function requestHeader(req: SignedRequest, name: string): string | undefined {
  return headerValue(req, name);
}
