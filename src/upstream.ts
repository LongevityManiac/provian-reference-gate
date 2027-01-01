/**
 * THE UPSTREAM — a read-only service behind the gate, GET and HEAD only. Its address comes from the
 * gate's own environment, so it may be private. Nothing a caller or a console sends can change it.
 */
import { request as http, type IncomingHttpHeaders, type IncomingMessage, type ServerResponse } from 'node:http';
import { request as https } from 'node:https';
import { pipeline } from 'node:stream/promises';
import { positiveInt } from './config.js';

const HOP_BY_HOP = ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade'];
const CALLER_ONLY = ['host', 'expect', 'content-length', 'content-digest', 'signature', 'signature-input', 'signature-agent', 'authorization', 'cookie'];
const GATE_PATHS = ['catalog', 'gates', 'operator', 'receipts', 'work', '.well-known'];
/** Carries the receipt id, to the upstream and back to the caller. */
export const DECISION_HEADER = 'provian-gate-decision';

export interface Forwarded {
  readonly status: number;
  readonly headers: Record<string, string | string[]>;
  readonly body: IncomingMessage;
}

/** Every `provian-*` header goes too: a caller cannot hand the upstream a decision of its own. */
function passable(headers: IncomingHttpHeaders, drop: readonly string[]): Record<string, string | string[]> {
  const gone = new Set([...HOP_BY_HOP, ...drop, ...(headers.connection ?? '').toLowerCase().split(',').map(h => h.trim())]);
  return Object.fromEntries(Object.entries(headers).filter((e): e is [string, string | string[]] =>
    e[1] !== undefined && !gone.has(e[0]) && !e[0].startsWith('provian-')));
}

export class Upstream {
  constructor(private readonly base: URL, readonly path: string, private readonly o: { auth?: string; maxBytes: number; timeoutMs: number }) {}

  /** `/api/a/b?c` → `<GATE_UPSTREAM_URL>/a/b?c`, or null for a path that could climb out of it. */
  target(url: URL): URL | null {
    const rest = url.pathname.slice(this.path.length);
    try { if (decodeURIComponent(rest).split(/[\\/]/).some(s => s === '..' || s === '.')) return null; } catch { return null; }
    return new URL(this.base.href + rest + url.search);
  }

  /** Ask the upstream. Resolves once its headers arrive, and rejects if it cannot be read. */
  open(req: IncomingMessage, to: URL, receipt: string): Promise<Forwarded> {
    const { auth, maxBytes, timeoutMs } = this.o;
    return new Promise((resolve, reject) => {
      const out = (to.protocol === 'https:' ? https : http)(to, {
        method: req.method, signal: AbortSignal.timeout(timeoutMs),
        headers: { ...passable(req.headers, CALLER_ONLY), ...(auth ? { authorization: auth } : {}), [DECISION_HEADER]: receipt },
      }, body => {
        // Discarding an answer must not raise an unhandled error.
        body.on('error', () => undefined);
        if (req.method !== 'HEAD' && Number(body.headers['content-length']) > maxBytes) { body.destroy(); reject(new Error('upstream answer too large')); return; }
        const headers = passable(body.headers, ['set-cookie']);
        if (body.headers.location) {
          // Redirects go to the caller, in the gate's own paths. One elsewhere on the upstream is not disclosed.
          const at = new URL(body.headers.location, to);
          if (at.origin === this.base.origin) {
            if (at.pathname.startsWith(this.base.pathname)) headers.location = this.path + at.pathname.slice(this.base.pathname.length) + at.search + at.hash;
            else delete headers.location;
          }
        }
        resolve({ status: body.statusCode ?? 502, headers: { ...headers, [DECISION_HEADER]: receipt }, body });
      });
      out.on('error', reject);
      out.end();
    });
  }

  /** Stream the answer. Past a limit the connection is cut, so the caller never takes a part for the whole. */
  async send(answer: Forwarded, res: ServerResponse): Promise<void> {
    const { maxBytes } = this.o;
    res.writeHead(answer.status, answer.headers);
    await pipeline(answer.body, async function* (source: AsyncIterable<Buffer>) {
      let bytes = 0;
      for await (const chunk of source) {
        if ((bytes += chunk.length) > maxBytes) throw new Error('upstream answer too large');
        yield chunk;
      }
    }, res).catch(() => { res.destroy(); });
  }
}

export function upstreamFromEnv(env: NodeJS.ProcessEnv): Upstream | undefined {
  if (!env.GATE_UPSTREAM_URL) return undefined;
  const base = new URL(env.GATE_UPSTREAM_URL);
  if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password || base.search || base.hash)
    throw new Error('GATE_UPSTREAM_URL must be an http or https URL with no credentials or query');
  if (!base.pathname.endsWith('/')) base.pathname += '/';
  const path = env.GATE_UPSTREAM_PATH ?? '/api/';
  if (!/^\/(?:[\w.~-]+\/)+$/.test(path) || GATE_PATHS.includes(path.split('/')[1]!))
    throw new Error("GATE_UPSTREAM_PATH must look like /api/ and not be one of the gate's own paths");
  return new Upstream(base, path, {
    ...(env.GATE_UPSTREAM_AUTH ? { auth: env.GATE_UPSTREAM_AUTH } : {}),
    maxBytes: positiveInt(env, 'GATE_UPSTREAM_MAX_BYTES', 32 * 1024 * 1024),
    timeoutMs: positiveInt(env, 'GATE_UPSTREAM_TIMEOUT_SECONDS', 30) * 1000,
  });
}
