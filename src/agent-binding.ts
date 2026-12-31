import type { Gate } from './gate.js';
import { verifyProvianJws } from './provian-jws.js';
import { publicHttps } from './public-https.js';

export const AGENT_BINDING_PATH = '/.well-known/provian-agent';
const TYPE = 'provian-agent-binding+jwt';

export interface AgentBinding {
  readonly handle: string;
  readonly keys: readonly string[];
  readonly status: 'active' | 'halted';
  readonly issued: number;
  readonly expires: number;
}

/** Only the issuer, never the bot's self-published directory, can assert standing. */
export class AgentBindings {
  private cache = new Map<string, AgentBinding>();
  constructor(private gate: Gate, private get: (url: URL) => Promise<Response> = publicHttps) {}

  async lookup(origin: string, keyid: string): Promise<AgentBinding | null> {
    const url = new URL(AGENT_BINDING_PATH, origin);
    const previous = this.cache.get(url.host);
    if (previous && previous.expires > this.gate.nowSeconds() && previous.keys.includes(keyid)
        && !await this.gate.sessions.rotated(previous.handle, this.gate.nowSeconds())) return previous;
    this.cache.delete(url.host);
    let response: Response;
    try { response = await this.get(url); } catch { return null; }
    if (response.status !== 200 || response.headers.get('content-type')?.split(';')[0]?.trim() !== 'application/jwt') return null;
    const token = await response.text();
    const verify = () => verifyProvianJws(token, this.gate.presentationKeys(), TYPE, { requireIssuer: true });
    let verdict = verify();
    if (!verdict.ok && verdict.reason === 'jws_unknown_kid') {
      await this.gate.refreshPresentationKeys().catch(() => null);
      verdict = verify();
    }
    if (!verdict.ok) return null;
    const { host, standing_handle, status, keys, iat, exp } = verdict.payload;
    const now = this.gate.nowSeconds();
    if (host !== url.host || typeof standing_handle !== 'string' || !/^[\w-]{16,128}$/.test(standing_handle) ||
        (status !== 'active' && status !== 'halted') || !Array.isArray(keys) || !keys.includes(keyid) ||
        keys.some(k => typeof k !== 'string' || !/^[\w-]{43}$/.test(k)) ||
        typeof iat !== 'number' || !Number.isSafeInteger(iat) || iat <= 0 || iat > now ||
        typeof exp !== 'number' || !Number.isSafeInteger(exp) || exp <= now) return null;
    const binding = { handle: standing_handle, keys, status, issued: iat, expires: exp } satisfies AgentBinding;
    // A lift should be visible without waiting for a cached halted statement to expire.
    if (status === 'active') {
      if (this.cache.size >= 1024) this.cache.delete(this.cache.keys().next().value!);
      this.cache.set(host, binding);
    }
    return binding;
  }
}
