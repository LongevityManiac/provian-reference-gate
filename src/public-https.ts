import { validateEgressTarget } from '@provian/agent-sdk';
import { request } from 'node:https';
import { isIP } from 'node:net';

// Only public, pinned destinations. No redirects, proxy, shared sockets or ambient credentials.
export async function publicHttps(url: URL, options: {
  headers?: Record<string, string>; body?: string; maxBytes?: number; timeoutMs?: number;
} = {}): Promise<Response> {
  const signal = AbortSignal.timeout(options.timeoutMs ?? 6000);
  const check = await validateEgressTarget(url.href);
  const ip = check.resolvedIps?.find(x => isIP(x) === 4) ?? check.resolvedIps?.[0];
  if (!check.ok || !ip || !isIP(ip) || url.hash) throw new Error('destination refused');
  return new Promise((resolve, reject) => {
    const req = request(url, {
      agent: false, signal, family: isIP(ip),
      lookup: (_host, _opts, done) => done(null, ip, isIP(ip)),
      method: options.body === undefined ? 'GET' : 'POST', headers: options.headers ?? {},
    }, res => {
      const chunks: Buffer[] = [];
      let bytes = 0;
      res.on('error', reject);
      res.on('data', (chunk: Buffer) => {
        bytes += chunk.length;
        if (bytes > (options.maxBytes ?? 65536)) { res.destroy(new Error('response too large')); return; }
        chunks.push(chunk);
      });
      res.on('end', () => {
        try {
          const headers = new Headers();
          for (const [key, value] of Object.entries(res.headers)) {
            if (value !== undefined) headers.set(key, Array.isArray(value) ? value.join(', ') : value);
          }
          resolve(new Response(bytes ? Buffer.concat(chunks) : null, { status: res.statusCode ?? 502, headers }));
        } catch (err) { reject(err); }
      });
    });
    req.on('error', reject);
    req.end(options.body);
  });
}
