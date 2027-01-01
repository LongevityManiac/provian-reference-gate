/**
 * AN EXAMPLE CONSOLE — the other end of `gate-console-v1`, small enough to read. It keeps everything
 * in memory and its admin route has no login, so it listens on this machine only. Not for production.
 *
 *   node dist/examples/console.js          prints a one-time code and listens on 127.0.0.1:8099
 *   curl 127.0.0.1:8099/admin/<gate_id>    what the gate reported
 *   curl 127.0.0.1:8099/admin/<gate_id> -d '{"rules":{"mode":"enforce"},"halts":[{"target":"<keyid>","halted":true}]}'
 */
import { randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { pathToFileURL } from 'node:url';
import { CONSOLE_TYP, generateGateKey, isTarget, jwkThumbprint, parseRules, signConsoleMessage, verifyEnrol, verifyEvent, verifyEvents, verifySync,
  type ConsoleDocument, type ConsoleHalt, type ConsoleJwk, type GateKey, type GateRules, type SyncRequest } from '../index.js';

export interface GateRow {
  id: string; domain: string; jwk: ConsoleJwk; version: number; rules: GateRules; halts: Map<string, ConsoleHalt>;
  seen?: SyncRequest; events: Map<string, Record<string, unknown>>; extra: Pick<ConsoleDocument, 'next_jwk' | 'end'>;
}

export class ExampleConsole {
  /** Each code, and the gate that used it. */
  readonly codes = new Map<string, string | null>();
  readonly gates = new Map<string, GateRow>();
  constructor(public key: GateKey = generateGateKey()) {}

  newCode(): string { const code = randomBytes(16).toString('hex'); this.codes.set(code, null); return code; }

  /** Change what a gate is told. Every change is a new version. Halt versions are milliseconds, so they only grow. */
  set(id: string, change: { rules?: GateRules; halts?: { target: string; halted: boolean }[] }): void {
    const gate = this.gates.get(id)!;
    if (change.rules) gate.rules = change.rules;
    for (const h of change.halts ?? []) gate.halts.set(h.target, { ...h, version: Math.max(Date.now(), (gate.halts.get(h.target)?.version ?? 0) + 1) });
    gate.version++;
  }

  private sign(typ: string, payload: object): [number, string] {
    return [200, signConsoleMessage(typ, payload, { kid: this.key.kid, privateKey: this.key.privateKeyPem })];
  }

  answer(path: string, body: string): [status: number, body: string] {
    if (path === '/enrol') {
      const m = verifyEnrol(body);
      if (!m) return [400, '{"error":"invalid_message"}'];
      const owner = this.codes.get(m.code);
      const id = 'gate_' + jwkThumbprint(m.jwk);
      if (owner === undefined) return [403, '{"error":"code_unknown"}'];
      if (owner !== null && owner !== id) return [409, '{"error":"code_used"}'];
      this.codes.set(m.code, id);
      if (!this.gates.has(id)) this.gates.set(id, { id, domain: m.gate, jwk: m.jwk, version: 1, rules: {}, halts: new Map(), events: new Map(), extra: {} });
      return this.sign(CONSOLE_TYP.enrolled, { v: 1, gate_id: id, console_jwk: this.key.publicJwk, poll_seconds: 5, nonce: m.nonce });
    }
    // The id only finds the key. The signature is what counts.
    let id = '';
    try { id = JSON.parse(Buffer.from(body.split('.')[1] ?? '', 'base64url').toString()).gate_id; } catch { /* refused below */ }
    const gate = this.gates.get(id);
    if (!gate) return [404, '{"error":"gate_unknown"}'];
    if (path === '/sync') {
      const m = verifySync(body, gate.jwk);
      if (!m) return [401, '{"error":"invalid_message"}'];
      gate.seen = m;
      return this.sign(CONSOLE_TYP.document, { v: 1, gate_id: id, nonce: m.nonce, version: gate.version, issued_at: Math.floor(Date.now() / 1000),
        rules: gate.rules, halts: [...gate.halts.values()], ...gate.extra });
    }
    const m = verifyEvents(body, gate.jwk);
    if (!m) return [401, '{"error":"invalid_message"}'];
    for (const jws of m.events) { const e = verifyEvent(jws, gate.jwk, gate.domain); if (e) gate.events.set(e.id, e.claims); }
    return [200, '{}'];
  }

  readonly handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    let body = '';
    for await (const chunk of req) body += chunk;
    const gate = this.gates.get(/^\/admin\/(\w[\w-]*)$/.exec(req.url ?? '')?.[1] ?? '');
    let [status, text] = gate ? [200, ''] : req.method === 'POST' ? this.answer(req.url ?? '', body) : [404, '{}'];
    if (gate) try {
      const change = body ? JSON.parse(body) : null;
      if (change && ((change.rules && !parseRules(change.rules)) || !(change.halts ?? []).every((h: ConsoleHalt) => isTarget(h.target)))) throw new Error('invalid rules or target');
      if (change) this.set(gate.id, change);
      text = JSON.stringify({ version: gate.version, rules: gate.rules, halts: [...gate.halts.values()], seen: gate.seen, events: [...gate.events.values()].slice(-20) }, null, 2);
    } catch (err) { [status, text] = [400, JSON.stringify({ error: String(err) })]; }
    res.writeHead(status).end(text);
  };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const app = new ExampleConsole();
  createServer((req, res) => void app.handle(req, res)).listen(8099, '127.0.0.1', () => console.log(`http://127.0.0.1:8099  code ${app.newCode()}`));
}
