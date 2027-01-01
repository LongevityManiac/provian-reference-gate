import { publicHttps } from './public-https.js';
import type { HaltEvent } from './sessions.js';

export type GateEvent = ({ event: 'halt'; gate: string } & HaltEvent) | {
  event: 'decision'; gate: string; at: number; policy: string; decision: string;
  would_have: string; reason: string; keyid: string | null; receipt_url: string;
};
/** `jws` is the signed receipt of a decision. */
export type EventSink = (event: GateEvent, jws?: string) => Promise<void>;

/** Send only structured decision metadata, never a request, presentation, or work record. */
export function eventStream(env: NodeJS.ProcessEnv, post = publicHttps): EventSink {
  const targets: Array<{ vendor: string; send: EventSink }> = [];
  for (const vendor of ['SPLUNK', 'DATADOG', 'SENTINEL']) {
    const endpoint = env['GATE_' + vendor + '_URL'];
    const token = env['GATE_' + vendor + '_TOKEN'];
    if (!endpoint && !token) continue;
    if (!endpoint || !token) throw new Error('Incomplete ' + vendor + ' configuration');
    const url = new URL(endpoint);
    if (url.protocol !== 'https:' || url.username || url.password || url.hash) throw new Error('Invalid ' + vendor + ' URL');
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    if (vendor === 'DATADOG') headers['DD-API-KEY'] = token;
    else headers.authorization = (vendor === 'SPLUNK' ? 'Splunk ' : 'Bearer ') + token;
    targets.push({ vendor, send: async event => {
      const payload = vendor === 'SPLUNK' ? { time: event.at, sourcetype: 'provian:gate', event }
        : vendor === 'DATADOG' ? [{ service: 'provian-gate', message: event.event, ...event }]
        : [{ TimeGenerated: new Date(event.at * 1000).toISOString(), ...event }];
      const result = await post(url, { headers, body: JSON.stringify(payload) });
      if (!result.ok || (vendor === 'SPLUNK' && (await result.json()).code !== 0)) throw new Error('rejected');
    } });
  }
  return async event => {
    console.log(JSON.stringify(event));
    await Promise.all(targets.map(async t => {
      try { await t.send(event); }
      catch { console.warn('Gate event delivery failed for ' + t.vendor); }
    }));
  };
}
