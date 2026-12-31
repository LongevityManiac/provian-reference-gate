import { test } from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { runInNewContext } from 'node:vm';
import { Gate, generateGateKey } from '../gate.js';
import { PublicReceipts, receiptPage } from '../public-receipt.js';
import { createMemoryGateStateStore } from '../state-store.js';

test('the browser verifies signed claims before displaying halt, lift and ordinary decisions', async () => {
  const gate = Gate.webOnly({ domain: 'gate.example.org', key: generateGateKey() });
  const receipts = new PublicReceipts(gate, createMemoryGateStateStore(), async () => {});
  for (const [reason, title] of [['halt_applied', 'Agent halted'], ['halt_lifted', 'Agent halt lifted'],
    ['signature_verified', 'Allowed'], ['bad_signature', 'Refused']] as const) {
    const decision = reason === 'bad_signature' ? 'block' : 'allow';
    const { receipt_url } = await receipts.issue({ reason, mode: 'enforce', decision, would_have: decision,
      policy: reason.startsWith('halt_') ? 'operator' : 'catalog', keyid: null });
    const location = new URL(receipt_url);
    const receipt = (await receipts.read(location.pathname.split('/').pop()!))!;
    const script = receiptPage.split('<script type="module">')[1]!.split('</script>')[0]!;
    for (const tamper of [false, true]) {
      const els: Record<string, { textContent?: string }> = {};
      const document = { getElementById: (id: string) => els[id] ??= {} };
      const fetch = async (url: string) => Response.json(url.startsWith('/.well-known') ? gate.wellKnownDocument() :
        { jws: receipt.jws + (tamper ? 'AA' : ''), claims: { decision: 'allow' } });
      await runInNewContext('(async()=>{' + script + '})()', { document, location, fetch, crypto: webcrypto, TextDecoder, atob, TextEncoder });
      assert.equal(els.title?.textContent, tamper ? undefined : title);
      assert.match(els.status!.textContent!, tamper ? /Could not verify/ : /Signature verified/);
    }
  }
});
