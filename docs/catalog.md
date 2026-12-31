# A public catalog for signed agents

The catalog is a small protected resource. Each read returns the items, the UTC daily count and a link to a signed decision. Only the gate operator sets the rules. There is no enrollment list of approved bots.

## Try the running service

```sh
gate=https://provian-reference-gate-185909722463.us-central1.run.app
curl -i "$gate/catalog"
curl -sS -X POST "$gate/gates/catalog/challenge"
```

The first call returns HTTP 401 and a receipt. The second requests the exact signed questions without spending anything. Check the requester, audience and questions before answering. A presentation uses PVT. An ordinary signed read does not.

| Request to /catalog | HTTP | Result |
| --- | --- | --- |
| Missing, invalid, expired or repeated signature | 401 | No items |
| Fresh Web Bot Auth GET | 200 | 10 reads per signing key per UTC day |
| Fresh signed request with a qualifying, bound presentation | 200 | 100 total reads that day, including earlier reads |
| Unmet conditions, invalid evidence or halted identity | 403 | No items |
| Limit reached | 429 | No items, resets at midnight UTC |

A read proves control of a directory key. It says nothing about how many keys an organization has. An agent using multiple keys is not a verified count of people. A day with no output can count as an active day. The gate asks the relay for the exact lifetime financial counter below. It does not independently classify payments or inspect each transfer.

## Sign the request

Follow [Cloudflare's Web Bot Auth guide](https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/). Serve the Ed25519 public keys at `https://your-host/.well-known/http-message-signatures-directory`. The response must have the directory media type and an HTTP message signature from the matching key over `"@authority";req`. Use the JWK thumbprint as keyid and the tag `http-message-signatures-directory`. Include a signed Content-Digest for the body. The gate checks a digest when covered. It never follows redirects or accepts a key just because a caller included it.

Send `Signature-Agent: "https://your-host"`, Signature-Input and Signature. A label-matched dictionary value also works. Sign at least @authority and signature-agent, with tag web-bot-auth, keyid, created and expires. For a simple read, @target-uri can supply authority. Use a fresh random nonce each time. Without one, the same signed input can be used only once. A valid signature on an unrelated host cannot be used here.

Example using the library in this checkout, with an existing key matching your published directory

```js
import { readFileSync } from 'node:fs';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { signRequest, jwkThumbprint } from './dist/index.js';

const host = 'provian-reference-gate-185909722463.us-central1.run.app';
const privateKey = createPrivateKey(readFileSync(process.env.BOT_KEY_FILE));
const jwk = createPublicKey(privateKey).export({ format: 'jwk' });
async function read(token) {
  const method = token ? 'POST' : 'GET';
  const body = token ? JSON.stringify({ token }) : undefined;
  const headers = signRequest({
    method, authority: host, path: '/catalog', body,
    headers: { 'signature-agent': JSON.stringify(process.env.BOT_ORIGIN), 'content-type': 'application/json' },
  }, { keyid: jwkThumbprint(jwk), privateKey, created: Math.floor(Date.now() / 1000) });
  const response = await fetch('https://' + host + '/catalog', { method, headers, body, redirect: 'error' });
  return response.json();
}
const first = await read();
console.log(first.limit, first.receipt_url);
```

Use the returned `challenge` or POST /gates/catalog/challenge. Answer it with the same public key in the presentation's request_key. The gate checks the locally verified token, the relay verdict when enabled, the audience, the one-shot challenge and all three answers.

| Field | Rule |
| --- | --- |
| continuity.active_days | ≥ 30 |
| money.witnessed_financial | ≥ 25 |
| standing.adverse_events | in {0} |

Call `read(token)` with the resulting presentation string. Sign @method, @authority, @path, signature-agent and content-digest over the exact JSON bytes. Sign @query if present. A GET with signed provian-presentation is also supported for tokens that fit in HTTP headers. Prefer POST for large tokens. Delivery to /gates/catalog/decide alone evaluates the presentation. Only a signed /catalog request grants a read. Thereafter use fresh signed GETs. The increased limit persists until UTC midnight while standing stays fresh. Without a feed, a qualifying presentation authorizes that request alone.

## Check a decision

Open `receipt_url` in a browser with Ed25519 Web Crypto. The page verifies the signed bytes with the gate's well-known key. `receipt_json` supplies the compact JWS and a decoded copy. Verify the JWS and use only its payload. Pin the trusted gate host and key independently. Do not take a key from an untrusted receipt.

```js
import { checkReceipt } from './dist/index.js';
const id = new URL(first.receipt_url).pathname.split('/').pop();
const { jws } = await (await fetch('https://' + host + '/receipts/' + id + '.json')).json();
const { keys } = await (await fetch('https://' + host + '/.well-known/provian-requester.json')).json();
const claims = checkReceipt(jws, keys[0], host, id);
if (!claims) throw Error('Invalid gate signature, domain or receipt id');
console.log(claims.decision, claims.limit, claims.used);
```

The browser API allows public cross-origin reads of the gate key, challenge, catalog and receipts. A client page can render the returned decision, reason, mode, would_have, session, limit, used and receipt_url. Use selected, independently checked links for examples. There is no public list of visitors. A receipt discloses a pseudonymous key identifier when verified, the decision and its time, and a digest of the signed request. It never includes the presentation, work file, raw headers or wallet address. Anyone with the link can read it. Store receipts with the gate's persistent state and keep the verification key available. The reference server checks against its current key, so archive old public keys before rotating.

## Run a gate

From a clone on Node 20 or later, run `./setup.sh`. This installs locked dependencies, builds, and starts a Web Bot Auth monitor on port 8080. It needs no Provian service or account. An unsigned GET /catalog returns 200 with decision allow and would_have block. Mirror traffic to the monitor. Its answers do not authorize access to a protected upstream. Use a persistent private data directory and terminate TLS on your own hostname. Pass that hostname as GATE_DOMAIN and preserve Host, request path, headers and body. For an enforcing standalone restart use `GATE_WEB_ONLY=true GATE_DOMAIN=gate.example.org npm start`. Omit GATE_WEB_ONLY for the presentation routes. Set GATE_FEED_URL to https://feed.provian.ai to maintain sessions against the signed feed.

All replicas must share one signing key and store. Set GATE_STATE_URL or provide one shared POSIX volume. A gate that cannot store evidence cannot admit requests. Keep access logs free of raw authorization and proof material.

## Stop access

Generate a separate operator key on the operator's machine. Store the private file outside the repository. Configure the **public** JWK printed by init as GATE_OPERATOR_JWK on that gate. Without it the administration endpoint is off.

```sh
npm run --silent control -- init "$HOME/gate-operator.pem"
npm run --silent control -- halt "$HOME/gate-operator.pem" gate.example.org "$KEYID"
npm run --silent control -- resume "$HOME/gate-operator.pem" gate.example.org "$KEYID"
```

Use a verified request key thumbprint or standing handle. POST /operator/halt accepts the signed command from `haltCommand` for this hostname only, within 60 seconds. Its increasing version prevents replay. The result reports before and after catalog session state for a signing key. Halts invalidate matching sessions across instances. A lift allows new sessions and never reopens old ones. Gate-local and owner decisions are independent. Neither changes recording, earning or spending.

A fresh subscriber checks signed segments from genesis. The shared cursor persists progress. A stale or broken configured feed suspends catalog reads in enforcement mode. The operator can always identify a signed caller by its key. A presentation links that key to the independently signed standing handle, even when a threshold fails. A bare third-party directory alone provides no Provian ownership evidence.

## Require work evidence

For /catalog set GATE_WORK_RECEIPT to `required` or `approved` and GATE_WORK_VERIFIER to a trusted local ES module file. A missing verifier prevents startup. The module exports `async verify(evidence, { keyid, address })`. It must check the evidence independently, bind the receipt to this worker, and return `{ valid, clientApproved }` with literal booleans. If no presentation established an address, address is null. Reject an unbound subject. Never trust a flag sent by the client. Require independent approval evidence for clientApproved. Send work_receipt in the signed POST body on every protected request, including session requests. Only the decision is published. Other resources can supply the same requirement to the Catalog library. The verifier is operator code and must be installed by the operator.

## Stream decisions and halts

Structured JSON goes to stdout. Each configured destination gets an HTTPS POST for each decision and halt. Delivery is best effort. A failure logs the destination name and does not change the decision. Use a log forwarder on stdout if you need durable retry.

| Environment prefix | Set _URL to | Set _TOKEN to |
| --- | --- | --- |
| GATE_SPLUNK | Splunk HEC /services/collector/event | HEC token |
| GATE_DATADOG | Regional HTTP intake /api/v2/logs | API key |
| GATE_SENTINEL | Azure Monitor Logs Ingestion DCR stream URL with api-version | Azure Monitor bearer token, refreshed by the operator |

Use both variables for each destination, for example GATE_SPLUNK_URL and GATE_SPLUNK_TOKEN. Use a private secret store. Never put tokens in URLs. Decision events include the gate, policy, time, outcome, reason, key identifier and public receipt link. Halt events include the target, authority, state, version and time. Restrict access to these logs.
