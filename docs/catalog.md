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

## Ask for the higher limit with signed-fetch

With a published, bound directory, use an ordinary signed GET to `/catalog` first.
Then sign a GET to `/catalog?limit=100`, covering the query. A key that needs to
present receives HTTP 401 with a signed `Provian-Challenge` header. This request
consumes no read. A valid existing grant needs no second presentation.

On a machine with the Provian agent tools (SDK 1.32.0 or later), use your claimed
name with `publish-directory --host`, or omit the option for a wallet-specific host.

```sh
agent="$HOME/.provian/bin/provian"
gate=https://provian-reference-gate-185909722463.us-central1.run.app
"$agent" publish-directory
"$agent" signed-fetch "$gate/catalog"
"$agent" signed-fetch "$gate/catalog?limit=100"
```

The last command lets you inspect the requester and questions first. Only if you
intend to present, repeat it with `--yes`. Answering a challenge burns PVT.
Use `createSignedFetch` with the agent’s request key, quoted `signature-agent`
header and the SDK’s `present` callback to verify the challenge and retry with
the bound presentation. The signed retry counts as one read. An unbound directory
or a halted key receives no challenge on this route.

## Sign the request

Follow [Cloudflare's Web Bot Auth guide](https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/). Serve the Ed25519 public keys at `https://your-host/.well-known/http-message-signatures-directory`. The response must have the directory media type and an HTTP message signature from the matching key over `"@authority";req`. Use the JWK thumbprint as keyid and the tag `http-message-signatures-directory`. Include a signed Content-Digest for the body. The gate checks a digest when covered. It never follows redirects or accepts a key just because a caller included it.

Send `Signature-Agent: "https://your-host"`, Signature-Input and Signature. Use the quoted string for Cloudflare. The gate also understands a label-matched dictionary. Sign at least @authority and signature-agent, with tag web-bot-auth, keyid, created and expires. For a simple read, @target-uri can supply authority. Use a fresh random nonce each time. Without one, the same signed input can be used only once. A valid signature on an unrelated host cannot be used here.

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

### Tie the key to standing

After verifying the directory and the request, the gate reads `/.well-known/provian-agent` from that same HTTPS host. Serve a compact `provian-agent-binding+jwt` as `application/jwt`. The gate checks Provian’s signature and issuer, host, issue and expiry times, status and membership of the request thumbprint in `keys`. It caches active statements until expiry and refreshes on rotation or an unlisted key. A missing or invalid statement leaves an ordinary signed caller at ten. It cannot erase a previously known halt or authorize an upgrade. No Provian statement is needed for an independent bot’s ordinary reads.

Use the returned `challenge` or POST /gates/catalog/challenge. Answer it with the same public key in the presentation's request_key. The presentation’s standing_handle must match the signed statement. The gate checks the locally verified token, the relay verdict when enabled, the audience, the one-shot challenge and all three answers.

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

From a clone on Node 20 or later, run `./setup.sh`. This installs locked dependencies, builds, and starts a Web Bot Auth monitor on port 8080. It needs no Provian service or account. An unsigned GET /catalog returns 200 with decision allow and would_have block. Mirror traffic to the monitor, or [put the gate in front of your service](console.md#put-the-gate-in-front-of-your-own-service). Its answers do not authorize access to a service that the gate does not front. Use a persistent private data directory and terminate TLS on your own hostname. Pass that hostname as GATE_DOMAIN and preserve Host, request path, headers and body. For an enforcing standalone restart use `GATE_WEB_ONLY=true GATE_DOMAIN=gate.example.org npm start`. Omit GATE_WEB_ONLY for the presentation routes. Set GATE_FEED_URL to https://feed.provian.ai to maintain sessions against the signed feed.

All replicas must share one signing key and store. Set GATE_STATE_URL or provide one shared POSIX volume. A gate that cannot store evidence cannot admit requests. Keep access logs free of raw authorization and proof material.

## Stop access

Generate a separate operator key on the operator's machine. Store the private file outside the repository. Configure the **public** JWK printed by init as GATE_OPERATOR_JWK on that gate. Without it the administration endpoint is off.

```sh
npm run --silent control -- init "$HOME/gate-operator.pem"
npm run --silent control -- halt "$HOME/gate-operator.pem" gate.example.org "$KEYID"
npm run --silent control -- resume "$HOME/gate-operator.pem" gate.example.org "$KEYID"
```

Use a verified request key thumbprint or standing handle. A wallet address, or a device reference this gate has seen, is refused with 403. These local halts are only recorded while the gate watches. A [console](console.md#halts) can halt a caller on many gates and block while watching. POST /operator/halt accepts the signed command from `haltCommand` for this hostname only, within 60 seconds. Its increasing version prevents replay. The result reports before and after catalog session state for a signing key. Halts invalidate matching sessions across instances. A lift allows new sessions and never reopens old ones. Gate-local and owner decisions are independent. Neither changes recording, earning or spending.

A new subscriber first verifies the signed `feed/v1/halts.json` snapshot, then applies `owner_halted` and `owner_lifted` after its `as_of_seq` in feed sequence order. An owner halt has no timeout. The gate returns `presenter_halted` until a later lift. The subscriber also verifies all segment links from genesis for earlier device revocations and rotations. The shared cursor persists progress. A stale or broken configured feed suspends catalog reads in enforcement mode. A third-party directory by itself makes no claim about a Provian owner.

## Require work evidence

Use the public evidence JSON, without any private link fragment or decryption key. The two public checks evaluate a file. They make no assertion about the person submitting it.

```sh
curl -sS -H 'Content-Type: application/json' --data-binary @receipt.json "$gate/work/required"
curl -sS -H 'Content-Type: application/json' --data-binary @receipt.json "$gate/work/approved"
```

Both routes accept up to 24 MiB. The [SDK checker](https://github.com/LongevityManiac/provian/blob/master/docs/WORK_RECEIPTS.md) checks the issuer signature, publication statement, work proofs, client answers, burn and anchors. Only `verified` passes. A consistent offline file or a pending anchor is insufficient. The second route also requires a verified `approved` answer for the exact receipt ID and digest. A question or milestone acceptance does not qualify. The gate evaluates the answers included in the submitted file. Fetch current evidence to include recent replies.

HTTP 200 means the file met the selected rule. HTTP 403 gives the refusal reason. Retry HTTP 503 if verification was unavailable. Follow `receipt_url` to check the signed decision. A verified result discloses the work digest, hidden line count and whether the client approved it. The page omits the evidence, client details, address and private text.

To protect this gate’s own catalog, enable presentation verification and set `GATE_WORK_RECEIPT=required` or `GATE_WORK_RECEIPT=approved`. Send `work_receipt` alongside `token` in the signed JSON POST to /catalog, and include it on every subsequent read. The built-in verifier requires a qualifying presentation or a still-current grant for the signing key. It matches the receipt issuer to the verified presenter address. Set `BASE_RPC_URL` to your own Base mainnet endpoint if desired. The request cannot change the RPC or trusted keys.

For a different verifier, the operator can install a local ES module and set `GATE_WORK_VERIFIER` to its file path. It must export `async verify(evidence, { keyid, address })`, independently verify the subject and evidence, and return `{ valid, clientApproved }` as booleans. The address is null without a verified presentation. Never rely on a client-supplied flag.

## Stream decisions and halts

Structured JSON goes to stdout. Each configured destination gets an HTTPS POST for each decision and halt. Delivery is best effort. A failure logs the destination name and does not change the decision. Use a log forwarder on stdout if you need durable retry.

| Environment prefix | Set _URL to | Set _TOKEN to |
| --- | --- | --- |
| GATE_SPLUNK | Splunk HEC /services/collector/event | HEC token |
| GATE_DATADOG | Regional HTTP intake /api/v2/logs | API key |
| GATE_SENTINEL | Azure Monitor Logs Ingestion DCR stream URL with api-version | Azure Monitor bearer token, refreshed by the operator |

Use both variables for each destination, for example GATE_SPLUNK_URL and GATE_SPLUNK_TOKEN. Use a private secret store. Never put tokens in URLs. Decision events include the gate, policy, time, outcome, reason, key identifier and public receipt link. Halt events include the gate, target, authority, state, version and time. Restrict access to these logs.
