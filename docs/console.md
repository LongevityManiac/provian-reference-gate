# Connect a gate to a console

`gate-console-v1` lets one console set the rules of many gates, halt a caller on all of them, and
collect their signed decisions. Any console can implement it. [A small one](../src/examples/console.ts)
is included for development.

The gate calls the console over HTTPS. The console never calls the gate, so the gate needs no open
port for it. Both sides sign every message. The console can only make a gate stricter than its local
settings, and can never set or change the service behind it.

## Connect

Get a one-time code from your console, then start the gate with both variables:

```sh
GATE_CONSOLE_URL=https://console.example.com/gate GATE_CONSOLE_CODE=<code> npm start
```

The gate enrols with its own key, pins the console's key in its state store and logs both. After that
the code is not needed. Replicas share the enrolment through the store.

To leave, run this with the gate's own environment, then start the gate without `GATE_CONSOLE_URL`:

```sh
npm run --silent control -- disconnect
```

In a container use `docker exec <container> node dist/control.js disconnect`. The console's rules and
halts stop applying at the next poll. No code works twice, also not an older one. To change consoles,
disconnect and start with the new address and code.

A disconnect also stands against an enrolment under way, whose code is then spent. A gate that starts
later with an unused code does connect.

| Variable | Default | Meaning |
|---|---|---|
| `GATE_CONSOLE_URL` | unset | Where the console is. `https`, or `http` on this machine |
| `GATE_CONSOLE_CODE` | unset | The one-time code. Needed once |
| `GATE_CONSOLE_HALTS` | `enforce` | `watch`: a console halt is recorded but does not block while the gate only watches |
| `GATE_RULES` | defaults below | Local rules as JSON, without `mode`. This is the floor |

## Rules

Rules are JSON. Every field is optional.

```json
{
  "mode": "enforce",
  "require_signature": true,
  "limits": { "signed_per_day": 10, "record_per_day": 100 },
  "record": { "min_acts": 25, "min_active_days": 30 },
  "blocked": ["<key thumbprint or standing handle>"],
  "allowed": ["<key thumbprint or standing handle>"]
}
```

| Field | Values | Meaning | With the local value |
|---|---|---|---|
| `mode` | `watch`, `enforce` | Record only, or refuse | The stricter |
| `require_signature` | boolean | `false` admits callers that send no signature at all. A bad signature is still refused | `true` wins |
| `limits.signed_per_day` | 0 to 1,000,000 | Reads per key per UTC day | The lower |
| `limits.record_per_day` | 0 to 1,000,000 | The same, with a qualifying record. Never less than `signed_per_day` in effect | The lower |
| `record.min_acts` | 0 to 1,000,000 | Witnessed financial actions | The higher |
| `record.min_active_days` | 0 to 1,000,000 | Active days | The higher |
| `blocked` | up to 1,000 targets | Refused | Both lists |
| `allowed` | up to 1,000 targets | When present, everyone else is refused | Targets in both lists |

An absent field leaves the local value. The local values are the defaults shown, unless `GATE_RULES`
changes them, so a console cannot raise 10 reads a day to 50. To allow that, raise it locally:

```sh
GATE_RULES='{"limits":{"signed_per_day":1000,"record_per_day":10000}}'
```

A gate started in watch mode can be raised to enforce by the console and brought back. A gate started
in enforce mode stays there. The rules cover `/catalog` and the [upstream](#put-the-gate-in-front-of-your-own-service),
which share one daily count. Other presentation policies keep their own settings.

A record counts for the mode and the `record` rule it was presented under. Change either one, or start or
stop using a console or `GATE_RULES`, and callers present again to get the higher limit that day.

An unknown field refuses the rules. The gate keeps the last good ones and reports the problem. New halts
in the same document [still apply](#halts).

### Targets

A target is a request-key thumbprint, which is the `keyid` in every receipt, or a standing handle. It
is 16 to 128 characters of `A-Z a-z 0-9 _ -`. Wallet addresses are refused. So is a device reference
that has been presented to this gate. One it has never seen looks exactly like a handle, so it is
accepted and matches nobody. A target accepted once stays accepted, so that it can be lifted.

A gate with `GATE_WEB_ONLY=true` never learns handles. There a handle matches nobody, and the gate cannot
report it. Use the thumbprint.

## Halts

A halt stops a caller until an explicit lift.

- A console halt blocks **even while the gate is only watching**, because someone ordered it. Set
  `GATE_CONSOLE_HALTS=watch` on the gate to only record it. That changes nothing while the gate enforces.
- **Operator and owner halts do not block while the gate only watches.** They are recorded, as without a
  console. Enforce, or send the halt from the console.
- A halt names a signing caller. While the gate only watches, a caller that stops signing, or whose
  signature does not verify, is let through like any other. Enforce with signatures required to keep it out.
- **A halt on a handle reaches only the keys this gate has tied to it.** The caller's own host names its
  handle. Until this gate has seen that, a caller that withholds it passes with its key, also while the
  gate enforces. Halt the key's thumbprint too, or list who may enter with `allowed`.
- Console, operator and owner halts are separate. Lifting one leaves the others.
- Leaving a halt out of a document does not lift it. Send `"halted": false`.
- A halt does not wait for a correction. When a newer document is refused only for its rules or its
  halts, each well-formed entry with `"halted": true` still applies at once. Of more than 1,000, the newest
  do. The lifts and rules do not, and `version_applied` stays.
- A watching gate that cannot read its store lets callers through as before, except a signed caller
  whose halt it cannot check. That caller gets `503`.
- A lift never reopens a session that the halt ended.
- Each change to a target needs a higher `version`. Unix time in milliseconds works.

## When something fails

| Event | The gate |
|---|---|
| The console is down or unreachable | Keeps the last verified rules and halts, also after a restart |
| A document does not verify, is older, or reuses a version | Keeps the last good one and reports `problem` |
| Only the rules or a halt in a document are refused | The same, but applies its other halts |
| The admission log cannot take a change of mode | Stays in its mode, applies the other rules and the halts, reports `mode_change_failed` and tries again at every poll. At start it exits instead |
| The console ends the enrolment | Keeps the last rules and halts, and says so in its log. Later events are neither queued nor counted |
| The events queue passes 10,000 | Drops the oldest and reports the count |
| The gate is told to stop with `SIGTERM` | Finishes requests and sends their events and the queued ones. Both share five seconds, then the rest is cut off |
| The gate crashes or is killed | Loses the events still queued, and no count shows it. The queue is in memory. The receipts stay in the gate's store |

Decisions never wait for the console, and a console that is slow to take events does not delay halts. On
a host that freezes timers between requests, the gate syncs when a request arrives after two missed
polls, and at least 20 seconds. Requests wait for that sync for one second at most.

## Messages

The gate sends `POST` with `Content-Type: application/jwt` to three paths under `GATE_CONSOLE_URL`. It
follows no redirects and waits six seconds.

| Path | Body `typ` | Answer |
|---|---|---|
| `/enrol` | `gate-console-enrol+jwt` | `200` with `gate-console-enrolled+jwt` |
| `/sync` | `gate-console-sync+jwt` | `200` with `gate-console-document+jwt` |
| `/events` | `gate-console-events+jwt` | Any `2xx`. The body is ignored |

Every message is a compact JWS: `base64url(header) + "." + base64url(payload) + "." + base64url(signature)`,
without padding. The header is `{"alg":"EdDSA","kid":"…","typ":"…"}`. The signature is Ed25519 over the
ASCII bytes before the second dot. Verify those bytes as received, so no canonical JSON is needed.
Check `typ` and `kid`. Times are Unix seconds. An unknown payload field refuses the message. A nonce is
16 to 128 characters of `A-Z a-z 0-9 _ -`.

### Enrol

```json
{ "v": 1, "code": "…", "gate": "gate.example.com", "jwk": { "kty": "OKP", "crv": "Ed25519", "x": "…", "kid": "…" }, "nonce": "…", "at": 1800000000 }
```

Verify the signature with the `jwk` in the message and refuse an `at` more than 300 seconds away. Bind
the code to that key. The same code from the same key gets the same answer. Refuse it from any other
key. The code proves which account the gate belongs to. To prove that it also serves the `gate`
hostname, compare the key with `https://<gate>/.well-known/provian-requester.json`.

```json
{ "v": 1, "gate_id": "…", "console_jwk": { "kty": "OKP", "crv": "Ed25519", "x": "…", "kid": "…" }, "poll_seconds": 15, "nonce": "…" }
```

Sign it with `console_jwk` and repeat the nonce. `gate_id` is 1 to 200 characters. `poll_seconds` is 5
to 300, or absent for 15.

### Sync

The gate sends this at start and at every poll. It is also the heartbeat.

```json
{
  "v": 1, "gate_id": "…", "nonce": "…", "at": 1800000000, "console_kid": "…",
  "version_applied": 3, "gate_version": "1.4.0", "mode": "watch",
  "floor": { "mode": "watch", "limits": { "signed_per_day": 10, "record_per_day": 100 }, "record": { "min_acts": 25, "min_active_days": 30 } },
  "routes": ["/catalog", "/api/"], "halts": "enforce", "dropped_events": 0, "problem": "rules_malformed"
}
```

`mode` is in effect now and `floor` is the local rules. `halts` is `watch` when the gate opted out.
`dropped_events` counts since the process started. `problem` is present only when the last document was
refused or its mode is not in effect yet. Answer with a document, signed by the key named in `console_kid`:

```json
{ "v": 1, "gate_id": "…", "nonce": "…", "version": 4, "issued_at": 1800000000, "rules": {}, "halts": [{ "target": "…", "halted": true, "version": 1800000000000 }] }
```

- `nonce` repeats the one in the request. An answer counts once.
- `version` starts at 1 and rises with every change to `rules` or `halts`. Until something changes, send
  the same version and the same content.
- `halts` has up to 1,000 entries, one per target. Keep a lifted target in it, with `halted: false`,
  until `version_applied` shows that the gate has it.
- `next_jwk`, optional, replaces the pinned key. Every later answer must be signed with it. Send it
  until `console_kid` names it.
- `end: true`, optional, ends the enrolment after the document is applied.

| `problem` | Cause |
|---|---|
| `jws_malformed`, `jws_unsupported_alg`, `jws_wrong_typ`, `jws_unknown_kid`, `jws_bad_signature` | The signature or its header |
| `jws_issuer_mismatch` | The payload has an `iss`. Leave it out |
| `wrong_gate`, `wrong_nonce` | The answer is for another gate or another request |
| `older_version`, `version_reused` | `version` went back, or has different content |
| `document_malformed`, `rules_malformed`, `halts_malformed` | An unknown field or a value out of range |
| `halt_version_reused` | A halt changed without a higher `version` |
| `target_is_a_device` | A target is a device reference |
| `mode_change_failed` | The document is applied except for its `mode`, which the gate could not record |

### Events

```json
{ "v": 1, "gate_id": "…", "at": 1800000000, "events": ["<JWS>", "<JWS>"] }
```

Up to 100 per batch. Each is signed by the gate's key and has an `id`. A batch can arrive twice, so
store by `id`.

- `gate-decision+jwt` is the decision receipt, the same one the gate serves at `/receipts/<id>.json`.
- `gate-halt+jwt` is a halt or lift from any source:
  `{ "gate", "source": "console|operator|owner", "target", "halted", "version", "at", "id" }`.

The gate never sends its admission log, presentations or request headers.

### Status codes

| Status | `/enrol` | `/sync` | `/events` |
|---|---|---|---|
| `400`, `413` | Gives up until restarted | Retries at the next poll | Drops the batch and counts it |
| Other `4xx` | Gives up until restarted. `403` for an unknown code and `409` for a used one are customary | Retries | Retries |
| `429`, `5xx`, no answer | Retries at the next poll | Retries | Retries |

The gate logs up to 200 characters of a refusal.

## Worked example

The gate's private key is 32 bytes of `01` and the console's is 32 bytes of `02`. Ed25519 is
deterministic, so signing the same bytes gives the same signature. The tests verify these lines.

Enrol:

```text
{"v":1,"code":"example-code","gate":"gate.example.com","jwk":{"kty":"OKP","crv":"Ed25519","x":"iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w","kid":"gate-key-1"},"nonce":"AAAAAAAAAAAAAAAAAAAAAA","at":1800000000}

eyJhbGciOiJFZERTQSIsImtpZCI6ImdhdGUta2V5LTEiLCJ0eXAiOiJnYXRlLWNvbnNvbGUtZW5yb2wrand0In0.eyJ2IjoxLCJjb2RlIjoiZXhhbXBsZS1jb2RlIiwiZ2F0ZSI6ImdhdGUuZXhhbXBsZS5jb20iLCJqd2siOnsia3R5IjoiT0tQIiwiY3J2IjoiRWQyNTUxOSIsIngiOiJpb2pqM1hRSjhaWDlVdHN0UExwZGNzcG5DYjhkbEJJYjgzU0lBYlFQYjF3Iiwia2lkIjoiZ2F0ZS1rZXktMSJ9LCJub25jZSI6IkFBQUFBQUFBQUFBQUFBQUFBQUFBQUEiLCJhdCI6MTgwMDAwMDAwMH0.X6D0uWiQK_c5OEDuboUEGQZmifvPNFKgDJ567TBe-BXVe6-DmLH8fJyOzQp7SpgW7Mz4DVpxfhxwQfzMpv1nAQ
```

Answer:

```text
{"v":1,"gate_id":"gate_1","console_jwk":{"kty":"OKP","crv":"Ed25519","x":"gTl3Dqh9F19Wo1Rmw0x-zMuNipG07jeiXfYPW4_Js5Q","kid":"console-key-1"},"poll_seconds":15,"nonce":"AAAAAAAAAAAAAAAAAAAAAA"}

eyJhbGciOiJFZERTQSIsImtpZCI6ImNvbnNvbGUta2V5LTEiLCJ0eXAiOiJnYXRlLWNvbnNvbGUtZW5yb2xsZWQrand0In0.eyJ2IjoxLCJnYXRlX2lkIjoiZ2F0ZV8xIiwiY29uc29sZV9qd2siOnsia3R5IjoiT0tQIiwiY3J2IjoiRWQyNTUxOSIsIngiOiJnVGwzRHFoOUYxOVdvMVJtdzB4LXpNdU5pcEcwN2plaVhmWVBXNF9KczVRIiwia2lkIjoiY29uc29sZS1rZXktMSJ9LCJwb2xsX3NlY29uZHMiOjE1LCJub25jZSI6IkFBQUFBQUFBQUFBQUFBQUFBQUFBQUEifQ.mzzYNufqzOMOToofjGAyCE2v6-xbyQ4Jjh2P7Q5oeFqyMUfLhSJT9cKFrLPLjmifaNIJuE41eLqt_fFCsk4VCw
```

Sync:

```text
{"v":1,"gate_id":"gate_1","nonce":"BBBBBBBBBBBBBBBBBBBBBB","at":1800000000,"console_kid":"console-key-1","version_applied":3,"gate_version":"1.4.0","mode":"watch","floor":{"mode":"watch","limits":{"signed_per_day":10,"record_per_day":100},"record":{"min_acts":25,"min_active_days":30}},"routes":["/catalog","/api/"],"halts":"enforce","dropped_events":0}

eyJhbGciOiJFZERTQSIsImtpZCI6ImdhdGUta2V5LTEiLCJ0eXAiOiJnYXRlLWNvbnNvbGUtc3luYytqd3QifQ.eyJ2IjoxLCJnYXRlX2lkIjoiZ2F0ZV8xIiwibm9uY2UiOiJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCIiwiYXQiOjE4MDAwMDAwMDAsImNvbnNvbGVfa2lkIjoiY29uc29sZS1rZXktMSIsInZlcnNpb25fYXBwbGllZCI6MywiZ2F0ZV92ZXJzaW9uIjoiMS40LjAiLCJtb2RlIjoid2F0Y2giLCJmbG9vciI6eyJtb2RlIjoid2F0Y2giLCJsaW1pdHMiOnsic2lnbmVkX3Blcl9kYXkiOjEwLCJyZWNvcmRfcGVyX2RheSI6MTAwfSwicmVjb3JkIjp7Im1pbl9hY3RzIjoyNSwibWluX2FjdGl2ZV9kYXlzIjozMH19LCJyb3V0ZXMiOlsiL2NhdGFsb2ciLCIvYXBpLyJdLCJoYWx0cyI6ImVuZm9yY2UiLCJkcm9wcGVkX2V2ZW50cyI6MH0.T4TmvZ5dARAvMRQ6Yxi_hMAU0CCv7fI3nMqjzxHVF1u6smkeihfA3MzaXgAXloZvFE2zATUuqVcDUiQz68zvBQ
```

Document:

```text
{"v":1,"gate_id":"gate_1","nonce":"BBBBBBBBBBBBBBBBBBBBBB","version":4,"issued_at":1800000000,"rules":{"mode":"enforce","limits":{"signed_per_day":5}},"halts":[{"target":"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k","halted":true,"version":1800000000000}]}

eyJhbGciOiJFZERTQSIsImtpZCI6ImNvbnNvbGUta2V5LTEiLCJ0eXAiOiJnYXRlLWNvbnNvbGUtZG9jdW1lbnQrand0In0.eyJ2IjoxLCJnYXRlX2lkIjoiZ2F0ZV8xIiwibm9uY2UiOiJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCIiwidmVyc2lvbiI6NCwiaXNzdWVkX2F0IjoxODAwMDAwMDAwLCJydWxlcyI6eyJtb2RlIjoiZW5mb3JjZSIsImxpbWl0cyI6eyJzaWduZWRfcGVyX2RheSI6NX19LCJoYWx0cyI6W3sidGFyZ2V0Ijoia1ByS19xbXhWV2FZVkE5d3dCRjZJdW8zdlZ6ejdUeEhDVHdYQnlnclM0ayIsImhhbHRlZCI6dHJ1ZSwidmVyc2lvbiI6MTgwMDAwMDAwMDAwMH1dfQ.KTAiIJRgzBnTiJ76E7sbYTOGrezTjJqv-m9KQFKrNx1RWm22Jn6P1btQHH3pdarNpQRT2vLZr6VHdSQ9tXwaAg
```

## Build a console

The package exports what a console needs: `verifyEnrol`, `verifySync`, `verifyEvents`, `verifyEvent`,
`signConsoleMessage`, `CONSOLE_TYP`, `parseRules`, `isTarget` and the message types. The
[example](../src/examples/console.ts) uses all of them. It keeps its data in memory and has no login, so
it listens only on this machine.

```sh
npm run build
node dist/examples/console.js
```

## Put the gate in front of your own service

```sh
GATE_UPSTREAM_URL=https://internal.example/v1 npm start
```

`GET` and `HEAD` requests under `/api/` now follow the catalog's rules. An admitted `/api/items?x=1` is
read from `https://internal.example/v1/items?x=1`. Other methods get `405`.

| Variable | Default | Meaning |
|---|---|---|
| `GATE_UPSTREAM_URL` | unset | The service, `http` or `https`. It may be private. Only this variable sets it |
| `GATE_UPSTREAM_PATH` | `/api/` | The path prefix on the gate |
| `GATE_UPSTREAM_AUTH` | unset | The `Authorization` value the gate sends upstream |
| `GATE_UPSTREAM_TIMEOUT_SECONDS` | `30` | For the whole answer |
| `GATE_UPSTREAM_MAX_BYTES` | 32 MiB | For one answer |

- In watch mode every request is forwarded and recorded, unsigned ones included. Only a console halt
  stops one.
- The caller's `Signature*`, `Authorization`, `Cookie` and `Provian-*` headers are not forwarded.
  `Set-Cookie` is not returned.
- Nor are `X-Forwarded-*`, `Forwarded`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, `X-Original-URL`,
  `X-Rewrite-URL`, `X-HTTP-Method`, `X-HTTP-Method-Override` and `X-Method-Override`, because any caller
  can write them. This includes the ones your own proxy adds in front of the gate. The service sees the
  gate's address.
- A header counts as the same one when it is spelled with `_`, `.` or another mark in place of `-`.
- `Provian-Gate-Decision` carries the receipt id, to the service and back to the caller. The receipt is
  at `/receipts/<id>`.
- The gate follows no redirects. It returns them with the location mapped to its own path. A location
  elsewhere on the service's host, on another port or scheme included, is left out.
- If the service cannot be reached, is too slow or switches protocols, the caller gets `502`. Neither
  that nor a `5xx` from the service uses up a read.
- A caller that leaves stops the request to the service, and the read counts.
- No path leaves the service's base path. A plain `..` or `%2e%2e` is resolved first, so `/api/a/../b` is
  `/api/b`, and one that leaves `/api/` is another path of the gate, usually `404`. A hidden one, such as
  `..%2f` or `..;`, gets `400`. One encoded twice, such as `%252e%252e`, is forwarded as it is, so the
  service must not decode twice.
- An answer that passes a limit midway is cut off, never ended normally.
- For the higher limit, get a challenge from `POST /gates/catalog/challenge` and send the presentation in
  a signed request with `Provian-Presentation`.
- Keep the service reachable only through the gate, and put no shared cache in front of the gate.

The gate writes one receipt per request and keeps it. With the default file store, each admitted read
also rewrites a file under a lock, so measure it with your own traffic first.
