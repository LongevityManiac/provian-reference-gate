# Reference gate library

`Gate.create({ domain, key, admissionLog?, seenStore?, ... })` embeds the same gate as the
standalone service. Publish `gate.wellKnownDocument()` on the named domain; hand out
`gate.issueChallenge(policy)` and call `await gate.decide(policy, exactToken)` on return.
The returned `Decision` carries the six-heading report. Unknown, false or failed is BLOCK.

## Optional admission receipts

Attach `admissionLog: createFileAdmissionLog(directory)` or omit it. The library has no implicit
log. Configure the same independent `seenStore` either way; use `createFileSeenStore(path)` from
the SDK for process-safe durable replay claims. The service/walkthrough default to a file log
under `GATE_DATA_DIR/admissions`; `GATE_ADMISSION_LOG=false` disables that attachment.

The `AdmissionLog` interface has three operations:

- `rememberChallenge(challenge): void`: durably retain an issued envelope without overwriting it.
- `findChallenge(nonce): ChallengeEnvelope | null`: retrieve it for a receipt, never for acceptance.
- `append(entry): Promise<void>`: durably append exactly one sealed `AdmissionEntry` before resolving.

The built-in implementation writes UUID-named, create-only receipt files and retained challenges
with mode 0600 under mode-0700 directories, fsyncing the file and its directory. It exposes no
rewrite/delete operation. Bring operator-owned durable storage; use a WORM backend if your
retention policy must resist deletion by a storage administrator. Custom sinks must preserve
exact strings and write every ALLOW/BLOCK, including refusals. They must not transmit receipts
to Provian. A write failure throws `AdmissionLogError`; do not perform the protected action
when `decide` throws. Claims already made in the independent seen-store are never rolled back.

`AdmissionEntry.record` includes the exact token, identified challenge (or null), receipt time,
verification clock, policy descriptor, full local verification result, sanitized public JWKS,
Base anchor-root observations, complete decision/report and gate public JWK. The receipt has a
SHA-256 digest of recursively key-sorted JSON and a domain-separated Ed25519 signature over that
digest. No presenter data is fetched to enrich the log. Public key/root evidence and the gate's
own policy/challenge/decision are the only additions to the received disclosure.

## Offline re-verification

`await reverifyAdmission(entry, independentlyTrustedGatePublicJwk, policy?)` verifies the receipt
signature and digest, the issued challenge, token signatures and PoP, bindings, freshness at the
original verification time, local act proofs and outer proofs against the retained Base roots.
It never fetches keys or uses the admission seen-store. Old issuer keys in the receipt keep old
presentations verifiable after key rotation. Retain old gate public keys independently too.

Results distinguish `receipt_valid`, `challenge`, `presentation`, `anchor_check`,
`verification_matches`, `recorded_decision`, `recorded_replay` and `policy_check`. A genuine
BLOCK may carry valid signatures. Replay is authenticated historical gate state; offline
verification never creates a fresh acceptance. Passing the same `GatePolicy` also reevaluates
its callbacks and report for a locally verified original decision. A missing policy or a refusal
before policy evaluation reports `policy_check: not_run`. A relay refusal is receipt history;
offline checking does not pretend to repeat the relay's second opinion.

Base roots are the gate operator's authenticated receipt-time RPC observations, not independent
chain-consensus proofs. `anchor_check: unavailable` never means inclusion verified. Signed
receipts detect content edits, but do not alone prove completeness or prevent deletion.

The offline CLI accepts an entry and trusted public-JWK file:

```sh
npm run reverify-admission -- entry.json gate-public-jwk.json
```

It evaluates the built-in default example policy when named by the entry. Custom policies belong
to the operator and can be supplied through the library. Exit 0 authenticates a checked receipt
(including a real BLOCK); exit 1 rejects an invalid/untrusted receipt or an error; exit 2 reports
a verification or policy mismatch. See the README's complete example entry and output.

## Request-bound presentations and bound sessions

A presenter commits an Ed25519 request key when it presents. The token's signed payload carries
`request_key_thumbprint` (the key's RFC 7638 JWK thumbprint). Every request to the gate is signed
with HTTP Message Signatures (RFC 9421):

```
Signature-Input: sig1=("@method" "@authority" "@path" "@query" "content-digest" "provian-presentation");created=…;expires=…;nonce="…";keyid="<thumbprint>";alg="ed25519";tag="web-bot-auth"
Signature: sig1=:<base64 signature>:
Provian-Presentation: <token>          (first request only)
Provian-Request-Key: <base64url JSON public JWK>   (first request only; or request_key.jwk in the payload)
```

`@query` is required when the request has a query, `content-digest` (RFC 9530, sha-256 or sha-512,
checked against the body) when it has a body, `provian-presentation` and `signature-agent` when
those headers are sent. `expires - created` is at most 60 seconds and the nonce is single-use.

- `signRequest(request, { privateKey, keyid, created, … })` and
  `verifyRequestSignature(request, { resolveKey, nonceStore, nowSeconds })` — sign and verify.
  Every refusal is named (`signature_invalid`, `signature_component_uncovered`,
  `content_digest_mismatch`, `signature_window_too_long`, `signature_expired`,
  `signature_nonce_replayed`, `signature_key_thumbprint_mismatch`, …).
- `generateRequestKey()`, `jwkThumbprint(jwk)`, `contentDigest(body)`, `parseSfDictionary(value)`.
- `authorizeRequest(gate, policy, request, { nonceStore, payment?, approval? })` runs the whole flow
  and returns `admit` (with the window and headers to send) or `respond` (send the response as is):
  - no signature and no window: `401` with `WWW-Authenticate: Provian challenge="<base64url envelope>"`
    and `Provian-Challenge: <base64url envelope>`; for a paid resource, `402` with the x402
    `PaymentRequired` body (`x402Version: 2`) whose `extensions["provian-presentation"]` is
    `{ challenge: <envelope> }`, the same headers, and the body base64-encoded in `PAYMENT-REQUIRED`;
  - a presentation: the signature is verified with the presented key, `decide` runs with the
    signing key's thumbprint (`request_key_unbound` / `request_key_mismatch`), and an allow opens a
    window `{ thumbprint, presentation_id, handle, device_ref, policy, expires_at }`;
  - a later request: signature only, on a live window.
- `SessionRegistry({ ttlSeconds?, requireFeed? })` holds the windows (pass it as `sessions` to
  `Gate.create`). Windows open only while a standing feed is attached and fresh, unless
  `requireFeed: false`. A presentation with no standing handle opens no window. Windows end by
  `end(thumbprint)`, `endByHandle(handle)` and `endByDeviceRef(deviceRef)`.
- Payment, when configured, is checked on every admitted request by `payment.verify`;
  `x402FacilitatorVerifier(url)` verifies and settles through an x402 facilitator. A paid resource
  with no verifier is refused (`payment_unverifiable`).

## Device binding and session content

The presentation payload may state `device` (`{ bound: true, scheme, non_exportability, device_ref,
continuity_days, witnessed_share_bps, bound_via }` or `{ bound: false }`) and `session_content`
(`clean` | `tainted` | `unknown`; no statement reads `unknown`). `bound_via` is `registration`,
`existing_device`, `linked_human` or `unapproved` (a device added while its owner has another,
before an existing device approved it). `readPresentationExtensions(payload)`
reads them defensively; a field present in the wrong shape is refused
(`presentation_extension_malformed: <field>`).

A policy with `requireDeviceBinding: true` issues challenges carrying `require: { device_binding: true }`,
and `decide` refuses a presentation whose `device.bound` is not `true` (`device_binding_required`).
`device_binding` is the only requirement key; any other key, or a value other than `true`, makes the
envelope malformed. The gate's signature commits it with one extra signing-string line after the
`disclosures=` line, `require=<names>` (the keys whose value is true, sorted, comma-joined; today
`require=device_binding`), present only when at least one requirement is true; envelopes without it
sign exactly as before. `issueGateChallenge`, `parseGateChallenge`
and `verifyGateChallenge` handle both.

`sessionContentStepUp` is the reference session-content rule for a policy's `stepUp`: `clean`
passes, `tainted` or `unknown` steps up to a gate-written approval.

## Gate-written approvals

`buildGateAction({ gate, key, action_class, text, fields, agent, approvers?, nowSeconds })` writes
and signs the action:

```
{ v: 1, kind: 'provian-gate-action', gate, kid, action_class, text, fields, agent: { wallet_id, address },
  approvers: { required: 1 | 2, from: ['linked_human' | 'wallet:<id>', …] }, nonce, iat, exp, sig }
action_sha256 = sha256:<hex>(canonicalJson({ gate, action_class, text, fields, agent, approvers, nonce, iat, exp }))
sig = Ed25519 over "provian-gate-action-v1\n" + canonicalJson(the envelope without sig)
```

Each approver signs (EIP-191) `provian-gate-approval-v1\n<gate>\n<action_sha256>\n<request_id>\n<decision>`.
`verifyApprovalReceipt(receipt, action, { jwks, gate, nowSeconds })` checks the action is the gate's
own and live, the receipt's Provian JWS (`typ: provian-approval-receipt+jwt`), that the receipt's
`action_sha256` equals the one recomputed from the action the gate is about to execute, every
approver signature, at least `required` distinct approvers and every decision `approved`.
`executeIfApproved(receipt, action, run, { …, onceStore })` runs `run` only on a match, at most once
per action.

## Graduated enforcement

`Gate.create({ modes: { '<action class>': 'monitor' | 'step_up' | 'enforce' } })`; unlisted classes
enforce. A policy's action class is its `actionClass`, else its slug. `gate.setMode(class, mode,
reason?)` changes it. Every configured mode and every change is sealed into the admission log as a
`provian-gate-mode-change.v1` record before it takes effect; a log failure throws
`AdmissionLogError` and the mode is unchanged. `reverifyAdmission` checks a mode-change entry's
seal and returns what it records.

Every decision carries `mode`, `would_have` and `scope`:

- **monitor** admits, records what enforcement would have done in `would_have`, and sets `link` to
  `<https://provian.ai/gates>; rel="provian-earn-record"` (send it as a `Link` header).
- **step_up** answers a policy objection with `step_up: { device_binding, gate_approval, scope,
  reasons, action }`. Re-presenting device-bound, with `decide(policy, token, { approval: { receipt,
  action } })`, admits the class's `stepUpScope`.
- **enforce** blocks on a policy objection. Objections from the policy's `stepUp` rule still step up.

A presentation that is not bound to the request, misses a challenge requirement, or carries a
handle or device the standing feed has ended is never stepped over. Receipts retain the mode, the
request-key thumbprint, the feed refusals and any approval, so `reverifyAdmission` repeats the
decision offline.

## The standing feed

`new StandingFeedSubscriber({ baseUrl, jwks, registry, cursorStore, maxStalenessSeconds })` polls
`<base>/feed/v1/head.json` and `<base>/feed/v1/segments/<first seq, zero-padded to 12 digits>.json`
(each body the raw compact Provian JWS, `typ: provian-standing-feed+jwt`, payload `iss` required to be
`https://provian.ai`), verifies every signature, the entry chain (`prev = sha256:<hex>(canonicalJson(previous entry))`,
the first entry ever chaining from `sha256:` and 64 zeros) and the segment chain (`prev_segment_sha256`,
over each segment's signed payload). Until the feed has an event, segment 1 is published empty and the
first segment with events replaces it. It applies new events to the registry from its persisted cursor
(`createFileFeedCursorStore(path)`):

| Event | Effect |
|---|---|
| `key_rotated` | windows with that handle end; a fresh presentation with it is refused (`standing_handle_rotated`) |
| `device_revoked` | windows with that `device_ref` end; a fresh presentation from it is refused (`device_revoked`) |
| `adverse_event`, `adverse_outcome`, `outcome_withdrawn` | the next request on that handle's windows must present afresh, so the policy runs again on the current record |

A bad signature, a broken chain, a mismatched head or a rollback marks the feed broken and suspends
every window at once. A head older than `maxStalenessSeconds`, or no readable head once the last one
ages out, suspends windows until a fresh head verifies; fresh presentations still work.
`poll()` runs once; `start(intervalSeconds)` keeps polling.

## Outcome records

`signGateOutcome({ gate, key, presentation_id, outcome, occurred_at, detail_sha256? })` signs
`{ v: 1, kind: 'provian-gate-outcome', gate, kid, presentation_id, outcome, occurred_at, detail_sha256?, sig }`
under the gate's domain key (Ed25519 over `provian-gate-outcome-v1\n` + canonical JSON of the record
without `sig`). `outcome` is `completed` or `paid`, or one of `violated_policy`, `exceeded_scope`,
`harmful_output`, `security_incident`; `occurred_at` is in unix seconds.
`postGateOutcome(relayUrl, record)` posts it to `/v1/gates/outcomes`.

The gate that filed an adverse outcome may withdraw it once, within 31 days of Provian recording it:
`signGateOutcomeWithdrawal({ gate, key, outcome_id, withdrawn_at })` signs
`{ v: 1, kind: 'provian-gate-outcome-withdrawal', gate, kid, outcome_id, withdrawn_at, sig }`
(Ed25519 over `provian-gate-outcome-withdrawal-v1\n` + canonical JSON of the record without `sig`), where
`outcome_id` is the `<presentation_id>__adverse` id Provian returned on acceptance.
`postGateOutcomeWithdrawal(relayUrl, record)` posts it to `/v1/gates/outcomes/withdraw`. Provian records
the withdrawal on the presenter's record, the outcome stops counting in its standing, and the
standing feed carries `outcome_withdrawn`. Favorable outcomes are not withdrawn.

## The capability examples

`capabilityExamplePolicies()` returns the seven capability examples and `allExamplePolicies()` the
five worked examples with them. A policy can write the action a step-up asks a person to approve
(`stepUpAction(view, reasons) → { text, fields }`; the gate adds `policy` and `scope`) and name who
approves (`stepUpApprovers: { required: 1 | 2, from }`); `gateWrittenApproval(payment)` uses both.

`npm run contrast` runs every example on both fixture presenters. A capability example's entry in
`docs/illustrative-contrast.json` also carries `capability` (what it shows), `policy.action_class`,
`policy.require_device_binding` (when set) and `cases`: `{ id, label, outcome, reason, decision?, detail? }`,
where `outcome` is `allow` or `block` (a decision), `admit`, `challenge` or `refuse` (an HTTP
request), `executed` or `not_executed` (an approved action), `accepted` or `rejected` (an outcome
post), or `sealed` (a gate-signed artifact: a challenge requirement, an action, mode changes).
