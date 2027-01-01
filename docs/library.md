# Reference gate library

See [the public catalog](catalog.md) for directory verification, read limits, signed decision links, halt commands, work evidence and event streams. The library exports Catalog, verifyWebBotAuth, PublicReceipts, checkReceipt, haltCommand and eventStream.

For work evidence use `checkWorkReceipt(evidence, rpcUrl, expectedAddress)` or pass
`work: requireWorkReceipt('approved', rpcUrl)` to Catalog. Use `'required'` to accept
verified evidence without a client answer. Never take the expected address from the
evidence itself. The bundled policy reads it from the verified presentation.

`Gate.create({ domain, key, admissionLog?, seenStore?, stateStore?, ... })` embeds the same gate as
the standalone service. Publish `gate.wellKnownDocument()` on the named domain; hand out
`await gate.issueChallenge(policy)` and call `await gate.decide(policy, exactToken)` on return.
The returned `Decision` carries the six-heading report. By default, unknown, false or failed is BLOCK.

For operations that require separate authority or independent measurements, integrate
[executeWithEvidence](receiver-evidence.md) at the receiving endpoint. A baseline
decision alone cannot establish these facts.

## Gate state: restarts and several instances

A `GateStateStore` keeps every issued challenge (until its deadline plus clock skew) and the one
answer each challenge gets: the decision and the SHA-256 of the token's compact form, so the full
token an app delivers and the compact one a signed request carries are the same token. Recording
the answer is what consumes the challenge, and the first writer wins.

- `createMemoryGateStateStore()` — the default: one process, lost on restart.
- `createDirectoryGateStateStore(dir)` — one JSON file per record, written whole to a temporary file
  and published with `link()`, which fails when the name exists: several processes on one host, or
  on a shared POSIX volume. The service uses `<GATE_DATA_DIR>/state`.
- `createGcsGateStateStore({ bucket, prefix })` — Cloud Storage, through the JSON API with
  `ifGenerationMatch=0` on every create, and the instance service account's token from the metadata
  server (`metadataServerToken()`), for a multi-instance deployment. `createGcsSeenStore({ bucket,
  prefix, kind })` is the SDK's `PresentationSeenStore` over the same bucket, for the presentation
  seen-store and the request-signature nonces. `gateStores(dataDir, stateUrl)` builds all three the
  way the service does (`GATE_STATE_URL=gs://<bucket>/<prefix>`).

With a shared store, `decide` finds a challenge issued before a restart or by another instance;
`await gate.challengeStatus(policy, nonce)` (the page's `waiting` or decision) and
`await gate.priorAnswer(policy, token)` (the service's `409` repeat) read the same answer
everywhere. A store that cannot be read or written throws `GateStateError` (the service answers 503)
and nothing is admitted.

An early refusal (the relay refused the token, the presentation expired, the two verifiers
disagreed, or the policy changed since the challenge was issued) becomes the challenge's answer only
when the token is proven to answer that challenge: the SDK verifier, run offline against the
challenge and the Provian keys the gate holds, at the presentation's own issuance time, without
claiming the one-shot slot, accepts it. A token that only names the nonce records nothing, so a
stranger cannot close someone else's challenge with a bad token. A refusal that may clear on a resend
records nothing either — any relay answer other than its refusal of the token itself (HTTP 200,
`valid: false`, with a reason about the token's shape, signatures and keys, binding, deadline or
answers): no answer, a 4xx about the request, 429, 5xx, the relay's on-chain and record checks
(`pe_fact_proof_onchain_invalid`, `disclosure_record_invalid`, which it also reports when its own
Base read fails), `not_yet_valid`, an unknown signing key (`reputation_jws_unknown_kid`,
`pe_fact_cosign_unknown_kid`: the token already verified under this gate's keys, so that relay
instance has not loaded one yet), an unknown reason; a seen-store that could not
be reached, an anchor read whose RPC failed, a clock behind the presenter's — and neither
do a replay of an accepted presentation or a token sent to another policy's endpoint. A state store
that cannot record a decided answer throws `GateStateError` (503); as with an admission-log failure,
a one-shot claim already made is not rolled back.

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
own policy, challenge and decision accompany the disclosure. The log also keeps the request
key thumbprint, gate state objections and any approval and action supplied for the check.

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

It evaluates the named example policy with the example and hardening settings from the environment.
Custom policies belong to the operator and can be supplied through the library. Exit 0 authenticates a checked receipt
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
  - a presentation: the signature is verified with the presented key. The gate looks for a decision
    on the same token (`await gate.recordedDecision(policy, token)`). It must still hold the answer.
    Reuse ends at the presentation's deadline plus 60 seconds of clock skew or one session lifetime
    after the decision, whichever comes first. The request must be signed by the key the presentation
    committed. The presentation must still verify under the Provian keys the gate trusts now.
    The policy must be unchanged (`gate.policyFingerprint(policy)`, stored with the answer: its questions, disclosures,
    settings, rule source, the action class's mode, the gate, and its `revision`). A rule function's
    closed-over values cannot be read, so the `revision` string is how its author says the rules are
    unchanged. It counts only for a policy made with `definePolicy`, and only while the policy carries
    the very rule functions that revision was defined with (`revisionOf(policy)` says which revision
    counts): then decisions are reused across restarts and instances. Otherwise, including a spread
    copy that swaps a rule function, they are reused only inside the process that made them, for the
    same policy object. The stock policies use `definePolicy` with a revision. A block returns
    `403` with that decision. The first reuse of an allow can open a window.
    Later reuses need a live window. The gate checks halts and standing changes again.
    An allow a gate-written approval admitted (`decision.approval`) is
    single-use: never reused, and it opens no window (`windowNotOpened: 'step_up_admits_once'`). Any other token — or the same token under
    another key — goes to `decide` with the signing key's thumbprint (`request_key_unbound` /
    `request_key_mismatch`; a used token is refused). A genuine allow (never a monitor admission of
    what would have blocked) opens a window `{ thumbprint, jwk, presentation_id, handle, device_ref,
    policy, opened_at, expires_at }` when windows may open and the presentation carries a standing handle;
    otherwise `windowNotOpened` says why;
  - a later request: signature only, on a live window;
  - in monitor mode, a failed signature check or an enforced console halt still blocks the request.
    For requests admitted without a token, `gate.decideWithoutPresentation` records
    `would_have: allow` on a live window. Otherwise it records `would_have: block` for
    `presentation_required`, `session_none` or the window's refusal.
    The gate seals each decision in the admission log if attached.
- `SessionRegistry({ ttlSeconds?, requireFeed?, stateStore?, maxHeadAgeSeconds? })` holds the
  windows. Pass the same state store the gate uses for decisions. The standalone service
  persists the feed checkpoint in that store, so a cold instance can read intervening
  feed segments before it reuses windows. A stale feed suspends reuse. A signed request
  still needs the same key, a fresh nonce and the same policy version.

## Device binding and session content

The presentation payload may state `device` (`{ bound: true, scheme, non_exportability, device_ref,
continuity_days, witnessed_share_bps, bound_via }` or `{ bound: false }`) and `session_content`
(`clean` | `tainted` | `unknown`; no statement reads `unknown`). `bound_via` is `registration`,
`existing_device`, `linked_human` or `unapproved` (a device added while its owner has another,
before an existing device approved it). `readPresentationExtensions(payload)`
reads them defensively; a field present in the wrong shape is refused
(`presentation_extension_malformed: <field>`).

A policy with `requireDeviceBinding: true` issues challenges carrying `require: { device_binding: true }`,
and `decide` refuses a presentation whose `device.bound` is not `true` (`device_binding_required`) in
`enforce` and `step_up`; in `monitor` it is admitted with `would_have: block` and that reason.
This gate accepts only `device_binding: true` in `require`. It rejects `minimum_burn_atomic` and
any other key. The gate's signature commits the requirement with one extra signing-string line after the
`disclosures=` line, `require=<names>` (the keys whose value is true, sorted, comma-joined; today
`require=device_binding`), present only when at least one requirement is true; envelopes without it
sign exactly as before. `issueGateChallenge`, `parseGateChallenge`
and `verifyGateChallenge` handle both.

Session content is opt-in. `sessionContent` defaults to `'off'`. With the check on, `clean` passes.
For `tainted` or `unknown`, `'step_up'` requires a device-bound presentation and a gate-written
approval. `'refuse'` blocks either. A missing statement counts as `unknown`, including on a PE-fact
presentation. In the service, use `GATE_SESSION_CONTENT_STEP_UP` or `GATE_SESSION_CONTENT_REFUSE`.
`GATE_SESSION_CONTENT_OPT_OUT` forces the check off. The policy's own `stepUp` rule still applies.

## Gate-written approvals

`buildGateAction({ gate, key, action_class, text, fields, agent, approvers?, nowSeconds })` writes
and signs the action. It throws on anything the relay would refuse when the agent carries the action
for approval, so a gate never signs an action that cannot reach an approver: `fields` hold at most 32
keys (1–64 characters of letters, digits, `_`, `.` or `-`; never `__proto__`, `constructor` or
`prototype`), and every value is a string of at most 512 characters, a finite number or a boolean —
no arrays, objects or null (`gateActionFieldsRefusal(fields)` names the first problem); `text` is at
most 2000 characters. `action_class` starts with a lowercase letter or digit and allows up to 63
more lowercase letters, digits or `_.:-`. Choose one to four distinct approvers,
at least `required`. `clipText` / `fieldString` cut a long string to fit.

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
Executing the approved action belongs to the integrating application:
`executeIfApproved(receipt, action, run, { …, onceStore })` calls the `run` you supply only on a
match. Its once-per-action guarantee exists only when you pass an `onceStore` (optional): it is a
claim in that store, so without one the same approval can run twice, and the store must be shared
across instances for the guarantee to hold across them. The reference service itself only returns
decisions; it runs no action.

## Graduated enforcement

`Gate.create({ modes: { '<action class>': 'monitor' | 'step_up' | 'enforce' } })`; unlisted classes
enforce. A policy's action class is its `actionClass`, else its slug. `gate.setMode(class, mode,
reason?)` changes it. With an admission log attached, every configured mode (recorded at start
with `from: null`) and every change is sealed into it as a `provian-gate-mode-change.v1` record
before it takes effect; a log failure throws `AdmissionLogError` and the mode is unchanged. With no
log attached, modes are not recorded anywhere. `reverifyAdmission` checks a mode-change entry's
seal and returns what it records.

Every decision carries `mode`, `would_have` and `scope`:

- **monitor** admits unless a console halt is enforced. It records what enforcement would have
  done in `would_have` and sets `link` to
  `<https://provian.ai/gates>; rel="provian-earn-record"` (send it as a `Link` header). Through
  `authorizeRequest`, every request monitor admits carries such a decision, including one with no
  presentation; each is sealed into an attached admission log (`without_presentation` marks those
  with none), and `reverifyAdmission` re-checks its would-have.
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

On first use, the subscriber verifies the signed `provian-standing-halts+jwt` snapshot at
`feed/v1/halts.json`. It takes owner status from the snapshot through `as_of_seq`.
Use a shared registry and cursor store together when running several instances.

The gate acts when the subscriber verifies the event. Catching up can take more than one poll.

| Event | Effect |
|---|---|
| `owner_halted` | End all sessions for this handle and refuse it with `presenter_halted` across restarts |
| `owner_lifted` | Clear an earlier owner halt by sequence number. Only new sessions can open. Local halts remain in effect. |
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
(`stepUpAction(view, reasons) → { text, fields }`; the gate adds `policy` and `scope`, so at most 30
fields of your own, each a string, number or boolean as above) and name who
approves (`stepUpApprovers: { required: 1 | 2, from }`); `gateWrittenApproval(payment)` uses both.

`npm run contrast` runs every example on both fixture presenters. A capability example's entry in
`docs/illustrative-contrast.json` also carries `capability` (what it shows), `policy.action_class`,
`policy.require_device_binding` (when set) and `cases`: `{ id, label, outcome, reason, decision?, detail? }`,
where `outcome` is `allow` or `block` (a decision), `admit`, `challenge` or `refuse` (an HTTP
request), `executed` or `not_executed` (an approved action), `accepted` or `rejected` (an outcome
post), or `sealed` (a gate-signed artifact: a challenge requirement, an action, mode changes).
