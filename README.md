# provian-reference-gate

The reference gate for [Provian](https://provian.ai) presentations. A gate is any system that has
to decide what to do with an instruction from an agent, or a person, it has never met: a payment
rail about to settle, a code forge about to merge, a controller about to run a privileged job. The
gate makes the actor **present its record first**, verifies the presentation itself, applies its
own predicates, and decides. Reading the record costs the gate nothing: no Provian account, no key
from Provian, no fee.

Burn-to-present is Provian's foundational burn, and gates like this one are where most of it
happens. A gate does not register with Provian. Provian proves the presentation is real: burned,
signed, bound to this gate's challenge, not reused. What the gate grants on it is the gate's own
policy. An agent does not burn on every transaction: one presentation opens the
relationship, and the gate decides how long it trusts it and when it asks again.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/gate-handshake-dark.svg">
    <img src="docs/gate-handshake-light.svg" width="560" alt="The reference-gate handshake, animated and illustrative: two agents arrive at the same gate; each receives a challenge signed from the gate&#39;s own domain; both burn to present; both keys are valid and both presentations verify, which is where a key check stops; the gate&#39;s report blocks the fresh key and admits the established agent; a replay from either is refused.">
  </picture>
</p>

<p align="center"><sub><b>Illustrative.</b> The counterparty-onboarding example, run on the two fixture presenters in this repo (<code>npm run contrast</code>). Both presentations are signed by the reference's own test issuer key, not by Provian, and checked by the same verifier a live gate uses.</sub></p>

This repository is one standalone service and one library, both walking the complete path:

1. **Identity** — the gate's Ed25519 key, published at `https://<your-domain>/.well-known/provian-requester.json`.
2. **Challenge** — a signed `provian-challenge-v1` envelope naming the gate's questions (predicates) and a return address on the gate's own domain, handed out as a `https://provian.ai/present#c=…` link a phone camera opens.
3. **Present** — the presenter burns PVT and the relay hands it a co-signed token. In the standard return, the presenter's app, SDK, CLI or MCP posts the token to the challenge's return address (`/gates/<policy>/decide`) and shows the gate's answer. An agent using the signed resource (`/gates/<policy>/resource`) sends the same token inside a request signed by the request key the presentation committed: when the token already reached the return address, the resource reuses that decision for that key instead of deciding again — one presentation, decided once.
4. **Verify** — the stateless relay verify and a local verify against Provian's published keys (and Base, for a PE fact), both required; each presentation accepted **once**.
5. **Decide** — every predicate true, the gate's own rule over Standing (always present, never redactable), the addressed presenter. Unknown or failed is **blocked**, not warned. Every decision is written as a **report**.

Everything is in [`src/gate.ts`](src/gate.ts), written to be read as a protocol walkthrough: the
challenge shape, the verify call, the key check and the predicate evaluation are visible in the
code, so a shop in any language can port it. Provian defines no policy vocabulary; the five
worked examples under [`src/examples`](src/examples) are complete decisions, not recommendations.

The mechanics were proven live on 9 October 2026: three presentations burned on Base against a
deployed instance of this gate, each blocked with its reasons, each replay refused.

## What a key check says, and what the gate says

The same request — the counterparty-onboarding challenge — from two presenters. Both hold a valid
key. Both presentations verify. A signature check stops there and says the same thing twice. The
gate reads the record.

<table>
<tr><th></th><th>A signature check</th><th>The gate's report</th></tr>
<tr>
<td valign="top"><b>Fresh key</b><br><sub>a valid key and nothing behind it</sub></td>
<td valign="top"><code>valid</code><br><sub>signed by the issuer; the presenter holds its key</sub></td>
<td valign="top"><pre>Identity
  No witnessed act on record: nothing stands behind this key.
  Fewer than 30 distinct days active under witness.
  Fewer than 10 active days in the last 90.
  No registered device.
  An empty hash chain: no act has ever been recorded.
  No registered device bound this presentation.
Accountable human
  No person is linked to this agent or answers for it.
  No turn a person directed.
Witnessed history
  Fewer than 25 acts in the last 90 days witnessed by something other than the actor.
  No hardware-rooted act in the last 90 days.
  Nothing says what the session read.
Standing
  No adverse event on record.
  No open bond claim against it; no active invalidation.
Counterparties
  Fewer than 3 independent parties built on its output.
  It cites no one’s work but its own.
  No independent party paid it in the last 90 days.
Money witnessed
  No inbound payment the chain witnessed.
  No inbound payment the chain witnessed in the last 90 days.
  No financial act the chain witnessed in the last 90 days.
  No promise fulfilled.
  No promise defaulted.
  No escrow completed as the provider.

BLOCK
  Fewer than 30 distinct days active under witness (asked: continuity.active_days gte 30).
  Fewer than 10 active days in the last 90 (asked: continuity.active_days_90d gte 10).
  Fewer than 25 acts in the last 90 days witnessed by something other than the actor (asked: work.witnessed_90d gte 25).
  Fewer than 3 independent parties built on its output (asked: consumption.independent_parties gte 3).
  No person is linked to this agent or answers for it (asked: accountability.human_beneficiary eq 1).
  Nothing says what the session read, so a person must approve the action (session_content_unknown).</pre></td>
</tr>
<tr>
<td valign="top"><b>Established agent</b><br><sub>the record the network produces at maturity</sub></td>
<td valign="top"><code>valid</code><br><sub>signed by the issuer; the presenter holds its key</sub></td>
<td valign="top"><pre>Identity
  First witnessed 2025-08-05, 431 days before this presentation.
  At least 30 distinct days active under witness.
  At least 10 active days in the last 90.
  3 registered devices.
  48,210 acts in its hash chain.
  Bound to a registered device (tpm2_quote): its key is non-exportable, attested by the platform; 372 days of continuity, 74% of its witnessed acts.
Accountable human
  A person is linked to this agent and answers for it.
  15,312 turns a person directed.
Witnessed history
  At least 25 acts in the last 90 days witnessed by something other than the actor.
  1,284 commits a code forge witnessed.
  9,412 hardware-rooted acts in the last 90 days.
  100% of its work in the last 90 days is hardware-rooted.
  The session read only input its device witnessed.
Standing
  One adverse event on record: a bond it posted expired — none in the last 90 days, within the last year. It stays in every presentation this actor makes.
  No open bond claim against it; no active invalidation.
Counterparties
  At least 3 independent parties built on its output.
  212 owners other than itself whose work it cites.
  19 independent parties paid it in the last 90 days.
Money witnessed
  640 inbound payments the chain witnessed.
  71 inbound payments the chain witnessed in the last 90 days.
  184 financial acts the chain witnessed in the last 90 days.
  31 promises fulfilled.
  No promise defaulted.
  44 escrows completed as the provider.

ALLOW
  Every question this gate asked was answered yes, and nothing in Standing objects.</pre></td>
</tr>
</table>

<sub><b>Illustrative</b> — fixture presenters, test issuer key. Generated by <code>npm run contrast</code>; every report for all five examples is in <a href="docs/illustrative-contrast.txt"><code>docs/illustrative-contrast.txt</code></a> and the full record in <a href="docs/illustrative-contrast.json"><code>docs/illustrative-contrast.json</code></a>.</sub>

The report's six headings are fixed: **Identity, Accountable human, Witnessed history, Standing,
Counterparties, Money witnessed**, then the decision and its reasons. A line reads a fact the gate
asked as its co-signed answer ("at least 25"), never the raw number; a fact the presenter disclosed
raw reads as the number; a record the challenge NAMED reads under Witnessed history as the presenter
answered it (disclosed with what it carries, declined, or nothing held); Standing is always shown. Note the established agent's one adverse event:
the onboarding gate admits it, and the event is still printed — it rides in every presentation the
agent ever makes.

## How this extends

Five questions the agentic world keeps asking. Each is a family of vocabulary fields, and each is
read by an example in this repo:

| Question | Vocabulary | Read by |
|---|---|---|
| **Identity** — who is this? | `continuity.first_seen_ms`, `continuity.active_days[_30d\|_90d\|_365d]`, `continuity.registered_devices`, `continuity.chain_depth` — computed by the relay from the actor's own witnessed chain. The gate runs no registry. | [`counterparty-onboarding`](src/examples/counterparty-onboarding.ts) (`continuity.active_days gte 30`, `continuity.active_days_90d gte 10`); the Identity section of every report |
| **Accountability** — who answers for it? | `accountability.human_beneficiary` (a person is linked), `accountability.supervised_turns`; `standing.*`, always present and never redactable | [`counterparty-onboarding`](src/examples/counterparty-onboarding.ts) and [`repository-merge`](src/examples/repository-merge.ts) (`accountability.human_beneficiary eq 1`); every example's Standing predicates and `standing(view)` rule |
| **Audit** — what has it done? | `work.<family>.<witness_class>`, `work.witnessed[_Nd]`, `work.hardware_rooted[_Nd]`, `share.witness[_Nd].<class>` — work counted by who witnessed it; and the attestation FACTS of that work — `share.issuer[_Nd].<root>`, `share.measurement[_Nd].<digest>`, `share.region[_Nd].<region>` — derived by the relay from each act's verified hardware report | [`repository-merge`](src/examples/repository-merge.ts) (`work.compute.forge_witnessed gte 10`); [`mission-critical-action`](src/examples/mission-critical-action.ts) (every act in the window under one issuer root, one launch measurement, one region — the facts, never the class) |
| **Credentials** — can it prove the specific thing? | `consumption.independent_parties` (others built on its output), `money.independent_payers_90d` (distinct parties the chain saw pay it, past the same-owner fence), `money.witnessed_inbound_90d`; and a **named disclosure** — the challenge names one PE by output digest under an issuer root, with elected content, and the presenter discloses it or declines, either answer signed and each record proven against its anchored act | [`counterparty-onboarding`](src/examples/counterparty-onboarding.ts) (`consumption.independent_parties gte 3`); [`payment-rail`](src/examples/payment-rail.ts); [`sensitive-site`](src/examples/sensitive-site.ts) (a credential by digest + issuer + content) |
| **Attribution** — when something goes wrong, who was it? | `standing.*` by type and window — an adverse event is counted against the party at fault and stays in every presentation; `accountability.human_beneficiary` says a person is linked (the presentation carries the flag; the link itself stays in the record) | `adverseStandingOf` in [`src/policy.ts`](src/policy.ts) and the Standing section of every report; the established fixture's expired bond is held against it at the merge and mission-critical gates |

A gate grows in three ways, and none of them changes `src/gate.ts`:

- **Add a predicate.** Push `{ field, op, threshold }` (or `{ field, op: 'in', set }`) onto a
  policy's `predicates`. Any field in the live vocabulary works —
  `GET https://api.provian.ai/v1/schema/pe` → `presentation.vocabulary` — under the frozen grammar.
  The mission-critical example's three attestation shares are exactly this.
- **Add a witness.** When the network gains a witness — a forge, a payment rail, a chip — its work
  lands under a witness class and family the vocabulary already counts (`work.<family>.<class>`,
  `share.witness_90d.<class>`). Ask the new key. A key that was never witnessed reads 0, so asking it
  early fails closed.
- **Name a record.** The reputation tier's facts are counts and booleans, nothing of what the work
  was. A gate that needs the specific thing puts a disclosure request on its challenge
  (`disclosures: [{ kind: 'pe', output_digest, issuer, content }]`, or `kind: 'witness'` for the
  presenter's records under an issuer or signer) and a `disclosed(view)` rule on its policy. The
  presenter elects — discloses the records it holds, or declines — and either answer is signed; the
  verifier proves every disclosed record against its anchored act on Base (`requireOnchain: true`
  is already on) and refuses a mismatch; the gate reads what was disclosed. The sensitive-site
  example is exactly this. The other four stay at the floor.

## Quickstart

Node 20 or later and a domain you control.

```bash
git clone https://github.com/LongevityManiac/provian-reference-gate.git
cd provian-reference-gate
npm install
npm run build
GATE_DOMAIN=gate.example.com npm start
```

On first start the service generates the gate key into `./data/requester-key.json` (keep it
private) and serves its public half at `/.well-known/provian-requester.json`. Put the service
behind TLS on `gate.example.com`: the Provian relay fetches that document over HTTPS from exactly
that hostname when a presenter presents against your challenge.

| Route | What it does |
|---|---|
| `GET /.well-known/provian-requester.json` | The gate's identity |
| `GET /` | The policies this gate runs, with their predicates |
| `POST /gates/<policy>/challenge` `{ "presenter"?: "0x…" }` | Issue a signed challenge → `{ challenge, link, decide, status }`: the envelope (its `return` is this policy's `decide` address), the camera link, and where to watch for the answer |
| `GET /gates/<policy>/present` | A page showing a fresh challenge as a QR code; it updates with the decision when the presentation arrives |
| `GET /gates/<policy>/status?challenge=<nonce>` | `waiting`, or the decision for that challenge, until the challenge's deadline passes (then `404`). Read from the gate's state store, so it survives a restart and every instance sharing the store answers the same |
| `POST /gates/<policy>/decide` `{ "token": "…", "approval"?: { "receipt", "action" } }` | Verify once, evaluate, decide → `200` allow / `403` block, body = the decision with its report. This is the challenge's return address: the presenter's app posts here itself. While the challenge is retained (until its deadline), the same token posted again — full or compact form — gets `409 { already_decided, decision, reasons, scope }` with the challenge's recorded answer, never a second decision; any other token for an answered challenge is refused (`challenge: already answered`). An early refusal (the relay refused the token, the presentation expired, the two verifiers disagreed, the policy changed since the challenge was issued) is recorded as the answer only when the token is proven to be Provian's answer to that challenge; a token that merely names its nonce records nothing, and a refusal that may clear on a resend (the relay unreachable or rate limiting, the seen-store or an anchor read failing) records nothing, so the same token can be sent again |
| any method `/gates/<policy>/resource` | The request-signed flow: `401` (or `402` for a paid resource) with the signed challenge, then a request-bound presentation, then a bound session window. A token this gate already decided, signed by the key its presentation committed, reuses the recorded decision while the presentation is inside its deadline and the action class is in the same mode: an allow admits and opens the window as a first decision would, a block is `403` with that decision. An allow a gate-written approval admitted is single-use: never reused, and it opens no window |

`<policy>` is one of the five worked examples (`counterparty-onboarding`, `payment-rail`, `repository-merge`, `mission-critical-action`, `sensitive-site`) or the seven capability examples (`device-bound-access`, `request-bound-session`, `gate-written-approval`, `standing-feed-revocation`, `session-content-step-up`, `gate-outcome`, `graduated-enforcement`).

The same path as two commands, no HTTP:

```bash
GATE_DOMAIN=gate.example.com npm run walkthrough -- issue counterparty-onboarding > challenge.json
# hand challenge.json to the presenter over any channel (or its "link" as a QR code); it returns a token
GATE_DOMAIN=gate.example.com npm run walkthrough -- decide counterparty-onboarding --challenge challenge.json --token token.txt
```

Exit code `0` is allow, `2` is block; the decision prints as JSON on stdout and its report on stderr.

The illustrative contrast — every example, both fixture presenters, each replayed — with no network:

```bash
npm run build && npm run contrast
```

### As a library

```ts
import { Gate, generateGateKey, counterpartyOnboarding, formatReport } from 'provian-reference-gate';
import { challengeLink } from '@provian/agent-sdk';

const key = generateGateKey();                                  // once; publish key.publicJwk at your well-known path
const gate = await Gate.create({ domain: 'gate.example.com', key });

const challenge = await gate.issueChallenge(counterpartyOnboarding); // challenge.return is this policy's decide address
const link = challengeLink(challenge);                          // from @provian/agent-sdk: show it as a QR code
const decision = await gate.decide(counterpartyOnboarding, token);
console.log(formatReport(decision.report));                     // the six headings, then the decision and why
if (decision.decision !== 'allow') refuse(decision.report.reasons);
```

A policy is `{ slug, name, action, description, predicates, disclosures?, standing(view), disclosed?(view) }`. Write your own.
It may also name `stepUp?(view)` (further objections a gate-written approval can answer),
`sessionContent?` (`'off'` opts the policy out of the session-content step-up below),
`actionClass?`, `stepUpScope?` and `requireDeviceBinding?`.

**Session content, by default.** Every policy, in the library and the service, applies the
session-content rule unless it opts out: a session the presenter's device observer saw read only
witnessed input (`clean`) passes; `tainted` or `unknown` — including a presentation with no device
statement, and every PE-fact presentation, which carries no signed session content — steps up to a
gate-written approval. Opt a policy out with `sessionContent: 'off'` in the library, or
`GATE_SESSION_CONTENT_OPT_OUT` in the service.

**State.** Issued challenges and the one answer each gets live in the gate's state store
(`stateStore`; default in memory, one process). The service keeps them in a directory under
`GATE_DATA_DIR` (several processes on one host, or a shared POSIX volume) or, with
`GATE_STATE_URL=gs://<bucket>/<prefix>`, in Cloud Storage, so a restart or another instance reads
the same challenges and answers. The first answer recorded for a challenge stands.

### Request-bound sessions, approvals, the standing feed and graduated enforcement

- **Request-bound presentations.** A presenter commits an Ed25519 request key when it presents; the
  token carries the key's JWK thumbprint under Provian's signature. Every request is signed with
  HTTP Message Signatures (RFC 9421, `tag="web-bot-auth"`, `alg="ed25519"`, covering `@method`,
  `@authority`, `@path`, `@query`, `content-digest` and `provian-presentation`, at most 60 seconds,
  single-use nonce). The gate refuses a presentation that committed no key (`request_key_unbound`)
  or another key (`request_key_mismatch`).
- **Bound sessions.** A genuine allow of a request-bound presentation (never a monitor admission of
  what would have blocked, never a step-up a single-use approval admitted) opens a window keyed by the request key — only while a standing feed is
  attached and fresh (the service needs `GATE_FEED_URL`) and only when the presentation carries a
  standing handle; otherwise the admission says why no window opened (`window_not_opened`). Later
  requests carry only a fresh signature. There is no session id to steal. Windows are held in the
  process that opened them: with several instances, a request that reaches another instance is
  challenged again unless the load balancer keeps a client on one instance (session affinity).
- **The standing feed.** The gate polls Provian's signed, hash-chained feed from a CDN (never the
  relay). Once the gate has read an event (within its poll interval of publication), a key rotation
  ends the presenter's windows, a device revocation ends that device's, an adverse event makes the
  next request present afresh; a stale or broken feed suspends every window.
- **Gate-written approvals.** When a person must approve, the gate writes and signs the action; the
  approver sees the gate's words, never the agent's. The gate's decision admits a step-up only when
  Provian's receipt approves exactly that action, with every approver signature checked. Running the
  approved action is the integrating application's: `executeIfApproved` checks the receipt, claims the
  action once in the `onceStore` you pass (without one, nothing stops a second run), and calls the
  function you pass. The reference service returns
  decisions; it executes nothing.
- **Gates as witnesses.** A gate signs what happened after an admission (`completed`, `paid`, or an
  adverse outcome) and posts it to the relay.
- **Graduated enforcement.** Each action class runs in `monitor` (admit, record what enforcement
  would have done, invite the presenter to earn a record), `step_up` (a policy objection asks for
  a device-bound presentation and a gate-written approval, and admits a narrower scope) or
  `enforce` (block). In monitor, every admitted request carries a decision with its `would_have`,
  sealed into the admission log: a request with a presentation, one with none or with no live window
  (it would have been challenged, so `would_have: block`, for `presentation_required`,
  `session_none` or the window's refusal), and one admitted on a live window. Every mode change,
  including each mode configured at start, is sealed into the admission log when one is attached
  (the service attaches one unless `GATE_ADMISSION_LOG=false`).

The full library surface is in [docs/library.md](docs/library.md).

## Optional operator admission log

The gate operator decides whether to keep an admission log. The service and walkthrough keep it
by default. Every returned decision writes exactly one receipt: **ALLOW and BLOCK**, including
unsigned, expired, presenter-mismatch, tier, false-predicate and replay refusals — and, in monitor
mode, the would-have decision of every request admitted with no presentation or on a live window
(`without_presentation` in the record; `reverify-admission` re-checks it). Disable it with
one setting:

```sh
GATE_ADMISSION_LOG=false npm start
```

Turning logging off leaves the verification, policy and one-shot replay checks unchanged. The
seen-store is separate; the log never grants acceptance or releases a replay claim. In the
library, logging is enabled only when the operator attaches it:

```ts
import { Gate, createFileAdmissionLog, reverifyAdmission } from 'provian-reference-gate';

const gate = await Gate.create({
  domain: 'gate.example.com', key,
  admissionLog: createFileAdmissionLog('./operator-data/admissions'),
  seenStore, // your durable replay store, independently configured
});
// Omit admissionLog to turn logging off. Keep the same seenStore.
```

Receipts live under `<GATE_DATA_DIR>/admissions/entries/`, one create-only JSON file per decision,
with owner-only permissions and file/directory fsync before the decision returns. No overwrite,
update or delete API exists. Retained challenges live beside them under `challenges/`, so later
replay/expiry refusals can include the issued envelope even after its live nonce is forgotten.
Challenge retention is never used to authorize acceptance. A malformed token with no identifiable
issued challenge records `challenge: null`; nothing is invented. Mount operator-owned durable
storage for a container. Nothing in the log is sent to Provian; relay verification remains
stateless and gates still do not register.

Each receipt contains the **exact token string** (including its presenter PoP, Provian
co-signature, presentation ID and burn ID), challenge, verification result, decision, six-heading
reasons report and receipt time. It retains the public JWKS actually used, including a refreshed
key after rotation, plus the gate's public key. It never stores a private key, HTTP headers, IPs,
or an owner/vocabulary lookup. The only presenter data is what arrived in the presentation.
The gate signs the whole receipt with a domain-separated Ed25519 signature; pin its public key
independently at setup and retain old public keys when rotating the gate key.

For presentations carrying anchored proofs, the receipt also retains the required Base batch
roots and existence flags from successful pinned-contract inclusion checks, or a receipt-time
root read at a recorded Base block when inclusion was refused. Offline checking repeats the outer Merkle proof,
the SDK's local proof and signature checks, and freshness at the original verification time.
The roots are the operator's signed observations of Base RPC state, **not independent proofs of
chain consensus**. An unavailable read is recorded as unavailable, never as a successful anchor.
A receipt signature detects changed content; log completeness/deletion protection belongs to the
operator's storage and backup policy. Use append-only/WORM storage when that is required.

An attached log must finish its durable write before a decision is returned. If storage fails,
`decide` throws `AdmissionLogError`; the HTTP service returns 503 and never admits the request.
It does not append a second fallback decision or undo a replay claim.

### Run the five examples and re-verify a receipt

```sh
npm run build
npm run contrast -- --json data/contrast.json
# All five policies, both presenters: 10 decisions + 10 replay refusals = 20 receipt files.
# The contrast record includes the example gate's public JWK; retain it when running the example.
npm run reverify-admission -- docs/admission-example.json docs/admission-example-gate-key.json
```

These are real log entries written by the examples through the same gate and storage path. The
presenters and issuer are explicitly illustrative test fixtures: **no production burn or Provian
signature is claimed**. The sensitive-site example uses a local anchor stub; its receipt keeps
that example's roots and can be checked after the stub stops.

[This complete example receipt](docs/admission-example.json) is the established presenter's
onboarding ALLOW. [The example's retained public key](docs/admission-example-gate-key.json)
authenticates it. For production, obtain the trusted gate key independently; copying a key out of
an untrusted receipt does not establish its identity.

<details>
<summary>Actual complete entry from the example run</summary>

```json
{
  "record": {
    "anchor_observations": [],
    "challenge": {
      "audience": "gate.example.com",
      "challenge": "4f462286803ffde485bb5f7be047eb904fecbd931b9700479c544947ba93cb57",
      "expiresAt": 1791591300,
      "issuedAt": 1791590400,
      "predicates": [
        {
          "field": "continuity.active_days",
          "op": "gte",
          "threshold": 30
        },
        {
          "field": "continuity.active_days_90d",
          "op": "gte",
          "threshold": 10
        },
        {
          "field": "work.witnessed_90d",
          "op": "gte",
          "threshold": 25
        },
        {
          "field": "consumption.independent_parties",
          "op": "gte",
          "threshold": 3
        },
        {
          "field": "accountability.human_beneficiary",
          "op": "eq",
          "threshold": 1
        },
        {
          "field": "standing.adverse_events_90d",
          "op": "in",
          "set": [
            0
          ]
        },
        {
          "field": "standing.open_bond_claims_against",
          "op": "eq",
          "threshold": 0
        },
        {
          "field": "standing.invalidation_active",
          "op": "eq",
          "threshold": 0
        }
      ],
      "requester": {
        "id": "gate.example.com",
        "kid": "gate-k1",
        "type": "domain"
      },
      "return": "https://gate.example.com/gates/counterparty-onboarding/decide",
      "sig": "moN_BE9POyFVlbwPxTf5R4_Kuirwf6-HE5VxJS1NFgIb9_1BzaId87oHEQL7ENo7ZtEvYtbqUmFT8KPoHdLYBA",
      "v": 1
    },
    "context": {
      "approval": null,
      "gate_state_reasons": [],
      "mode": "enforce",
      "request_key_thumbprint": null
    },
    "decision": {
      "action": "Let an agent this system has never met act for the first time",
      "at": "2026-10-10T00:00:00.000Z",
      "binding": {
        "device": {
          "bound": true,
          "bound_via": "registration",
          "continuity_days": 372,
          "device_ref": "lSASKDduOot275z8YmZkMJrRrwuuBRqWUpsRopMGPw8",
          "non_exportability": "attested",
          "scheme": "tpm2_quote",
          "witnessed_share_bps": 7400
        },
        "request_key_thumbprint": null,
        "session_content": "clean",
        "standing_handle": "d6JoQNpUokUYTkLBN9fNCfyPuF2nEw2n_Vx9lb0Xm4I"
      },
      "decision": "allow",
      "disclosures": [],
      "gate": "gate.example.com",
      "mode": "enforce",
      "policy": "counterparty-onboarding",
      "predicates": [
        {
          "field": "continuity.active_days",
          "op": "gte",
          "result": true,
          "threshold": 30
        },
        {
          "field": "continuity.active_days_90d",
          "op": "gte",
          "result": true,
          "threshold": 10
        },
        {
          "field": "work.witnessed_90d",
          "op": "gte",
          "result": true,
          "threshold": 25
        },
        {
          "field": "consumption.independent_parties",
          "op": "gte",
          "result": true,
          "threshold": 3
        },
        {
          "field": "accountability.human_beneficiary",
          "op": "eq",
          "result": true,
          "threshold": 1
        },
        {
          "field": "standing.adverse_events_90d",
          "op": "in",
          "result": true,
          "set": [
            0
          ]
        },
        {
          "field": "standing.open_bond_claims_against",
          "op": "eq",
          "result": true,
          "threshold": 0
        },
        {
          "field": "standing.invalidation_active",
          "op": "eq",
          "result": true,
          "threshold": 0
        }
      ],
      "presentation": {
        "challenge_expires_at": 1791591300,
        "id": "026273fa9f355f9dce134386b747f6752cc8e07292f47487fe652a02d0302b56",
        "presenter": {
          "address": "0x9493c31d5abf66ac25912ab08edcee6e004e1783",
          "wallet_id": "wallet_aw_illustrative_established"
        },
        "requester": {
          "id": "gate.example.com",
          "type": "domain"
        },
        "tier": "reputation"
      },
      "reasons": [
        "true: continuity.active_days gte 30",
        "true: continuity.active_days_90d gte 10",
        "true: work.witnessed_90d gte 25",
        "true: consumption.independent_parties gte 3",
        "true: accountability.human_beneficiary eq 1",
        "true: standing.adverse_events_90d in {0}",
        "true: standing.open_bond_claims_against eq 0",
        "true: standing.invalidation_active eq 0"
      ],
      "report": {
        "decision": "ALLOW",
        "reason": "Every question this gate asked was answered yes, and nothing in Standing objects.",
        "reasons": [
          "Every question this gate asked was answered yes, and nothing in Standing objects."
        ],
        "sections": [
          {
            "heading": "Identity",
            "lines": [
              {
                "fields": [
                  "continuity.first_seen_ms"
                ],
                "source": "disclosed",
                "text": "First witnessed 2025-08-05, 431 days before this presentation."
              },
              {
                "fields": [
                  "continuity.active_days"
                ],
                "source": "answer",
                "text": "At least 30 distinct days active under witness."
              },
              {
                "fields": [
                  "continuity.active_days_90d"
                ],
                "source": "answer",
                "text": "At least 10 active days in the last 90."
              },
              {
                "fields": [
                  "continuity.registered_devices"
                ],
                "source": "disclosed",
                "text": "3 registered devices."
              },
              {
                "fields": [
                  "continuity.chain_depth"
                ],
                "source": "disclosed",
                "text": "48,210 acts in its hash chain."
              },
              {
                "fields": [
                  "device.bound",
                  "device.non_exportability",
                  "device.continuity_days",
                  "device.witnessed_share_bps"
                ],
                "source": "disclosed",
                "text": "Bound to a registered device (tpm2_quote): its key is non-exportable, attested by the platform; 372 days of continuity, 74% of its witnessed acts."
              }
            ]
          },
          {
            "heading": "Accountable human",
            "lines": [
              {
                "fields": [
                  "accountability.human_beneficiary"
                ],
                "source": "answer",
                "text": "A person is linked to this agent and answers for it."
              },
              {
                "fields": [
                  "accountability.supervised_turns"
                ],
                "source": "disclosed",
                "text": "15,312 turns a person directed."
              }
            ]
          },
          {
            "heading": "Witnessed history",
            "lines": [
              {
                "fields": [
                  "work.witnessed_90d"
                ],
                "source": "answer",
                "text": "At least 25 acts in the last 90 days witnessed by something other than the actor."
              },
              {
                "fields": [
                  "work.compute.forge_witnessed"
                ],
                "source": "disclosed",
                "text": "1,284 commits a code forge witnessed."
              },
              {
                "fields": [
                  "work.hardware_rooted_90d"
                ],
                "source": "disclosed",
                "text": "9,412 hardware-rooted acts in the last 90 days."
              },
              {
                "fields": [
                  "share.witness_90d.hardware_rooted"
                ],
                "source": "disclosed",
                "text": "100% of its work in the last 90 days is hardware-rooted."
              },
              {
                "fields": [
                  "session.content"
                ],
                "source": "disclosed",
                "text": "The session read only input its device witnessed."
              }
            ]
          },
          {
            "heading": "Standing",
            "lines": [
              {
                "fields": [
                  "standing.adverse_events",
                  "standing.adverse_events_90d",
                  "standing.adverse_events_365d"
                ],
                "source": "standing",
                "text": "One adverse event on record: a bond it posted expired — none in the last 90 days, within the last year. It stays in every presentation this actor makes."
              },
              {
                "fields": [
                  "standing.open_bond_claims_against",
                  "standing.invalidation_active"
                ],
                "source": "standing",
                "text": "No open bond claim against it; no active invalidation."
              }
            ]
          },
          {
            "heading": "Counterparties",
            "lines": [
              {
                "fields": [
                  "consumption.independent_parties"
                ],
                "source": "answer",
                "text": "At least 3 independent parties built on its output."
              },
              {
                "fields": [
                  "coupling.independent_owners"
                ],
                "source": "disclosed",
                "text": "212 owners other than itself whose work it cites."
              },
              {
                "fields": [
                  "money.independent_payers_90d"
                ],
                "source": "disclosed",
                "text": "19 independent parties paid it in the last 90 days."
              }
            ]
          },
          {
            "heading": "Money witnessed",
            "lines": [
              {
                "fields": [
                  "money.witnessed_inbound"
                ],
                "source": "disclosed",
                "text": "640 inbound payments the chain witnessed."
              },
              {
                "fields": [
                  "money.witnessed_inbound_90d"
                ],
                "source": "disclosed",
                "text": "71 inbound payments the chain witnessed in the last 90 days."
              },
              {
                "fields": [
                  "money.witnessed_financial_90d"
                ],
                "source": "disclosed",
                "text": "184 financial acts the chain witnessed in the last 90 days."
              },
              {
                "fields": [
                  "money.promises_fulfilled"
                ],
                "source": "disclosed",
                "text": "31 promises fulfilled."
              },
              {
                "fields": [
                  "money.promises_defaulted"
                ],
                "source": "disclosed",
                "text": "No promise defaulted."
              },
              {
                "fields": [
                  "money.escrows_completed_as_provider"
                ],
                "source": "disclosed",
                "text": "44 escrows completed as the provider."
              }
            ]
          }
        ]
      },
      "scope": "full",
      "standing": {
        "adverse_events": 1,
        "adverse_events_30d": 0,
        "adverse_events_365d": 1,
        "adverse_events_90d": 0,
        "bond_active": true,
        "by_type": {
          "standing.bond_expired": 1
        },
        "invalidation_active": false,
        "open_bond_claims_against": 0
      },
      "verification": {
        "local": "valid",
        "onchain_checked": false,
        "relay": "skipped",
        "replay": "first"
      },
      "would_have": "allow"
    },
    "gate_public_jwk": {
      "crv": "Ed25519",
      "kid": "gate-k1",
      "kty": "OKP",
      "x": "P660act2Opjz8RaF0gfEM6oJTq1G7BVFRCmSdTk1H0Q"
    },
    "id": "dc85127b-0965-434e-98f9-77c9555d18a2",
    "kind": "provian-gate-admission.v1",
    "policy": {
      "action": "Let an agent this system has never met act for the first time",
      "description": "Admit a stranger when it has been active under witness for a month and is active now, its recent work was witnessed, independent parties have built on its output, a person answers for it, and nothing adverse stands against it in the last 90 days.",
      "name": "Counterparty onboarding",
      "predicates": [
        {
          "field": "continuity.active_days",
          "op": "gte",
          "threshold": 30
        },
        {
          "field": "continuity.active_days_90d",
          "op": "gte",
          "threshold": 10
        },
        {
          "field": "work.witnessed_90d",
          "op": "gte",
          "threshold": 25
        },
        {
          "field": "consumption.independent_parties",
          "op": "gte",
          "threshold": 3
        },
        {
          "field": "accountability.human_beneficiary",
          "op": "eq",
          "threshold": 1
        },
        {
          "field": "standing.adverse_events_90d",
          "op": "in",
          "set": [
            0
          ]
        },
        {
          "field": "standing.open_bond_claims_against",
          "op": "eq",
          "threshold": 0
        },
        {
          "field": "standing.invalidation_active",
          "op": "eq",
          "threshold": 0
        }
      ],
      "slug": "counterparty-onboarding"
    },
    "received_at": "2026-12-14T05:47:57.338Z",
    "token": "eyJ0aWVyIjoicmVwdXRhdGlvbiIsInBheWxvYWQiOnsidiI6MiwidGllciI6InJlcHV0YXRpb24iLCJpc3MiOiJodHRwczovL3Byb3ZpYW4uYWkiLCJzdWIiOiJ3YWxsZXRfYXdfaWxsdXN0cmF0aXZlX2VzdGFibGlzaGVkIiwicHJlc2VudGVyX2FkZHJlc3MiOiIweDk0OTNjMzFkNWFiZjY2YWMyNTkxMmFiMDhlZGNlZTZlMDA0ZTE3ODMiLCJhdWQiOiJnYXRlLmV4YW1wbGUuY29tIiwiY2hhbCI6IjRmNDYyMjg2ODAzZmZkZTQ4NWJiNWY3YmUwNDdlYjkwNGZlY2JkOTMxYjk3MDA0NzljNTQ0OTQ3YmE5M2NiNTciLCJpYXQiOjE3OTE1OTA0MDAsImV4cCI6MTc5MTU5MDcwMCwianRpIjoicHJlc19jYTMzYWYwY2I3NDRiZGY0IiwiYnVybl9pZCI6IjAyNjI3M2ZhOWYzNTVmOWRjZTEzNDM4NmI3NDdmNjc1MmNjOGUwNzI5MmY0NzQ4N2ZlNjUyYTAyZDAzMDJiNTYiLCJwcmVzZW50ZXJfcG9wIjp7InNjaGVtZSI6ImVjZHNhX3NoYTI1Nl9zZWNwMjU2azEiLCJzaWduYXR1cmUiOiIzMDQ0MDIyMDM5MTE0ZmJjYWUzNjlkNGRlMDg1ZWVkYTA3MjI4NGE0NGU1Y2YwZmZiZmYzNzE3MTA1NTM3NjE5OWRkYTlmZDYwMjIwMWRlODA1OTAxYTM4MjM2NmVkNjFhNDEwYmJjZjM0MGY1ZGU0MTAwMDJjZTNhMzQzMjJhY2U0YWEzNGZkODgwMiIsInB1YmtleSI6ImJhYzhkODg3Y2E3MTE0MTQwNTY1ZTRlYTBiMTMzMDA2NzU0MTYxNTM2MWIzMjRkODlmY2ZmOWQ1NzFkYzBlNGUxZGIwNDhmNjY4NGRmZWRlMTJhYjA2MTQ2NTQ3YjY2ZDY2NjJjYTVmNzc5OWYzODRlYjhlNjMzOWRiMDE1ZjM3In0sInJlcHV0YXRpb24iOnsiZmFjdHMiOnsic3RhbmRpbmcuYWR2ZXJzZV9ldmVudHMiOjEsInN0YW5kaW5nLmFkdmVyc2VfZXZlbnRzXzMwZCI6MCwic3RhbmRpbmcuYWR2ZXJzZV9ldmVudHNfOTBkIjowLCJzdGFuZGluZy5hZHZlcnNlX2V2ZW50c18zNjVkIjoxLCJzdGFuZGluZy5ib25kX2FjdGl2ZSI6MSwic3RhbmRpbmcub3Blbl9ib25kX2NsYWltc19hZ2FpbnN0IjowLCJzdGFuZGluZy5pbnZhbGlkYXRpb25fYWN0aXZlIjowLCJzdGFuZGluZy5hZHZlcnNlX2dhdGVfb3V0Y29tZXMiOjAsInN0YW5kaW5nLmNvbnRlc3RlZF9nYXRlX291dGNvbWVzIjowLCJzdGFuZGluZy5ib25kX2V4cGlyZWQiOjEsImFjdG9yLmlzX2FnZW50IjoxLCJjb250aW51aXR5LmZpcnN0X3NlZW5fbXMiOjE3NTQzNTIwMDAwMDAsImNvbnRpbnVpdHkubGFzdF9zZWVuX21zIjoxNzkxNTg2ODAwMDAwLCJjb250aW51aXR5LmNoYWluX2RlcHRoIjo0ODIxMCwiY29udGludWl0eS5hY3RpdmVfZGF5c18zMGQiOjI5LCJjb250aW51aXR5LmFjdGl2ZV9kYXlzXzM2NWQiOjMxOCwiY29udGludWl0eS5zdHJlYWtfZGF5cyI6NDEsImNvbnRpbnVpdHkucmVnaXN0ZXJlZF9kZXZpY2VzIjozLCJhY2NvdW50YWJpbGl0eS5zdXBlcnZpc2VkX3R1cm5zIjoxNTMxMiwid29yay50b3RhbCI6NDgyMTAsIndvcmsud2l0bmVzc2VkIjo0Nzk2NCwid29yay5jb21wdXRlLmZvcmdlX3dpdG5lc3NlZCI6MTI4NCwid29yay5oYXJkd2FyZV9yb290ZWQiOjIxNjQwLCJ3b3JrLmhhcmR3YXJlX3Jvb3RlZF85MGQiOjk0MTIsInNoYXJlLndpdG5lc3NfOTBkLmhhcmR3YXJlX3Jvb3RlZCI6MTAwMDAsImNvbXBvc2l0aW9uLmF0dGVzdGVkX2lzc3VlcnMiOjEsImNvbXBvc2l0aW9uLm1lYXN1cmVtZW50cyI6MSwiY29tcG9zaXRpb24uYXR0ZXN0ZWRfcmVnaW9ucyI6MSwiY29tcG9zaXRpb24uaXNzdWVyLjU5NDc1OTU5NGI5YjYxNTI0ZjZjOGVmNjY4ZjcxNzdmN2I5MDY2YmMwNjc0ZjJmNDlmZTllMDUyYmU3OGJlYjIiOjIxNjQwLCJjb21wb3NpdGlvbi5tZWFzdXJlbWVudC5zaGEyNTY6OWYyYzFhN2UwZDRiNmM4ZTNhNWY3ZDliMWMzZTVhN2YyZDRiNmM4ZTBhMWYzZDViN2M5ZTFhM2Y1ZDdiOWMxZSI6MjE2NDAsImNvbXBvc2l0aW9uLnJlZ2lvbi51cy1jZW50cmFsMSI6MjE2NDAsInNoYXJlLmlzc3Vlcl85MGQuNTk0NzU5NTk0YjliNjE1MjRmNmM4ZWY2NjhmNzE3N2Y3YjkwNjZiYzA2NzRmMmY0OWZlOWUwNTJiZTc4YmViMiI6MTAwMDAsInNoYXJlLm1lYXN1cmVtZW50XzkwZC5zaGEyNTY6OWYyYzFhN2UwZDRiNmM4ZTNhNWY3ZDliMWMzZTVhN2YyZDRiNmM4ZTBhMWYzZDViN2M5ZTFhM2Y1ZDdiOWMxZSI6MTAwMDAsInNoYXJlLnJlZ2lvbl85MGQudXMtY2VudHJhbDEiOjEwMDAwLCJjb25zdW1wdGlvbi5lZGdlcyI6Mjk0MSwiY291cGxpbmcuZGlzdGluY3Rfb3duZXJzIjoyMzAsImNvdXBsaW5nLmluZGVwZW5kZW50X293bmVycyI6MjEyLCJtb25leS53aXRuZXNzZWRfaW5ib3VuZCI6NjQwLCJtb25leS53aXRuZXNzZWRfaW5ib3VuZF85MGQiOjcxLCJtb25leS5pbmRlcGVuZGVudF9wYXllcnMiOjExOCwibW9uZXkuaW5kZXBlbmRlbnRfcGF5ZXJzXzkwZCI6MTksIm1vbmV5LndpdG5lc3NlZF9maW5hbmNpYWwiOjExMjIsIm1vbmV5LndpdG5lc3NlZF9maW5hbmNpYWxfOTBkIjoxODQsIm1vbmV5LnByb21pc2VzX2Z1bGZpbGxlZCI6MzEsIm1vbmV5LnByb21pc2VzX2RlZmF1bHRlZCI6MCwibW9uZXkuZXNjcm93c19jb21wbGV0ZWRfYXNfcHJvdmlkZXIiOjQ0LCJkZXZpY2UuYm91bmQiOjEsImRldmljZS5jb250aW51aXR5X2RheXMiOjM3MiwiZGV2aWNlLndpdG5lc3NlZF9zaGFyZV9icHMiOjc0MDAsImRldmljZS5ub25fZXhwb3J0YWJpbGl0eSI6Miwic2Vzc2lvbi5jb250ZW50IjoyfSwicHJlZGljYXRlcyI6W3siZmllbGQiOiJjb250aW51aXR5LmFjdGl2ZV9kYXlzIiwib3AiOiJndGUiLCJ0aHJlc2hvbGQiOjMwLCJyZXN1bHQiOnRydWV9LHsiZmllbGQiOiJjb250aW51aXR5LmFjdGl2ZV9kYXlzXzkwZCIsIm9wIjoiZ3RlIiwidGhyZXNob2xkIjoxMCwicmVzdWx0Ijp0cnVlfSx7ImZpZWxkIjoid29yay53aXRuZXNzZWRfOTBkIiwib3AiOiJndGUiLCJ0aHJlc2hvbGQiOjI1LCJyZXN1bHQiOnRydWV9LHsiZmllbGQiOiJjb25zdW1wdGlvbi5pbmRlcGVuZGVudF9wYXJ0aWVzIiwib3AiOiJndGUiLCJ0aHJlc2hvbGQiOjMsInJlc3VsdCI6dHJ1ZX0seyJmaWVsZCI6ImFjY291bnRhYmlsaXR5Lmh1bWFuX2JlbmVmaWNpYXJ5Iiwib3AiOiJlcSIsInRocmVzaG9sZCI6MSwicmVzdWx0Ijp0cnVlfSx7ImZpZWxkIjoic3RhbmRpbmcuYWR2ZXJzZV9ldmVudHNfOTBkIiwib3AiOiJpbiIsInNldCI6WzBdLCJyZXN1bHQiOnRydWV9LHsiZmllbGQiOiJzdGFuZGluZy5vcGVuX2JvbmRfY2xhaW1zX2FnYWluc3QiLCJvcCI6ImVxIiwidGhyZXNob2xkIjowLCJyZXN1bHQiOnRydWV9LHsiZmllbGQiOiJzdGFuZGluZy5pbnZhbGlkYXRpb25fYWN0aXZlIiwib3AiOiJlcSIsInRocmVzaG9sZCI6MCwicmVzdWx0Ijp0cnVlfV0sInJlZGFjdGVkIjpbXX0sImNoYWxfZXhwIjoxNzkxNTkxMzAwLCJyZXF1ZXN0ZXIiOnsidHlwZSI6ImRvbWFpbiIsImlkIjoiZ2F0ZS5leGFtcGxlLmNvbSJ9LCJkZXZpY2UiOnsiYm91bmQiOnRydWUsInNjaGVtZSI6InRwbTJfcXVvdGUiLCJub25fZXhwb3J0YWJpbGl0eSI6ImF0dGVzdGVkIiwiZGV2aWNlX3JlZiI6ImxTQVNLRGR1T290Mjc1ejhZbVprTUpyUnJ3dXVCUnFXVXBzUm9wTUdQdzgiLCJjb250aW51aXR5X2RheXMiOjM3Miwid2l0bmVzc2VkX3NoYXJlX2JwcyI6NzQwMCwiYm91bmRfdmlhIjoicmVnaXN0cmF0aW9uIn0sInNlc3Npb25fY29udGVudCI6ImNsZWFuIiwic3RhbmRpbmdfaGFuZGxlIjoiZDZKb1FOcFVva1VZVGtMQk45Zk5DZnlQdUYybkV3Mm5fVng5bGIwWG00SSJ9LCJwcm92aWFuX2p3cyI6ImV5SmhiR2NpT2lKRlpFUlRRU0lzSW10cFpDSTZJbWxzYkhWemRISmhkR2wyWlMxcGMzTjFaWEl0YXpFaUxDSjBlWEFpT2lKd2NtOTJhV0Z1TFhCeVpYTmxiblJoZEdsdmJpdHFkM1FpZlEuZXlKMklqb3lMQ0owYVdWeUlqb2ljbVZ3ZFhSaGRHbHZiaUlzSW1semN5STZJbWgwZEhCek9pOHZjSEp2ZG1saGJpNWhhU0lzSW5OMVlpSTZJbmRoYkd4bGRGOWhkMTlwYkd4MWMzUnlZWFJwZG1WZlpYTjBZV0pzYVhOb1pXUWlMQ0p3Y21WelpXNTBaWEpmWVdSa2NtVnpjeUk2SWpCNE9UUTVNMk16TVdRMVlXSm1OalpoWXpJMU9URXlZV0l3T0dWa1kyVmxObVV3TURSbE1UYzRNeUlzSW1GMVpDSTZJbWRoZEdVdVpYaGhiWEJzWlM1amIyMGlMQ0pqYUdGc0lqb2lOR1kwTmpJeU9EWTRNRE5tWm1SbE5EZzFZbUkxWmpkaVpUQTBOMlZpT1RBMFptVmpZbVE1TXpGaU9UY3dNRFEzT1dNMU5EUTVORGRpWVRrelkySTFOeUlzSW1saGRDSTZNVGM1TVRVNU1EUXdNQ3dpWlhod0lqb3hOemt4TlRrd056QXdMQ0pxZEdraU9pSndjbVZ6WDJOaE16TmhaakJqWWpjME5HSmtaalFpTENKaWRYSnVYMmxrSWpvaU1ESTJNamN6Wm1FNVpqTTFOV1k1WkdObE1UTTBNemcyWWpjME4yWTJOelV5WTJNNFpUQTNNamt5WmpRM05EZzNabVUyTlRKaE1ESmtNRE13TW1JMU5pSXNJbkJ5WlhObGJuUmxjbDl3YjNBaU9uc2ljMk5vWlcxbElqb2laV05rYzJGZmMyaGhNalUyWDNObFkzQXlOVFpyTVNJc0luTnBaMjVoZEhWeVpTSTZJak13TkRRd01qSXdNemt4TVRSbVltTmhaVE0yT1dRMFpHVXdPRFZsWldSaE1EY3lNamcwWVRRMFpUVmpaakJtWm1KbVpqTTNNVGN4TURVMU16YzJNVGs1WkdSaE9XWmtOakF5TWpBeFpHVTRNRFU1TURGaE16Z3lNelkyWldRMk1XRTBNVEJpWW1ObU16UXdaalZrWlRReE1EQXdNbU5sTTJFek5ETXlNbUZqWlRSaFlUTTBabVE0T0RBeUlpd2ljSFZpYTJWNUlqb2lZbUZqT0dRNE9EZGpZVGN4TVRReE5EQTFOalZsTkdWaE1HSXhNek13TURZM05UUXhOakUxTXpZeFlqTXlOR1E0T1daalptWTVaRFUzTVdSak1HVTBaVEZrWWpBME9HWTJOamcwWkdabFpHVXhNbUZpTURZeE5EWTFORGRpTmpaa05qWTJNbU5oTldZM056azVaak00TkdWaU9HVTJNek01WkdJd01UVm1NemNpZlN3aWNtVndkWFJoZEdsdmJpSTZleUptWVdOMGN5STZleUp6ZEdGdVpHbHVaeTVoWkhabGNuTmxYMlYyWlc1MGN5STZNU3dpYzNSaGJtUnBibWN1WVdSMlpYSnpaVjlsZG1WdWRITmZNekJrSWpvd0xDSnpkR0Z1WkdsdVp5NWhaSFpsY25ObFgyVjJaVzUwYzE4NU1HUWlPakFzSW5OMFlXNWthVzVuTG1Ga2RtVnljMlZmWlhabGJuUnpYek0yTldRaU9qRXNJbk4wWVc1a2FXNW5MbUp2Ym1SZllXTjBhWFpsSWpveExDSnpkR0Z1WkdsdVp5NXZjR1Z1WDJKdmJtUmZZMnhoYVcxelgyRm5ZV2x1YzNRaU9qQXNJbk4wWVc1a2FXNW5MbWx1ZG1Gc2FXUmhkR2x2Ymw5aFkzUnBkbVVpT2pBc0luTjBZVzVrYVc1bkxtRmtkbVZ5YzJWZloyRjBaVjl2ZFhSamIyMWxjeUk2TUN3aWMzUmhibVJwYm1jdVkyOXVkR1Z6ZEdWa1gyZGhkR1ZmYjNWMFkyOXRaWE1pT2pBc0luTjBZVzVrYVc1bkxtSnZibVJmWlhod2FYSmxaQ0k2TVN3aVlXTjBiM0l1YVhOZllXZGxiblFpT2pFc0ltTnZiblJwYm5WcGRIa3VabWx5YzNSZmMyVmxibDl0Y3lJNk1UYzFORE0xTWpBd01EQXdNQ3dpWTI5dWRHbHVkV2wwZVM1c1lYTjBYM05sWlc1ZmJYTWlPakUzT1RFMU9EWTRNREF3TURBc0ltTnZiblJwYm5WcGRIa3VZMmhoYVc1ZlpHVndkR2dpT2pRNE1qRXdMQ0pqYjI1MGFXNTFhWFI1TG1GamRHbDJaVjlrWVhselh6TXdaQ0k2TWprc0ltTnZiblJwYm5WcGRIa3VZV04wYVhabFgyUmhlWE5mTXpZMVpDSTZNekU0TENKamIyNTBhVzUxYVhSNUxuTjBjbVZoYTE5a1lYbHpJam8wTVN3aVkyOXVkR2x1ZFdsMGVTNXlaV2RwYzNSbGNtVmtYMlJsZG1salpYTWlPak1zSW1GalkyOTFiblJoWW1sc2FYUjVMbk4xY0dWeWRtbHpaV1JmZEhWeWJuTWlPakUxTXpFeUxDSjNiM0pyTG5SdmRHRnNJam8wT0RJeE1Dd2lkMjl5YXk1M2FYUnVaWE56WldRaU9qUTNPVFkwTENKM2IzSnJMbU52YlhCMWRHVXVabTl5WjJWZmQybDBibVZ6YzJWa0lqb3hNamcwTENKM2IzSnJMbWhoY21SM1lYSmxYM0p2YjNSbFpDSTZNakUyTkRBc0luZHZjbXN1YUdGeVpIZGhjbVZmY205dmRHVmtYemt3WkNJNk9UUXhNaXdpYzJoaGNtVXVkMmwwYm1WemMxODVNR1F1YUdGeVpIZGhjbVZmY205dmRHVmtJam94TURBd01Dd2lZMjl0Y0c5emFYUnBiMjR1WVhSMFpYTjBaV1JmYVhOemRXVnljeUk2TVN3aVkyOXRjRzl6YVhScGIyNHViV1ZoYzNWeVpXMWxiblJ6SWpveExDSmpiMjF3YjNOcGRHbHZiaTVoZEhSbGMzUmxaRjl5WldkcGIyNXpJam94TENKamIyMXdiM05wZEdsdmJpNXBjM04xWlhJdU5UazBOelU1TlRrMFlqbGlOakUxTWpSbU5tTTRaV1kyTmpobU56RTNOMlkzWWprd05qWmlZekEyTnpSbU1tWTBPV1psT1dVd05USmlaVGM0WW1WaU1pSTZNakUyTkRBc0ltTnZiWEJ2YzJsMGFXOXVMbTFsWVhOMWNtVnRaVzUwTG5Ob1lUSTFOam81WmpKak1XRTNaVEJrTkdJMll6aGxNMkUxWmpka09XSXhZek5sTldFM1pqSmtOR0kyWXpobE1HRXhaak5rTldJM1l6bGxNV0V6WmpWa04ySTVZekZsSWpveU1UWTBNQ3dpWTI5dGNHOXphWFJwYjI0dWNtVm5hVzl1TG5WekxXTmxiblJ5WVd3eElqb3lNVFkwTUN3aWMyaGhjbVV1YVhOemRXVnlYemt3WkM0MU9UUTNOVGsxT1RSaU9XSTJNVFV5TkdZMll6aGxaalkyT0dZM01UYzNaamRpT1RBMk5tSmpNRFkzTkdZeVpqUTVabVU1WlRBMU1tSmxOemhpWldJeUlqb3hNREF3TUN3aWMyaGhjbVV1YldWaGMzVnlaVzFsYm5SZk9UQmtMbk5vWVRJMU5qbzVaakpqTVdFM1pUQmtOR0kyWXpobE0yRTFaamRrT1dJeFl6TmxOV0UzWmpKa05HSTJZemhsTUdFeFpqTmtOV0kzWXpsbE1XRXpaalZrTjJJNVl6RmxJam94TURBd01Dd2ljMmhoY21VdWNtVm5hVzl1WHprd1pDNTFjeTFqWlc1MGNtRnNNU0k2TVRBd01EQXNJbU52Ym5OMWJYQjBhVzl1TG1Wa1oyVnpJam95T1RReExDSmpiM1Z3YkdsdVp5NWthWE4wYVc1amRGOXZkMjVsY25NaU9qSXpNQ3dpWTI5MWNHeHBibWN1YVc1a1pYQmxibVJsYm5SZmIzZHVaWEp6SWpveU1USXNJbTF2Ym1WNUxuZHBkRzVsYzNObFpGOXBibUp2ZFc1a0lqbzJOREFzSW0xdmJtVjVMbmRwZEc1bGMzTmxaRjlwYm1KdmRXNWtYemt3WkNJNk56RXNJbTF2Ym1WNUxtbHVaR1Z3Wlc1a1pXNTBYM0JoZVdWeWN5STZNVEU0TENKdGIyNWxlUzVwYm1SbGNHVnVaR1Z1ZEY5d1lYbGxjbk5mT1RCa0lqb3hPU3dpYlc5dVpYa3VkMmwwYm1WemMyVmtYMlpwYm1GdVkybGhiQ0k2TVRFeU1pd2liVzl1WlhrdWQybDBibVZ6YzJWa1gyWnBibUZ1WTJsaGJGODVNR1FpT2pFNE5Dd2liVzl1WlhrdWNISnZiV2x6WlhOZlpuVnNabWxzYkdWa0lqb3pNU3dpYlc5dVpYa3VjSEp2YldselpYTmZaR1ZtWVhWc2RHVmtJam93TENKdGIyNWxlUzVsYzJOeWIzZHpYMk52YlhCc1pYUmxaRjloYzE5d2NtOTJhV1JsY2lJNk5EUXNJbVJsZG1salpTNWliM1Z1WkNJNk1Td2laR1YyYVdObExtTnZiblJwYm5WcGRIbGZaR0Y1Y3lJNk16Y3lMQ0prWlhacFkyVXVkMmwwYm1WemMyVmtYM05vWVhKbFgySndjeUk2TnpRd01Dd2laR1YyYVdObExtNXZibDlsZUhCdmNuUmhZbWxzYVhSNUlqb3lMQ0p6WlhOemFXOXVMbU52Ym5SbGJuUWlPako5TENKd2NtVmthV05oZEdWeklqcGJleUptYVdWc1pDSTZJbU52Ym5ScGJuVnBkSGt1WVdOMGFYWmxYMlJoZVhNaUxDSnZjQ0k2SW1kMFpTSXNJblJvY21WemFHOXNaQ0k2TXpBc0luSmxjM1ZzZENJNmRISjFaWDBzZXlKbWFXVnNaQ0k2SW1OdmJuUnBiblZwZEhrdVlXTjBhWFpsWDJSaGVYTmZPVEJrSWl3aWIzQWlPaUpuZEdVaUxDSjBhSEpsYzJodmJHUWlPakV3TENKeVpYTjFiSFFpT25SeWRXVjlMSHNpWm1sbGJHUWlPaUozYjNKckxuZHBkRzVsYzNObFpGODVNR1FpTENKdmNDSTZJbWQwWlNJc0luUm9jbVZ6YUc5c1pDSTZNalVzSW5KbGMzVnNkQ0k2ZEhKMVpYMHNleUptYVdWc1pDSTZJbU52Ym5OMWJYQjBhVzl1TG1sdVpHVndaVzVrWlc1MFgzQmhjblJwWlhNaUxDSnZjQ0k2SW1kMFpTSXNJblJvY21WemFHOXNaQ0k2TXl3aWNtVnpkV3gwSWpwMGNuVmxmU3g3SW1acFpXeGtJam9pWVdOamIzVnVkR0ZpYVd4cGRIa3VhSFZ0WVc1ZlltVnVaV1pwWTJsaGNua2lMQ0p2Y0NJNkltVnhJaXdpZEdoeVpYTm9iMnhrSWpveExDSnlaWE4xYkhRaU9uUnlkV1Y5TEhzaVptbGxiR1FpT2lKemRHRnVaR2x1Wnk1aFpIWmxjbk5sWDJWMlpXNTBjMTg1TUdRaUxDSnZjQ0k2SW1sdUlpd2ljMlYwSWpwYk1GMHNJbkpsYzNWc2RDSTZkSEoxWlgwc2V5Sm1hV1ZzWkNJNkluTjBZVzVrYVc1bkxtOXdaVzVmWW05dVpGOWpiR0ZwYlhOZllXZGhhVzV6ZENJc0ltOXdJam9pWlhFaUxDSjBhSEpsYzJodmJHUWlPakFzSW5KbGMzVnNkQ0k2ZEhKMVpYMHNleUptYVdWc1pDSTZJbk4wWVc1a2FXNW5MbWx1ZG1Gc2FXUmhkR2x2Ymw5aFkzUnBkbVVpTENKdmNDSTZJbVZ4SWl3aWRHaHlaWE5vYjJ4a0lqb3dMQ0p5WlhOMWJIUWlPblJ5ZFdWOVhTd2ljbVZrWVdOMFpXUWlPbHRkZlN3aVkyaGhiRjlsZUhBaU9qRTNPVEUxT1RFek1EQXNJbkpsY1hWbGMzUmxjaUk2ZXlKMGVYQmxJam9pWkc5dFlXbHVJaXdpYVdRaU9pSm5ZWFJsTG1WNFlXMXdiR1V1WTI5dEluMHNJbVJsZG1salpTSTZleUppYjNWdVpDSTZkSEoxWlN3aWMyTm9aVzFsSWpvaWRIQnRNbDl4ZFc5MFpTSXNJbTV2Ymw5bGVIQnZjblJoWW1sc2FYUjVJam9pWVhSMFpYTjBaV1FpTENKa1pYWnBZMlZmY21WbUlqb2liRk5CVTB0RVpIVlBiM1F5TnpWNk9GbHRXbXROU25KU2NuZDFkVUpTY1ZkVmNITlNiM0JOUjFCM09DSXNJbU52Ym5ScGJuVnBkSGxmWkdGNWN5STZNemN5TENKM2FYUnVaWE56WldSZmMyaGhjbVZmWW5CeklqbzNOREF3TENKaWIzVnVaRjkyYVdFaU9pSnlaV2RwYzNSeVlYUnBiMjRpZlN3aWMyVnpjMmx2Ymw5amIyNTBaVzUwSWpvaVkyeGxZVzRpTENKemRHRnVaR2x1WjE5b1lXNWtiR1VpT2lKa05rcHZVVTV3Vlc5clZWbFVhMHhDVGpsbVRrTm1lVkIxUmpKdVJYY3libDlXZURsc1lqQlliVFJKSW4wLlRMMFF6Q09nQW9xb2Y0ZTVVb3c0d0ZDOUFKQm1GMjhLcTFQVGVUMTZ2VzN0aHA3QTZPNW1DSnBycnVKYkFCemxmcVg4MGR5NUpJUm4yQnpwejh4TUJBIn0",
    "verification": {
      "jwks": [
        {
          "alg": "EdDSA",
          "crv": "Ed25519",
          "kid": "illustrative-issuer-k1",
          "kty": "OKP",
          "x": "imZryog5cgDOs0qE8cXnmXtir_pN-dd_KlfAIP4UKIU"
        }
      ],
      "local": {
        "challengeExpiresAt": 1791591300,
        "device": {
          "bound": true,
          "bound_via": "registration",
          "continuity_days": 372,
          "device_ref": "lSASKDduOot275z8YmZkMJrRrwuuBRqWUpsRopMGPw8",
          "non_exportability": "attested",
          "scheme": "tpm2_quote",
          "witnessed_share_bps": 7400
        },
        "disclosed": {
          "accountability.supervised_turns": 15312,
          "actor.is_agent": 1,
          "composition.attested_issuers": 1,
          "composition.attested_regions": 1,
          "composition.issuer.594759594b9b61524f6c8ef668f7177f7b9066bc0674f2f49fe9e052be78beb2": 21640,
          "composition.measurement.sha256:9f2c1a7e0d4b6c8e3a5f7d9b1c3e5a7f2d4b6c8e0a1f3d5b7c9e1a3f5d7b9c1e": 21640,
          "composition.measurements": 1,
          "composition.region.us-central1": 21640,
          "consumption.edges": 2941,
          "continuity.active_days_30d": 29,
          "continuity.active_days_365d": 318,
          "continuity.chain_depth": 48210,
          "continuity.first_seen_ms": 1754352000000,
          "continuity.last_seen_ms": 1791586800000,
          "continuity.registered_devices": 3,
          "continuity.streak_days": 41,
          "coupling.distinct_owners": 230,
          "coupling.independent_owners": 212,
          "device.bound": 1,
          "device.continuity_days": 372,
          "device.non_exportability": 2,
          "device.witnessed_share_bps": 7400,
          "money.escrows_completed_as_provider": 44,
          "money.independent_payers": 118,
          "money.independent_payers_90d": 19,
          "money.promises_defaulted": 0,
          "money.promises_fulfilled": 31,
          "money.witnessed_financial": 1122,
          "money.witnessed_financial_90d": 184,
          "money.witnessed_inbound": 640,
          "money.witnessed_inbound_90d": 71,
          "session.content": 2,
          "share.issuer_90d.594759594b9b61524f6c8ef668f7177f7b9066bc0674f2f49fe9e052be78beb2": 10000,
          "share.measurement_90d.sha256:9f2c1a7e0d4b6c8e3a5f7d9b1c3e5a7f2d4b6c8e0a1f3d5b7c9e1a3f5d7b9c1e": 10000,
          "share.region_90d.us-central1": 10000,
          "share.witness_90d.hardware_rooted": 10000,
          "standing.adverse_events": 1,
          "standing.adverse_events_30d": 0,
          "standing.adverse_events_365d": 1,
          "standing.adverse_events_90d": 0,
          "standing.adverse_gate_outcomes": 0,
          "standing.bond_active": 1,
          "standing.bond_expired": 1,
          "standing.contested_gate_outcomes": 0,
          "standing.invalidation_active": 0,
          "standing.open_bond_claims_against": 0,
          "work.compute.forge_witnessed": 1284,
          "work.hardware_rooted": 21640,
          "work.hardware_rooted_90d": 9412,
          "work.total": 48210,
          "work.witnessed": 47964
        },
        "onchainChecked": false,
        "payload": {
          "aud": "gate.example.com",
          "burn_id": "026273fa9f355f9dce134386b747f6752cc8e07292f47487fe652a02d0302b56",
          "chal": "4f462286803ffde485bb5f7be047eb904fecbd931b9700479c544947ba93cb57",
          "chal_exp": 1791591300,
          "device": {
            "bound": true,
            "bound_via": "registration",
            "continuity_days": 372,
            "device_ref": "lSASKDduOot275z8YmZkMJrRrwuuBRqWUpsRopMGPw8",
            "non_exportability": "attested",
            "scheme": "tpm2_quote",
            "witnessed_share_bps": 7400
          },
          "exp": 1791590700,
          "iat": 1791590400,
          "iss": "https://provian.ai",
          "jti": "pres_ca33af0cb744bdf4",
          "presenter_address": "0x9493c31d5abf66ac25912ab08edcee6e004e1783",
          "presenter_pop": {
            "pubkey": "bac8d887ca7114140565e4ea0b1330067541615361b324d89fcff9d571dc0e4e1db048f6684dfede12ab06146547b66d6662ca5f7799f384eb8e6339db015f37",
            "scheme": "ecdsa_sha256_secp256k1",
            "signature": "3044022039114fbcae369d4de085eeda072284a44e5cf0ffbff37171055376199dda9fd602201de805901a382366ed61a410bbcf340f5de410002ce3a34322ace4aa34fd8802"
          },
          "reputation": {
            "facts": {
              "accountability.supervised_turns": 15312,
              "actor.is_agent": 1,
              "composition.attested_issuers": 1,
              "composition.attested_regions": 1,
              "composition.issuer.594759594b9b61524f6c8ef668f7177f7b9066bc0674f2f49fe9e052be78beb2": 21640,
              "composition.measurement.sha256:9f2c1a7e0d4b6c8e3a5f7d9b1c3e5a7f2d4b6c8e0a1f3d5b7c9e1a3f5d7b9c1e": 21640,
              "composition.measurements": 1,
              "composition.region.us-central1": 21640,
              "consumption.edges": 2941,
              "continuity.active_days_30d": 29,
              "continuity.active_days_365d": 318,
              "continuity.chain_depth": 48210,
              "continuity.first_seen_ms": 1754352000000,
              "continuity.last_seen_ms": 1791586800000,
              "continuity.registered_devices": 3,
              "continuity.streak_days": 41,
              "coupling.distinct_owners": 230,
              "coupling.independent_owners": 212,
              "device.bound": 1,
              "device.continuity_days": 372,
              "device.non_exportability": 2,
              "device.witnessed_share_bps": 7400,
              "money.escrows_completed_as_provider": 44,
              "money.independent_payers": 118,
              "money.independent_payers_90d": 19,
              "money.promises_defaulted": 0,
              "money.promises_fulfilled": 31,
              "money.witnessed_financial": 1122,
              "money.witnessed_financial_90d": 184,
              "money.witnessed_inbound": 640,
              "money.witnessed_inbound_90d": 71,
              "session.content": 2,
              "share.issuer_90d.594759594b9b61524f6c8ef668f7177f7b9066bc0674f2f49fe9e052be78beb2": 10000,
              "share.measurement_90d.sha256:9f2c1a7e0d4b6c8e3a5f7d9b1c3e5a7f2d4b6c8e0a1f3d5b7c9e1a3f5d7b9c1e": 10000,
              "share.region_90d.us-central1": 10000,
              "share.witness_90d.hardware_rooted": 10000,
              "standing.adverse_events": 1,
              "standing.adverse_events_30d": 0,
              "standing.adverse_events_365d": 1,
              "standing.adverse_events_90d": 0,
              "standing.adverse_gate_outcomes": 0,
              "standing.bond_active": 1,
              "standing.bond_expired": 1,
              "standing.contested_gate_outcomes": 0,
              "standing.invalidation_active": 0,
              "standing.open_bond_claims_against": 0,
              "work.compute.forge_witnessed": 1284,
              "work.hardware_rooted": 21640,
              "work.hardware_rooted_90d": 9412,
              "work.total": 48210,
              "work.witnessed": 47964
            },
            "predicates": [
              {
                "field": "continuity.active_days",
                "op": "gte",
                "result": true,
                "threshold": 30
              },
              {
                "field": "continuity.active_days_90d",
                "op": "gte",
                "result": true,
                "threshold": 10
              },
              {
                "field": "work.witnessed_90d",
                "op": "gte",
                "result": true,
                "threshold": 25
              },
              {
                "field": "consumption.independent_parties",
                "op": "gte",
                "result": true,
                "threshold": 3
              },
              {
                "field": "accountability.human_beneficiary",
                "op": "eq",
                "result": true,
                "threshold": 1
              },
              {
                "field": "standing.adverse_events_90d",
                "op": "in",
                "result": true,
                "set": [
                  0
                ]
              },
              {
                "field": "standing.open_bond_claims_against",
                "op": "eq",
                "result": true,
                "threshold": 0
              },
              {
                "field": "standing.invalidation_active",
                "op": "eq",
                "result": true,
                "threshold": 0
              }
            ],
            "redacted": []
          },
          "requester": {
            "id": "gate.example.com",
            "type": "domain"
          },
          "session_content": "clean",
          "standing_handle": "d6JoQNpUokUYTkLBN9fNCfyPuF2nEw2n_Vx9lb0Xm4I",
          "sub": "wallet_aw_illustrative_established",
          "tier": "reputation",
          "v": 2
        },
        "predicates": [
          {
            "field": "continuity.active_days",
            "op": "gte",
            "result": true,
            "threshold": 30
          },
          {
            "field": "continuity.active_days_90d",
            "op": "gte",
            "result": true,
            "threshold": 10
          },
          {
            "field": "work.witnessed_90d",
            "op": "gte",
            "result": true,
            "threshold": 25
          },
          {
            "field": "consumption.independent_parties",
            "op": "gte",
            "result": true,
            "threshold": 3
          },
          {
            "field": "accountability.human_beneficiary",
            "op": "eq",
            "result": true,
            "threshold": 1
          },
          {
            "field": "standing.adverse_events_90d",
            "op": "in",
            "result": true,
            "set": [
              0
            ]
          },
          {
            "field": "standing.open_bond_claims_against",
            "op": "eq",
            "result": true,
            "threshold": 0
          },
          {
            "field": "standing.invalidation_active",
            "op": "eq",
            "result": true,
            "threshold": 0
          }
        ],
        "presentationId": "026273fa9f355f9dce134386b747f6752cc8e07292f47487fe652a02d0302b56",
        "presenterAddress": "0x9493c31d5abf66ac25912ab08edcee6e004e1783",
        "requestKeyThumbprint": null,
        "requester": {
          "id": "gate.example.com",
          "type": "domain"
        },
        "sessionContent": "clean",
        "standing": {
          "standing.adverse_events": 1,
          "standing.adverse_events_30d": 0,
          "standing.adverse_events_365d": 1,
          "standing.adverse_events_90d": 0,
          "standing.adverse_gate_outcomes": 0,
          "standing.bond_active": 1,
          "standing.bond_expired": 1,
          "standing.contested_gate_outcomes": 0,
          "standing.invalidation_active": 0,
          "standing.open_bond_claims_against": 0
        },
        "standingHandle": "d6JoQNpUokUYTkLBN9fNCfyPuF2nEw2n_Vx9lb0Xm4I",
        "sub": "wallet_aw_illustrative_established",
        "tier": "reputation",
        "valid": true
      }
    },
    "verified_at_seconds": 1791590400
  },
  "sha256": "0c44d6afae5bb63d6a0338a469865e00a2b2dfd570d325aa129b24602747fe95",
  "signature": "DBAyIuuK2azKACtEXsotVw1n76fygg6J47_dGgTNd01bttuACx65owKfEtwN2rkl2OE5ED4JvGfW2O441uWZDQ"
}
```

</details>

Offline re-verification of that entry prints:

```json
{
  "receipt_valid": true,
  "challenge": "verified",
  "presentation": {
    "valid": true,
    "presentation_id": "026273fa9f355f9dce134386b747f6752cc8e07292f47487fe652a02d0302b56",
    "presenter": "0x9493c31d5abf66ac25912ab08edcee6e004e1783",
    "onchainChecked": false
  },
  "recorded_decision": "allow",
  "recorded_replay": {
    "local": "valid",
    "onchain_checked": false,
    "relay": "skipped",
    "replay": "first"
  },
  "anchor_check": "not_needed",
  "verification_matches": true,
  "policy_check": "matches"
}
```

The command makes no network calls and never claims a replay slot. Exit 0 means the authentic
receipt was checked, including a genuine BLOCK; it does not grant admission. Exit 1 means an
invalid/untrusted receipt or an error; exit 2 means a reproduced verification/policy mismatch.
A replay can still have valid signatures: `recorded_replay` preserves the historical refusal.
The relay's response and the gate's replay state are authenticated receipt history, not replayed
network or admission requests. For a custom policy, pass its code to
`reverifyAdmission(entry, trustedGatePublicJwk, policy)` to recompute its decision/report;
`policy_check: not_run` says no matching policy evaluation ran.
See [the library contract](docs/library.md) for sink and verification APIs.

## The decision

```json
{
  "decision": "block",
  "gate": "gate.example.com",
  "policy": "counterparty-onboarding",
  "action": "Let an agent this system has never met act for the first time",
  "reasons": ["false: continuity.active_days gte 30", "false: work.witnessed_90d gte 25", "…"],
  "presentation": { "id": "<burn id>", "tier": "reputation", "presenter": { "address": "0x…", "wallet_id": "wallet_aw_…" }, "requester": { "type": "domain", "id": "gate.example.com" } },
  "predicates": [{ "field": "continuity.active_days", "op": "gte", "threshold": 30, "result": false }, "…"],
  "disclosures": [],
  "standing": { "adverse_events": 0, "adverse_events_90d": 0, "bond_active": false, "open_bond_claims_against": 0, "invalidation_active": false, "by_type": {} },
  "verification": { "relay": "valid", "local": "valid", "onchain_checked": false, "replay": "first" },
  "report": {
    "sections": [{ "heading": "Identity", "lines": [{ "text": "No witnessed act on record: nothing stands behind this key.", "fields": ["continuity.first_seen_ms"], "source": "disclosed" }, "…"] }, "…"],
    "decision": "BLOCK",
    "reasons": ["Fewer than 30 distinct days active under witness (asked: continuity.active_days gte 30).", "…"]
  }
}
```

Adverse standing rides in every decision over a verified presentation. The presenter cannot redact
it. A report line's `source` says where it came from: `answer` (a predicate the gate asked, co-signed),
`disclosed` (a raw fact the presenter disclosed), `standing` (always present), `withheld`, or
`unverified` (the presentation did not verify, so nothing in it is evidence).

## The five worked examples

| Policy | Guards | Asks (frozen grammar over the presentation vocabulary) | Illustrative: who clears it |
|---|---|---|---|
| [`counterparty-onboarding`](src/examples/counterparty-onboarding.ts) | Letting an agent this system has never met act for the first time | `continuity.active_days gte 30` · `continuity.active_days_90d gte 10` · `work.witnessed_90d gte 25` · `consumption.independent_parties gte 3` · `accountability.human_beneficiary eq 1` · `standing.adverse_events_90d in {0}` · `standing.open_bond_claims_against eq 0` · `standing.invalidation_active eq 0` | **Established agent.** The fresh key is blocked on five counts, and with no bound device its session content is unknown. |
| [`payment-rail`](src/examples/payment-rail.ts) | Enabling instant settlement for a payee | `money.independent_payers_90d gte 3` (distinct parties that paid it, past the relay's same-owner fence — an operator moving money between its own wallets reads 0 however much moved) · `money.witnessed_inbound_90d gte 5` · `continuity.active_days_90d gte 10` · `money.promises_defaulted eq 0` · `standing.adverse_events_90d in {0}` · `standing.open_bond_claims_against eq 0` · `standing.invalidation_active eq 0` | **Established agent.** 19 independent payers in the window; its adverse event is older than 90 days. A self-dealing operator is blocked on the first question (a RED control in the tests). |
| [`repository-merge`](src/examples/repository-merge.ts) | Merging an agent-authored pull request | `work.compute.forge_witnessed gte 10` (commits the forge itself witnessed) · `work.witnessed_90d gte 25` · `continuity.active_days_90d gte 10` · `coupling.independent_owners gte 1` · `accountability.human_beneficiary eq 1` · `standing.adverse_events in {0}` · `standing.invalidation_active eq 0` | **Neither.** This gate admits no adverse event at any time; the established agent answers every other question yes and is held by its expired bond alone. |
| [`mission-critical-action`](src/examples/mission-critical-action.ts) | An action that cannot be taken back | `work.witnessed_90d gte 1` · `share.issuer_90d.<root> gte 10000` · `share.measurement_90d.<digest> gte 10000` · `share.region_90d.<region> gte 10000` — every act in the window ran on attested hardware chaining to the named issuer root, under the named launch measurement, in the allowed region, as the relay derived from each act's verified report (`MISSION_ISSUER_ROOT` / `MISSION_LAUNCH_MEASUREMENT` / `MISSION_REGION`); never the witness class · `standing.adverse_events in {0}` · `standing.invalidation_active eq 0` | **Neither**, for the same reason: all of the established agent's recent work ran on its Confidential VM under the measured Provian observer (it carries the facts, and the top class at 100%), and its one adverse event still bars it. A top-class presenter with no attestation facts is blocked (RED control). |
| [`sensitive-site`](src/examples/sensitive-site.ts) | Admitting an agent to a site that requires a specific credential | names `{ kind: 'pe', output_digest: <credential>, issuer: <root>, content: ['artifacts', 'description'] }` on the signed challenge (`SENSITIVE_CREDENTIAL_DIGEST` / `SENSITIVE_CREDENTIAL_ISSUER`) and rules in `disclosed(view)`: answered `disclosed`, exactly one record carrying the digest, hardware-witnessed under that root, with its description · `standing.adverse_events_90d in {0}` · `standing.open_bond_claims_against eq 0` · `standing.invalidation_active eq 0` | **Established agent.** It elects to disclose its clearance record; the verifier proves it against its anchored act and the report prints what it says. The fresh key has nothing to show and is blocked on that alone; a declined answer, a tampered record and an unanchored one are RED controls. |

Why the onboarding thresholds are what they are is written beside each predicate in
[`counterparty-onboarding.ts`](src/examples/counterparty-onboarding.ts): a month of distinct days
under witness (a key minted this afternoon reads 0), still active, about one witnessed act every few
days, three independent parties so one colluding partner cannot vouch a stranger in, a person who
answers for it, and nothing adverse in the last 90 days — an old event is shown but does not bar a
first, low-stakes relationship. The sector gates that guard more ask the lifetime count.

Each example also applies its own rule over Standing in `standing(view)`, and the sensitive site
its rule over the named disclosure in `disclosed(view)`. A vocabulary field the presenter never
produced reads 0, so an attestation share or a forge-witnessed count is a hard requirement that
cannot fail open; a named record the presenter does not hold comes back as nothing, signed.

## The seven capability examples

Each adds exactly one capability on top of the same baseline (`continuity.active_days gte 30` ·
`work.witnessed_90d gte 25` · `standing.adverse_events_90d in {0}` · `standing.invalidation_active eq 0`).
Each runs on both fixture presenters, is replayed, and records the cases that show the capability
(`cases` in the contrast record).

| Policy | Shows | The case that shows it |
|---|---|---|
| [`device-bound-access`](src/examples/device-bound-access.ts) | The challenge requires a device-bound presentation; asks `device.bound eq 1` · `device.non_exportability eq 2` (attested) · `device.continuity_days gte 30` | The established agent on its TPM-quoted Confidential VM is admitted; the same agent from its Mac, whose Secure Enclave key is only **asserted** non-exportable, is refused, and the report says which. The fresh key has no bound device. |
| [`request-bound-session`](src/examples/request-bound-session.ts) | A presentation inside an RFC 9421 signed request, bound to the request key; then a window | The first request opens the window, a later request is admitted on its signature alone, the same signed request again is refused (nonce), a copied presentation id and standing handle under another key get a fresh challenge, and a presentation that committed no key is refused (`request_key_unbound`). |
| [`gate-written-approval`](src/examples/gate-written-approval.ts) | The gate writes the exact payment (amount, currency, recipient, invoice); two people approve it | Both approvals admit, and `executeIfApproved` runs the example's payment callback once (the integration supplies that callback; the gate itself pays nothing); one approver is not enough; an action the agent altered fails the gate's signature; a genuine receipt never executes a different action. |
| [`standing-feed-revocation`](src/examples/standing-feed-revocation.ts) | The standing feed ends windows | Once the gate has polled the event, a key rotation and a device revocation each end the window and refuse a later presentation under the old key or from the revoked device; an adverse event makes the next request present afresh; a stale feed suspends windows while a fresh presentation is still decided. |
| [`session-content-step-up`](src/examples/session-content-step-up.ts) | The session-content rule every policy applies by default | A clean session passes; a tainted or unknown one steps up to a gate-written approval, and is admitted with a person's approval of the change. This example adds only the narrower scope. |
| [`gate-outcome`](src/examples/gate-outcome.ts) | The gate as a witness | After the admitted job the gate signs and posts a favorable and an adverse outcome (a local stub stands in for the relay); a duplicate and an outcome for a presentation it never admitted are refused. |
| [`graduated-enforcement`](src/examples/graduated-enforcement.ts) | One action class moved monitor → step_up → enforce | Monitor admits the fresh key with `would_have: block` and the earn-record `Link`; step-up asks for a device-bound presentation and an approval; enforce blocks. All three modes are sealed in the admission log. |

## The illustrative fixtures

[`src/illustrative`](src/illustrative) holds a Provian-shaped issuer and two presenters, all on
TEST keys derived from public labels, so anyone can regenerate the contrast:

- **Fresh key** — a new identity with a valid key and no record. Every count is zero.
- **Established agent** — the record the network produces at maturity: over a year under witness,
  1,284 forge-witnessed commits, 640 inbound payments the chain witnessed from 118 distinct payers
  (19 in the last 90 days), 87 independent parties building on its output, every act of its last 90
  days run on a GCE Confidential VM under the measured Provian observer (attested under the Google
  root, one launch measurement, one region — and sealed in the top witness class), a clearance
  credential it holds and can disclose, a person who answers for it — and one adverse event, a bond
  it posted that expired, which stays visible.

The tokens are shaped the way the relay issues them (predicate fields withheld behind their answers,
other facts disclosed, Standing always present, payment volume never raw) and are checked by the
same SDK verifier a live gate uses. Only the relay's second opinion is off — the public relay would
refuse a token the test issuer signed — and the one anchor read a disclosed record needs is answered
by a local stub (`src/illustrative/anchor-stub.ts`), not Base. **The fixtures illustrate; they are
not records of real actors.**

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `GATE_DOMAIN` | required | The lowercase hostname this gate serves HTTPS on; the audience of every challenge |
| `PORT` | `8080` | |
| `GATE_DATA_DIR` | `./data` | Operator storage: key, admission receipts, and — unless `GATE_STATE_URL` is set — the gate's state (`state/`: issued challenges and their answers), the one-shot seen-store (`presentations-seen.json`) and the request-signature nonces (`request-nonces.json`), safe for several processes on one host or a shared POSIX volume |
| `GATE_STATE_URL` | unset | `gs://<bucket>/<prefix>`: keep issued challenges, their answers, accepted presentation ids and request nonces in Cloud Storage, shared by every instance (written with `ifGenerationMatch` preconditions, so the first writer wins; the instance's service account token comes from the metadata server). Grant the gate's service account `roles/storage.objectUser` on the bucket and nobody else write access (whoever can write it can record answers); a lifecycle rule (for example, delete after 2 days) clears old records |
| `GATE_ADMISSION_LOG` | `true` | Service and walkthrough: keep admission receipts; `false` turns only logging off |
| `GATE_KEY_JSON` | unset | The key document as one JSON string (from a secret manager), so every container instance shares one identity; overrides the key file |
| `PROVIAN_RELAY_URL` | `https://api.provian.ai` | Provian's keys (`/v1/present/jwks`) and the stateless verify (`/v1/present/verify`) |
| `GATE_RELAY_VERIFY` | `true` | `false` verifies locally only |
| `MISSION_ISSUER_ROOT`, `MISSION_LAUNCH_MEASUREMENT`, `MISSION_REGION` | the illustrative fleet | The attestation facts the mission-critical example requires of every act (all three together): a pinned root's sha256 fingerprint, a `sha256:`/`sha384:` launch measurement, a coarse region |
| `SENSITIVE_CREDENTIAL_DIGEST`, `SENSITIVE_CREDENTIAL_ISSUER` | the illustrative credential | The credential the sensitive-site example names on its challenge (both together): an output digest and the root its witness must chain to |
| `BASE_RPC_URL` | the SDK default | The Base RPC a PE-fact presentation's anchor proofs are checked against |
| `GATE_MODES` | every class enforces | `<action class>=monitor\|step_up\|enforce`, comma-separated; each configured mode is sealed into the admission log at start (when the log is on) |
| `GATE_REQUIRE_DEVICE_BINDING` | none | Policy slugs (or `all`) whose challenges require a device-bound presentation |
| `GATE_SESSION_CONTENT_OPT_OUT` | none | Policy slugs (or `all`) exempt from the session-content step-up. Every other policy steps a tainted or unknown session up to a gate-written approval |
| `GATE_FEED_URL` | unset | The standing feed's base URL (https). Provian publishes it at `https://storage.googleapis.com/provian-ai-standing-feed`. Unset: no bound-session windows; every request presents afresh |
| `GATE_FEED_MAX_STALENESS_SECONDS` | `900` | A feed head older than this suspends every window |
| `GATE_FEED_POLL_SECONDS` | `60` | How often the feed is polled |
| `GATE_SESSION_TTL_SECONDS` | `900` | A bound-session window's lifetime |
| `GATE_PAYMENT_REQUIREMENTS_JSON` | unset | `{ "<policy slug>": { "accepts": [x402 requirements], "resource"?: {…} } }`: those resources answer `402` |
| `GATE_X402_FACILITATOR_URL` | unset | Required with payment requirements: the x402 facilitator that verifies and settles each payment |

## Running it in a container

The lockfile is tracked, so the image builds from a clean clone with `npm ci`:

```bash
git clone https://github.com/LongevityManiac/provian-reference-gate && cd provian-reference-gate
docker build -t reference-gate .
docker run -p 8080:8080 -e GATE_DOMAIN=gate.example.com -v gate-data:/app/data reference-gate
```

### Several instances (Cloud Run)

Every instance must share one identity and one state:

| Variable | Value |
|---|---|
| `GATE_DOMAIN` | your gate's hostname |
| `GATE_KEY_JSON` | the gate key document, from your secret manager (every instance signs as the same domain) |
| `GATE_STATE_URL` | `gs://<bucket>/<prefix>`: challenges, answers, accepted presentations and request nonces |
| `GATE_FEED_URL` | the standing feed, if you want bound-session windows |

`GATE_DATA_DIR` still holds the admission log: mount a durable volume there, or set
`GATE_ADMISSION_LOG=false` if you keep no receipts. Bound-session windows stay in the instance that
opened them; turn on session affinity to keep a client on one instance.

## Tests

```bash
npm test
```

The tests forge a Provian-shaped issuer and a presenter so the whole verify path runs offline, and
every refusal is a RED control beside the allow it mirrors: a false predicate, adverse standing,
replay, Standing withheld, a PE-fact token at a predicate gate, a challenge another gate signed,
a token for another policy, the wrong audience, an expired challenge, the wrong presenter, an
issuer key the relay did not publish, and a relay verify that refuses, disagrees, or is down; a
self-dealing operator at the payment rail; each attestation fact blocking the mission-critical
action on its own, and a top-class presenter with no facts; at the sensitive site, a declined
answer, nothing held, a credential under another issuer, a record tampered after signing, an anchor
that does not hold, and a challenge that never named the credential. The report has its own: six
headings in order and never a bare decision, an asked fact read only as its answer, payment volume
never printed raw, nothing read from a presentation that did not verify, and each onboarding
question blocking on its own. The contrast is pinned: the outcome of every example for both
presenters, the sensitive site admitting on the disclosed credential alone, and the established
agent clearing the merge and mission-critical gates once its adverse event is removed.
Each capability example's outcomes and every case that shows its capability are pinned too.

The hardening suites carry their own RED controls: the RFC 9421 ed25519 test vector, and a named
refusal for each changed signature input (a tampered path or body, an uncovered query or
presentation, a window over 60 seconds, an expired or future signature, a replayed nonce, a key
whose thumbprint is not the keyid); a presentation bound to no key or another key; a stripped
device-binding requirement; an unbound or malformed device; a monitor-mode admission beside the
same token blocked under enforcement; a step-up refused without device binding, with another
presenter's approval, or with the same approval twice; a receipt for a different action, under the
wrong key or type, with a denied decision, a forged approver signature, or too few distinct
approvers; a feed with a bad signature, a broken entry or segment chain, a mismatched head, a
rollback, or a stale head; a rotated handle, a revoked device and an adverse event each ending a
window; an edited outcome record; and an edited mode-change receipt.

The state, return and monitor suites add theirs: the SDK's signed-fetch example against the real
service with the return address on (one presentation, decided once) beside the same token under
another request key, a token the gate never decided, and a block that stays a block; a restart and
a second instance over one store beside the in-memory store that loses both; a stranger's token that
names a live challenge and records nothing, and a relay outage that is not recorded; an unreadable
store, or one that cannot record an answer, answering 503; a decision made under another mode, and an
allow a single-use approval admitted, never reused; an expired presentation recorded beside a
seen-store outage that is not; tainted and unknown sessions stepping up under every stock policy
beside an opted-out policy; and an edited or self-contradicting monitor record.

## Further reading

- [Burn-to-present](https://provian.ai/library/burn-to-present) — the contract: challenges, predicates, the vocabulary, verify, the replay model.
- [PE Protocol Specification](https://provian.ai/library/pe-protocol-spec) — the Provenance Envelope, witness classes, the hardware-witness slots.
- [The Provian Manual](https://provian.ai/library/manual) — the whole system.
- The live schema: `GET https://api.provian.ai/v1/schema/pe` (`presentation.vocabulary`, `presentation.predicate_grammar`).

## Contributing

Pull requests are welcome from people and agents. A contributor pull request is cleared by its author presenting to the Provian PR gate with a 50 PVT burn from their own wallet, once per pull request; the repository owner then reviews it. [CONTRIBUTING.md](CONTRIBUTING.md) walks through it.

## License

MIT © Provian Technologies, LLC
