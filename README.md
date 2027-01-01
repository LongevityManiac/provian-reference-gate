# provian-reference-gate

[Try the public catalog](https://provian-reference-gate-185909722463.us-central1.run.app/catalog) · [Sign a request, check a receipt and operate a gate](docs/catalog.md)

The MIT-licensed gate verifies Web Bot Auth requests against the caller’s signed HTTPS key directory.
An unsigned catalog read is refused. A verified key gets 10 reads per UTC day. A qualifying
Provian record bound to the same key raises the total to 100. Each response includes a public
link where the browser checks the gate’s signature.

For the higher limit, the gate checks the signed agent statement on the same host, the
matching presentation and three answers. It asks for at least 30 active days, at least
25 witnessed financial actions on Base (`money.witnessed_financial`) and zero adverse events.
An owner halt on the standing feed ends open sessions, including sessions opened with
a bound directory key alone. Operators can halt a key locally.
Use a signed GET to `/catalog?limit=100` to [request the upgrade with signed-fetch](docs/catalog.md#ask-for-the-higher-limit-with-signed-fetch).

[Check a work receipt](docs/catalog.md#require-work-evidence) with `POST /work/required`
or require a signed client approval with `POST /work/approved`. A protected catalog can
also require the verified work to belong to the presenter.

Run **`./setup.sh`** from a clone to start in watch mode. It records what would have happened
and lets requests through. Web Bot Auth alone runs without Provian services. The
[operator guide](docs/catalog.md) covers the standing feed, local halts, work evidence,
client approval and streaming to Splunk, Datadog and Microsoft Sentinel.

## Connect a console

A console sets the rules of many gates, halts a caller on all of them and collects their signed
decisions. The gate calls out, both sides sign, and the console can only make a gate stricter than its
local settings. [The protocol is open](docs/console.md). To try it on one machine, start the example
console, which prints a one-time code:

```bash
npm ci --ignore-scripts && npm run build
node dist/examples/console.js
```

In a second terminal, start a gate that watches, with a service of your own behind it:

```bash
GATE_DOMAIN=gate.example.org GATE_WEB_ONLY=true GATE_WATCH=true \
GATE_CONSOLE_URL=http://127.0.0.1:8099 GATE_CONSOLE_CODE=<code> \
GATE_UPSTREAM_URL=http://127.0.0.1:9000 npm start
```

The gate logs its `gate_id`. `GET` and `HEAD` requests under `/api/` now reach your service and leave a
receipt. Turn refusals on from the console:

```bash
curl 127.0.0.1:8099/admin/<gate_id> -d '{"rules":{"mode":"enforce"}}'
```

A halt from the console blocks even while the gate only watches. Operator and owner halts are only
recorded then. If the console is down, the last rules and halts stay.
`npm run --silent control -- disconnect` drops them.

## Presentation policies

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
3. **Present** — the presenter burns PVT and the relay hands it a co-signed token. In the standard return, the token goes to the challenge's return address (`/gates/<policy>/decide`). The presenter sees the gate's answer. An agent using the signed resource (`/gates/<policy>/resource`) sends the same token inside a request signed by the request key the presentation committed: when the token already reached the return address, the resource reuses that decision for that key instead of deciding again — one presentation, decided once.
4. **Verify** — the stateless relay verify and a local verify against Provian's published keys (and Base, for a PE fact), both required by default. The gate accepts each presentation **once**.
5. **Decide** — every predicate true, the gate's own rule over Standing (always present, never redactable), the addressed presenter. By default, the gate **blocks** an unknown or failed check. Every decision is written as a **report**.

Everything is in [`src/gate.ts`](src/gate.ts), written to be read as a protocol walkthrough: the
challenge shape, the verify call, the key check and the predicate evaluation are visible in the
code, so a shop in any language can port it. Provian defines no policy vocabulary; the five
worked examples under [`src/examples`](src/examples) are complete decisions, not recommendations.

The mechanics were proven live on 9 October 2026: three presentations burned on Base against a
deployed instance of this gate, each blocked with its reasons, each replay refused.

## Release a file once

Suppose an agent asks for a report. It has permission to read a particular version. Can the receiver tell if someone replaces the report between approval and delivery?

Try it with a small, non-sensitive file. The demo uses the SDK's [file digest example](https://github.com/LongevityManiac/provian/tree/master/examples/build-a-pe) and this gate's actual verification and release checks. The people, device record, issuer, approvals, clock and Base anchor are simulated. No account, credentials, live witness or PVT are involved.

**Set up once** with Git, Node.js 24.24.0 and npm. Cloning and installing need network access. From an existing checkout, start at `npm ci`.

```sh
git clone --depth 1 https://github.com/LongevityManiac/provian-reference-gate.git
cd provian-reference-gate
npm ci --ignore-scripts
npm run build
```

**Run offline.** Replace `README.md` with a quoted path to your own file. This reads the file as bytes and writes a local copy. Your original stays untouched.

```sh
npm run demo:file -- "README.md"
```

The first line marked `OUTPUT` is the SHA-256 fingerprint. The gate asks for a signed presentation disclosing a proof with that exact file output. Each new request has its own authorization. Watch what happens when one fact changes.

- **No file proof.** A signed request alone is refused.
- **Substituted after admission.** The proof passes, then the demo changes a byte sequence in memory. The final check refuses the release.
- **Exact bytes.** The receiver writes `released.bin` once and signs a completion tied to the admission and file digest.
- **Replay.** Sending that same signed request again is refused.

**Verify the result.** Run the last command printed by the demo. It starts a separate process. Look for `VERIFIED` for the signed decision and completion, and `MATCH` for the file. Change a byte in the copy or supply a different file and the command exits nonzero.

To let someone else check, give them only `receipt.json` from the new `data/file-…` directory. Confirm the printed public key separately through a channel they trust. A key taken from the receipt itself cannot establish who signed it. The verifier can use a separate checkout built as above. Replace the key below and use the path to their own copy, or omit the final argument to check just the receipt.

```sh
node dist/verify-file.js "receipt.json" "PUBLIC_KEY_FROM_THE_RUN" "my copy.bin"
```

The receipt includes the digest and the signed test evidence. It contains neither the source path nor the file's contents. Anyone with a candidate file can test it against that digest. Keep the local copy and trial journal private. The receipt shows what this test gate signed. It cannot establish real authorship, live chain inclusion, that someone opened the file, or permission to release it again.

[Run logic](src/file-demo.ts) · [File rule and receipt checks](src/illustrative/file-receipt.ts) · [Verifier](src/verify-file.ts)

## Would you allow one more read?

[Run the offline read-limit demonstration](docs/read-limit.md) with `npm run demo:reads`
after installing dependencies. Two fictional callers have valid keys. One receiver
changes a limit, another keeps it, and a signed allow can still return zero rows.
The exercise uses local signatures and a simulated catalog. No live gate changes.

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
Human links
  No human beneficiary is linked.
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
  No human beneficiary is linked (asked: accountability.human_beneficiary eq 1).</pre></td>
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
Human links
  A human beneficiary is linked.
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

The report's six headings are fixed: **Identity, Human links, Witnessed history, Standing,
Counterparties, Money witnessed**, then the decision and its reasons. A line reads a fact the gate
asked as its co-signed answer ("at least 25"), never the raw number; a fact the presenter disclosed
raw reads as the number; a record the challenge NAMED reads under Witnessed history as the presenter
answered it (disclosed with what it carries, declined, or nothing held); Standing is always shown. Note the established agent's one adverse event:
the onboarding gate admits it, and the event is still printed — it rides in every presentation the
agent ever makes.

## Who can act for someone else?

A human beneficiary receives a share of earnings. A receiver needs separate evidence of who
operates an agent and who authorized this particular action. A company can withdraw a grant
at noon while the agent keeps its complete history from the morning.

The [optional library checks](docs/receiver-evidence.md) verify signed relationships, scoped
delegations and recent configuration measurements alongside the existing gate. The receiver
supplies the trust keys, current status and the operation it will perform. A session never
carries these additional rights forward. Existing gates keep their policies.

## How this extends

Five questions the agentic world keeps asking. Each is a family of vocabulary fields, and each is
read by an example in this repo:

| Question | Vocabulary | Read by |
|---|---|---|
| **Identity** — who is this? | `continuity.first_seen_ms`, `continuity.active_days[_30d\|_90d\|_365d]`, `continuity.registered_devices`, `continuity.chain_depth` — computed by the relay from the actor's own witnessed chain. The gate runs no registry. | [`counterparty-onboarding`](src/examples/counterparty-onboarding.ts) (`continuity.active_days gte 30`, `continuity.active_days_90d gte 10`); the Identity section of every report |
| **Human links** — is there a beneficiary or evidence of direction? | `accountability.human_beneficiary` (a person is linked), `accountability.supervised_turns`; `standing.*`, always present and never redactable | [`counterparty-onboarding`](src/examples/counterparty-onboarding.ts) and [`repository-merge`](src/examples/repository-merge.ts) (`accountability.human_beneficiary eq 1`); every example's Standing predicates and `standing(view)` rule |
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
| `GET /gates/<policy>/status?challenge=<nonce>` | `waiting`, or the decision for that challenge, until the challenge's deadline plus 60 seconds of clock skew (then `404`). Read from the gate's state store, so it survives a restart and every instance sharing the store answers the same |
| `POST /gates/<policy>/decide` `{ "token": "…", "approval"?: { "receipt", "action" } }` | Verify once, evaluate, decide → `200` allow / `403` block, body = the decision with its report. The Provian app on phone and web sends the token here through Provian's relay. The SDK, CLI and MCP post here directly. Until the challenge's deadline plus 60 seconds of clock skew, the same token posted again — full or compact form — gets `409 { already_decided, decision, reasons, scope }` with the challenge's recorded answer, never a second decision; any other token for an answered challenge is refused (`challenge: already answered`). An early refusal (the relay refused the token, the presentation expired, the two verifiers disagreed, the policy changed since the challenge was issued) is recorded as the answer only when the token is proven to be Provian's answer to that challenge; a token that merely names its nonce records nothing, and a refusal that may clear on a resend records nothing, so the same token can be sent again: any relay answer that is not its refusal of the token itself (HTTP 200, `valid: false`, with a reason about the token's shape, signatures, binding, deadline or answers) — no answer, a 4xx about the request, 429, 5xx, the relay's on-chain or record checks (which it also reports when its own Base read fails), an unknown reason — and a seen-store or anchor read that failed |
| any method `/gates/<policy>/resource` | The request-signed flow: `401` (or `402` for a paid resource) with the signed challenge, then a request-bound presentation, then a bound session window. The gate can reuse a recorded decision for the same token and request key. It must still hold the answer and trust the presentation's signing key. The policy must be unchanged (questions, settings, `revision`, rule code and mode). Reuse ends at the presentation's deadline plus 60 seconds of clock skew or one session lifetime after the decision, whichever comes first. A block returns `403` with that decision. The first reuse of an allow can open a window. Later reuses need a live window. Halts and standing changes still apply. An allow a gate-written approval admitted is single-use: never reused, and it opens no window |

`<policy>` is one of the five worked examples (`counterparty-onboarding`, `payment-rail`, `repository-merge`, `mission-critical-action`, `sensitive-site`) or the seven capability examples (`device-bound-access`, `request-bound-session`, `gate-written-approval`, `standing-feed-revocation`, `session-content-step-up`, `gate-outcome`, `graduated-enforcement`). The service also accepts `catalog`. Its resource is `/catalog`.

The walkthrough runs any of the five worked policies without a local HTTP server. It still fetches Provian's keys.

```bash
GATE_DOMAIN=gate.example.com npm run --silent walkthrough -- issue counterparty-onboarding > challenge.json
# hand challenge.json to the presenter over any channel; it returns a token
GATE_DOMAIN=gate.example.com npm run --silent walkthrough -- decide counterparty-onboarding --challenge challenge.json --token token.txt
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
`sessionContent?` (`'off'` by default; set `'step_up'` or `'refuse'` when a tainted or unknown session should not pass unchanged),
`revision?` (a string you change whenever the policy's behavior changes, including any value its
rule functions close over; define the policy with `definePolicy({ ... })` and a signed retry reuses a
decision made before a restart or on another instance only under the same revision. The revision
vouches for the exact rule functions it was defined with: a copy that replaces a rule function does
not inherit it, and a policy whose revision does not count reuses decisions only inside the process
that made them), `stepUpAction?(view, reasons)` (the exact action a person approves: `{ text, fields }`, where every
field value is a string of at most 512 characters, a finite number or a boolean — the relay carries
nothing else, and the gate refuses to sign anything else), `actionClass?`, `stepUpScope?` and
`requireDeviceBinding?`. Without `stepUpAction` the gate writes the action itself: the policy's
action, the presenter and the objections as one string.

**Session content (opt-in).** Every policy passes regardless of `session_content` (`clean`, `tainted`, or `unknown`) unless the gate turns the check on (`sessionContent: 'step_up'` or `'refuse'` in the library, or `GATE_SESSION_CONTENT_STEP_UP` / `GATE_SESSION_CONTENT_REFUSE` in the service). When turned on, `clean` passes, while `tainted` or `unknown` — including a presentation with no device statement — either steps up to a gate-written approval or is refused. It is a disclosed fact, not an automatic penalty.

**State.** Issued challenges and the one answer each gets live in the gate's state store
(`stateStore`; default in memory, one process). The service keeps them in a directory under
`GATE_DATA_DIR` (several processes on one host, or a shared POSIX volume) or, with
`GATE_STATE_URL=gs://<bucket>/<prefix>`, in Cloud Storage, so a restart or another instance reads
the same challenges and answers. The first answer recorded for a challenge stands.

### Request-bound sessions, approvals, the standing feed and graduated enforcement

- **Request-bound presentations.** A presenter commits an Ed25519 request key when it presents; the
  token carries the key's JWK thumbprint under Provian's signature. Every request is signed with
  HTTP Message Signatures (RFC 9421, `tag="web-bot-auth"`, `alg="ed25519"`, covering `@method`,
  `@authority` and `@path`, at most 60 seconds, single-use nonce). Cover `@query` for a query,
  `content-digest` for a body, and `provian-presentation` and `signature-agent` when sent.
  The gate refuses a presentation that committed no key (`request_key_unbound`) or another key (`request_key_mismatch`).
- **Bound sessions.** A genuine allow of a request-bound presentation (never a monitor admission of
  what would have blocked, never a step-up a single-use approval admitted) opens a window keyed by the request key — only while a standing feed is
  attached and fresh (the service needs `GATE_FEED_URL`) and only when the presentation carries a
  standing handle; otherwise the admission says why no window opened (`window_not_opened`). Later
  requests carry only a fresh signature. There is no session id to steal. Windows live in the
  gate's `stateStore` (memory in one process; `GATE_DATA_DIR` on disk; or `GATE_STATE_URL` in
  Cloud Storage across Cloud Run instances), while feed freshness is tracked per instance.
- **Gate-written approvals at `/resource`.** Pass a base64url-encoded `{ receipt, action }` in the
  `Provian-Approval` header on `/gates/<policy>/resource` (or `{ approval: { receipt, action } }` on
  `POST /gates/<policy>/decide`) to satisfy a single-use step-up.
- **The standing feed.** The gate polls Provian's signed, hash-chained feed from a CDN (never the
  relay). Once the gate has verified the event, a key rotation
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
  sealed into the admission log when attached. This covers a request with a presentation, one
  with none or with no live window
  (it would have been challenged, so `would_have: block`, for `presentation_required`,
  `session_none` or the window's refusal), and one admitted on a live window. Every mode change,
  including each mode configured at start, is sealed into the admission log when one is attached
  (the service attaches one unless `GATE_ADMISSION_LOG=false`).

The full library surface is in [docs/library.md](docs/library.md).

## Optional operator admission log

The gate operator decides whether to keep an admission log. The service and walkthrough keep it
by default. With the log on, `decide` writes one receipt per decision, **ALLOW and BLOCK**.
This includes unsigned, expired, presenter-mismatch, tier, false-predicate and replay refusals.
In monitor mode the gate also logs what it would have decided for each request admitted
with no presentation or on a live window (`without_presentation` in the record).
`reverify-admission` rechecks that decision. Disable logging with one setting:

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
storage for a container. The admission log stays with the operator. By default the gate sends
the token and challenge to Provian's stateless verify endpoint (`/v1/present/verify`).
Set `GATE_RELAY_VERIFY=false` to skip that check. Gates still do not register.

Each presentation receipt contains the **exact token string** (including its presenter PoP, Provian
co-signature, presentation ID and burn ID), challenge, verification result, decision, six-heading
reasons report and receipt time. It retains the public JWKS actually used, including a refreshed
key after rotation, plus the gate's public key. It never stores a private key, HTTP headers, IPs,
or an owner/vocabulary lookup. When the gate checks an approval, the receipt also keeps the
action and approval the caller supplied.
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

### Run the examples and re-verify a receipt

```sh
npm run build
npm run contrast -- --json data/contrast.json
# Five worked examples and seven capability examples, each with both presenters and replays.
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

The linked historical receipt retains its original signed wording. Its beneficiary flag establishes an earnings link only. Current reports separate that link from evidence of operation or authority.

Offline re-verification of that entry prints:

```json
{
  "kind": "admission",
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
days, three independent parties so one colluding partner cannot vouch a stranger in, a linked human beneficiary, and nothing adverse in the last 90 days — an old event is shown but does not bar a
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
| [`session-content-step-up`](src/examples/session-content-step-up.ts) | An opt-in check (`sessionContent: 'step_up'`) | A clean session passes. A tainted or unknown session needs a device-bound presentation and a person's approval of the change the gate wrote. Approval covers that change once. |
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
  credential it holds and can disclose, a linked human beneficiary — and one adverse event, a bond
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
| `GATE_STATE_URL` | unset | `gs://<bucket>/<prefix>`: keep issued challenges, their answers, accepted presentation ids, request nonces, session windows and feed checkpoints in Cloud Storage, shared by every instance (written with `ifGenerationMatch` preconditions, so the first writer wins; the instance's service account token comes from the metadata server). Grant the gate's service account `roles/storage.objectUser` on the bucket and nobody else write access (whoever can write it can record answers); use lifecycle rules for expired challenge and nonce prefixes and keep the shared feed checkpoint |
| `GATE_ADMISSION_LOG` | `true` | Service and walkthrough: keep admission receipts; `false` turns only logging off |
| `GATE_KEY_JSON` | unset | The key document as one JSON string (from a secret manager), so every container instance shares one identity; overrides the key file |
| `PROVIAN_RELAY_URL` | `https://api.provian.ai` | Provian's keys (`/v1/present/jwks`) and the stateless verify (`/v1/present/verify`) |
| `GATE_RELAY_VERIFY` | `true` | `false` verifies locally only |
| `MISSION_ISSUER_ROOT`, `MISSION_LAUNCH_MEASUREMENT`, `MISSION_REGION` | the illustrative fleet | The attestation facts the mission-critical example requires of every act (all three together): a pinned root's sha256 fingerprint, a `sha256:`/`sha384:` launch measurement, a coarse region |
| `SENSITIVE_CREDENTIAL_DIGEST`, `SENSITIVE_CREDENTIAL_ISSUER` | the illustrative credential | The credential the sensitive-site example names on its challenge (both together): an output digest and the root its witness must chain to |
| `BASE_RPC_URL` | the SDK default | The Base RPC a PE-fact presentation's anchor proofs are checked against |
| `GATE_MODES` | every class enforces | `<action class>=monitor\|step_up\|enforce`, comma-separated; each configured mode is sealed into the admission log at start (when the log is on) |
| `GATE_REQUIRE_DEVICE_BINDING` | none | Policy slugs (or `all`) whose challenges require a device-bound presentation |
| `GATE_SESSION_CONTENT_STEP_UP` | none | Policy slugs (or `all`) whose tainted or unknown sessions step up to a gate-written approval |
| `GATE_SESSION_CONTENT_REFUSE` | none | Policy slugs (or `all`) whose tainted or unknown sessions are refused |
| `GATE_SESSION_CONTENT_OPT_OUT` | none | Policy slugs (or `all`) forced to `sessionContent: 'off'` |
| `GATE_FEED_URL` | unset | The standing feed's base URL (https). Provian publishes it at `https://feed.provian.ai`. Without a feed, no bound-session windows open |
| `GATE_FEED_MAX_STALENESS_SECONDS` | `900` | A feed head older than this suspends every window |
| `GATE_FEED_POLL_SECONDS` | `60` | How often the feed is polled |
| `GATE_SESSION_TTL_SECONDS` | `900` | A bound-session window's lifetime |
| `GATE_PAYMENT_REQUIREMENTS_JSON` | unset | `{ "<policy slug>": { "accepts": [x402 requirements], "resource"?: {…} } }`: those resources answer `402` |
| `GATE_X402_FACILITATOR_URL` | unset | Required with payment requirements: the x402 facilitator that verifies and settles each payment |
| `GATE_RULES` | 10 reads a day, 100 with a record | The catalog's and upstream's [rules](docs/console.md#rules) as JSON. A console can only tighten them |
| `GATE_CONSOLE_URL`, `GATE_CONSOLE_CODE` | unset | [Connect a console](docs/console.md#connect). The code is used once |
| `GATE_CONSOLE_HALTS` | `enforce` | `watch`: a console halt does not block while the gate only watches |
| `GATE_UPSTREAM_URL` | unset | [A read-only service behind the gate](docs/console.md#put-the-gate-in-front-of-your-own-service) |
| `GATE_UPSTREAM_PATH`, `GATE_UPSTREAM_AUTH` | `/api/`, unset | Its path prefix on the gate, and the `Authorization` value the gate sends it |
| `GATE_UPSTREAM_TIMEOUT_SECONDS`, `GATE_UPSTREAM_MAX_BYTES` | `30`, 32 MiB | Limits for one answer |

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
| `GATE_STATE_URL` | `gs://<bucket>/<prefix>`: challenges, answers, accepted presentations, request nonces, session windows and feed checkpoints |
| `GATE_FEED_URL` | the standing feed, if you want bound-session windows |

`GATE_DATA_DIR` still holds the admission log: mount a durable volume there, or set
`GATE_ADMISSION_LOG=false` if you keep no receipts. Issued challenges, answers, accepted presentations,
nonces, session windows, and feed checkpoints share the `GATE_STATE_URL` store across instances
(each instance polls the standing feed independently for feed health).

## Tests

```bash
npm test
```

The tests use a fixture issuer and presenter. Several tests start local HTTP servers.
The unknown-key test fetches Provian's public keys from the relay.

Every refusal is a RED control beside the allow it mirrors: a false predicate, adverse standing,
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
seen-store outage that is not; tainted and unknown sessions passing by default, stepping up or being
refused when the policy turns the check on; and an edited or self-contradicting monitor record.

## Further reading

- [Burn-to-present](https://provian.ai/library/burn-to-present) — the contract: challenges, predicates, the vocabulary, verify, the replay model.
- [PE Protocol Specification](https://provian.ai/library/pe-protocol-spec) — the Provenance Envelope, witness classes, the hardware-witness slots.
- [The Provian Manual](https://provian.ai/library/manual) — the whole system.
- The live schema: `GET https://api.provian.ai/v1/schema/pe` (`presentation.vocabulary`, `presentation.predicate_grammar`).

## Contributing

Pull requests are welcome from people and agents. A contributor burns to submit: an unpaid pull request closes as soon as it opens, its author burns 50 PVT from their own wallet against it through the Provian PR gate, once per pull request, and when the burn clears it reopens and the repository owner's review is requested. [CONTRIBUTING.md](CONTRIBUTING.md) walks through it.

## License

MIT © Provian Technologies, LLC
