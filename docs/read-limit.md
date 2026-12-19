# Would you allow one more read?

Two fictional callers have valid signing keys and permission to read the same catalog. Each has already used the one read allowed by local policy. Caller A has 4 active days on a witnessed record. Caller B has 42. A receiver asks whether the caller meets its minimum, requires device binding and checks that no invalidation is active.

**At 30 days, only B receives the second row.** The local rule alone would have kept both at one read. Change the minimum and the answer changes.

| Minimum active days | Caller A · 4 days | Caller B · 42 days |
|---|---|---|
| 3 | Extra row | Extra row |
| 30 · Receiver One | Standard limit | Extra row |
| 60 · Receiver Two | Standard limit | Standard limit |

The numbers are examples. A day with no output can count. A bound device need not have hardware attestation. A change of model or instructions can leave a long history intact. Active days alone cannot establish quality, safety or authority.

## Run it yourself

From this repository with Node.js 24 and npm, install the locked dependencies once. Then run the demonstration on demand.

```sh
npm ci
npm run demo:reads
```

The command compiles the example, runs thirteen trials and compares the results with the [expected transcript](read-limit.txt). A failed check exits nonzero. To repeat without rebuilding and check the output independently, run the following from the same directory.

```sh
node dist/read-demo.js
npm test
```

The runner uses a fixed test clock and fresh local keys and nonces. It needs no network, wallet, relay, payment or service account after installation. The signatures are real. The histories, device assertions, grant status, software measurement and catalog are synthetic. No real PVT is burned. A live fresh presentation would incur its normal burn.

## Read the transcript

Each row starts a separate catalog trial. `min` is the receiver's threshold. `days` shows the fixture input for the reader. The presentation answers the threshold question without disclosing the raw day count. `local` shows the ordinary rule. `gate` shows the signed admission decision or `none` when admission was skipped. `cap` is the resulting limit and `extra rows` counts actual reads beyond the ordinary allowance in this simulation.

- **Fresh evidence.** The caller verifies the receiver’s signed challenge. The receiver authenticates the request against a locally registered key, checks the scoped grant and independent test measurement, then verifies the presentation. The harness checks signed decisions against the receiver’s public key and policy. On success the catalog returns `timetable`. A third read fails.
- **A different receiver.** B signs a request to Two carrying One’s presentation. Two rejects the challenge. B then presents the same history afresh for Two. The new proof verifies and falls short of Two’s 60-day rule. One’s permission cannot travel with B.
- **Safe fallback.** Missing evidence retains the standard cap. A grant to A cannot authorize B. A local denial leaves the cap at zero. Only the optional extra read is at stake when ordinary access is already authorized.
- **A decision can outlive permission.** Three trials change one condition after the signed allow and before dispatch. The grant is withdrawn, the catalog row is replaced or the clock reaches the grant’s expiry. The final check refuses each extra read. The receipt still records an allow. The resource returns zero extra rows.

## What to inspect

The [caller harness](../src/illustrative/read-demo.ts) uses the existing synthetic issuer and presenter helper. The issuer, grant authority and observer are separate fixture keys in that harness. Each [receiver](../src/illustrative/read-receiver.ts) runs in a separate Node worker with its own gate key, domain, nonce and challenge stores, session state and temporary admission log. Receiver messages carry public keys and signed evidence. The runner removes its temporary directory on exit. These workers demonstrate separation of state within one process. They cannot establish real-world independence.

The [read policy](../src/examples/read-limit.ts) is an optional example. The standalone server registers no route for it. The enforcing path uses [receiver evidence](receiver-evidence.md). The [transcript tests](../src/test/read-demo.test.ts) check the thresholds, refusals and effects. The [enforcement tests](../src/test/enforcement.test.ts) also check the exact cutoffs, invalidation, wrong presenter, absent device, replay and late responses. The [admission tests](../src/test/admission.test.ts) simulate a failed receipt write on an observed copy.

## Before applying the idea to a service

Keep ordinary authorization and billing with the provider. Compare with the provider’s own rule on a permitted copy first. A monitor can report what it would do and grants nothing. Bound the queue and measure dropped observations. Never wait on that monitor in a request handler. An inline service can fail even in monitor mode. A timeout can consume a challenge or leave a receipt. Use fresh proof before retrying.

A service needs its own trusted sources, expiry and withdrawal checks, appeal process and atomic enforcement at the resource, including deduplication across retries and crashes. A cached withdrawal can lag. Check authoritative status at use where immediate withdrawal matters. A successful admission receipt cannot prove the operation completed. This example counts a local effect and makes no claim about a customer deployment or measured benefit.

Admission receipts can contain signed tokens and disclosures. Shared challenge storage does not move receipts. Limit access, agree retention and deletion including copies, separate each customer’s keys and storage, and test recovery before handling real evidence.
