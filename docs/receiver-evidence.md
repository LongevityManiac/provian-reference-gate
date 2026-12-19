# Checking authority at the receiving service

A railway gives a contractor’s agent permission to publish a particular timetable. The agent asks
another agent to help. At noon the railway withdraws the grant. The agent still owns its receipts.
A request at 12:01 needs authority that remains current, even if a session opened at 11:59.

This is an optional integration in the reference library. The standalone HTTP example does
not turn it on. Anyone can operate a gate and select their own evidence sources. The checks
apply only to the service’s own operation. They change no wallet permissions, historical
record, mint, presentation burn, agent activity or human approval rule.

## What the receiver supplies

| Evidence | Question answered | Limit |
| --- | --- | --- |
| Human beneficiary flag | Is a human linked for earnings? | No evidence of control, liability or permission. |
| Operator statement | Does a trusted witness bind the request key to this operator? | The receiver identifies the person or organization by a local reference. |
| Action authorization | Did the trusted key for that person or organization sign this exact challenge? | The receiver must establish the key holder’s authority separately. |
| Delegation | Is there an unbroken, currently valid grant from an accepted root to this request key? | No inherited history, identity or rights outside the grant. |
| Configuration | Did an accepted witness recently measure the required facts for this request? | Only those facts, at that observation time. No assurance of future conduct, service quality or final execution. |

Select the checks individually or in combination. The receiver chooses the scope of each trusted
key for the specific resource and operation. A signature alone cannot identify an employer or
establish that two differently named keys have independent owners. Provision keys from sources
the receiver already trusts. Never accept a trust key or status location supplied by a caller.
Use separate keys for the observing party and the agents. Keep names, raw settings, private
content and other people’s records out of the exchange. Digests can still reveal common values.

## Request sequence

1. Obtain a normal request-bound presentation or use an existing qualifying session. Sign the
   exact HTTP request with a fresh nonce. The receiver derives the operation, resource and digest
   of every material parameter from its own state and the signed request. Use immutable identifiers
   and canonical encodings. A path, a wildcard or a mutable build label is insufficient.
2. Call `issueEvidenceChallenge(gate, policy, signedRequest, action)`. This signs a new nonce,
   domain, policy fingerprint, request key, signed request commitment, exact action digest and
   deadline. Issuance grants nothing. Return only this small challenge to the parties that need it.
   Use the same signed request for execution. Never pass a bearer token or secret to a witness.
3. An authorizer checks the receiver key and domain, subject, intended action and time using
   `verifyEvidenceChallenge`, then signs `evidenceDigest(challenge)` in an authorization.
   Use `signEvidence` for the separate operator and delegation statements. All times are integer
   Unix seconds. Expiry is exclusive. A fresh presentation still has its ordinary burn.
   The extra challenge and delegation add no new burn.
4. Where required, an independent observer runs `witnessConfiguration`. It must obtain the request
   key binding and measure the actual workload through its own trusted channel. It returns only
   the requested software, tools or configuration commitments. A caller’s own manifest cannot
   do this. The measurement must follow the challenge and meet the receiver’s age limit.
5. Send the requested signed evidence as a separate object to the receiver on the authenticated
   transport. Never put it in a URL. Keep the evidence transport out of request or admission logs.
   Omit unrequested fields. The gate’s usual disclosure and standing rules continue to apply.
6. Use `executeWithEvidence` as the sole dispatch path, including retries and background workers.
   The baseline gate still verifies presentation, proof of key possession, signed request, nonce,
   standing and any exact human approval. A monitor decision cannot dispatch. The receiver checks
   the additional evidence before admission and synchronously again at dispatch. Every request,
   including a session hit, presents fresh request-bound evidence. No privilege is saved in the
   ordinary session. A baseline receipt alone cannot prove the protected operation ran.

```ts
const outcome = await executeWithEvidence(gate, policy, signedRequest, {
  nonceStore,                     // shared across all paths and replicas
  evidence: receivedEvidence,     // untrusted input
  action: readCurrentAction,      // receiver-owned operation, resource and parameter digest
  rule: () => ({
    operator: { principal: railway, witness: relationshipIssuer },
    authorizer: { principal: engineer, key: engineerKey },
    delegation: { root: railwayDelegationKey },
    configuration: { witness: independentObserver, expected: approvedFacts, maxAgeSeconds },
    status: currentStatus,
  }),
  requireHumanApproval: true,
}, action => releaseExactlyIfCurrent(action))
```

For a human approval, the gate-written action must include `action_digest: sha256Tagged(action)`
in its signed fields alongside a human-readable description and exact parameters. Configure
the gate’s step-up rule and approvers explicitly. The existing linked-human default requires
an actual approval signature. Choosing named wallet approvers is also supported. No operator
or delegation signature fills a human approval slot. The single-use action stays single-use.

Dispatch only the exact approved operation. At a delayed worker, run a fresh check or enforce
an atomic version condition at the execution boundary. A callback failure after dispatch is
not proof that no effect occurred. Keep existing payment verification and reconciliation.
A paid gate can settle during admission, before the final local check. Do not treat payment,
admission, dispatch and completion as one transaction.

## Revocation and reuse

- Each grant names its signing key, delegate, audience, exact resource, listed operations,
  issuance and expiry. The initial grant has a null parent. Each child references the complete
  signed parent digest, is signed by that parent’s delegate and may only narrow the operations
  and interval. The parent must explicitly permit onward delegation. The last delegate must be
  the request signer. Cycles and partial chains fail.
- The status reference is the statement kind, issuer thumbprint and signed statement digest.
  The receiver maps the issuer to its own current source. Missing, expired, revoked or unknown
  status withholds the operation. A standing feed is separate from grant status.
- `EvidenceStatusBook` is an optional in-memory verifier for signed status statements. Supply
  independently pinned source keys and a maximum age. Import current responses using `update`.
  A signed withdrawal for a digest takes precedence over earlier or later active responses.
  Regrant with a new statement. This adapter has no network, timer or persistent store.
  Replicas need a consistent source. After a restart restore withdrawals and synchronize before
  serving. Return null for an unavailable or unsynchronized source. A receiver that needs
  immediate withdrawal must consult authoritative state at use. A cached answer can lag until
  the receiver observes a change or its freshness interval ends.
- A configuration change can invalidate the observation through status or an updated expected
  digest. Recheck the exact artifact at use. A measurement cannot detect a change that no one
  has observed. The returned role summary describes this dispatch only. Its expiry is an upper
  bound, never a reusable credential.

The [offline tests](../src/test/receiver-evidence.test.ts) show key generation for fixtures,
signed grants, current status, measurement, request reuse and a single-use human approval.
Run `npm test` to exercise them. The fixture parties, host and keys are fictional.
