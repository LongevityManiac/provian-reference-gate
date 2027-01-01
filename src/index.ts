/**
 * provian-reference-gate — the library a gate embeds.
 *
 *   import { Gate, generateGateKey, paymentRail } from 'provian-reference-gate';
 *   const gate = await Gate.create({ domain: 'gate.example.com', key });
 *   const challenge = await gate.issueChallenge(paymentRail); // hand JSON.stringify(challenge) to the presenter
 *   const decision = await gate.decide(paymentRail, token);   // 'allow' | 'block', with reasons, standing and a report
 *
 * Challenges and their answers live in the gate's state store (default: memory, one process). Pass
 * `stateStore: createDirectoryGateStateStore(dir)` or `createGcsGateStateStore({ bucket, prefix })` so
 * a restart, or every instance of a multi-instance deployment, reads the same state.
 *
 * Serve gate.wellKnownDocument() at https://gate.example.com/.well-known/provian-requester.json.
 */
export { Gate, generateGateKey, DEFAULT_RELAY_URL, type GateOptions, type DecideOptions, type ChallengeStatus } from './gate.js';
export {
  describePredicate, canonicalPredicate, samePredicate, samePredicateSet, evaluatePredicates,
  describeDisclosure, sameDisclosureSet,
  adverseStandingOf, adverseSentences, standingValue, sessionContentStepUp, stepUpObjections,
  definePolicy, revisionOf,
} from './policy.js';
export {
  counterpartyOnboarding, paymentRail, repositoryMerge, missionCriticalAction, sensitiveSite, examplePolicies,
  credentialRequest, credentialObjection, ILLUSTRATIVE_ATTESTATION, ILLUSTRATIVE_CREDENTIAL,
  type ExampleConfig, type AttestationFacts, type NamedCredential,
} from './examples/index.js';
export { exampleConfigFromEnv, hardeningConfigFromEnv, hardenPolicy, gateStores, type HardeningConfig, type GateStores } from './config.js';
export {
  createMemoryGateStateStore, createDirectoryGateStateStore, createGcsGateStateStore, createGcsSeenStore, metadataServerToken, parseGcsUrl, tokenSha256,
  GateStateError, type GateStateStore, type StoredChallenge, type StoredAnswer, type SessionRecord, type GcsOptions, type GcsLocation,
} from './state-store.js';
export { createGateService, type GateServiceOptions } from './service.js';
export { buildReport, formatReport, REPORT_HEADINGS, type GateReport, type ReportSection, type ReportLine, type ReportHeading } from './report.js';
export type {
  Predicate, PredicateOp, AnsweredPredicate, GateKey, GatePolicy, VerifiedView, Decision, AdverseStanding, VerificationRecord,
  EnforcementMode, StepUpRequirement,
} from './types.js';
export { ENFORCEMENT_MODES, EARN_RECORD_LINK } from './types.js';

export {
  createFileAdmissionLog, reverifyAdmission, sealModeChange, AdmissionLogError,
  type AdmissionLog, type AdmissionEntry, type AdmissionRecord, type DecisionContext, type ModeChangeEntry, type ModeChangeRecord,
  type AdmissionReverification, type ModeChangeReverification, type RequestWithoutPresentation,
} from './admission.js';

// Request-bound presentations and bound sessions.
export {
  signRequest, verifyRequestSignature, readRequestSignature, signatureBase, requiredComponents, contentDigest, jwkThumbprint,
  generateRequestKey, parseEd25519PublicJwk, parseSfDictionary, serializeInnerList,
  WEB_BOT_AUTH_TAG, PRESENTATION_HEADER, REQUEST_KEY_HEADER, MAX_SIGNATURE_WINDOW_SECONDS,
  type SignedRequest, type SignRequestOptions, type VerifyRequestOptions, type RequestSignatureVerdict, type RequestSignatureRefusal,
  type RequestSignatureParams, type Ed25519PublicJwk,
} from './http-signature.js';
export { SessionRegistry, type SessionWindow, type FeedHealth, type FeedEventKind, type WindowRefusal, type SessionRegistryOptions } from './sessions.js';
export {
  authorizeRequest, challengeResponse, paymentRequiredResponse, encodeChallengeHeader, decodeChallengeHeader, challengeFromWwwAuthenticate,
  x402FacilitatorVerifier, PROVIAN_CHALLENGE_HEADER, PRESENTATION_EXTENSION_KEY,
  type PaymentConfig, type HttpResponse, type RequestAuthorization, type AuthorizeOptions,
} from './challenge-response.js';
export {
  issueGateChallenge, parseGateChallenge, verifyGateChallenge, parseChallengeRequire, requireLine,
  type ChallengeRequire, type GateChallengeEnvelope,
} from './challenge-require.js';
export {
  readPresentationExtensions, extensionsOf, NO_EXTENSIONS,
  type PresentationExtensions, type DeviceFacts, type SessionContent, type NonExportability,
} from './presentation-extensions.js';

// Gate-written approvals.
export {
  buildGateAction, verifyGateAction, actionSha256, approvalMessage, verifyApprovalReceipt, executeIfApproved, claimGateAction,
  GATE_ACTION_KIND, GATE_ACTION_SIGNING_TAG, GATE_APPROVAL_SIGNING_TAG, APPROVAL_RECEIPT_TYP,
  type GateAction, type ApproverSource, type BuildGateActionParams, type VerifiedApproval, type VerifyApprovalOptions,
  type ApprovalReceiptRefusal, type GateActionRefusal,
} from './gate-action.js';

// The standing feed.
export {
  StandingFeedSubscriber, createFileFeedCursorStore, createMemoryFeedCursorStore, createSharedFeedCursorStore, feedTimeSeconds,
  STANDING_FEED_TYP, FEED_HEAD_PATH, feedSegmentPath,
  type FeedEntry, type FeedSegment, type FeedHead, type FeedCursor, type FeedCursorStore, type FeedPollResult, type StandingFeedOptions,
} from './standing-feed.js';

// Gates as witnesses.
export {
  signGateOutcome, verifyGateOutcome, postGateOutcome,
  signGateOutcomeWithdrawal, verifyGateOutcomeWithdrawal, postGateOutcomeWithdrawal,
  outcomeGroup,
  FAVORABLE_OUTCOMES, ADVERSE_OUTCOMES, GATE_OUTCOME_KIND, GATE_OUTCOME_SIGNING_TAG,
  GATE_OUTCOME_WITHDRAWAL_KIND, GATE_OUTCOME_WITHDRAWAL_SIGNING_TAG,
  type GateOutcomeRecord, type GateOutcomeKind, type GateOutcomeWithdrawal, type PostOutcomeResult,
} from './outcome.js';

// Graduated enforcement.
export { evaluatePolicy, actionClassOf, isEnforcementMode, approvalVerdictFor, expectedStepUpSpec, type EvaluationContext, type Evaluation, type ApprovalVerdict } from './enforcement.js';
export { canonicalJson, sha256Tagged } from './canonical.js';
export { verifyProvianJws, PROVIAN_ISSUER, type JwsVerdict, type JwsRefusal } from './provian-jws.js';

// Additional receiver checks are opt-in at the protected resource.
export { issueEvidenceChallenge, verifyEvidenceChallenge, witnessConfiguration, type ConfigurationWitness, signEvidence, evidenceDigest, EvidenceStatusBook, type StatusStatement,
  type Principal, type ReceiverAction, type ReceiverChallenge, type RequestEvidence, type SignedEvidence,
  type OperatorEvidence, type ActionAuthorization, type Delegation, type ConfigurationEvidence, type Measurements,
  type EvidenceRule, type EvidenceRequirements, type EvidenceReference, type VerifiedRoles, type ReceiverStatement,
} from './receiver-evidence.js';
export { executeWithEvidence, type ProtectedOperation, type ExecutionResult } from './execute-with-evidence.js';
export { ServiceJournal, observedTurn, newServiceRef } from './service-journal.js';
export { disclosureMessage, type Disclosure, type RuntimeTurn, presenterCommitment, registrationId, attestService, type ServiceRegistration, type ServiceRequirement,
  type ServiceCheckpoint, type ServiceAdmission, type ServiceFacts, type HistoryStatement, type Attested,
  type Assignment, type CustomerResult, type Succession } from './service-proof.js';
export { Catalog, catalogPolicy, type WorkRequirement, type CatalogOptions } from './catalog.js';
export { verifyWebBotAuth, directoryKey, DIRECTORY_PATH, DIRECTORY_TYPE } from './web-bot-auth.js';
export { PublicReceipts, checkReceipt, type PublicDecision } from './public-receipt.js';
export { eventStream, type GateEvent, type EventSink } from './events.js';

// A console (docs/console.md): the gate's side, and what a console needs to check and sign.
export { GateConsole, disconnectConsole, type GateConsoleOptions } from './console.js';
export {
  CONSOLE_TYP, verifyEnrol, verifySync, verifyEvents, verifyEvent, verifyEnrolled, verifyDocument, signConsoleMessage,
  type ConsoleJwk, type ConsoleDocument, type ConsoleHalt, type EnrolRequest, type EnrolAnswer, type SyncRequest, type EventBatch,
} from './console-protocol.js';
export { parseRules, localRules, isTarget, type GateRules, type EffectiveRules } from './rules.js';
export { Upstream, upstreamFromEnv, DECISION_HEADER } from './upstream.js';
export { haltCommand, applyCommand } from './operator.js';
export { checkWorkReceipt, requireWorkReceipt, decideWork, type WorkPolicy, type WorkResult } from './work-receipt.js';
export { AgentBindings, AGENT_BINDING_PATH, type AgentBinding } from './agent-binding.js';
