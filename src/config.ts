/**
 * Shared configuration for the service and the CLI: the data directory, the gate key on disk,
 * the seen-store, and the environment the gate reads.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { createFileSeenStore, type PresentationSeenStore } from '@provian/agent-sdk';
import { generateGateKey } from './gate.js';
import type { EnforcementMode, GateKey, GatePolicy } from './types.js';
import type { ExampleConfig } from './examples/index.js';
import { isEnforcementMode } from './enforcement.js';
import { sessionContentStepUp } from './policy.js';
import { isRecord } from './canonical.js';

export interface GateEnv {
  readonly domain: string;
  readonly relayUrl: string;
  readonly relayVerify: boolean;
  readonly admissionLog: boolean;
  readonly dataDir: string;
  readonly port: number;
  /** What the mission-critical and sensitive-site examples require (unset = the illustrative defaults). */
  readonly examples: ExampleConfig;
  readonly rpcUrl: string | undefined;
  /** Hardening: modes, device binding, session content, sessions, the standing feed, payment. */
  readonly hardening: HardeningConfig;
}

export interface HardeningConfig {
  /** GATE_MODES=`<action class>=monitor|step_up|enforce,…` (unlisted classes enforce). */
  readonly modes: Readonly<Record<string, EnforcementMode>>;
  /** GATE_REQUIRE_DEVICE_BINDING=`<policy slug>,…` (or `all`). */
  readonly requireDeviceBinding: readonly string[] | 'all';
  /** GATE_SESSION_CONTENT_STEP_UP=`<policy slug>,…` (or `all`): tainted or unknown session content steps up. */
  readonly sessionContentStepUp: readonly string[] | 'all';
  /** GATE_FEED_URL: the standing feed's CDN base URL. Unset: no feed, so no bound-session windows. */
  readonly feedUrl: string | undefined;
  /** GATE_FEED_MAX_STALENESS_SECONDS (default 900). */
  readonly feedMaxStalenessSeconds: number;
  /** GATE_FEED_POLL_SECONDS (default 60). */
  readonly feedPollSeconds: number;
  /** GATE_SESSION_TTL_SECONDS (default 900). */
  readonly sessionTtlSeconds: number;
  /** GATE_PAYMENT_REQUIREMENTS_JSON=`{"<policy slug>": {"accepts": [...], "resource": {...}}}`. */
  readonly payments: Readonly<Record<string, { accepts: Record<string, unknown>[]; resource?: { url: string; description?: string; mimeType?: string } }>>;
  /** GATE_X402_FACILITATOR_URL: the facilitator that verifies and settles payments (required with payments). */
  readonly facilitatorUrl: string | undefined;
}

function positiveInt(env: NodeJS.ProcessEnv, name: string, fallback: number): number {
  const raw = env[name]?.trim();
  if (!raw) return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0) throw new Error(`${name} must be a positive integer`);
  return n;
}

function slugList(env: NodeJS.ProcessEnv, name: string): readonly string[] | 'all' {
  const raw = env[name]?.trim();
  if (!raw) return [];
  if (raw === 'all') return 'all';
  const list = raw.split(',').map((x) => x.trim()).filter(Boolean);
  if (list.some((x) => !/^[a-z0-9-]+$/.test(x))) throw new Error(`${name} must be policy slugs separated by commas, or all`);
  return list;
}

/** The hardening settings from the environment. Anything present but malformed throws. */
export function hardeningConfigFromEnv(env: NodeJS.ProcessEnv = process.env): HardeningConfig {
  const modes: Record<string, EnforcementMode> = {};
  for (const pair of (env.GATE_MODES ?? '').split(',').map((x) => x.trim()).filter(Boolean)) {
    const [cls, mode, extra] = pair.split('=').map((x) => x.trim());
    if (!cls || extra !== undefined || !isEnforcementMode(mode)) throw new Error('GATE_MODES must be <action class>=monitor|step_up|enforce, separated by commas');
    modes[cls] = mode;
  }
  const feedUrl = env.GATE_FEED_URL?.trim() || undefined;
  if (feedUrl !== undefined && !/^https:\/\//.test(feedUrl)) throw new Error('GATE_FEED_URL must be https');
  let payments: HardeningConfig['payments'] = {};
  const rawPayments = env.GATE_PAYMENT_REQUIREMENTS_JSON?.trim();
  if (rawPayments) {
    let parsed: unknown;
    try { parsed = JSON.parse(rawPayments); } catch { throw new Error('GATE_PAYMENT_REQUIREMENTS_JSON is not JSON'); }
    if (!isRecord(parsed)) throw new Error('GATE_PAYMENT_REQUIREMENTS_JSON must map policy slugs to { accepts, resource? }');
    for (const v of Object.values(parsed)) {
      if (!isRecord(v) || !Array.isArray(v.accepts) || v.accepts.length === 0 || !v.accepts.every(isRecord)) {
        throw new Error('GATE_PAYMENT_REQUIREMENTS_JSON: every entry needs a non-empty accepts list');
      }
    }
    payments = parsed as HardeningConfig['payments'];
  }
  const facilitatorUrl = env.GATE_X402_FACILITATOR_URL?.trim() || undefined;
  if (Object.keys(payments).length > 0 && !facilitatorUrl) throw new Error('GATE_PAYMENT_REQUIREMENTS_JSON needs GATE_X402_FACILITATOR_URL (a paid resource the gate cannot verify is refused)');
  return {
    modes,
    requireDeviceBinding: slugList(env, 'GATE_REQUIRE_DEVICE_BINDING'),
    sessionContentStepUp: slugList(env, 'GATE_SESSION_CONTENT_STEP_UP'),
    feedUrl,
    feedMaxStalenessSeconds: positiveInt(env, 'GATE_FEED_MAX_STALENESS_SECONDS', 900),
    feedPollSeconds: positiveInt(env, 'GATE_FEED_POLL_SECONDS', 60),
    sessionTtlSeconds: positiveInt(env, 'GATE_SESSION_TTL_SECONDS', 900),
    payments,
    facilitatorUrl,
  };
}

/** Apply the hardening settings to a policy (device binding, the session-content step-up rule). */
export function hardenPolicy(policy: GatePolicy, h: HardeningConfig): GatePolicy {
  const named = (list: readonly string[] | 'all'): boolean => list === 'all' || list.includes(policy.slug);
  return {
    ...policy,
    ...(named(h.requireDeviceBinding) ? { requireDeviceBinding: true } : {}),
    ...(named(h.sessionContentStepUp) ? { stepUp: sessionContentStepUp } : {}),
  };
}

/**
 * MISSION_ISSUER_ROOT + MISSION_LAUNCH_MEASUREMENT + MISSION_REGION name the fleet the mission-critical
 * example admits (all three, or none); SENSITIVE_CREDENTIAL_DIGEST + SENSITIVE_CREDENTIAL_ISSUER name
 * the credential the sensitive-site example asks for (both, or none).
 */
export function exampleConfigFromEnv(env: NodeJS.ProcessEnv = process.env): ExampleConfig {
  const t = (k: string): string | undefined => env[k]?.trim().toLowerCase() || undefined;
  const issuerRoot = t('MISSION_ISSUER_ROOT'); const launchMeasurement = t('MISSION_LAUNCH_MEASUREMENT'); const region = t('MISSION_REGION');
  const mission = [issuerRoot, launchMeasurement, region].filter((x) => x !== undefined).length;
  if (mission !== 0 && mission !== 3) throw new Error('MISSION_ISSUER_ROOT, MISSION_LAUNCH_MEASUREMENT and MISSION_REGION go together');
  const digest = t('SENSITIVE_CREDENTIAL_DIGEST'); const issuer = t('SENSITIVE_CREDENTIAL_ISSUER');
  if ((digest === undefined) !== (issuer === undefined)) throw new Error('SENSITIVE_CREDENTIAL_DIGEST and SENSITIVE_CREDENTIAL_ISSUER go together');
  return {
    ...(issuerRoot && launchMeasurement && region ? { attestation: { issuerRoot, launchMeasurement, region } } : {}),
    ...(digest && issuer ? { credential: { digest, issuer } } : {}),
  };
}

export function readEnv(env: NodeJS.ProcessEnv = process.env): GateEnv {
  const domain = (env.GATE_DOMAIN ?? '').trim().toLowerCase();
  if (!domain) throw new Error('GATE_DOMAIN is required: the lowercase DNS hostname this gate serves HTTPS on');
  const port = Number(env.PORT ?? '8080');
  if (!Number.isInteger(port) || port <= 0) throw new Error('PORT must be a positive integer');
  return {
    domain,
    relayUrl: (env.PROVIAN_RELAY_URL ?? 'https://api.provian.ai').replace(/\/+$/, ''),
    relayVerify: (env.GATE_RELAY_VERIFY ?? 'true').toLowerCase() !== 'false',
    admissionLog: (env.GATE_ADMISSION_LOG ?? 'true').toLowerCase() !== 'false',
    dataDir: path.resolve(env.GATE_DATA_DIR ?? './data'),
    port,
    examples: exampleConfigFromEnv(env),
    rpcUrl: env.BASE_RPC_URL?.trim() || undefined,
    hardening: hardeningConfigFromEnv(env),
  };
}

function asGateKey(parsed: unknown, source: string): GateKey {
  const k = parsed as Partial<GateKey> | null;
  if (!k || typeof k.kid !== 'string' || typeof k.privateKeyPem !== 'string' || typeof k.publicJwk?.x !== 'string' || k.publicJwk.kid !== k.kid) {
    throw new Error(`${source} is not a gate key`);
  }
  return { kid: k.kid, privateKeyPem: k.privateKeyPem, publicJwk: { kty: 'OKP', crv: 'Ed25519', x: k.publicJwk.x, kid: k.kid } };
}

/**
 * Load the gate key: from `GATE_KEY_JSON` (the key document as one JSON string — how a container
 * or a secret manager hands it in, so every instance shares ONE identity), else from
 * `<dataDir>/requester-key.json`, generating that file on first use.
 */
export function loadOrCreateKey(dataDir: string, env: NodeJS.ProcessEnv = process.env): { key: GateKey; created: boolean } {
  const fromEnv = env.GATE_KEY_JSON?.trim();
  if (fromEnv) {
    let parsed: unknown;
    try { parsed = JSON.parse(fromEnv); } catch { throw new Error('GATE_KEY_JSON is not JSON'); }
    return { key: asGateKey(parsed, 'GATE_KEY_JSON'), created: false };
  }
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const file = path.join(dataDir, 'requester-key.json');
  if (existsSync(file)) {
    return { key: asGateKey(JSON.parse(readFileSync(file, 'utf8')), file), created: false };
  }
  const key = generateGateKey();
  writeFileSync(file, JSON.stringify(key, null, 2), { mode: 0o600 });
  return { key, created: true };
}

/** The multi-process seen-store at `<dataDir>/presentations-seen.json`. */
export function fileSeenStore(dataDir: string): PresentationSeenStore {
  return createFileSeenStore(path.join(dataDir, 'presentations-seen.json'));
}
