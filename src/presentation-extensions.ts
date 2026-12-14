/**
 * The presentation facts a gate reads beyond predicates and Standing — all under Provian's
 * signature on a reputation presentation, all optional on the wire (an older token has none):
 *
 *   request_key_thumbprint   the RFC 7638 thumbprint of the Ed25519 request key the presenter
 *                            committed when it presented; every signed request must use that key.
 *   device                   { bound: true, scheme, non_exportability: 'attested' | 'asserted',
 *                              device_ref, continuity_days, witnessed_share_bps, bound_via }
 *                            bound_via: registration | existing_device | linked_human | unapproved (a device
 *                            added while its owner has another, before an existing device approved it)
 *                            or { bound: false }. A registered device signed the presentation
 *                            binding when bound.
 *   session_content          'clean' | 'tainted' | 'unknown': what the device's observer saw the
 *                            session read. No device statement means 'unknown'.
 *   standing_handle          an opaque handle the standing feed names when the presenter's key
 *                            rotates or something adverse is recorded. Only someone who received
 *                            a presentation can match it.
 *
 * Read defensively: a field that is present but malformed is reported as malformed (and refused
 * by the gate), never coerced. On a pe_fact presentation the payload is not under one Provian
 * signature, so none of these is read there.
 */
import type { VerifyPresentationResult } from '@provian/agent-sdk';
import { isRecord } from './canonical.js';

export type SessionContent = 'clean' | 'tainted' | 'unknown';
export type NonExportability = 'attested' | 'asserted';
export type DeviceScheme = 'secure_enclave_p256' | 'tpm2_quote' | 'apple_app_attest' | 'android_key' | 'tpm_p256';
export type BoundVia = 'existing_device' | 'linked_human' | 'registration' | 'unapproved';

export type DeviceFacts =
  | {
      readonly bound: true;
      readonly scheme: DeviceScheme;
      readonly non_exportability: NonExportability;
      readonly device_ref: string;
      readonly continuity_days: number;
      readonly witnessed_share_bps: number;
      readonly bound_via: BoundVia;
    }
  | { readonly bound: false };

export interface PresentationExtensions {
  readonly requestKeyThumbprint: string | null;
  /** null: the token states nothing about a device (a token from before device binding). */
  readonly device: DeviceFacts | null;
  /** 'unknown' when the token states nothing. */
  readonly sessionContent: SessionContent;
  readonly standingHandle: string | null;
  /** Fields present but not in their stated shape. The gate refuses a presentation with any. */
  readonly malformed: readonly string[];
}

export const NO_EXTENSIONS: PresentationExtensions = {
  requestKeyThumbprint: null, device: null, sessionContent: 'unknown', standingHandle: null, malformed: [],
};

const SCHEMES: readonly string[] = ['secure_enclave_p256', 'tpm2_quote', 'apple_app_attest', 'android_key', 'tpm_p256'];
const OPAQUE = /^[A-Za-z0-9_-]{16,128}$/;

function parseDevice(v: unknown): DeviceFacts | 'malformed' {
  if (!isRecord(v)) return 'malformed';
  if (v.bound === false) return Object.keys(v).length === 1 ? { bound: false } : 'malformed';
  if (v.bound !== true) return 'malformed';
  const { scheme, non_exportability: nx, device_ref: ref, continuity_days: days, witnessed_share_bps: bps, bound_via: via } = v;
  if (typeof scheme !== 'string' || !SCHEMES.includes(scheme)) return 'malformed';
  if (nx !== 'attested' && nx !== 'asserted') return 'malformed';
  if (typeof ref !== 'string' || !OPAQUE.test(ref)) return 'malformed';
  if (typeof days !== 'number' || !Number.isInteger(days) || days < 0) return 'malformed';
  if (typeof bps !== 'number' || !Number.isInteger(bps) || bps < 0 || bps > 10_000) return 'malformed';
  if (via !== 'existing_device' && via !== 'linked_human' && via !== 'registration' && via !== 'unapproved') return 'malformed';
  return { bound: true, scheme: scheme as DeviceScheme, non_exportability: nx, device_ref: ref, continuity_days: days, witnessed_share_bps: bps, bound_via: via };
}

/** Read the extension fields from a signed presentation payload. */
export function readPresentationExtensions(payload: unknown): PresentationExtensions {
  if (!isRecord(payload)) return NO_EXTENSIONS;
  const malformed: string[] = [];
  let requestKeyThumbprint: string | null = null;
  if (payload.request_key_thumbprint !== undefined) {
    if (typeof payload.request_key_thumbprint === 'string' && /^[A-Za-z0-9_-]{43}$/.test(payload.request_key_thumbprint)) requestKeyThumbprint = payload.request_key_thumbprint;
    else malformed.push('request_key_thumbprint');
  }
  let device: DeviceFacts | null = null;
  if (payload.device !== undefined) {
    const d = parseDevice(payload.device);
    if (d === 'malformed') malformed.push('device'); else device = d;
  }
  let sessionContent: SessionContent = 'unknown';
  if (payload.session_content !== undefined) {
    const s = payload.session_content;
    if (s === 'clean' || s === 'tainted' || s === 'unknown') sessionContent = s; else malformed.push('session_content');
  }
  let standingHandle: string | null = null;
  if (payload.standing_handle !== undefined) {
    if (typeof payload.standing_handle === 'string' && OPAQUE.test(payload.standing_handle)) standingHandle = payload.standing_handle;
    else malformed.push('standing_handle');
  }
  return { requestKeyThumbprint, device, sessionContent, standingHandle, malformed };
}

/** The extensions of a verified presentation: read from the reputation JWS payload only. */
export function extensionsOf(result: VerifyPresentationResult): PresentationExtensions {
  if (!result.valid || result.tier !== 'reputation') return NO_EXTENSIONS;
  return readPresentationExtensions(result.payload);
}
