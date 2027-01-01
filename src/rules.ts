/**
 * The rules for the catalog and the upstream, as data. GATE_RULES states them locally and a console
 * sends the same shape. What is set locally, defaults included, is the floor: a console can only
 * make it stricter.
 */
import { isRecord } from './canonical.js';

export interface GateRules {
  readonly mode?: 'watch' | 'enforce';
  /** `false` lets callers with no signature at all through. Anything else refuses them. */
  readonly require_signature?: boolean;
  /** Reads per key per UTC day, for a signature alone and with a qualifying record. */
  readonly limits?: { readonly signed_per_day?: number; readonly record_per_day?: number };
  /** `min_acts` counts witnessed financial actions (`money.witnessed_financial`). */
  readonly record?: { readonly min_acts?: number; readonly min_active_days?: number };
  /** Request-key thumbprints or standing handles. */
  readonly blocked?: readonly string[];
  /** When present, only these callers are admitted. */
  readonly allowed?: readonly string[];
}
export interface EffectiveRules extends GateRules {
  readonly limits: { readonly signed_per_day: number; readonly record_per_day: number };
  readonly record: { readonly min_acts: number; readonly min_active_days: number };
}

export const DEFAULT_RULES: EffectiveRules = {
  limits: { signed_per_day: 10, record_per_day: 100 },
  record: { min_acts: 25, min_active_days: 30 },
};
export const MAX_TARGETS = 1000;

/** A record with these keys and no others. */
export function only(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  return isRecord(value) && Object.keys(value).every(k => keys.includes(k));
}

/** A request-key thumbprint or a standing handle. A wallet address has the same alphabet but names neither. */
export function isTarget(value: unknown): value is string {
  return typeof value === 'string' && /^[\w-]{16,128}$/.test(value) && !/^0x[0-9a-f]{40}$/i.test(value);
}

const amount = (v: unknown): boolean => v === undefined || (Number.isInteger(v) && (v as number) >= 0 && (v as number) <= 1_000_000);
const targets = (v: unknown): boolean => v === undefined ||
  (Array.isArray(v) && v.length <= MAX_TARGETS && v.every(isTarget) && new Set(v).size === v.length);

/** The rules exactly as sent, or null when any part is unknown or out of range. */
export function parseRules(value: unknown): GateRules | null {
  if (!only(value, ['mode', 'require_signature', 'limits', 'record', 'blocked', 'allowed'])) return null;
  const { mode, require_signature: signature, limits = {}, record = {}, blocked, allowed } = value;
  return (mode === undefined || mode === 'watch' || mode === 'enforce') &&
    (signature === undefined || typeof signature === 'boolean') &&
    only(limits, ['signed_per_day', 'record_per_day']) && Object.values(limits).every(amount) &&
    only(record, ['min_acts', 'min_active_days']) && Object.values(record).every(amount) &&
    targets(blocked) && targets(allowed) ? value as GateRules : null;
}

/** The local rules: GATE_RULES over the defaults, in the mode the gate was started in. */
export function localRules(raw: string | undefined, mode: 'watch' | 'enforce'): EffectiveRules {
  let value: unknown = {};
  try { if (raw?.trim()) value = JSON.parse(raw); } catch { value = null; }
  const rules = parseRules(value);
  if (!rules || rules.mode) throw new Error('GATE_RULES must be a rules object without mode (see docs/console.md). Set the mode with GATE_WATCH or GATE_MODES');
  return {
    ...(mode === 'enforce' ? { require_signature: true } : {}), ...rules, mode,
    limits: { ...DEFAULT_RULES.limits, ...rules.limits }, record: { ...DEFAULT_RULES.record, ...rules.record },
  };
}

/** The stricter of the two on every field. */
export function tighten(floor: EffectiveRules, sent: GateRules): EffectiveRules {
  const signature = floor.require_signature || (sent.require_signature ?? floor.require_signature);
  const allowed = floor.allowed && sent.allowed ? floor.allowed.filter(t => sent.allowed!.includes(t)) : floor.allowed ?? sent.allowed;
  const { limits, record } = floor;
  return {
    mode: floor.mode === 'enforce' || sent.mode === 'enforce' ? 'enforce' : 'watch',
    ...(signature === undefined ? {} : { require_signature: signature }),
    limits: {
      signed_per_day: Math.min(limits.signed_per_day, sent.limits?.signed_per_day ?? Infinity),
      record_per_day: Math.min(limits.record_per_day, sent.limits?.record_per_day ?? Infinity),
    },
    record: {
      min_acts: Math.max(record.min_acts, sent.record?.min_acts ?? 0),
      min_active_days: Math.max(record.min_active_days, sent.record?.min_active_days ?? 0),
    },
    blocked: [...new Set([...floor.blocked ?? [], ...sent.blocked ?? []])],
    ...(allowed ? { allowed } : {}),
  };
}
