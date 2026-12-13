/**
 * Canonical JSON and tagged hashes, shared by every signed shape the gate writes or reads:
 * gate actions, outcome records, the standing feed, approval receipts and admission receipts.
 *
 * Canonical JSON: object keys sorted recursively, `undefined` members dropped, no whitespace,
 * array order and string bytes preserved. A hash string is `sha256:<lowercase hex>`.
 */
import { createHash } from 'node:crypto';

export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (typeof value === 'object' && value !== null) {
    const object = value as Record<string, unknown>;
    return `{${Object.keys(object).filter((k) => object[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(object[k])}`).join(',')}}`;
  }
  const encoded = JSON.stringify(value);
  if (encoded === undefined) throw new Error('not JSON');
  return encoded;
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

/** `sha256:<hex>` over the canonical JSON of `value`. */
export function sha256Tagged(value: unknown): string {
  return `sha256:${sha256Hex(canonicalJson(value))}`;
}

export const SHA256_TAGGED_RE = /^sha256:[0-9a-f]{64}$/;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
