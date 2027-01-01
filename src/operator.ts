import { createPublicKey, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalJson, isRecord } from './canonical.js';
import type { Ed25519PublicJwk } from './http-signature.js';
import type { Catalog } from './catalog.js';
import type { Gate } from './gate.js';

export function haltCommand(gate: string, target: string, halted: boolean, privateKey: KeyObject, version = Date.now()) {
  const command = { type: 'gate-halt-v1', gate, target, halted, version };
  return { command, signature: sign(null, Buffer.from(canonicalJson(command)), privateKey).toString('base64url') };
}

export async function applyCommand(gate: Gate, catalog: Catalog, key: Ed25519PublicJwk, input: unknown) {
  if (!isRecord(input) || !isRecord(input.command) || typeof input.signature !== 'string') return null;
  const { type, gate: audience, target, halted, version } = input.command;
  const now = gate.nowSeconds();
  if (type !== 'gate-halt-v1' || audience !== gate.domain || typeof target !== 'string' ||
      !/^[a-zA-Z0-9_:.\-]{1,256}$/.test(target) || /^0x[0-9a-f]{40}$/i.test(target) || typeof halted !== 'boolean' ||
      typeof version !== 'number' || !Number.isSafeInteger(version) || Math.abs(version - now * 1000) > 60000 ||
      !verify(null, Buffer.from(canonicalJson(input.command)), createPublicKey({ key: { ...key }, format: 'jwk' }),
        Buffer.from(input.signature, 'base64url'))) return null;
  // Neither a wallet address nor a device reference names a caller. Halting one would stop nobody.
  if ((await gate.sessions.devicesAmong([target])).length) return null;
  const before = await catalog.session(target);
  if (!await gate.sessions.operatorHalt(target, halted, version, now)) return null;
  const after = await catalog.session(target);
  return { target, halted, session_was_open: before.ok, session_is_open: after.ok };
}
