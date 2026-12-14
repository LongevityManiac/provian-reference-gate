/** Offline only. Pass the gate's independently retained public JWK, never its private key file. */
import { readFileSync } from 'node:fs';
import { reverifyAdmission, type AdmissionEntry, type ModeChangeEntry } from './admission.js';
import { allExamplePolicies } from './examples/index.js';
import { exampleConfigFromEnv, hardenPolicy, hardeningConfigFromEnv } from './config.js';
import type { GateKey } from './types.js';

async function main(): Promise<void> {
  const [, , receiptFile, publicKeyFile] = process.argv;
  if (!receiptFile || !publicKeyFile) throw new Error('usage: reverify-admission <entry.json> <trusted-gate-public-jwk.json>');
  const parsed = JSON.parse(readFileSync(receiptFile, 'utf8')) as AdmissionEntry | ModeChangeEntry;
  const publicKey = JSON.parse(readFileSync(publicKeyFile, 'utf8')) as GateKey['publicJwk'];
  if (parsed.record.kind === 'provian-gate-mode-change.v1') {
    // A sealed enforcement-mode change: the seal is checked; what it records is printed.
    console.log(JSON.stringify(await reverifyAdmission(parsed as ModeChangeEntry, publicKey), null, 2));
    return;
  }
  const entry = parsed as AdmissionEntry;
  // The policies as the service runs them: the same example settings and hardening from the environment.
  const policy = allExamplePolicies(exampleConfigFromEnv())[entry.record.policy.slug];
  const result = await reverifyAdmission(entry, publicKey, policy ? hardenPolicy(policy, hardeningConfigFromEnv()) : undefined);
  if (result.verification_matches === false || result.policy_check === 'mismatch') process.exitCode = 2;
  // Compact enough for a terminal; the library returns the complete verified presentation too.
  console.log(JSON.stringify({ ...result, presentation: result.presentation?.valid
    ? { valid: true, presentation_id: result.presentation.presentationId, presenter: result.presentation.presenterAddress,
      onchainChecked: result.presentation.onchainChecked }
    : result.presentation }, null, 2));
}
main().catch((err) => { console.error(err instanceof Error ? err.message : String(err)); process.exitCode = 1; });
