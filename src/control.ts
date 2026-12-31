import { createPrivateKey, generateKeyPairSync } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { haltCommand } from './operator.js';
import { publicHttps } from './public-https.js';

const [, , action, file, gate, target] = process.argv;
if (action === 'init' && file) {
  const pair = generateKeyPairSync('ed25519');
  writeFileSync(file, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { flag: 'wx', mode: 0o600 });
  console.log(JSON.stringify(pair.publicKey.export({ format: 'jwk' })));
} else if (file && gate && target && (action === 'halt' || action === 'resume') && /^[a-z0-9.-]+$/.test(gate)) {
  const command = haltCommand(gate, target, action === 'halt', createPrivateKey(readFileSync(file)));
  const response = await publicHttps(new URL('https://' + gate + '/operator/halt'), {
    headers: { 'content-type': 'application/json' }, body: JSON.stringify(command),
  });
  if (!response.ok) throw new Error('Halt command refused: ' + response.status);
  console.log(await response.text());
} else throw new Error('Use init <key-file> or halt|resume <key-file> <gate-host> <keyid-or-standing-handle>');
