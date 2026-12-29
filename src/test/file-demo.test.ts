import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { fileDigest, verifyFileReceipt, type FileReceipt } from '../illustrative/file-receipt.js';

// Run both public entry points in new processes, with no network, wallet or project data directory.
const offline = 'data:text/javascript,' + encodeURIComponent(`
  import net from 'node:net';
  const blocked = () => { throw Error('unexpected network'); };
  globalThis.fetch = net.Socket.prototype.connect = net.Server.prototype.listen = blocked;
`);
function cli(cwd: string, entry: string, ...args: string[]) {
  const path = fileURLToPath(new URL('../' + entry + '.js', import.meta.url));
  return spawnSync(process.execPath, ['--import', offline, path, ...args], {
    cwd, encoding: 'utf8', env: { HOME: cwd, USERPROFILE: cwd }, timeout: 30_000,
  });
}
function issue(cwd: string, bytes: Buffer) {
  const input = join(cwd, 'private name Ω.bin');
  writeFileSync(input, bytes);
  const proc = cli(cwd, 'file-demo', input);
  assert.equal(proc.status, 0, proc.stderr);
  const lines = proc.stdout.split(/\r?\n/);
  assert(lines.includes('OUTPUT ' + fileDigest(bytes)));
  assert.deepEqual(lines.filter(l => /^(REFUSED|RELEASED)/.test(l)), [
    'REFUSED · no file proof', 'REFUSED · substituted after admission',
    'RELEASED · exact bytes, once', 'REFUSED · replayed request',
  ]);
  const command = lines.find(l => l.startsWith('node dist/verify-file.js '));
  assert(command);
  const [, , path, pin, copy] = command.split(' ');
  assert(path && pin && copy);
  assert.deepEqual(readFileSync(input), bytes);
  assert.deepEqual(readFileSync(join(cwd, copy)), bytes);
  const text = readFileSync(join(cwd, path), 'utf8');
  for (const forbidden of [cwd, 'private name', 'privateKey', 'private test data', 'private_key']) {
    assert(!text.includes(forbidden) && !proc.stdout.includes(forbidden));
  }
  const receipt: FileReceipt = JSON.parse(text);
  return { path, pin, copy, receipt };
}

test('the printed command verifies a binary file with spaces and a receipt alone in a separate process', t => {
  const cwd = mkdtempSync(join(tmpdir(), 'file-demo-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const data = Buffer.concat([Buffer.from('private test data\r\n'), Buffer.from([0, 255, 128])]);
  const { path, pin, copy } = issue(cwd, data);
  const match = cli(cwd, 'verify-file', path, pin, copy);
  assert.equal(match.status, 0, match.stderr);
  assert.match(match.stdout, /MATCH/);
  rmSync(join(cwd, copy));
  const alone = cli(cwd, 'verify-file', path, pin);
  assert.equal(alone.status, 0);
  assert.match(alone.stdout, /No local bytes checked/);
  writeFileSync(join(cwd, copy), data.subarray(0, -1));
  assert.equal(cli(cwd, 'verify-file', path, pin, copy).status, 1);
  assert.equal(cli(cwd, 'verify-file', path).status, 1);
  assert.equal(cli(cwd, 'file-demo', cwd).status, 1);
});

test('reject an altered bundle, an unrelated signer and a different completion for the same bytes', async t => {
  const cwd = mkdtempSync(join(tmpdir(), 'file-empty-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const empty = Buffer.alloc(0);
  const { pin, receipt } = issue(cwd, empty);
  const second = issue(cwd, empty);
  assert.equal(readdirSync(join(cwd, 'data')).length, 2);
  assert.equal(await verifyFileReceipt(receipt, pin, empty), fileDigest(empty));
  await assert.rejects(verifyFileReceipt(receipt, second.pin));
  await assert.rejects(verifyFileReceipt(receipt, pin, Buffer.from([0])));
  const { admission, outcome } = receipt;
  for (const changed of [
    { admission }, { ...receipt, digest: fileDigest(Buffer.from([42])) },
    { ...receipt, admission: { ...admission, signature: admission.signature + '!' } },
    { ...receipt, admission: { ...admission, record: { ...admission.record, token: '' } } },
    { ...receipt, outcome: { ...outcome, outcome: 'paid' } },
    { ...receipt, outcome: { ...outcome, sig: outcome.sig + '!' } },
    { ...receipt, outcome: second.receipt.outcome },
  ]) await assert.rejects(verifyFileReceipt(changed, pin));
});
