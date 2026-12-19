import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { demonstrateReads, readTranscript } from '../illustrative/read-demo.js';

test('read limits: identical local rights, independent thresholds, fresh proofs and bounded effects', async () => {
  const rows = await demonstrateReads();
  const matrix = rows.filter(r => r.trial === 'fresh');
  assert.deepEqual(matrix.map(r => [r.days, r.caller, r.active, r.extraRows]), [
    [3, 'A', 4, 1], [3, 'B', 42, 1], [30, 'A', 4, 0], [30, 'B', 42, 1], [60, 'A', 4, 0], [60, 'B', 42, 0],
  ]);
  for (const r of matrix) {
    assert.equal(r.local, 'standard');
    assert.equal(r.admission, r.extraRows === 1 ? 'allow' : 'block');
    assert.equal(r.limit, 1 + r.extraRows);
  }
  const controls = rows.filter(r => r.trial !== 'fresh');
  assert.deepEqual(controls.map(r => [r.trial, r.admission, r.result]), [
    ['transferred', 'block', 'wrong-challenge'],
    ['missing', 'none', 'missing'],
    ['denied', 'none', 'denied'],
    ['wrong-grant', 'none', 'delegation_subject'],
    ['revoked', 'allow', 'evidence_revoked'],
    ['changed', 'allow', 'evidence_binding'],
    ['expired', 'allow', 'evidence_expired'],
  ]);
  for (const r of controls) {
    assert.equal(r.extraRows, 0);
    assert.equal(r.limit, r.local === 'denied' ? 0 : 1);
  }
});

test('read limits: a new run with fresh keys reproduces the public transcript', async () => {
  const expected = readFileSync(new URL('../../docs/read-limit.txt', import.meta.url), 'utf8');
  assert.equal(await readTranscript(), expected.replaceAll('\r\n', '\n'));
});
