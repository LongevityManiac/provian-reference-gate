import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readTranscript } from './illustrative/read-demo.js';

const expected = readFileSync(new URL('../docs/read-limit.txt', import.meta.url), 'utf8');
const actual = await readTranscript();
process.stdout.write(actual);
assert.equal(actual, expected.replaceAll('\r\n', '\n'));
