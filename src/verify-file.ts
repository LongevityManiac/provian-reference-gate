import { readFileSync } from 'node:fs';
import { verifyFileReceipt } from './illustrative/file-receipt.js';

const [receipt, pin, file] = process.argv.slice(2);
if (!receipt || !pin || process.argv.length > 5 || file === '') {
  console.error('Usage: node dist/verify-file.js RECEIPT PUBLIC_KEY [FILE]');
  process.exitCode = 1;
} else {
  try {
    const digest = await verifyFileReceipt(JSON.parse(readFileSync(receipt, 'utf8')), pin,
      file === undefined ? undefined : readFileSync(file));
    console.log('VERIFIED · offline test gate signed admission and completion for', digest);
    console.log(file ? 'MATCH · supplied bytes match' : 'No file supplied. No local bytes checked.');
  } catch {
    console.error('REFUSED · check the receipt, separate public key and any supplied file.');
    process.exitCode = 1;
  }
}
