/**
 * VibeShield Crypto Helpers — Usage Example
 *
 * Field encryption (AES-256-GCM), HMAC signatures and password hashing.
 *
 * Run with: npx tsx examples/crypto-usage.ts
 */

import { randomBytes } from 'node:crypto';
import {
  encryptAES,
  decryptAES,
  processCryptoFields,
  generateHMAC,
  verifyHMAC,
  hashPasswordAsync,
  verifyPasswordAsync,
  needsRehash,
  VibeShieldCryptoError,
} from '../src/index.js';

// In production: a random secret from the environment, e.g. `openssl rand -base64 32`.
const secret = randomBytes(32).toString('base64');

function attempt(run: () => unknown): string {
  try {
    return `returned ${JSON.stringify(run())}`;
  } catch (error) {
    if (error instanceof VibeShieldCryptoError) return `threw VibeShieldCryptoError (${error.code}): ${error.message}`;
    throw error;
  }
}

async function main(): Promise<void> {
  console.log('=============================================================');
  console.log('🔐 VIBESHIELD CRYPTO HELPERS DEMO');
  console.log('=============================================================\n');

  console.log('--- CASE 1: Types survive encryption ---');
  for (const value of ['123', 123, true, null, { last4: '4444' }]) {
    const cipherText = encryptAES(value, secret, { context: 'card' });
    const back = decryptAES(cipherText, secret, { context: 'card' });
    console.log(`${JSON.stringify(value)} -> ${cipherText.slice(0, 18)}… -> ${JSON.stringify(back)} (${back === null ? 'null' : typeof back})`);
  }
  console.log('');

  console.log('--- CASE 2: Failures throw, they never return a placeholder ---');
  const cipherText = encryptAES('999-88-7777', secret, { context: 'ssn' });
  const parts = cipherText.split(':');
  parts[5] = (parts[5].startsWith('A') ? 'B' : 'A') + parts[5].slice(1); // change the authentication tag
  console.log('Right key and field:   ', attempt(() => decryptAES(cipherText, secret, { context: 'ssn' })));
  console.log('Wrong key:             ', attempt(() => decryptAES(cipherText, randomBytes(32), { context: 'ssn' })));
  console.log('Moved to another field:', attempt(() => decryptAES(cipherText, secret, { context: 'iban' })));
  console.log('Tampered:              ', attempt(() => decryptAES(parts.join(':'), secret, { context: 'ssn' })));
  console.log('Not a ciphertext:      ', attempt(() => decryptAES('999-88-7777', secret)));
  console.log('Short secret:          ', attempt(() => encryptAES('x', 'too-short')));
  console.log('');

  console.log('--- CASE 3: Encrypting named fields of a record ---');
  const record = { user: 'Ada', ssn: '999-88-7777', cards: [{ creditCard: '4111-2222-3333-4444', expiryYear: 2030 }] };
  const stored = processCryptoFields(record, ['ssn', 'creditCard'], true, secret);
  console.log('Stored:   ', JSON.stringify(stored).replace(/vs2:[^"]+/g, (value) => `${value.slice(0, 14)}…`));
  console.log('Read back:', JSON.stringify(processCryptoFields(stored, ['ssn', 'creditCard'], false, secret)));
  console.log('');

  console.log('--- CASE 4: HMAC signatures (constant-time verification) ---');
  const payload = '{"event":"invoice.paid","id":42}';
  const signature = generateHMAC(payload, secret);
  console.log('Signature:', signature);
  console.log('Valid signature:        ', verifyHMAC(payload, signature, secret));
  console.log('Changed payload:        ', verifyHMAC(payload.replace('42', '43'), signature, secret));
  console.log('Signature + extra bytes:', verifyHMAC(payload, `${signature}00`, secret));
  console.log('');

  console.log('--- CASE 5: Password hashing (PBKDF2-HMAC-SHA512, async) ---');
  const hash = await hashPasswordAsync('correct horse battery staple');
  console.log('Stored hash:', `${hash.slice(0, 40)}…`);
  console.log('Correct password:', await verifyPasswordAsync('correct horse battery staple', hash));
  console.log('Wrong password:  ', await verifyPasswordAsync('Tr0ub4dor&3', hash));
  console.log('Malformed hash:  ', await verifyPasswordAsync('correct horse battery staple', `${hash}zz`));
  console.log('Needs rehash (current settings):   ', needsRehash(hash));
  console.log('Needs rehash (target 600,000):     ', needsRehash(hash, { iterations: 600_000 }));
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
