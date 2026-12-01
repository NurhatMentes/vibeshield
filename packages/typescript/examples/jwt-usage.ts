/**
 * VibeShield JWT Security — Usage Example
 *
 * This file demonstrates how to integrate VibeShield's JWT secret
 * validator into your application's startup routine. Every case states the
 * verdict it expects; the script exits with an error if a verdict differs.
 *
 * Run with: npx tsx examples/jwt-usage.ts
 */

import { randomBytes } from 'node:crypto';
import { validateJwtSecret } from '../src/core/auth/jwt-validator.js';
import { enforceJwtSecurity, VibeShieldJwtSecurityError } from '../src/core/auth/jwt-security.js';

console.log('=============================================================');
console.log('🔐 VIBESHIELD JWT SECRET VALIDATION DEMO');
console.log('=============================================================\n');

const cases: Array<{ title: string; secret: string; expectValid: boolean }> = [
  { title: 'AI-Generated Weak Secret', secret: 'mysecret', expectValid: false },
  { title: 'Short Secret (HS256 needs 32 bytes)', secret: 'Ab3$zQ9!', expectValid: false },
  { title: 'All-Digit Secret', secret: '98765432101234567890123456789012', expectValid: false },
  { title: 'Repeating Pattern', secret: 'abcabcabcabcabcabcabcabcabcabcabcabc', expectValid: false },
  { title: 'Long, But Built From Defaults', secret: 'super-secret-jwt-key-change-me-in-production', expectValid: false },
  { title: 'Published Documentation Value (sha256 of "password")', secret: '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8', expectValid: false },
  { title: 'Structured, Not Random', secret: '00112233445566778899aabbccddeeff', expectValid: false },
  { title: 'Keyboard Walk', secret: 'qwertyuiopasdfghjklzxcvbnm1234567890', expectValid: false },
  { title: 'Strong Secret: openssl rand -base64 48 (PASS)', secret: randomBytes(48).toString('base64'), expectValid: true },
  { title: 'Strong Secret: openssl rand -hex 32 (PASS)', secret: randomBytes(32).toString('hex'), expectValid: true },
  { title: 'Random Secret Behind a Prefix (PASS)', secret: `sk_test_${randomBytes(24).toString('hex')}`, expectValid: true },
];

let mismatches = 0;
cases.forEach(({ title, secret, expectValid }, index) => {
  const result = validateJwtSecret(secret);
  console.log(`--- CASE ${index + 1}: ${title} ---`);
  // Örnek girdiler sahte veya tek kullanımlıktır; gerçek bir sırrı asla yazdırmayın.
  console.log(`Input:  "${secret}"`);
  console.log('Valid:', result.valid, `(expected: ${expectValid})`);
  console.log('Estimated strength:', result.estimatedBits, 'bits');
  console.log('Errors:', result.errors);
  console.log('Warnings:', result.warnings);
  console.log('');
  if (result.valid !== expectValid) mismatches++;
});

// ── Enforcement ──────────────────────────────────────────────────────
console.log(`--- CASE ${cases.length + 1}: Enforcement at Startup ---`);
const configured = process.env.JWT_SECRET || 'changeme';

// Without throwing: inspect the result yourself.
const soft = enforceJwtSecurity(configured, { throwOnInsecure: false });
console.log('throwOnInsecure: false -> allowed:', soft.allowed, '| tracking ID:', soft.trackingId);

// The production default: an insecure secret throws, so the app cannot start with it.
try {
  enforceJwtSecurity(configured, { throwOnInsecure: true });
  console.log('throwOnInsecure: true  -> secret accepted');
} catch (error) {
  if (!(error instanceof VibeShieldJwtSecurityError)) throw error;
  console.log('throwOnInsecure: true  -> threw VibeShieldJwtSecurityError', `[${error.trackingId}]`);
}
console.log('');

console.log('=============================================================');
console.log('💡 TIP: Set a strong secret via env var:');
console.log('   export JWT_SECRET=$(openssl rand -base64 48)');
console.log('=============================================================');

if (mismatches > 0) {
  console.error(`${mismatches} case(s) did not produce the expected verdict`);
  process.exit(1);
}
