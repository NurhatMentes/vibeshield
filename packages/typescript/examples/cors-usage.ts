/**
 * VibeShield CORS Security — Usage Example
 *
 * Validates CORS configurations, refuses insecure ones at startup and resolves the response
 * headers for a request origin.
 *
 * Run with: npx tsx examples/cors-usage.ts
 *
 * The environment is passed explicitly (`production: true/false`) so the output does not depend
 * on NODE_ENV. Without it VibeShield assumes production unless NODE_ENV / ENV / PYTHON_ENV /
 * VIBESHIELD_ENV is development, dev, test or local.
 */

import { validateCorsConfig } from '../src/core/network/cors-validator.js';
import { enforceCorsPolicy, resolveCorsHeaders, VibeShieldCorsError } from '../src/core/network/cors-security.js';

const production = { production: true };

// === CASE 1: Wildcard origin with credentials (always an error) ===
console.log('=== CASE 1: Wildcard Origin With Credentials ===');
const wildcardResult = validateCorsConfig({ allowedOrigins: ['*'], allowCredentials: true }, production);
console.log('Valid:', wildcardResult.valid);
console.log('Errors:', wildcardResult.errors);
console.log();

// === CASE 2: The `cors` package shape is understood too ===
console.log('=== CASE 2: cors-Package Shape, Reflecting Every Origin ===');
const reflectResult = validateCorsConfig({ origin: true, credentials: true }, production);
console.log('Valid:', reflectResult.valid);
console.log('Errors:', reflectResult.errors);
console.log();

// === CASE 3: Subdomain wildcard over a hosting domain, regular-expression origin (never accepted) ===
console.log('=== CASE 3: Over-Broad Wildcard And Regular-Expression Origin ===');
const broadResult = validateCorsConfig({ allowedOrigins: ['https://*.vercel.app', /example\.com$/ as never] }, production);
console.log('Valid:', broadResult.valid);
console.log('Errors:', broadResult.errors);
console.log();

// === CASE 4: Dangerous methods and sensitive exposed headers ===
console.log('=== CASE 4: Dangerous Methods (error) And Sensitive Exposed Headers (warning) ===');
const methodsResult = validateCorsConfig(
  { allowedOrigins: ['https://example.com'], allowedMethods: 'GET, POST, TRACE', exposedHeaders: ['Authorization', 'Set-Cookie'] },
  production,
);
console.log('Valid:', methodsResult.valid);
console.log('Errors:', methodsResult.errors);
console.log('Warnings:', methodsResult.warnings);
console.log();

// === CASE 5: A misspelled key is reported, not silently ignored ===
console.log('=== CASE 5: Unknown Key ===');
const typoResult = validateCorsConfig({ alowedOrigins: ['https://myapp.com'] } as never, production);
console.log('Valid:', typoResult.valid);
console.log('Warnings:', typoResult.warnings);
console.log();

// === CASE 6: Secure production config ===
const secureConfig = {
  allowedOrigins: ['https://myapp.com', 'https://*.customers.myapp.com'],
  allowedMethods: ['GET', 'POST', 'PUT'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  exposedHeaders: ['X-Request-Id'],
  maxAge: 3600,
};
console.log('=== CASE 6: Secure Production Config ===');
const secureResult = validateCorsConfig(secureConfig, production);
console.log('Valid:', secureResult.valid);
console.log('Warnings:', secureResult.warnings);
console.log();

// === CASE 7: Enforcement at startup ===
console.log('=== CASE 7: Enforcement (development returns allowed=false, production throws) ===');
const enforcement = enforceCorsPolicy({ allowedOrigins: ['*'], allowCredentials: true }, { production: false });
console.log('Development -> allowed:', enforcement.allowed, '| tracking ID:', enforcement.trackingId);
try {
  enforceCorsPolicy({ allowedOrigins: ['*'], allowCredentials: true }, production);
  console.log('Production -> NOT REFUSED (unexpected)');
} catch (error) {
  if (!(error instanceof VibeShieldCorsError)) throw error;
  console.log('Production -> threw:', error.message);
}
console.log('Secure config -> allowed:', enforceCorsPolicy(secureConfig, production).allowed);
console.log();

// === CASE 8: Resolving headers per request ===
console.log('=== CASE 8: Response Headers Per Request Origin ===');
for (const origin of [
  'https://myapp.com',
  'https://acme.customers.myapp.com',
  'https://myapp.com.evil.example',
  'https://evilmyapp.com',
  'null',
]) {
  console.log(`${origin} ->`, resolveCorsHeaders(origin, secureConfig, production));
}
console.log('Preflight ->', resolveCorsHeaders('https://myapp.com', secureConfig, { production: true, preflight: true }));

console.log('\n💡 Tip: Call enforceCorsPolicy once at startup and resolveCorsHeaders for every request.');
