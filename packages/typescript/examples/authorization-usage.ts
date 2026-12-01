/**
 * VibeShield Authorization & Access Control Protector — Usage Example
 *
 * This file demonstrates how to use the checkPermission, validateResourceOwnership,
 * requireAuth middleware, and detectMissingAuthMiddleware static scanner.
 *
 * Run with: npx tsx examples/authorization-usage.ts
 */

import {
  checkPermission,
  validateResourceOwnership,
  detectMissingAuthMiddleware,
  requireAuth,
  UserContext
} from '../src/index.js';

console.log('=============================================================');
console.log('🛡️ VIBESHIELD AUTHORIZATION & ACCESS CONTROL DEMO');
console.log('=============================================================\n');

// 1. Context definitions
const adminUser: UserContext = {
  id: 1,
  role: 'admin',
  permissions: []
};

const standardUser: UserContext = {
  id: 2,
  role: 'user',
  permissions: ['posts:write', 'settings:read']
};

const guestUser: UserContext = {
  id: 3,
  role: 'guest',
  permissions: []
};

console.log('--- 1. Role & Permission Matrix Checks ---');
console.log(`Admin access to "users:delete": ${checkPermission(adminUser, 'users', 'delete') ? '✅ Allowed' : '❌ Denied'}`);
console.log(`Standard User access to "posts:write": ${checkPermission(standardUser, 'posts', 'write') ? '✅ Allowed' : '❌ Denied'}`);
console.log(`Standard User access to "posts:delete": ${checkPermission(standardUser, 'posts', 'delete') ? '✅ Allowed' : '❌ Denied'}`);
console.log(`Guest access to "posts:read": ${checkPermission(guestUser, 'posts', 'read') ? '✅ Allowed' : '❌ Denied'}`);
console.log(`Guest access to "settings:read": ${checkPermission(guestUser, 'settings', 'read') ? '✅ Allowed' : '❌ Denied'}`);
console.log();

console.log('--- 2. Direct/Wildcard Permission Overrides ---');
const wildcardUser: UserContext = {
  id: 4,
  role: 'guest',
  permissions: ['settings:*']
};
console.log(`Wildcard user (guest + "settings:*") access to "settings:admin": ${checkPermission(wildcardUser, 'settings', 'admin') ? '✅ Allowed' : '❌ Denied'}`);
console.log();

console.log('--- 3. IDOR / Resource Ownership Validation ---');
const ownerId = 42;
const nonOwnerId = 99;
console.log(`Owner (User 42) accessing resource 100 owned by 42: ${validateResourceOwnership(ownerId, 100, ownerId) ? '✅ Allowed' : '❌ Denied'}`);
console.log(`Non-Owner (User 99) accessing resource 100 owned by 42: ${validateResourceOwnership(nonOwnerId, 100, ownerId) ? '✅ Allowed' : '❌ Denied'}`);
console.log(`Admin bypassing resource ownership: ${validateResourceOwnership(nonOwnerId, 100, ownerId, 'admin') ? '✅ Allowed (Bypassed)' : '❌ Denied'}`);
console.log();

console.log('--- 4. Code Scanning for Missing Auth Middleware (heuristic) ---');
const unsafeExpressCode = `
const express = require('express');
const router = express.Router();

// requireAuth is only mentioned in this comment
router.get('/admin/dashboard', (req, res) => {
  res.send('Dashboard');
});

router.get('/api/users/:id', (req, res) => {
  res.send('User info');
});

router.delete('/api/orders/:id', requireAuth, removeOrder);
router.get('/posts/:slug', showPublicPost);
`;

const scanResult = detectMissingAuthMiddleware(unsafeExpressCode);
console.log(`Findings: ${scanResult.findings.length} (expected 2: the admin route on line 6 and the user route on line 10)`);
scanResult.findings.forEach(f => {
  console.log(`- [Line ${f.line}] [${f.severity.toUpperCase()}] ${f.rule}: ${f.pattern}`);
  console.log(`  Excerpt: ${f.excerpt}`);
  console.log(`  Suggestion: ${f.suggestion}`);
});
const reported = scanResult.findings.map(f => `${f.rule}@${f.line}`);
if (JSON.stringify(reported) !== JSON.stringify(['auth-admin-route@6', 'auth-object-route@10'])) {
  throw new Error(`unexpected scan result: ${JSON.stringify(reported)}`);
}
console.log('The scanner only sees guards written in the same file; treat its output as review hints.');
console.log();

console.log('--- 5. Middleware Simulation (Express) ---');
// The owner is always resolved on the server (here: a fake database lookup),
// never from the request body.
const resourceOwners: Record<string, number> = { '100': 42, '200': 2 };
const ownershipGuard = requireAuth({
  roles: ['user'],
  resourceIdParam: 'id',
  getResourceOwnerId: async (resourceId) => resourceOwners[resourceId],
});

async function simulateExpress(label: string, req: unknown) {
  const res = {
    status(code: number) {
      return { json: (body: { message: string }) => console.log(`🛡️ ${label}: blocked with ${code} — ${body.message}`) };
    },
  };
  await ownershipGuard(req, res, () => console.log(`✅ ${label}: allowed`));
}

// IDOR blocked: user 2 requests resource 100 (owned by 42), even when claiming ownership in the body.
await simulateExpress('User 2 -> resource 100', { user: standardUser, params: { id: '100' }, body: { ownerId: '2' } });
// Allowed: user 2 requests resource 200 (owned by 2).
await simulateExpress('User 2 -> resource 200', { user: standardUser, params: { id: '200' } });
// Unauthenticated request.
await simulateExpress('Anonymous -> resource 200', { params: { id: '200' } });

