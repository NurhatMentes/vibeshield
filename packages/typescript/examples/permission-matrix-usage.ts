/**
 * VibeShield permission matrix: usage example.
 *
 * `createPermissionMatrix` merges your roles over the defaults (admin, user, guest) and `checkPermission` answers
 * "may this role do this action on this resource?". Unknown roles, resources and actions are denied.
 * The script exits non-zero when a claim does not hold.
 *
 * Run with: npx vite-node examples/permission-matrix-usage.ts
 */

import { checkPermission, createPermissionMatrix } from '../src/index.js';

let failures = 0;
function check(label: string, ok: boolean): void {
  console.log(`  ${ok ? '✅' : '❌'} ${label}`);
  if (!ok) failures++;
}

const matrix = createPermissionMatrix({
  moderator: { posts: ['read', 'write', 'delete'], comments: ['read', 'write', 'delete'] },
  editor: { posts: ['read', 'write'] },
});

console.log('1. Your roles');
check('a moderator may delete a post', checkPermission('moderator', 'posts', 'delete', matrix));
check('an editor may write a post', checkPermission('editor', 'posts', 'write', matrix));
check('an editor may not delete a post', !checkPermission('editor', 'posts', 'delete', matrix));
check('an editor has no access to comments at all', !checkPermission('editor', 'comments', 'read', matrix));

console.log('\n2. The default roles are still there');
check('a user may read posts', checkPermission('user', 'posts', 'read', matrix));
check('a guest may not write posts', !checkPermission('guest', 'posts', 'write', matrix));

console.log('\n3. Fail closed');
check('an unknown role is denied', !checkPermission('intern', 'posts', 'read', matrix));
check('an unknown resource is denied', !checkPermission('moderator', 'billing', 'read', matrix));
check('an object property name is not a role', !checkPermission('constructor', 'posts', 'read', matrix));
check('a user object works like a role string', checkPermission({ id: 1, role: 'editor' }, 'posts', 'write', matrix));

console.log('\n4. The default matrix is not changed by yours');
check('without your matrix a moderator has no access', !checkPermission('moderator', 'posts', 'read'));

if (failures > 0) {
  console.error(`\n${failures} check(s) failed`);
  process.exit(1);
}
