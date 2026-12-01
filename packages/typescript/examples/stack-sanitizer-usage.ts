/**
 * VibeShield stack sanitizer: usage example.
 *
 * `sanitizeStackTrace` redacts what error messages and stack traces tend to leak before they are logged.
 * `handleError` uses it for the server-side log line and answers the client with a masked body.
 * The script exits non-zero when a claim does not hold.
 *
 * Run with: npx vite-node examples/stack-sanitizer-usage.ts
 */

import { handleError, sanitizeStackTrace } from '../src/index.js';

let failures = 0;
function check(label: string, ok: boolean): void {
  console.log(`  ${ok ? '✅' : '❌'} ${label}`);
  if (!ok) failures++;
}

const leaks: Array<[string, string, string]> = [
  ['a file path', 'at /home/user/myapp/src/db.ts:42', 'myapp'],
  ['a database connection string', 'connect failed: postgres://admin:s3cret@192.168.1.100/db', 's3cret'],
  ['credentials in an https URL', 'GET https://user:hunter2@api.example.com/v1/items failed', 'hunter2'],
  ['an Authorization header', 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789', 'abcdefghijklmnop'],
  ['a password pair', 'login failed password=Tr0ub4dor3 for user', 'Tr0ub4dor'],
  ['an API key', 'using key sk-abcdefghijklmnopqrstuvwxyz123456', 'abcdefghijklmnopqrstuv'],
  ['an IP address', 'timeout talking to 10.20.30.40', '10.20.30.40'],
];

console.log('1. What is redacted');
for (const [label, input, secret] of leaks) {
  const output = sanitizeStackTrace(input);
  console.log(`     ${input}\n  -> ${output}`);
  check(`${label} does not survive`, !output.includes(secret));
}

console.log('\n2. Ordinary text stays readable');
const route = 'GET /api/users/42 returned 500: text/html';
check('routes and content types are unchanged', sanitizeStackTrace(route) === route);

console.log('\n3. Sanitizing twice changes nothing (idempotent)');
const once = sanitizeStackTrace(leaks.map(([, input]) => input).join('\n'));
check('sanitize(sanitize(x)) === sanitize(x)', sanitizeStackTrace(once) === once);

console.log('\n4. handleError: masked response, sanitized log');
const logged: string[] = [];
const originalError = console.error;
console.error = (line: unknown) => { logged.push(String(line)); };
const response = handleError(new Error('db down: postgres://admin:s3cret@10.0.0.5/app'));
console.error = originalError;
const body = await response.json();
check('the client gets status 500 and a tracking ID', response.status === 500 && /^VS-/.test(body.trackingId));
check('the client body has no error text', !JSON.stringify(body).includes('postgres'));
check('the log line carries the same tracking ID', logged.some((line) => line.includes(body.trackingId)));
check('the log line has no credentials', !logged.join('\n').includes('s3cret'));

if (failures > 0) {
  console.error(`\n${failures} check(s) failed`);
  process.exit(1);
}
