/**
 * VibeShield wrapper options: usage example.
 *
 * `vibeShield(handler, options)` wraps a Next.js App Router handler. This example calls wrapped handlers with
 * real `Request` objects and checks what each option does (the script exits non-zero if a claim does not hold):
 *
 * 1. `validationSchema` / `querySchema`: strict validation, 400 without echoing the submitted value.
 * 2. `crypto`: fields are encrypted before the handler sees them and decrypted again in the response.
 * 3. `cache`: complete GET responses are cached; a request with a credential header bypasses the cache.
 * 4. `errors`: unhandled errors are masked with a tracking ID.
 * 5. `logging`: audit lines.
 *
 * Run with: npx vite-node examples/wrapper-options-usage.ts
 */

import { vibeShield } from '../src/index.js';

let failures = 0;
function check(label: string, ok: boolean): void {
  console.log(`  ${ok ? '✅' : '❌'} ${label}`);
  if (!ok) failures++;
}

const post = (body: unknown, url = 'http://localhost/api/orders') =>
  new Request(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });

// 1. Validation
console.log('1. validationSchema and querySchema');
const create = vibeShield(async (req) => Response.json({ received: await req.json() }, { status: 201 }), {
  validationSchema: {
    email: { type: 'string', format: 'email', required: true },
    amount: { type: 'number', min: 1 },
  },
  querySchema: { dryRun: { type: 'boolean' } },
});
const ok = await create(post({ email: 'ada@example.com', amount: 5 }));
check('a valid body reaches the handler (201)', ok.status === 201);
const unknownField = await create(post({ email: 'ada@example.com', isAdmin: true }));
check('an unknown field is rejected (400)', unknownField.status === 400);
const wrongType = await create(post({ email: 'ada@example.com', amount: '5' }));
check('"5" is not the number 5: no coercion in a body (400)', wrongType.status === 400);
const leaked = JSON.stringify(await create(post({ email: 'secret-value-123', amount: 5 })).then((res) => res.json()));
check('the 400 response never contains the submitted value', !leaked.includes('secret-value-123'));
const badQuery = await create(post({ email: 'ada@example.com' }, 'http://localhost/api/orders?dryRun=maybe'));
check('a query value that is not a boolean is rejected (400)', badQuery.status === 400);

// 2. Field encryption
console.log('\n2. crypto: encrypted before the handler, decrypted in the response');
let seenByHandler: unknown;
const store = vibeShield(async (req) => {
  seenByHandler = await req.json();
  return Response.json(seenByHandler);
}, { crypto: { secretKey: 'a-demo-secret-that-is-at-least-32-chars!', encryptFields: ['creditCard'] } });
const stored = await (await store(post({ name: 'Ada', creditCard: '4111-1111-1111-1111' }))).json();
check('the handler (and so your database) sees ciphertext', String((seenByHandler as any).creditCard).startsWith('vs2:'));
check('the client gets the plain value back', stored.creditCard === '4111-1111-1111-1111');

// 3. Cache
console.log('\n3. cache');
let calls = 0;
const cached = vibeShield(async () => Response.json({ call: ++calls }), { cache: { enabled: true, ttl: 30 } });
const get = (headers: Record<string, string> = {}) => new Request('http://localhost/api/catalog?b=2&a=1', { headers });
await (await cached(get())).text();
await (await cached(new Request('http://localhost/api/catalog?a=1&b=2'))).text();
check('the same query in another parameter order is one cache entry', calls === 1);
await (await cached(get({ authorization: 'Bearer token-of-alice' }))).text();
check('a request with a credential header bypasses the cache', calls === 2);

// 4. Error masking
console.log('\n4. errors');
const originalError = console.error;
console.error = () => {}; // the sanitized server-side log line is not the point here
const broken = vibeShield(async () => {
  throw new Error('connect ECONNREFUSED postgres://admin:hunter2@10.0.0.5/db');
});
const masked = await broken(new Request('http://localhost/api/boom'));
console.error = originalError;
const maskedBody = await masked.json();
check('status 500 with a tracking ID', masked.status === 500 && /^VS-[A-Z0-9]{8}$/.test(maskedBody.trackingId));
check('neither the message nor the credentials reach the client', !JSON.stringify(maskedBody).includes('hunter2'));

// 5. Audit logging
console.log('\n5. logging');
const lines: string[] = [];
const originalLog = console.log;
console.log = (line: unknown) => { lines.push(String(line)); };
await vibeShield(async () => new Response('ok'), { logging: { audit: true } })(new Request('http://localhost/api/ping'));
console.log = originalLog;
check('one audit line per request', lines.length === 1 && lines[0].startsWith('[VIBESHIELD AUDIT] GET /api/ping'));

if (failures > 0) {
  console.error(`\n${failures} check(s) failed`);
  process.exit(1);
}
