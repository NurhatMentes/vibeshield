/**
 * VibeShield Password Policy Protector — Usage Example
 *
 * This file demonstrates how to use the Password Policy Protector to validate
 * passwords, detect weaknesses, and generate policy reports. Every case states
 * the verdict it expects; the script exits with an error if a verdict differs.
 *
 * Run with: npx tsx examples/password-usage.ts
 */

import { validatePassword, generatePasswordPolicyReport, validatePasswordMiddleware } from '../src/index.js';

async function main(): Promise<void> {
  console.log('=============================================================');
  console.log('🛡️ VIBESHIELD PASSWORD POLICY PROTECTOR DEMO');
  console.log('=============================================================\n');

  const context = {
    username: 'john_doe',
    email: 'john.doe@example.com',
    firstName: 'John',
    lastName: 'Doering',
    birthDate: '1990-05-15',
  };

  const passwordsToTest: Array<{ label: string; password: string; expectValid: boolean }> = [
    { label: 'Empty', password: '', expectValid: false },
    { label: 'Common password', password: 'password123', expectValid: false },
    { label: 'Decorated common password', password: 'P@ssw0rd1234', expectValid: false },
    { label: 'Common word + year', password: 'Welcome2025!', expectValid: false },
    { label: 'Too short', password: 'Ab1!', expectValid: false },
    { label: 'Lacking complexity', password: 'vkqmzwpxhgtbnr', expectValid: false },
    { label: 'Context leak (username)', password: 'Securejohn_doe12!', expectValid: false },
    { label: 'Context leak (birth year)', password: 'Kq7!vTx2-1990-Lm', expectValid: false },
    { label: 'Repetitive characters', password: 'Aaaaaaaaaaa1', expectValid: false },
    { label: 'Repeated short unit', password: 'Aa1Aa1Aa1Aa1', expectValid: false },
    { label: 'Sequences and repetition', password: 'Abcd1234!!!xyz', expectValid: false },
    { label: 'Sequential characters', password: 'Abc123xyz!!!', expectValid: false },
    { label: 'Keyboard walk', password: '1qaz2wsx3edc!Q', expectValid: false },
    { label: 'Padded common word', password: 'Summer2025!!x', expectValid: false },
    { label: 'Name with decoration', password: 'Elizabeth123!', expectValid: false },
    { label: 'Disguised common word', password: 'P.a.s.s.w.o.r.d.1', expectValid: false },
    { label: 'Published passphrase', password: 'correct horse battery staple', expectValid: false },
    { label: 'Secure password', password: 'Tr0ub4dor&3Secure!', expectValid: true },
    { label: 'Long passphrase (no digits or symbols needed)', password: 'plum tangle vortex harbor', expectValid: true },
  ];

  console.log(`User Context for Leak Detection:`);
  console.log(JSON.stringify(context, null, 2));
  console.log('\n');

  let mismatches = 0;
  for (const { label, password, expectValid } of passwordsToTest) {
    // Demo girdileri sahtedir; gerçek parolaları asla günlüğe yazmayın.
    console.log(`Analyzing: "${password}" - ${label} (expected: ${expectValid ? 'ACCEPTED' : 'REJECTED'})`);
    console.log(generatePasswordPolicyReport(password, context));
    console.log('\n');
    if (validatePassword(password, context).valid !== expectValid) mismatches++;
  }

  // ── Middleware (Next.js route handler mode) ────────────────────────
  console.log('--- Middleware: Next.js route handler ---');
  const POST = validatePasswordMiddleware({ field: 'newPassword', contextFields: ['username', 'email'] })(async () =>
    Response.json({ status: 'password changed' }),
  ) as (request: Request) => Promise<Response>;

  const requests: Array<{ label: string; body: unknown; expectStatus: number }> = [
    { label: 'strong password', body: { username: 'john_doe', newPassword: 'Tr0ub4dor&3Secure!' }, expectStatus: 200 },
    { label: 'weak password', body: { username: 'john_doe', newPassword: 'Summer2025!!' }, expectStatus: 400 },
    // İstemcinin gönderdiği "context" yok sayılır; karşılaştırma isteğin kendi alanlarıyla yapılır.
    { label: 'client-supplied context', body: { username: 'alice', newPassword: 'Alice-2025-xyzK!', context: {} }, expectStatus: 400 },
    { label: 'password is not a string', body: { newPassword: 123456789012 }, expectStatus: 400 },
  ];

  for (const { label, body, expectStatus } of requests) {
    const response = await POST(
      new Request('https://app.example/api/password', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      }),
    );
    console.log(`${label}: HTTP ${response.status} (expected: ${expectStatus})`);
    if (response.status !== expectStatus) mismatches++;
  }
  console.log('');

  console.log('=============================================================');
  console.log('💡 TIP: Use this protector in registration and password change');
  console.log('   endpoints to prevent users from selecting weak passwords.');
  console.log('=============================================================');

  if (mismatches > 0) {
    console.error(`${mismatches} case(s) did not produce the expected verdict`);
    process.exit(1);
  }
}

void main();
