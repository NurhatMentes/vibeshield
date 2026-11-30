/**
 * VibeShield Strict Schema Validator — Usage Example
 *
 * Demonstrates how to validate and sanitize complex schemas,
 * enforce strict types, reject unknown fields, and use the middleware.
 *
 * Run with: npx tsx examples/schema-validation-usage.ts
 */

import { validateSchema, SchemaDefinition } from '../src/core/validation/schema-validator.js';
import { validateRequest } from '../src/adapters/http/request-validator.js';

// Define a strict schema for a user registration payload
const registrationSchema: SchemaDefinition = {
  username: { type: 'string', required: true, min: 3, max: 20, trim: true },
  email: { type: 'string', required: true, format: 'email' },
  role: { type: 'string', required: true, enum: ['admin', 'user', 'guest'] },
  profile: {
    type: 'object',
    required: true,
    schema: {
      bio: { type: 'string', required: false, max: 150, trim: true },
      age: { type: 'number', required: true, min: 18, max: 120 }
    }
  },
  skills: {
    type: 'array',
    required: false,
    min: 1,
    elementSchema: {
      type: 'string',
      min: 2
    }
  }
};

console.log('--- CASE 1: Valid registration payload ---');
const validPayload = {
  username: '   john_doe   ', // will be trimmed
  email: 'john.doe@example.com',
  role: 'user',
  profile: {
    bio: 'Software engineer and security enthusiast.   ',
    age: 28
  },
  skills: ['TypeScript', 'Node.js', 'Express']
};

const result1 = validateSchema(validPayload, registrationSchema);
console.log('Valid:', result1.valid);
console.log('Sanitized Data:', JSON.stringify(result1.sanitizedData, null, 2));
console.log();

console.log('--- CASE 2: Invalid payload (missing required field, age too young) ---');
const invalidPayload = {
  username: 'jd', // too short (min 3)
  // email is missing
  role: 'superadmin', // not in enum
  profile: {
    age: 15 // under 18
  }
};

const result2 = validateSchema(invalidPayload, registrationSchema);
console.log('Valid:', result2.valid);
console.log('Errors:', JSON.stringify(result2.errors, null, 2));
console.log();

console.log('--- CASE 3: Whitelist rejection (unknown field at root and nested) ---');
const unknownFieldsPayload = {
  username: 'john_doe',
  email: 'john@example.com',
  role: 'user',
  isAdmin: true, // Unknown field!
  profile: {
    age: 30,
    twitterHandle: '@john_doe' // Unknown field in nested object!
  }
};

const result3 = validateSchema(unknownFieldsPayload, registrationSchema);
console.log('Valid:', result3.valid);
console.log('Errors:', JSON.stringify(result3.errors, null, 2));
console.log();

console.log('--- CASE 4: Type coercion prevention (string sent as number) ---');
const coercedPayload = {
  username: 'john_doe',
  email: 'john@example.com',
  role: 'user',
  profile: {
    age: '28' // Should be a number! Strict validator rejects string representation.
  }
};

const result4 = validateSchema(coercedPayload, registrationSchema);
console.log('Valid:', result4.valid);
console.log('Errors:', JSON.stringify(result4.errors, null, 2));
console.log();

console.log('--- CASE 5: Express Middleware Demo ---');
const expressMiddleware = validateRequest(registrationSchema);

// Mocking Express req, res, next
const mockReq: any = {
  method: 'POST',
  headers: { 'content-type': 'application/json' }, // a parsed body is only accepted as JSON
  body: {
    username: 'alice',
    email: 'alice@example.com',
    role: 'admin',
    profile: { age: 32 }
  }
};
const mockRes: any = {
  status(code: number) {
    console.log(`[Express] Response Status set to: ${code}`);
    return this;
  },
  json(data: any) {
    console.log('[Express] JSON Response:', JSON.stringify(data, null, 2));
    return this;
  }
};
const mockNext = () => console.log('[Express] next() called successfully! Request is valid.');

expressMiddleware(mockReq, mockRes, mockNext);
console.log('Sanitized Express Request Body:', mockReq.body);
console.log();

console.log('--- CASE 6: Next.js API Route Wrapper Demo ---');
// Each source is validated against its own schema; they are never merged.
const nextWrapper = validateRequest({
  body: registrationSchema,
  query: { invite: { type: 'string', required: true }, page: { type: 'number', min: 1 } },
});

const nextHandler = async (_req: Request, ctx: any) => {
  console.log('[Next.js] Inner handler invoked!');
  console.log('[Next.js] Validated body:', ctx.validated.body);
  console.log('[Next.js] Validated query (coerced, unknown keys dropped):', ctx.validated.query);
  return new Response(JSON.stringify({ success: true }));
};

const wrappedNextHandler = nextWrapper(nextHandler);

const registerRequest = (query: string, body: string) =>
  new Request(`https://example.com/api/register${query}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body,
  });

const validBody = JSON.stringify({ username: 'bob_next', email: 'bob@next.dev', role: 'guest', profile: { age: 21 } });

const printResponse = async (label: string, response: Response) => {
  console.log(`[Next.js] ${label} -> Status: ${response.status}`);
  console.log(`[Next.js] ${label} -> Body: ${await response.text()}`);
};

(async () => {
  await printResponse('valid request', await wrappedNextHandler(registerRequest('?invite=abc&page=2&utm_source=mail', validBody)));
  await printResponse('bad query', await wrappedNextHandler(registerRequest('?page=0', validBody)));
  // Fail closed: a body that cannot be parsed is rejected, the handler never runs.
  await printResponse('malformed JSON', await wrappedNextHandler(registerRequest('?invite=abc', '{"username": "bob"')));
})();
