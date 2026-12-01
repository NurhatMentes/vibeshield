/**
 * VibeShield Deserialization & Prototype Pollution Protection — Usage Example
 *
 * This file demonstrates how to use the Deserialization Protection utilities to:
 * 1. Safe JSON parsing with prototype pollution protection.
 * 2. Deep JSON nesting DoS prevention.
 * 3. Static scanning for dangerous libraries (e.g. node-serialize) and eval execution.
 *
 * Run with: npx tsx examples/deserialization-usage.ts
 */

import {
  safeJsonParse,
  detectUnsafeDeserialization,
  enforceSafeJson,
  VibeShieldDeserializationError
} from '../src/index.js';

console.log('=============================================================');
console.log('🛡️ VIBESHIELD DESERIALIZATION & PROTOTYPE POLLUTION PROTECTION');
console.log('=============================================================\n');

// 1. Prototype Pollution Prevention
console.log('--- 1. Prototype Pollution Prevention ---');
const maliciousPayload = `{
  "user": "Alice",
  "role": "guest",
  "__proto__": {
    "isAdmin": true
  },
  "constructor": {
    "prototype": {
      "isSuperAdmin": true
    }
  }
}`;

console.log('Malicious payload containing prototype pollution:');
console.log(maliciousPayload);

try {
  // Using standard JSON.parse can cause issues depending on how property access is handled
  const normalParsed = JSON.parse(maliciousPayload);
  console.log(`\nStandard JSON.parse:`);
  console.log(`  - user: ${normalParsed.user}`);
  console.log(`  - role: ${normalParsed.role}`);
  console.log(`  - __proto__.isAdmin: ${normalParsed.__proto__?.isAdmin}`);

  // Using safeJsonParse
  const safeParsed = safeJsonParse<any>(maliciousPayload);
  console.log(`\n🛡️ VibeShield safeJsonParse:`);
  console.log(`  - user: ${safeParsed.user}`);
  console.log(`  - role: ${safeParsed.role}`);
  console.log(`  - own keys: ${JSON.stringify(Object.keys(safeParsed))}`); // "__proto__" is dropped
  // "constructor" is ordinary data: kept as an own property, never as a prototype link
  console.log(`  - constructor (own data): ${JSON.stringify(safeParsed.constructor)}`);
  console.log(`  - isSuperAdmin on the result: ${safeParsed.isSuperAdmin}`); // undefined
  console.log(`  - Global Object Pollution Check (isAdmin): ${(Object.prototype as any).isAdmin}`); // Should be undefined
} catch (error) {
  console.log(`❌ Parse failed: ${(error as any).message}`);
}
console.log('\n');

// 2. Nesting Depth DoS Protection
console.log('--- 2. Nesting Depth DoS Protection ---');
// Let's create a nested structure
let nestedPayload = '{"value": "leaf"}';
for (let i = 0; i < 70; i++) {
  nestedPayload = `{"level_${i}": ${nestedPayload}}`;
}

console.log('Attempting to parse payload with depth of 71 layers (default max is 64):');
try {
  safeJsonParse(nestedPayload);
  console.log('✅ Parsed successfully? (Should not happen with default 64 max depth!)');
} catch (error) {
  if (error instanceof VibeShieldDeserializationError) {
    console.log(`🛡️ Blocked: ${error.message}`);
  } else {
    console.log(`💥 Unknown Error: ${(error as any).message}`);
  }
}

console.log('\nParsing with custom max depth set to 80:');
try {
  safeJsonParse<any>(nestedPayload, { maxDepth: 80 });
  console.log('✅ Successfully parsed deep JSON payload by overriding maxDepth limit!');
} catch (error) {
  console.log(`❌ Failed: ${(error as any).message}`);
}
console.log('\n');

// 3. Middleware Helper enforceSafeJson
console.log('--- 3. Middleware Helper (enforceSafeJson) ---');
const emptyBody = '   ';
console.log(`Parsing empty body: "${emptyBody}"`);
const parsedEmpty = enforceSafeJson(emptyBody);
console.log('Result:', parsedEmpty); // Should be {}

const validBody = '{"active": true}';
console.log(`Parsing valid body: "${validBody}"`);
const parsedValid = enforceSafeJson(validBody);
console.log('Result:', parsedValid);

for (const body of ['[1, 2, 3]', 'null', '{"n": NaN}']) {
  try {
    enforceSafeJson(body);
    console.log(`Parsed "${body}"? (should not happen)`);
  } catch (error) {
    console.log(`🛡️ Rejected body "${body}": ${(error as Error).message}`);
  }
}
try {
  enforceSafeJson('{"a": "' + 'x'.repeat(2000) + '"}', { maxBytes: 1024 });
} catch (error) {
  console.log(`🛡️ Rejected 2 KB body with maxBytes 1024: ${(error as Error).message}`);
}
console.log('\n');

// 4. Static Scanning for Unsafe Deserialization (experimental heuristic, not a SAST tool)
console.log('--- 4. Static Scanning for Unsafe Deserialization (heuristic) ---');
const vulnerableSourceCode = `
import serialize from 'serialize-to-js';
const express = require('express');
const app = express();

app.post('/unserialize', (req, res) => {
  const payload = req.body.data;
  // Dangerous: eval on request data
  const obj = eval("(" + payload + ")");

  // Dangerous: using serialize-to-js directly
  const data = serialize.deserialize(payload);

  res.send("Done");
});
`;

console.log('Scanning source code for unsafe deserialization practices...');
const scanResult = detectUnsafeDeserialization(vulnerableSourceCode);
console.log(`Findings: ${scanResult.findings.length} (expected 3: the import on line 2, eval on line 9, deserialize on line 12)`);
for (const finding of scanResult.findings) {
  console.log(`  - Line ${finding.line}: [${finding.severity.toUpperCase()}] ${finding.rule}: ${finding.pattern}`);
  console.log(`    Excerpt: ${finding.excerpt}`);
  console.log(`    Suggestion: ${finding.suggestion}`);
}
// Yorum satırları (10 ve 12. satırların üstündekiler) bulgu üretmez; üretirse bu örnek hata verir.
const reportedLines = scanResult.findings.map((finding) => finding.line);
if (JSON.stringify(reportedLines) !== JSON.stringify([2, 9, 12])) {
  throw new Error(`expected findings on lines 2, 9 and 12 but got ${JSON.stringify(reportedLines)}`);
}

const commentsOnly = `
// we migrated away from node-serialize
const note = "never eval(x) to unserialize data";
const value = JSON.parse(text);
`;
const cleanScan = detectUnsafeDeserialization(commentsOnly);
console.log(`Mentions in a comment and a string only: ${cleanScan.findings.length} findings (expected 0)`);
if (!cleanScan.safe) throw new Error('a comment or a string was reported');
console.log('\n=============================================================');
