/**
 * VibeShield vibeFetch and the daily budget: usage example.
 *
 * `vibeFetch` is a guarded `fetch` for outbound calls: SSRF check on the URL and every redirect, a timeout, and an
 * optional daily request / dollar budget. A real server on 127.0.0.1 stands in for the paid API, so no external
 * network is used; loopback is reachable only because it is allow-listed. The script exits non-zero when a claim fails.
 *
 * Run with: npx vite-node examples/vibefetch-budget-usage.ts
 */

import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createBudgetTracker, vibeFetch, VibeShieldBudgetError, VibeShieldSSRFError } from '../src/index.js';

let failures = 0;
function check(label: string, ok: boolean): void {
  console.log(`  ${ok ? '✅' : '❌'} ${label}`);
  if (!ok) failures++;
}

const upstream = createServer((_req, res) => {
  res.setHeader('content-type', 'application/json');
  res.end(JSON.stringify({ answer: 'hi', usage: { total_tokens: 1000 } }));
});
await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', resolve));
const url = `http://127.0.0.1:${(upstream.address() as AddressInfo).port}/v1/chat`;

console.log('1. SSRF check');
try {
  await vibeFetch(url);
  check('loopback is blocked by default', false);
} catch (error) {
  check('loopback is blocked by default (nothing was sent)', error instanceof VibeShieldSSRFError);
}
try {
  await vibeFetch('http://169.254.169.254/latest/meta-data/');
  check('the cloud metadata address is blocked', false);
} catch (error) {
  check('the cloud metadata address is blocked', error instanceof VibeShieldSSRFError);
}

console.log('\n2. Request budget (3 calls per day)');
const requestBudget = { enabled: true, maxDailyRequests: 3 };
const requestOptions = { budget: { ...requestBudget, tracker: createBudgetTracker(requestBudget) }, ssrf: { allowHosts: ['127.0.0.1'] } };
let succeeded = 0;
let blocked = 0;
for (let call = 1; call <= 5; call++) {
  try {
    await (await vibeFetch(url, undefined, requestOptions)).text();
    succeeded++;
  } catch (error) {
    if (error instanceof VibeShieldBudgetError) blocked++;
  }
}
check('three calls went through', succeeded === 3);
check('the other two were stopped by the budget', blocked === 2);

console.log('\n3. Dollar budget (estimated from the token usage in the JSON response)');
// 1000 tokens x $0.002 = $2 per call, limit $5: the third call finds the limit reached.
const dollarBudget = { enabled: true, dailyDollarLimit: 5, estimatedCostPerToken: 0.002 };
const dollarOptions = { budget: { ...dollarBudget, tracker: createBudgetTracker(dollarBudget) }, ssrf: { allowHosts: ['127.0.0.1'] } };
let paid = 0;
for (let call = 1; call <= 5; call++) {
  try {
    await (await vibeFetch(url, undefined, dollarOptions)).text();
    paid++;
  } catch (error) {
    if (!(error instanceof VibeShieldBudgetError)) throw error;
  }
}
check('calls stop once the estimated cost reached the limit', paid >= 2 && paid < 5);

await new Promise((resolve) => upstream.close(resolve));
if (failures > 0) {
  console.error(`\n${failures} check(s) failed`);
  process.exit(1);
}
