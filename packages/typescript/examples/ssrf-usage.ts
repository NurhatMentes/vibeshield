/**
 * VibeShield SSRF URL Validator — Usage Example
 *
 * Shows the static check (`validateUrl` / `enforceSafeUrl`), its options, and the DNS-aware check
 * (`resolveAndValidateUrl`). The DNS answers below come from an injected resolver, so the example
 * prints the same output everywhere and sends nothing to the network.
 *
 * Run with: npx vite-node examples/ssrf-usage.ts
 */

import { validateUrl, enforceSafeUrl, resolveAndValidateUrl, VibeShieldSSRFError } from '../src/index.js';

console.log('=============================================================');
console.log('🛡️ VIBESHIELD SSRF URL VALIDATOR DEMO');
console.log('=============================================================\n');

const cyrillicE = String.fromCharCode(0x435); // looks like a Latin "e"
const lookalike = `http://googl${cyrillicE}.com`;
const printable = (url: string): string => url.replace(/[^\x20-\x7e]/g, char => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`);

const testUrls = [
  'https://api.github.com/users/octocat',
  'http://localhost',
  'http://foo.localhost./',
  'http://127.0.0.1/admin',
  'http://0x7f.0.0.1/db',
  'http://127.0.0.%31/',
  'http://2852039166', // 169.254.169.254 in decimal
  'http://metadata.google.internal/computeMetadata/v1/',
  'http://10.0.0.1',
  'http://[::1]',
  'http://[fe80::1]',
  'http://[::ffff:127.0.0.1]',
  'http://[64:ff9b::7f00:1]/', // NAT64 form of 127.0.0.1
  'http://user:secret@example.com/',
  'http://example.com\\@127.0.0.1/',
  'file:///etc/passwd',
  'https://vibeshield.security/docs'
];

console.log('--- 1. Static validation (non-throwing) ---');
for (const url of testUrls) {
  const result = validateUrl(url);
  console.log(`URL: ${url}`);
  console.log(`  Safe: ${result.safe ? '✅ Yes' : '❌ No'}`);
  if (!result.safe) console.log(`  Reason: ${result.reason} (${result.code})`);
  console.log();
}

console.log('--- 2. Enforcing Safe URL (throws on unsafe) ---');
for (const url of ['https://vibeshield.security/docs', 'http://192.168.1.1/?token=abc']) {
  try {
    enforceSafeUrl(url);
    console.log(`✅ Allowed URL: ${url}`);
  } catch (error) {
    if (error instanceof VibeShieldSSRFError) {
      // The message holds the reason only; the URL stays on error.url for server-side use.
      console.log(`❌ Blocked: ${error.message}`);
      console.log(`   error.url is available to your code: ${error.url === url}`);
    } else {
      throw error;
    }
  }
  console.log();
}

console.log('--- 3. Options ---');
console.log(`localhost, default:                        ${JSON.stringify(validateUrl('http://localhost:3000/'))}`);
console.log(`localhost, allowHosts: ['localhost']:       ${JSON.stringify(validateUrl('http://localhost:3000/', { allowHosts: ['localhost'] }))}`);
console.log(`10.0.0.1, allowPrivateNetworks: true:       ${JSON.stringify(validateUrl('http://10.0.0.1/', { allowPrivateNetworks: true }))}`);
console.log(`metadata IP, allowPrivateNetworks: true:    ${JSON.stringify(validateUrl('http://169.254.169.254/', { allowPrivateNetworks: true }))}`);
console.log(`${printable(lookalike)}, default:              ${JSON.stringify(validateUrl(lookalike))}`);
console.log(`same, allowInternationalHosts: false:       ${JSON.stringify(validateUrl(lookalike, { allowInternationalHosts: false }))}`);
console.log();

console.log('--- 4. DNS-aware check (resolver injected for the demo) ---');
const demoDns: Record<string, string[]> = {
  'api.example.com': ['93.184.216.34'],
  '127.0.0.1.nip.io': ['127.0.0.1'],
  'rebind.example.com': ['93.184.216.34', '10.0.0.5'],
};
const lookup = async (hostname: string): Promise<string[]> => {
  if (!(hostname in demoDns)) throw new Error('ENOTFOUND');
  return demoDns[hostname];
};
for (const url of ['https://api.example.com/v1', 'http://127.0.0.1.nip.io/', 'http://rebind.example.com/', 'http://unknown.example.com/']) {
  const staticResult = validateUrl(url);
  const resolved = await resolveAndValidateUrl(url, { lookup });
  console.log(`URL: ${url}`);
  console.log(`  validateUrl (static):   ${staticResult.safe ? '✅ safe' : `❌ ${staticResult.reason}`}`);
  console.log(`  resolveAndValidateUrl:  ${resolved.safe ? `✅ safe -> ${resolved.addresses?.join(', ')}` : `❌ ${resolved.reason}`}`);
  console.log();
}

console.log('=============================================================');
console.log('💡 TIP: use vibeFetch() for outbound requests. It runs the DNS-aware');
console.log('   check on the URL and on every redirect hop. enforceSafeUrl() alone');
console.log('   is static and cannot see what a hostname resolves to.');
console.log('=============================================================');
