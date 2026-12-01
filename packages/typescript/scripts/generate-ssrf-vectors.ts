/**
 * Regenerates `test-vectors/ssrf.json`.
 *
 * Every case below states the verdict it expects (`null` = safe, otherwise the block code). The script
 * refuses to write the file when the TypeScript implementation disagrees with an expectation, so the
 * vectors are a hand-written specification, not a snapshot. Both test suites then assert the file.
 *
 * Run: `cd packages/typescript && npx vite-node scripts/generate-ssrf-vectors.ts`
 */
import { writeFileSync } from 'node:fs';
import { classifyAddress } from '../src/core/network/ip-classifier.js';
import { normalizeIpv6, parseIpv4, validateUrl } from '../src/core/network/ssrf-protector.js';
import type { SsrfOptions } from '../src/types/index.js';

type Expected = string | null;
interface UrlCase { url: string; options?: SsrfOptions; safe: boolean; code?: string; reason?: string }

const cases: UrlCase[] = [];
const failures: string[] = [];
const seen = new Set<string>();

function expectUrls(expected: Expected, urls: string[], options?: SsrfOptions): void {
  for (const url of urls) {
    // Generated spellings can coincide ("0" is both decimal and octal); a case is written once.
    const key = JSON.stringify([url, options ?? null]);
    if (seen.has(key)) continue;
    seen.add(key);
    const result = validateUrl(url, options);
    const actual = result.safe ? null : (result.code as string);
    if (actual !== expected) failures.push(`${JSON.stringify(url)} ${JSON.stringify(options ?? {})}: expected ${expected}, got ${actual}`);
    cases.push({ url, ...(options ? { options } : {}), safe: result.safe, ...(result.safe ? {} : { code: result.code, reason: result.reason }) });
  }
}

const toEscape = (text: string): string => Array.from({ length: text.length }, (_, i) => `${String.fromCharCode(92)}u${text.charCodeAt(i).toString(16).padStart(4, '0')}`).join('');
const octets = (ip: string): number[] => ip.split('.').map(Number);
const hex = (value: number, width = 2): string => value.toString(16).padStart(width, '0');
const fullwidth = (text: string): string => text.replace(/[0-9]/g, digit => String.fromCharCode(0xff10 + Number(digit)));
const percent = (text: string): string => Array.from(text, char => `%${hex(char.charCodeAt(0))}`).join('');

/** Every spelling of one IPv4 address that a URL parser turns back into that address. */
function ipv4Spellings(ip: string): string[] {
  const [a, b, c, d] = octets(ip);
  const value = a * 16777216 + b * 65536 + c * 256 + d;
  return [
    ip,
    `${ip}.`,
    String(value),
    `0x${hex(value, 8)}`,
    `0X${hex(value, 8).toUpperCase()}`,
    `0${value.toString(8)}`,
    `0x${hex(a)}.0x${hex(b)}.0x${hex(c)}.0x${hex(d)}`,
    `0${a.toString(8)}.0${b.toString(8)}.0${c.toString(8)}.0${d.toString(8)}`,
    `${a}.${b}.${c * 256 + d}`,
    `${a}.${b * 65536 + c * 256 + d}`,
    `0x${hex(a)}.${b}.0${c.toString(8)}.${d}`,
    fullwidth(ip),
    ip.replace(/\./g, '\u{3002}'),
    ip.replace(/\./g, '\u{ff0e}'),
    ip.replace(/\./g, '\u{ff61}'),
    percent(ip),
    `${a}.${b}.${c}.${String(d).slice(0, -1)}%3${d % 10}`,
  ];
}

/** IPv6 literals that embed the IPv4 address. */
function ipv6Embeddings(ip: string): string[] {
  const [a, b, c, d] = octets(ip);
  const high = hex(a * 256 + b, 4).replace(/^0+(?=.)/, '');
  const low = hex(c * 256 + d, 4).replace(/^0+(?=.)/, '');
  const inverted = [255 - a, 255 - b, 255 - c, 255 - d];
  return [
    `[::ffff:${ip}]`,
    `[::ffff:${high}:${low}]`,
    `[0:0:0:0:0:ffff:${high}:${low}]`,
    `[::FFFF:${ip}]`,
    `[::${ip}]`,
    `[::ffff:0:${ip}]`,
    `[::ffff:0:${high}:${low}]`,
    `[64:ff9b::${ip}]`,
    `[64:ff9b::${high}:${low}]`,
    `[64:ff9b:1::${high}:${low}]`,
    `[64:ff9b:1:${high}:${hex(c)}:${hex(d)}00::]`,
    `[2002:${high}:${low}::1]`,
    `[2001:0:${high}:${low}::1]`,
    `[2001:0:4136:e378:8000:63bf:${hex(inverted[0] * 256 + inverted[1], 4)}:${hex(inverted[2] * 256 + inverted[3], 4)}]`,
    `[2a00:1450::5efe:${high}:${low}]`,
  ];
}

// --- Safe URLs --------------------------------------------------------------------------------------
expectUrls(null, [
  'http://example.com',
  'https://example.com',
  'HTTPS://EXAMPLE.COM/Path?Q=1#Frag',
  'https://example.com:443/search?q=vibeshield',
  'http://example.com:8080/',
  'http://example.com:/',
  'http://example.com:00080/',
  `http://example.com:${'0'.repeat(300)}443/`,
  'http://example.com:0/',
  'http://example.com:000/',
  'http://example.com.',
  'http://example.com./path',
  'https://sub.domain.example.co.uk/a/b?c=d&e=f',
  'https://api.openai.com/v1/chat/completions',
  'https://my_service.example.com/',
  'https://a-b.example.com/',
  'https://1.example.com/',
  'https://example.com/path/with/@/at',
  'https://example.com/?next=http://127.0.0.1/',
  'https://example.com/#@127.0.0.1',
  'https://example.com/?q=\u{00e9}',
  'http://8.8.8.8/',
  'http://1.1.1.1/',
  'http://100.63.255.255/',
  'http://100.128.0.0/',
  'http://172.15.255.255/',
  'http://172.32.0.0/',
  'http://169.253.255.255/',
  'http://169.255.0.0/',
  'http://192.0.1.1/',
  'http://192.0.3.1/',
  'http://192.167.255.255/',
  'http://192.169.0.0/',
  'http://198.17.255.255/',
  'http://198.20.0.0/',
  'http://198.51.99.1/',
  'http://198.51.101.1/',
  'http://203.0.112.1/',
  'http://203.0.114.1/',
  'http://223.255.255.255/',
  'http://11.0.0.1/',
  'http://9.255.255.255/',
  'http://126.255.255.255/',
  'http://128.0.0.1/',
  'http://134744072/',
  'http://0x08080808/',
  'http://010.8.8.8/',
  'http://[2606:4700:4700::1111]/',
  'http://[2001:4860:4860::8888]:8443/',
  'http://[2A00:1450:4001:81B::200E]/',
  'http://[::ffff:8.8.8.8]/',
  'http://[::ffff:808:808]/',
  'http://[64:ff9b::8.8.8.8]/',
  'http://[64:ff9b::808:808]/',
  'http://[2002:808:808::1]/',
  'http://[2001:0:808:808::f7f7:f7f7]/',
  'http://[3ffe::1]/',
  // Hostnames that only look numeric or internal.
  'http://0x1x2/',
  'http://1.2.3.4.example/',
  'http://127.0.0.1.nip.io/',
  'http://localtest.me/',
  'http://localhost.example.com/',
  'http://notlocalhost/',
  'http://metadata.example.com/',
  'http://kubernetes.example.com/',
  'http://internal/',
  // Internationalized names are allowed by default, in every spelling.
  'http://\u{044f}\u{043d}\u{0434}\u{0435}\u{043a}\u{0441}.com/',
  'http://%D1%8F%D0%BD%D0%B4%D0%B5%D0%BA%D1%81.com/',
  'http://xn--d1acpjx3f.com/',
  'http://xn--d1acpjx3f.xn--p1ai',
  'http://\u{03b5}\u{03bb}\u{03bb}\u{03b7}\u{03bd}\u{03b9}\u{03ba}\u{03ac}.gr/',
  'http://b\u{00fc}cher.example/',
  'http://B\u{00dc}CHER.example/',
  'http://xn--bcher-kva.example/',
  'http://\u{4f8b}\u{3048}.jp/',
  'http://\u{4f8b}\u{3048}\u{3002}jp/',
  'http://xn--r8jz45g.jp/',
  'http://\u{0430}pple.com/',
  'http://%D0%B0pple.com/',
  'http://xn--pple-43d.com/',
  'http://\u{0261}oogle.com/',
  'http://stra\u{00df}e.de/',
  // IDNA contextual characters in the positions real names use.
  'http://paral\u{00b7}lel.cat/',
  'http://PARAL\u{00b7}LEL.cat/',
  'http://para\u{0140}lel.cat/',
  'http://xn--parallel-koa.cat/',
  'http://\u{0646}\u{0627}\u{0645}\u{0647}\u{200c}\u{0627}\u{06cc}.com/',
  'http://\u{0915}\u{094d}\u{200d}\u{0937}.example/',
  'http://\u{0915}\u{094d}\u{200c}\u{0937}.example/',
  'http://\u{ff45}\u{ff58}\u{ff41}\u{ff4d}\u{ff50}\u{ff4c}\u{ff45}.com/',
  'http://EXAMPLE\u{ff0e}COM/',
  'http://example\u{2024}com/',
  'http://stra\u{1e9e}e.de/',
  'http://STRASSE.de/',
]);

// --- Scheme, structure, credentials -----------------------------------------------------------------
expectUrls('forbidden_protocol', [
  'ftp://example.com',
  'file:///etc/passwd',
  'gopher://example.com',
  'javascript:alert(1)',
  'data:text/plain,hello',
  'ws://example.com/',
  'wss://example.com/',
  'dict://127.0.0.1:11211/',
  'ldap://127.0.0.1/',
  'jar:http://example.com!/',
  'httpx://example.com/',
  'FILE:///etc/passwd',
  'blob:http://example.com/uuid',
  'view-source:http://example.com/',
]);
expectUrls('invalid_url', [
  '',
  'not-a-url',
  'example.com',
  '//example.com/',
  '/relative/path',
  'http:example.com',
  'http:/example.com',
  'http:',
  'http:/',
  '://example.com',
  '1http://example.com',
]);
expectUrls('invalid_host', [
  'http://',
  'http:///x',
  'http:///example.com/',
  'http://:80/',
  'http://?x',
  'http://#x',
  'http://./',
  'http://../',
  'http://example..com/',
  'http://.example.com/',
  'http://example.com../',
  'http://exa%20mple.com/',
  'http://example.com%2Fpath/',
  'http://exam%ple.com/',
  'http://example.com%/',
  'http://%zz.example.com/',
  'http://%C0%AE.example.com/',
  'http://%ED%A0%80.example.com/',
  'http://%FF.example.com/',
  'http://%2531%2532%2537.0.0.1/',
  'http://%00.example.com/',
  'http://exa%0Ample.com/',
  'http://example.com%23.evil.com/',
  'http://example.com%3A80/',
  'http://example.com%40evil.com/',
  'http://exa<mple.com/',
  'http://exa>mple.com/',
  'http://exa|mple.com/',
  'http://exa^mple.com/',
  'http://exa!mple.com/',
  'http://exa$mple.com/',
  'http://exa*mple.com/',
  'http://exa,mple.com/',
  'http://exa;mple.com/',
  'http://exa=mple.com/',
  'http://exa~mple.com/',
  'http://exa+mple.com/',
  "http://exa'mple.com/",
  'http://exa(mple).com/',
  'http://exa{mple}.com/',
  'http://exa"mple.com/',
  'http://exa`mple.com/',
  // Numeric hosts that are not valid IPv4 addresses.
  'http://256.1.1.1/',
  'http://1.2.3.256/',
  'http://1.2.3.4.5/',
  'http://4294967296/',
  'http://0x100000000/',
  'http://08.0.0.1/',
  'http://0179.0.0.1/',
  'http://1..2/',
  'http://1.2.3.09/',
  'http://127.0.0.1../',
  'http://foo.09/',
  'http://999999999999999999999/',
  'http://0x7f.1.65536/',
  'http://1.256.1/',
  // IPv6 literal problems.
  'http://[::1/',
  'http://[]/',
  'http://[:]/',
  'http://[:::1]/',
  'http://[1::2::3]/',
  'http://[12345::1]/',
  'http://[1:2:3:4:5:6:7]/',
  'http://[1:2:3:4:5:6:7:8:9]/',
  'http://[1:2:3:4:5:6:7::8]/',
  'http://[g::1]/',
  'http://[::1%25eth0]/',
  'http://[fe80::1%eth0]/',
  'http://[::ffff:256.0.0.1]/',
  'http://[::ffff:1.2.3]/',
  'http://[::ffff:01.2.3.4]/',
  'http://[::1.2.3.4:5]/',
  'http://[1.2.3.4::]/',
  'http://[::1]x/',
  'http://[::1]evil.com/',
  'http://[%3A%3A1]/',
  'http://[\u{ff1a}\u{ff1a}1]/',
  'http://[invalid-ipv6-bracket',
  // Unicode that a UTS #46 mapper would delete or that is not a letter, mark or digit.
  'http://loc\u{00ad}alhost/',
  // Contextual characters outside their permitted context.
  'http://a\u{00b7}b.example/',
  'http://\u{00b7}ll.example/',
  'http://l\u{00b7}.example/',
  'http://l\u{00b7}\u{00b7}l.example/',
  'http://local\u{200c}host/',
  'http://local\u{200d}host/',
  'http://\u{0646}\u{200c}.example/',
  'http://\u{200c}\u{0646}.example/',
  'http://\u{0646}\u{200d}\u{0627}.example/',
  'http://a\u{200c}\u{0646}b.example/',
  'http://local\u{200b}host/',
  'http://localhost\u{200d}.example.com/',
  'http://exam\u{2060}ple.com/',
  'http://exam\u{feff}ple.com/',
  'http://exam\u{fe0f}ple.com/',
  'http://exam\u{034f}ple.com/',
  'http://exa\u{202e}mple.com/',
  'http://exam\u{2764}ple.com/',
  'http://example.com\u{2044}path/',
  'http://example.com\u{ff0f}.evil.com/',
  'http://example.com\u{ff03}.evil.com/',
  'http://example.com\u{ff20}evil.com/',
  'http://example.com\u{ff1a}80/',
  'http://\u{2460}\u{2461}\u{2466}.0.0.256/',
  // Malformed punycode labels.
  'http://xn--/',
  'http://xn--a/',
  'http://xn--localhost-/',
  'http://xn--example-.com/',
  'http://xn--99999999999.com/',
  'http://xn--pple-43d-.com/',
  'http://xn--bcher-kv!.example/',
  // Too long.
  `http://${'a'.repeat(64)}.com/`,
  `http://${'a.'.repeat(1100)}com/`,
  `http://${'\u{e9}'.repeat(2049)}/`,
  `http://${'\u{1f600}'.repeat(1025)}/`,
  `http://${Array.from({ length: 64 }, () => 'abc').join('.')}.com/`,
]);
expectUrls('invalid_port', [
  'http://example.com:99999/',
  'http://example.com:65536/',
  'http://example.com:80a/',
  'http://example.com:-1/',
  'http://example.com:8080:80/',
  'http://example.com:%38%30/',
  'http://example.com:\u{ff18}\u{ff10}/',
  'http://[::1]:99999/',
  'http://127.0.0.1:+80/',
  'http://example.com:0x50/',
  'http://::1/',
]);
expectUrls('credentials', [
  'http://user:pass@example.com/',
  'http://user@example.com/',
  'http://@example.com/',
  'http://example.com@127.0.0.1/',
  'http://127.0.0.1@example.com/',
  'http://example.com:80@127.0.0.1/',
  'https://a:b@[::1]/',
  'http://example.com%2f@127.0.0.1/',
  'http://foo@bar@example.com/',
]);
expectUrls('backslash', [
  'http://example.com\\@127.0.0.1/',
  'http://127.0.0.1\\@example.com/',
  'http:\\\\127.0.0.1/',
  'http://example.com\\path',
  'http:/\\example.com/',
  'https://example.com/a\\b',
  'https://example.com/?q=a\\b',
]);
expectUrls('control_characters', [
  ' http://example.com/',
  'http://example.com/ ',
  'http://exa mple.com/',
  'http://example.com/a b',
  'http://127.0.0.1\t/',
  'http://exa\tmple.com/',
  'ht\ntp://example.com/',
  'http://example.com/\r\nHost: evil',
  'http://example.com\u0000.evil.com/',
  'http://example.com/\u007f',
  '\u0001http://example.com/',
  'http://127.0.0.1\n/',
]);

// --- Hostnames --------------------------------------------------------------------------------------
expectUrls('loopback_hostname', [
  'http://localhost',
  'http://localhost/',
  'http://LOCALHOST/',
  'http://LocalHost:8080/admin',
  'http://localhost./',
  'http://foo.localhost/',
  'http://a.b.c.localhost/',
  'http://foo.localhost./',
  'http://localhost.localdomain/',
  'http://localhost.localdomain./',
  'http://localhost6/',
  'http://localhost6.localdomain6/',
  'http://ip6-localhost/',
  'http://ip6-loopback/',
  'http://%6c%6f%63%61%6c%68%6f%73%74/',
  'http://%4C%4F%43%41%4C%48%4F%53%54/',
  'http://loc%61lhost/',
  'http://\u{ff4c}\u{ff4f}\u{ff43}\u{ff41}\u{ff4c}\u{ff48}\u{ff4f}\u{ff53}\u{ff54}/',
  'http://\u{24db}\u{24de}\u{24d2}\u{24d0}\u{24db}\u{24d7}\u{24de}\u{24e2}\u{24e3}/',
  'http://localhost\u{3002}/',
  'http://foo\u{3002}localhost/',
  'http://\u{212a}ubernetes.localhost/',
  'https://localhost:443/',
]);
expectUrls('metadata_hostname', [
  'http://metadata.google.internal/',
  'http://metadata.google.internal/computeMetadata/v1/',
  'http://METADATA.GOOGLE.INTERNAL/',
  'http://metadata.google.internal./',
  'http://metadata/',
  'http://metadata./',
  'http://metadata.goog/',
  'http://instance-data/',
  'http://instance-data/latest/meta-data/',
  'http://instance-data.ec2.internal/',
  'http://%6d%65%74%61%64%61%74%61/',
  'http://metadata\u{3002}google\u{3002}internal/',
  'http://\u{ff4d}\u{ff45}\u{ff54}\u{ff41}\u{ff44}\u{ff41}\u{ff54}\u{ff41}/',
]);
expectUrls('internal_hostname', [
  'http://kubernetes/',
  'http://kubernetes.default/',
  'http://kubernetes.default.svc/',
  'https://kubernetes.default.svc/api',
  'http://kubernetes.default.svc.cluster.local/',
  'http://kubernetes.default.svc.cluster.local./',
  'http://KUBERNETES.DEFAULT.SVC/',
  'http://kubernetes.default.svc.example/',
  'http://\u{212a}ubernetes.default.svc/',
]);

// --- IPv4 ranges, every spelling --------------------------------------------------------------------
const IPV4_BLOCKED: Array<[string, string[]]> = [
  ['unspecified', ['0.0.0.0', '0.1.2.3', '0.255.255.255']],
  ['loopback', ['127.0.0.1', '127.0.0.254', '127.255.255.255', '127.1.2.3']],
  ['private', ['10.0.0.1', '10.255.255.255', '172.16.0.1', '172.31.255.255', '192.168.0.1', '192.168.255.255']],
  ['cgnat', ['100.64.0.1', '100.127.255.255']],
  ['link_local', ['169.254.0.1', '169.254.255.255']],
  ['metadata', ['169.254.169.254', '169.254.170.2', '169.254.170.23', '169.254.0.23', '168.63.129.16', '100.100.100.200', '192.0.0.192']],
  ['reserved', ['192.0.0.8', '192.0.0.1', '192.88.99.1', '240.0.0.1', '255.255.255.255', '255.255.255.254']],
  ['documentation', ['192.0.2.1', '198.51.100.7', '203.0.113.5']],
  ['benchmarking', ['198.18.0.1', '198.19.255.255']],
  ['multicast', ['224.0.0.1', '239.255.255.255']],
];
for (const [code, addresses] of IPV4_BLOCKED) {
  for (const address of addresses) {
    expectUrls(code, ipv4Spellings(address).map(host => `http://${host}/`));
  }
  // Gömülü biçimler: her kategoriden bir adres yeterli.
  expectUrls(code, ipv6Embeddings(addresses[0]).map(host => `http://${host}/`));
}
expectUrls('loopback', [
  'http://127.1',
  'http://127.0.1/',
  'http://0177.0.0.01',
  'http://0x7f.1/',
  'http://0x7f000001:8080/',
  'http://127.0.0.1:80/',
  'https://127.0.0.1/',
  'http://%31%32%37%2E%30%2E%30%2E%31/',
  'http://127.0.0.%31/',
  'http://\u{2460}\u{2461}\u{2466}.0.0.1/',
  'http://\u{ff11}\u{ff12}\u{ff17}.0.0.1/',
  'http://127\u{ff0e}0\u{ff0e}0\u{ff0e}1:8080/',
  'http://017700000001/',
  'http://0x7F.0X0.0x0.0X1/',
  'http://00000000177.0.0.1/',
  'http://0x7f.0x.0x.0x1/',
]);
expectUrls('unspecified', ['http://0/', 'http://0x0/', 'http://00/', 'http://0.0/', 'http://0x/', 'http://0.0.0.0:8000/']);

// --- IPv6 ranges ------------------------------------------------------------------------------------
expectUrls('loopback', ['http://[::1]', 'http://[::1]/', 'http://[::1]:8080/', 'http://[0:0:0:0:0:0:0:1]/', 'http://[0000:0000:0000:0000:0000:0000:0000:0001]/', 'http://[::0001]/', 'http://[0::1]/']);
expectUrls('unspecified', ['http://[::]', 'http://[::]/', 'http://[0:0:0:0:0:0:0:0]/', 'http://[::0]/', 'http://[::ffff:0.0.0.0]', 'http://[::0.0.0.0]/', 'http://[::2]/']);
expectUrls('link_local', ['http://[fe80::1]', 'http://[fe80::1ff:fe23:4567:890a]/', 'http://[febf:ffff::1]/', 'http://[FE80::1]/']);
expectUrls('site_local', ['http://[fec0::1]/', 'http://[feff::1]/']);
expectUrls('unique_local', ['http://[fc00::1]', 'http://[fd00::1]/', 'http://[fd12:3456:789a::1]/', 'http://[fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]/']);
expectUrls('metadata', ['http://[fd00:ec2::254]/', 'http://[fd00:0ec2:0:0:0:0:0:254]/latest/meta-data/', 'http://[fd00:ec2::23]/', 'http://[fd20:ce::254]/', 'http://[FD20:CE::254]/computeMetadata/v1/']);
expectUrls('unique_local', ['http://[fd00:ec2::24]/', 'http://[fd20:ce::253]/', 'http://[fd20:ce:1::254]/']);
expectUrls(null, ['http://168.63.129.15/', 'http://168.63.129.17/']);
expectUrls('multicast', ['http://[ff02::1]', 'http://[ff00::]/', 'http://[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]/']);
expectUrls('discard', ['http://[100::1]/', 'http://[100::ffff:ffff:ffff:ffff]/']);
expectUrls('documentation', ['http://[2001:db8::1]/', 'http://[2001:DB8:ffff::1]/', 'http://[3fff::1]/', 'http://[3fff:fff::1]/']);
expectUrls('reserved', [
  'http://[2001:2::1]/',
  'http://[2001:10::1]/',
  'http://[2001:1ff::1]/',
  'http://[64:ff9b:2::1]/',
  'http://[100:0:0:1::1]/',
  'http://[1::1]/',
  'http://[4000::1]/',
  'http://[5f00::1]/',
  'http://[e000::1]/',
  'http://[fbff::1]/',
  'http://[::1:0:0:0:1]/',
  'http://[::ffff:1:0:1]/',
]);

// --- Options ----------------------------------------------------------------------------------------
const INTERNATIONAL = [
  'http://\u{044f}\u{043d}\u{0434}\u{0435}\u{043a}\u{0441}.com/',
  'http://%D1%8F%D0%BD%D0%B4%D0%B5%D0%BA%D1%81.com/',
  'http://xn--d1acpjx3f.com/',
  'http://\u{0430}pple.com/',
  'http://%D0%B0pple.com/',
  'http://xn--pple-43d.com/',
  'http://\u{0261}oogle.com/',
  'http://g\u{03bf}\u{03bf}gle.com/',
  'http://googl\u{0435}.com/',
  'http://b\u{00fc}cher.example/',
  'http://\u{4f8b}\u{3048}.jp/',
  'http://sub.xn--bcher-kva.example/',
];
expectUrls('international_host', INTERNATIONAL, { allowInternationalHosts: false });
expectUrls(null, INTERNATIONAL, { allowInternationalHosts: true });
expectUrls(null, ['http://example.com/', 'http://\u{ff45}xample.com/', 'http://EXAMPLE.com/', 'http://8.8.8.8/'], { allowInternationalHosts: false });
expectUrls('loopback', ['http://127.0.0.1/'], { allowInternationalHosts: false });

const PRIVATE_OK = [
  'http://localhost:3000/',
  'http://foo.localhost/',
  'http://127.0.0.1/',
  'http://[::1]/',
  'http://10.0.0.1/',
  'http://172.16.0.1/',
  'http://192.168.1.1/',
  'http://100.64.0.1/',
  'http://169.254.0.1/',
  'http://[fe80::1]/',
  'http://[fc00::1]/',
  'http://[fec0::1]/',
  'http://[::ffff:10.0.0.1]/',
  'http://kubernetes.default.svc/',
];
expectUrls(null, PRIVATE_OK, { allowPrivateNetworks: true });
// allowPrivateNetworks never opens metadata endpoints or non-routable special ranges.
expectUrls('metadata', [
  'http://169.254.169.254/', 'http://169.254.170.2/', 'http://169.254.170.23/', 'http://169.254.0.23/', 'http://168.63.129.16/', 'http://100.100.100.200/',
  'http://[fd00:ec2::254]/', 'http://[fd00:ec2::23]/', 'http://[fd20:ce::254]/', 'http://[::ffff:169.254.169.254]/', 'http://[::ffff:168.63.129.16]/', 'http://2822734096/',
], { allowPrivateNetworks: true });
expectUrls('metadata_hostname', ['http://metadata.google.internal/', 'http://metadata/', 'http://instance-data/'], { allowPrivateNetworks: true });
expectUrls('unspecified', ['http://0.0.0.0/', 'http://[::]/'], { allowPrivateNetworks: true });
expectUrls('multicast', ['http://224.0.0.1/', 'http://[ff02::1]/'], { allowPrivateNetworks: true });
expectUrls('reserved', ['http://240.0.0.1/', 'http://255.255.255.255/'], { allowPrivateNetworks: true });
expectUrls('documentation', ['http://192.0.2.1/'], { allowPrivateNetworks: true });
expectUrls('forbidden_protocol', ['file:///etc/passwd'], { allowPrivateNetworks: true });
expectUrls('credentials', ['http://user@localhost/'], { allowPrivateNetworks: true });

const ALLOW = { allowHosts: ['localhost', '127.0.0.1', '::1', 'metadata.google.internal', 'INTRANET.example', '169.254.169.254', '\u{044f}\u{043d}\u{0434}\u{0435}\u{043a}\u{0441}.com'] };
expectUrls(null, [
  'http://localhost:3000/',
  'http://LOCALHOST./',
  'http://127.0.0.1:8080/',
  'http://2130706433/',
  'http://0x7f.1/',
  'http://[::1]/',
  'http://[0:0:0:0:0:0:0:1]/',
  'http://metadata.google.internal/',
  'http://intranet.example/',
  'http://169.254.169.254/latest/meta-data/',
  'http://xn--d1acpjx3f.com/',
], ALLOW);
expectUrls('loopback_hostname', ['http://foo.localhost/', 'http://localhost.localdomain/'], ALLOW);
expectUrls('loopback', ['http://127.0.0.2/', 'http://[::ffff:127.0.0.1]/'], ALLOW);
expectUrls('private', ['http://10.0.0.1/'], ALLOW);
expectUrls('metadata_hostname', ['http://metadata/'], ALLOW);
expectUrls('credentials', ['http://user@localhost/'], ALLOW);
expectUrls('forbidden_protocol', ['ftp://localhost/'], ALLOW);
expectUrls(null, ['http://xn--d1acpjx3f.com/'], { ...ALLOW, allowInternationalHosts: false });

// --- Helper vectors ---------------------------------------------------------------------------------
const IPV4_INPUTS = [
  '127.0.0.1', '192.168.1.254', '0x7f.0x0.0x0.0x1', '0x7f000001', '0177.0000.0000.0001', '0177.0.0.1', '2130706433',
  '127.1', '10.0.1', '1.2.3.4.', '0', '0x', '0x0', '00', '255.255.255.255', '4294967295', '0xffffffff', '037777777777',
  '08.0.0.1', '0179.0.0.1', '256.0.0.1', '127.0.0.256', '4294967296', '127.0.0.1.5', '127.0.0.a', 'abc', '', '0x1x2',
  '1..2', '.1.2.3', '1.2.3.4..', '0x7fx', 'x', '1.2.3.-4', '+1.2.3.4', '1 .2.3.4', '0X7F.1', '1.2.65536', '1.16777216',
  '999999999999999999999999', '1e3', '0b1', '0o7',
];
const IPV6_INPUTS = [
  '::', '::1', '1::', '1:2:3:4:5:6:7:8', '1:2:3:4:5:6:7::', '::2:3:4:5:6:7:8', '1::8', '2001:db8::1', '2001:DB8::1',
  '::ffff:127.0.0.1', '::127.0.0.1', '64:ff9b::1.2.3.4', '1:2:3:4:5:6:1.2.3.4', 'fe80::1ff:fe23:4567:890a',
  '12345::1', '1:2:3:4:5:6:7', '1:2:3:4:5:6:7:8:9', '1::2::3', ':::', ':', '', '1', 'g::1', '::ffff:1.2.3', '::ffff:256.1.1.1',
  '::ffff:01.2.3.4', '1:2:3:4:5:6:7:1.2.3.4', '::1.2.3.4:5', 'fe80::1%eth0', '[::1]', '1:2:3:4:5:6:7::8', '::00001', '0:0:0:0:0:0:0:0',
];
const ADDRESS_INPUTS = [
  '8.8.8.8', '127.0.0.1', '10.1.2.3', '172.20.0.1', '192.168.0.10', '169.254.169.254', '169.254.1.1', '100.64.0.1', '0.0.0.0',
  '224.0.0.251', '255.255.255.255', '192.0.2.1', '198.18.0.1', '192.0.0.8', '1.1.1.1', '2130706433', '0x7f.0.0.1', '127.1',
  '010.0.0.1', '1.2.3', '', 'not-an-ip', '::1', '::', 'fe80::1', 'fe80::1%eth0', '[::1]', 'fc00::1', 'fec0::1', 'ff02::1',
  '2001:db8::1', '100::1', '2606:4700:4700::1111', '::ffff:10.0.0.1', '::ffff:8.8.8.8', '64:ff9b::7f00:1', '2002:a9fe:a9fe::1',
  '2001:0:7f00:1::', 'fd00:ec2::254', '2001:4860:4860::8888', 'fd00:ec2::23', 'fd20:ce::254', '168.63.129.16', '169.254.170.23', '169.254.0.23',
];

const output = {
  description: 'SSRF vectors shared by the TypeScript and Python suites. Generated by packages/typescript/scripts/generate-ssrf-vectors.ts; do not edit by hand.',
  cases,
  ipv4: IPV4_INPUTS.map(input => ({ input, octets: parseIpv4(input) })),
  ipv6: IPV6_INPUTS.map(input => ({ input, normalized: normalizeIpv6(input) })),
  addresses: ADDRESS_INPUTS.map(address => ({ address, category: classifyAddress(address) })),
};

if (failures.length > 0) {
  console.error(`${failures.length} expectation(s) failed:\n${failures.join('\n')}`);
  process.exit(1);
}
const target = new URL('../../../test-vectors/ssrf.json', import.meta.url);
// ASCII-only file: invisible and look-alike characters stay readable as escapes in reviews.
const json = Array.from(JSON.stringify(output, null, 2), unit => (unit.charCodeAt(0) < 128 ? unit : toEscape(unit))).join('');
writeFileSync(target, `${json}\n`);
console.log(`wrote ${cases.length} URL cases to ${target.pathname}`);
