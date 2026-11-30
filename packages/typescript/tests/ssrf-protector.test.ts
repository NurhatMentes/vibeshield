import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';
import { analyzeUrl, normalizeIpv6, normalizeSsrfOptions, parseIpv4, validateUrl } from '../src/core/network/ssrf-protector.js';
import { classifyAddress } from '../src/core/network/ip-classifier.js';
import { enforceSafeUrl, resolveAndValidateUrl, VibeShieldSSRFError } from '../src/core/network/ssrf-security.js';
import type { SsrfOptions } from '../src/types/index.js';

interface UrlVector { url: string; options?: SsrfOptions; safe: boolean; code?: string; reason?: string }
const VECTORS = JSON.parse(readFileSync(new URL('../../../test-vectors/ssrf.json', import.meta.url), 'utf8')) as {
  cases: UrlVector[];
  ipv4: Array<{ input: string; octets: number[] | null }>;
  ipv6: Array<{ input: string; normalized: string | null }>;
  addresses: Array<{ address: string; category: string | null }>;
};

describe('SSRF Protector Module', () => {
  describe('shared vectors (test-vectors/ssrf.json)', () => {
    it('returns the pinned verdict, code and reason for every URL', () => {
      expect(VECTORS.cases.length).toBeGreaterThan(300);
      for (const vector of VECTORS.cases) {
        const { url, options, ...expected } = vector;
        expect(validateUrl(url, options), `${JSON.stringify(url)} ${JSON.stringify(options ?? {})}`).toEqual(expected);
      }
    });

    it('parseIpv4 matches the pinned octets (SSRF-5)', () => {
      for (const { input, octets } of VECTORS.ipv4) expect(parseIpv4(input), JSON.stringify(input)).toEqual(octets);
    });

    it('normalizeIpv6 matches the pinned expansion (SSRF-5)', () => {
      for (const { input, normalized } of VECTORS.ipv6) expect(normalizeIpv6(input), JSON.stringify(input)).toBe(normalized);
    });

    it('classifyAddress matches the pinned category', () => {
      for (const { address, category } of VECTORS.addresses) expect(classifyAddress(address), JSON.stringify(address)).toBe(category);
    });
  });

  describe('validateUrl', () => {
    // 1. Standard URLs
    it('should allow standard public HTTP URLs', () => {
      const result = validateUrl('http://example.com');
      expect(result.safe).toBe(true);
      expect(result.reason).toBeUndefined();
    });

    it('should allow standard public HTTPS URLs with ports and paths', () => {
      const result = validateUrl('https://google.com:443/search?q=vibeshield');
      expect(result.safe).toBe(true);
      expect(result.reason).toBeUndefined();
    });

    // 2. Protocols
    it.each(['ftp://example.com', 'file:///etc/passwd', 'gopher://example.com'])('should reject %s', url => {
      const result = validateUrl(url);
      expect(result.safe).toBe(false);
      expect(result.reason).toContain('Forbidden protocol');
    });

    // 3. Cloud metadata address in every numeric spelling
    it.each(['http://169.254.169.254/latest/meta-data/', 'http://2852039166', 'http://0xa9.0xfe.0xa9.0xfe', 'http://0251.0376.0251.0376'])(
      'should reject the metadata address %s',
      url => {
        expect(validateUrl(url)).toEqual({ safe: false, reason: 'Cloud metadata IP address blocked', code: 'metadata' });
      },
    );

    // 4. Loopback
    it('should reject localhost', () => {
      expect(validateUrl('http://localhost')).toEqual({ safe: false, reason: 'Loopback hostname blocked', code: 'loopback_hostname' });
    });

    it.each(['http://127.0.0.1', 'http://2130706433', 'http://0x7f.0.0.1', 'http://0177.0.0.01', 'http://127.1', 'http://[::1]', 'http://[::ffff:127.0.0.1]'])(
      'should reject loopback %s',
      url => {
        const result = validateUrl(url);
        expect(result.safe).toBe(false);
        expect(result.reason).toContain('Loopback IP address blocked');
      },
    );

    // 5. Private and special ranges
    it.each([
      ['http://10.0.0.1', 'Private IP address blocked'],
      ['http://172.16.1.1', 'Private IP address blocked'],
      ['http://192.168.1.100', 'Private IP address blocked'],
      ['http://[::ffff:10.0.0.1]', 'Private IP address blocked'],
      ['http://100.64.0.1', 'Carrier-grade NAT IP address blocked'],
      ['http://169.254.0.1', 'Link-local IP address blocked'],
      ['http://0.0.0.0', 'Unspecified or this-network IP address blocked'],
      ['http://0.1.2.3', 'Unspecified or this-network IP address blocked'],
      ['http://[::]', 'Unspecified or this-network IP address blocked'],
      ['http://224.0.0.1', 'Multicast IP address blocked'],
      ['http://[ff02::1]', 'Multicast IP address blocked'],
      ['http://255.255.255.255', 'Reserved IP address blocked'],
      ['http://[fe80::1]', 'Link-local IP address blocked'],
      ['http://[fc00::1]', 'Unique local IP address blocked'],
    ])('should reject %s (%s)', (url, reason) => {
      expect(validateUrl(url)).toMatchObject({ safe: false, reason });
    });

    it('SSRF-1: blocks localhost variants and metadata / cluster hostnames', () => {
      for (const url of [
        'http://localhost./', 'http://foo.localhost/', 'http://localhost.localdomain/', 'http://ip6-localhost/', 'http://ip6-loopback/',
        'http://metadata.google.internal/computeMetadata/v1/', 'http://metadata/', 'http://instance-data/', 'http://kubernetes.default.svc/',
        'http://kubernetes.default.svc.cluster.local/',
      ]) {
        expect(validateUrl(url).safe, url).toBe(false);
      }
    });

    it('SSRF-2: classifies IPv6 forms that embed IPv4 by the embedded address', () => {
      for (const url of [
        'http://[64:ff9b::7f00:1]/', 'http://[64:ff9b::a9fe:a9fe]/', 'http://[64:ff9b:1::7f00:1]/', 'http://[2002:a9fe:a9fe::1]/',
        'http://[::ffff:0:7f00:1]/', 'http://[fec0::1]/', 'http://[2001:0:7f00:1::]/', 'http://[100::1]/', 'http://[::127.0.0.1]/',
      ]) {
        expect(validateUrl(url).safe, url).toBe(false);
      }
      // P-49: an embedded public address is judged as public, on every runtime.
      expect(validateUrl('http://[::ffff:8.8.8.8]/')).toEqual({ safe: true });
      expect(validateUrl('http://[64:ff9b::808:808]/')).toEqual({ safe: true });
    });

    it('SSRF-4 / G-17: blocks special-purpose IPv4 ranges', () => {
      for (const url of ['http://192.0.0.8/', 'http://198.18.0.1/', 'http://192.0.2.1/', 'http://192.88.99.1/', 'http://203.0.113.5/', 'http://198.51.100.1/']) {
        expect(validateUrl(url).safe, url).toBe(false);
      }
    });

    it('G-16 / P-12 / P-13: normalises the host before checking', () => {
      const fullwidth = String.fromCharCode(0xff11, 0xff12, 0xff17);
      const ideographicDot = String.fromCharCode(0x3002);
      for (const url of [
        'http://127.0.0.1./', 'http://127.0.0.%31/', 'http://%6c%6f%63%61%6c%68%6f%73%74/', `http://${fullwidth}.0.0.1/`,
        `http://127${ideographicDot}0${ideographicDot}0${ideographicDot}1/`, 'http://0x7f000001/',
      ]) {
        expect(validateUrl(url).safe, url).toBe(false);
      }
      expect(validateUrl('http://256.1.1.1/')).toMatchObject({ safe: false, code: 'invalid_host' });
      expect(validateUrl('http://example.com:99999/')).toMatchObject({ safe: false, code: 'invalid_port' });
      expect(validateUrl('http:///x')).toMatchObject({ safe: false, code: 'invalid_host' });
    });

    it('G-18: rejects credentials and backslashes instead of guessing which host is meant', () => {
      expect(validateUrl('http://example.com\\@127.0.0.1/')).toMatchObject({ safe: false, code: 'backslash' });
      expect(validateUrl('http://127.0.0.1\\@example.com/')).toMatchObject({ safe: false, code: 'backslash' });
      expect(validateUrl('http://example.com@127.0.0.1/')).toMatchObject({ safe: false, code: 'credentials' });
      expect(validateUrl('http://user:secret@example.com/')).toMatchObject({ safe: false, code: 'credentials' });
      expect(validateUrl('http://exa\tmple.com/')).toMatchObject({ safe: false, code: 'control_characters' });
    });

    it('SSRF-5: a hostname that only looks numeric is not mistaken for an address', () => {
      expect(parseIpv4('0x1x2')).toBeNull();
      expect(validateUrl('http://0x1x2/')).toEqual({ safe: true });
      expect(normalizeIpv6('1:2:3:4:5:6:7::')).toBe('0001:0002:0003:0004:0005:0006:0007:0000');
      expect(normalizeIpv6('12345::1')).toBeNull();
    });

    // 11. Internationalized hostnames (SSRF-3)
    it('allows legitimate IDNs by default, in every spelling', () => {
      const yandex = String.fromCharCode(0x44f, 0x43d, 0x434, 0x435, 0x43a, 0x441);
      for (const url of [`http://${yandex}.com/`, 'http://%D1%8F%D0%BD%D0%B4%D0%B5%D0%BA%D1%81.com/', 'http://xn--d1acpjx3f.com/', 'http://xn--d1acpjx3f.xn--p1ai']) {
        expect(validateUrl(url), url).toEqual({ safe: true });
      }
    });

    it('allowInternationalHosts: false rejects the Unicode, percent-encoded and punycode spelling alike', () => {
      const cyrillicA = String.fromCharCode(0x430);
      const latinScriptG = String.fromCharCode(0x261);
      const greekOmicron = String.fromCharCode(0x3bf);
      const cyrillicE = String.fromCharCode(0x435);
      const lookalikes = [
        `http://${cyrillicA}pple.com/`, 'http://%D0%B0pple.com/', 'http://xn--pple-43d.com/', `http://${latinScriptG}oogle.com/`,
        `http://googl${cyrillicE}.com`, `http://g${greekOmicron}${greekOmicron}gle.com`,
      ];
      for (const url of lookalikes) {
        expect(validateUrl(url, { allowInternationalHosts: false }), url).toEqual({
          safe: false, reason: 'Internationalized hostname blocked', code: 'international_host',
        });
        // Varsayılan davranış: meşru IDN'leri engellememek için izin verilir.
        expect(validateUrl(url), url).toEqual({ safe: true });
      }
      expect(validateUrl('http://example.com/', { allowInternationalHosts: false })).toEqual({ safe: true });
    });

    it('rejects code points a UTS #46 mapper would silently delete', () => {
      const softHyphen = String.fromCharCode(0xad);
      const zeroWidthSpace = String.fromCharCode(0x200b);
      expect(validateUrl(`http://loc${softHyphen}alhost/`)).toMatchObject({ safe: false, code: 'invalid_host' });
      expect(validateUrl(`http://local${zeroWidthSpace}host/`)).toMatchObject({ safe: false, code: 'invalid_host' });
    });

    // 12. Invalid URL formats
    it('should reject completely malformed URLs', () => {
      const result = validateUrl('not-a-url');
      expect(result.safe).toBe(false);
      expect(result.reason).toContain('Invalid URL');
    });

    it('rejects non-string input instead of throwing', () => {
      for (const value of [undefined, null, 42, {}, ['http://example.com'], new URL('http://example.com')]) {
        expect(validateUrl(value as unknown as string)).toMatchObject({ safe: false, code: 'invalid_url' });
      }
    });

    it('never echoes the submitted URL in the reason', () => {
      for (const vector of VECTORS.cases) {
        if (vector.reason === undefined) continue;
        expect(vector.reason).toMatch(/^[A-Za-z -]+$/);
      }
      const secret = 'http://user:TOKEN-123@10.0.0.1/?key=SECRET-456';
      expect(JSON.stringify(validateUrl(secret))).not.toMatch(/TOKEN|SECRET|10\.0\.0\.1/);
    });
  });

  describe('options', () => {
    it('allowHosts opens exactly the listed hosts', () => {
      const options = { allowHosts: ['localhost', '127.0.0.1', '::1'] };
      expect(validateUrl('http://localhost:3000/', options)).toEqual({ safe: true });
      expect(validateUrl('http://2130706433/', options)).toEqual({ safe: true });
      expect(validateUrl('http://[::1]/', options)).toEqual({ safe: true });
      expect(validateUrl('http://127.0.0.2/', options).safe).toBe(false);
      expect(validateUrl('http://foo.localhost/', options).safe).toBe(false);
      expect(validateUrl('file:///etc/passwd', options).safe).toBe(false);
    });

    it('allowPrivateNetworks opens private ranges but never metadata endpoints', () => {
      const options = { allowPrivateNetworks: true };
      expect(validateUrl('http://10.0.0.1/', options)).toEqual({ safe: true });
      expect(validateUrl('http://localhost/', options)).toEqual({ safe: true });
      expect(validateUrl('http://169.254.169.254/', options)).toMatchObject({ safe: false, code: 'metadata' });
      expect(validateUrl('http://metadata.google.internal/', options)).toMatchObject({ safe: false, code: 'metadata_hostname' });
    });

    it('throws on unknown keys and wrong types instead of ignoring them', () => {
      const invalid: unknown[] = [
        { allowHost: ['localhost'] }, { allowHosts: 'localhost' }, { allowHosts: [42] }, { allowHosts: ['http://localhost'] },
        { allowHosts: ['localhost:3000'] }, { allowHosts: [''] }, { allowPrivateNetworks: 'yes' }, { allowPrivateNetworks: 1 },
        { allowInternationalHosts: null }, { lookup: 'dns' }, 'loose', 42, null, [],
      ];
      for (const options of invalid) {
        expect(() => validateUrl('http://example.com', options as SsrfOptions), JSON.stringify(options)).toThrow(TypeError);
        expect(() => enforceSafeUrl('http://example.com', options as SsrfOptions), JSON.stringify(options)).toThrow(TypeError);
      }
    });

    it('does not echo an invalid allowHosts entry in the error', () => {
      expect(() => validateUrl('http://example.com', { allowHosts: ['SECRET-HOST/path'] })).toThrow(/^(?!.*SECRET-HOST)/);
    });
  });

  describe('agreement with the WHATWG URL parser', () => {
    // enforceSafeUrl(url) + fetch(url) kalıbı için: "güvenli" dediğimiz her URL'de fetch'in bağlanacağı
    // host, bizim denetlediğimiz host ile aynı olmalı.
    const policy = normalizeSsrfOptions();
    const whatwgHost = (url: string): string | null => {
      try {
        // Sondaki kök noktası aynı adı gösterir; karşılaştırmadan önce atılır.
        return new URL(url).hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '');
      } catch {
        return null;
      }
    };

    it('accepts no ASCII authority that the runtime parser reads as a different host', () => {
      const alphabet = ['a', 'b', '1', '2', '7', '0', '.', '.', ':', '@', '%', '3', 'x', '[', ']', '-', '_', '/', '?', '#', '\\', 'f', 'e', '8', '9'];
      let seed = 0x5eed;
      const next = (): number => {
        seed = (seed * 1103515245 + 12345) % 0x80000000;
        return seed;
      };
      let accepted = 0;
      for (let i = 0; i < 60000; i++) {
        let authority = '';
        const length = 1 + (next() % 12);
        for (let j = 0; j < length; j++) authority += alphabet[next() % alphabet.length];
        const url = `http://${authority}/p`;
        const analysis = analyzeUrl(url, policy);
        if (!analysis.safe) continue;
        accepted++;
        expect(whatwgHost(url), url).toBe(analysis.hostname);
      }
      expect(accepted).toBeGreaterThan(1000);
    });

    it('accepts no code point that the runtime parser maps to a different ASCII host', () => {
      for (let point = 0x80; point <= 0x10ffff; point++) {
        if (point >= 0xd800 && point <= 0xdfff) continue;
        const url = `http://a${String.fromCodePoint(point)}b.test/`;
        const analysis = analyzeUrl(url, policy);
        if (!analysis.safe) continue;
        const runtime = whatwgHost(url);
        // Çalışma zamanı ASCII bir ada indirgediyse (karakteri sildi ya da ASCII'ye eşledi) aynı adı görmüş olmalıyız.
        if (runtime !== null && !runtime.includes('xn--')) expect(analysis.hostname, `U+${point.toString(16)}`).toBe(runtime);
      }
    }, 60_000);

    it('reads every safe vector as the same host as the runtime parser', () => {
      for (const vector of VECTORS.cases) {
        if (!vector.safe) continue;
        const analysis = analyzeUrl(vector.url, normalizeSsrfOptions(vector.options));
        const runtime = whatwgHost(vector.url);
        if (runtime !== null && !runtime.includes('xn--')) expect(analysis.hostname, vector.url).toBe(runtime);
      }
    });
  });

  describe('performance', () => {
    it('handles hostile megabyte inputs in linear time', () => {
      const hostile = [
        `http://${'a.'.repeat(500_000)}com/`, `http://${'%41'.repeat(300_000)}/`, `http://${'1.'.repeat(500_000)}1/`, `http://[${':'.repeat(1_000_000)}]/`,
        `http://${'xn--'.repeat(250_000)}/`, `http://example.com:${'0'.repeat(1_000_000)}/`, `${'a'.repeat(1_000_000)}://x/`, `http://${'-'.repeat(1_000_000)}`,
        `http://example.com/${'/a'.repeat(500_000)}`, `http://${'0x'.repeat(500_000)}/`, `http://xn--${'a'.repeat(1_000_000)}/`,
        `http://${String.fromCharCode(0xe9).repeat(1_000_000)}/`, `http://${`${String.fromCharCode(0xe9)}.`.repeat(500_000)}/`, `http://${String.fromCharCode(0xff11).repeat(1_000_000)}/`,
      ];
      const started = performance.now();
      for (const url of hostile) expect(typeof validateUrl(url).safe).toBe('boolean');
      expect(performance.now() - started).toBeLessThan(3000);
    });
  });

  describe('enforceSafeUrl and VibeShieldSSRFError', () => {
    it('should throw VibeShieldSSRFError on unsafe URLs', () => {
      expect(() => enforceSafeUrl('http://127.0.0.1')).toThrow(VibeShieldSSRFError);
    });

    it('carries the reason and code; the URL is on the error but not in its message', () => {
      try {
        enforceSafeUrl('http://10.0.0.1/?token=SECRET');
        throw new Error('Should have thrown an error');
      } catch (err: any) {
        expect(err).toBeInstanceOf(VibeShieldSSRFError);
        expect(err.url).toBe('http://10.0.0.1/?token=SECRET');
        expect(err.reason).toContain('Private IP address blocked');
        expect(err.code).toBe('private');
        expect(err.message).toBe('[VibeShield] SSRF Protection: URL blocked. Reason: Private IP address blocked');
        // Hata nesnesi serileştirildiğinde ya da loglandığında URL sızmamalı.
        expect(JSON.stringify(err)).not.toContain('SECRET');
        expect(Object.keys(err)).not.toContain('url');
      }
    });

    it('should do nothing and pass quietly on safe URLs', () => {
      expect(() => enforceSafeUrl('https://vibeshield.security')).not.toThrow();
    });

    it('honours options', () => {
      expect(() => enforceSafeUrl('http://localhost:3000', { allowHosts: ['localhost'] })).not.toThrow();
    });
  });

  describe('resolveAndValidateUrl (DNS-aware, SSRF-1)', () => {
    const resolver = (table: Record<string, string[]>) => async (hostname: string) => {
      if (!(hostname in table)) throw new Error('ENOTFOUND');
      return table[hostname];
    };

    it('rejects a public-looking name that resolves to an internal address', async () => {
      const lookup = resolver({
        '127.0.0.1.nip.io': ['127.0.0.1'], 'localtest.me': ['127.0.0.1'], 'rebind.example': ['93.184.216.34', '10.0.0.5'],
        'v6.example': ['::1'], 'mapped.example': ['::ffff:169.254.169.254'], 'meta.example': ['169.254.169.254'],
      });
      for (const host of ['127.0.0.1.nip.io', 'localtest.me', 'rebind.example', 'v6.example', 'mapped.example', 'meta.example']) {
        expect(await resolveAndValidateUrl(`http://${host}/`, { lookup }), host).toEqual({
          safe: false, reason: 'Hostname resolves to a blocked IP address', code: 'resolved_address',
        });
      }
    });

    it('accepts a name whose every address is public and returns the canonical URL', async () => {
      const lookup = resolver({ 'example.com': ['93.184.216.34', '2606:2800:220:1:248:1893:25c8:1946'] });
      expect(await resolveAndValidateUrl('HTTP://EXAMPLE.com.:80/a?b#c', { lookup })).toEqual({
        safe: true, url: 'http://example.com/a?b#c', addresses: ['93.184.216.34', '2606:2800:220:1:248:1893:25c8:1946'],
      });
    });

    it('accepts { address, family } answers like dns.promises.lookup returns', async () => {
      const lookup = async () => [{ address: '93.184.216.34', family: 4 }];
      expect((await resolveAndValidateUrl('https://example.com/', { lookup })).safe).toBe(true);
    });

    it('fails closed when the name does not resolve or the answer is unusable', async () => {
      const failing = { lookup: resolver({}) };
      expect(await resolveAndValidateUrl('http://nowhere.example/', failing)).toEqual({ safe: false, reason: 'DNS resolution failed', code: 'dns_failure' });
      for (const answer of [[], null, 'x', [42], [{}], ['not-an-ip'], ['127.0.0.1 ']]) {
        const result = await resolveAndValidateUrl('http://example.com/', { lookup: async () => answer as never });
        expect(result.safe, JSON.stringify(answer)).toBe(false);
      }
    });

    it('runs the static check first and never resolves a blocked or literal host', async () => {
      let calls = 0;
      const lookup = async () => {
        calls++;
        return ['93.184.216.34'];
      };
      expect((await resolveAndValidateUrl('http://localhost/', { lookup })).code).toBe('loopback_hostname');
      expect((await resolveAndValidateUrl('ftp://example.com/', { lookup })).code).toBe('forbidden_protocol');
      expect(await resolveAndValidateUrl('http://8.8.8.8/', { lookup })).toEqual({ safe: true, url: 'http://8.8.8.8/', addresses: ['8.8.8.8'] });
      expect(calls).toBe(0);
    });

    it('resolves the punycode form of an internationalized name', async () => {
      const seen: string[] = [];
      const lookup = async (hostname: string) => {
        seen.push(hostname);
        return ['93.184.216.34'];
      };
      await resolveAndValidateUrl(`http://b${String.fromCharCode(0xfc)}cher.example/`, { lookup });
      expect(seen).toEqual(['xn--bcher-kva.example']);
    });

    it('allowHosts skips resolution; allowPrivateNetworks accepts private answers but not metadata', async () => {
      const lookup = resolver({ 'intranet.example': ['10.0.0.5'], 'meta.example': ['169.254.169.254'] });
      expect((await resolveAndValidateUrl('http://intranet.example/', { lookup })).safe).toBe(false);
      expect((await resolveAndValidateUrl('http://intranet.example/', { lookup, allowPrivateNetworks: true })).safe).toBe(true);
      expect((await resolveAndValidateUrl('http://meta.example/', { lookup, allowPrivateNetworks: true })).safe).toBe(false);
      expect(await resolveAndValidateUrl('http://intranet.example/', { lookup: resolver({}), allowHosts: ['intranet.example'] })).toEqual({
        safe: true, url: 'http://intranet.example/', addresses: [],
      });
    });

    it('uses the system resolver by default (loopback name, no external DNS)', async () => {
      // "localhost" statik olarak engellidir; izin listesi olmadan sistem çözümleyicisine hiç gidilmez.
      expect((await resolveAndValidateUrl('http://localhost/')).safe).toBe(false);
    });
  });
});
