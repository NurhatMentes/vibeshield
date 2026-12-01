import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import {
  sanitize,
  sanitizeString,
  sanitizeUrl,
  escapeHtml,
  stripHtmlTags,
  VibeShieldSanitizationError,
} from '../src/core/sanitization/sanitizer.js';

describe('Sanitizer Module', () => {
  describe('shared vectors (parity with the Python implementation)', () => {
    const { cases } = JSON.parse(readFileSync(new URL('../../../test-vectors/sanitizer.json', import.meta.url), 'utf8'));
    it.each(cases as { input: unknown; options?: any; expected: unknown }[])('sanitize(%j)', (testCase) => {
      expect(sanitize(testCase.input, testCase.options)).toEqual(testCase.expected);
    });
  });

  describe('sanitizeString — HTML', () => {
    it('should strip script tags and their contents', () => {
      expect(sanitizeString('Hello <script>alert("xss")</script> World')).toBe('Hello  World');
      expect(sanitizeString('<SCRIPT src=x>evil()</ScRiPt >after')).toBe('after');
      expect(sanitizeString('a<style>body{}</style>b')).toBe('ab');
    });

    it('should drop everything after an unclosed script tag', () => {
      expect(sanitizeString('safe<script>alert(1)')).toBe('safe');
    });

    it('should strip general HTML tags', () => {
      expect(sanitizeString('<div>Hello <b>World</b></div>')).toBe('Hello World');
      expect(sanitizeString('<img src=x onerror=alert(1)>')).toBe('');
      expect(sanitizeString('<!-- c --><?php x ?>ok')).toBe('ok');
    });

    it('should neutralize an unterminated tag without deleting the text', () => {
      expect(sanitizeString('<img src=x onerror=alert(1)')).toBe('img src=x onerror=alert(1)');
      expect(sanitizeString('<img src=x onerror=alert(1)')).not.toContain('<');
    });

    it('should keep "<" and ">" that are not tags', () => {
      const text = 'if price < 100 then buy, else wait for 5 > 3';
      expect(sanitizeString(text)).toBe(text);
      expect(sanitizeString('x <3 you, see you tomorrow at the office')).toBe('x <3 you, see you tomorrow at the office');
      expect(sanitizeString('1 <2')).toBe('1 <2');
      expect(sanitizeString('trailing <')).toBe('trailing <');
    });

    it('should not change ordinary punctuation', () => {
      for (const text of ["O'Brien", "Ankara'da yaşıyorum", 'He said "hi"', 'a -- b', 'x /* y */ z', 'R&D', 'İstanbul <b>İyi</b>']) {
        expect(sanitizeString(text)).toBe(text.replace(/<\/?b>/g, ''));
      }
    });

    it('should not be re-assemblable into a tag', () => {
      expect(sanitizeString('<scr<script>ipt>alert(1)</scr</script>ipt>')).not.toMatch(/<script/i);
      expect(sanitizeString('<<b>script>alert(1)<</b>/script>')).not.toMatch(/<script/i);
    });

    it('should never leave a "<" that starts a tag (fuzz)', () => {
      const alphabet = ['<', '>', '/', 'b', 's', 'script', ' ', '!', '?', '3', 'é', '"', "'", '</script', '<style>', 'x'];
      let seed = 1337;
      const next = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff);
      for (let i = 0; i < 3000; i++) {
        let payload = '';
        for (let j = 0, len = 1 + (next() % 14); j < len; j++) payload += alphabet[next() % alphabet.length];
        const clean = sanitizeString(payload);
        expect(clean, payload).not.toMatch(/<[a-zA-Z/!?]/);
        expect(sanitizeString(clean), payload).toBe(clean);
      }
    });

    it('should run in linear time on hostile input (ReDoS)', () => {
      for (const payload of ['<script '.repeat(200000), '<'.repeat(300000), '<a'.repeat(500000), '<script>'.repeat(40000), '&#106;'.repeat(100000)]) {
        const start = performance.now();
        sanitizeString(payload);
        expect(performance.now() - start).toBeLessThan(1000);
      }
    });
  });

  describe('sanitizeString — dangerous URL schemes', () => {
    it('should neutralize a value that starts with a dangerous scheme', () => {
      expect(sanitizeString('javascript:alert(1)')).toBe('unsafe-protocol:alert(1)');
      expect(sanitizeString('  JaVaScRiPt:alert(1)')).toBe('unsafe-protocol:alert(1)');
      expect(sanitizeString('vbscript:msgbox(1)')).toBe('unsafe-protocol:msgbox(1)');
      expect(sanitizeString('data:text/html;base64,PHNjcmlwdD4=')).toBe('unsafe-protocol:text/html;base64,PHNjcmlwdD4=');
    });

    it('should see through whitespace and entity obfuscation', () => {
      for (const payload of ['java\tscript:alert(1)', 'java\nscript:alert(1)', 'javascript :alert(1)', 'jav&#x61;script:alert(1)', '&#106;avascript:alert(1)', 'javascript&colon;alert(1)', 'java&Tab;script:alert(1)']) {
        expect(sanitizeString(payload)).toMatch(/^unsafe-protocol/);
      }
    });

    it('should require the colon so ordinary words are not rewritten', () => {
      for (const text of ['JavaScript developer', 'Javascript', 'Java Script 101', 'vbscript', 'data']) {
        expect(sanitizeString(text)).toBe(text);
      }
      expect(sanitize({ javascript: true, JavaScriptEnabled: 1, vbscriptFoo: 3 })).toEqual({ javascript: true, JavaScriptEnabled: 1, vbscriptFoo: 3 });
    });

    it('should never decode entities into live markup', () => {
      const payloads = ['&#106;avascript:&#60;img src=x onerror=alert(1)&#62;', 'jav&#x61;script:&#60;script&#62;alert(1)&#60;/script&#62;', 'jav&#x61;script:R&#38;D &amp; &#60;3'];
      for (const payload of payloads) {
        const clean = sanitizeString(payload);
        expect(clean).toBe(`unsafe-protocol:${payload}`);
        expect(clean).not.toContain('<');
        expect(sanitizeString(clean)).toBe(clean);
      }
    });

    it('should detect zero-padded and named-entity obfuscation', () => {
      for (const payload of ['&#00000106;avascript:alert(1)', '&#x000006a;avascript:alert(1)', 'data:text&sol;html;base64,PHNjcmlwdD4=']) {
        expect(sanitizeString(payload)).toMatch(/^unsafe-protocol:/);
      }
      expect(sanitizeString('data&#38;colon;text/html,x')).toBe('data&#38;colon;text/html,x');
    });

    it('should treat non-ASCII look-alike letters as plain text', () => {
      for (const text of ['java\u017fcript:alert(1)', 'javascr\u0131pt:alert(1)', 'JAVASCR\u0130PT:alert(1)', '&newl\u0131ne; x']) {
        expect(sanitizeString(text)).toBe(text);
      }
    });

    it('should leave the word inside a sentence and harmless data URLs alone', () => {
      expect(sanitizeString("I love javascript: it's great")).toBe("I love javascript: it's great");
      expect(sanitizeString('data:image/png;base64,AAAA')).toBe('data:image/png;base64,AAAA');
      expect(sanitizeString('R&#38;D report')).toBe('R&#38;D report');
    });
  });

  describe('sanitizeString — options', () => {
    it('xss: "escape" should encode instead of stripping', () => {
      expect(sanitizeString(`<b>"O'Brien" & co</b>`, { xss: 'escape' })).toBe('&lt;b&gt;&quot;O&#39;Brien&quot; &amp; co&lt;/b&gt;');
      expect(sanitizeString(`x' onmouseover='alert(1)`, { xss: 'escape' })).not.toContain("'");
    });

    it('xss: "off" should leave strings untouched', () => {
      expect(sanitizeString('<b>x</b>', { xss: 'off' })).toBe('<b>x</b>');
    });

    it('an unknown xss mode should fall back to stripping, not disable it', () => {
      for (const mode of ['Strip', '', false, 0, 'none']) {
        expect(sanitizeString('<b>x', { xss: mode as any })).toBe('x');
      }
    });

    it('sql: "escape" should apply the legacy escaping only when asked', () => {
      expect(sanitizeString("1' OR 1=1 --")).toBe("1' OR 1=1 --");
      expect(sanitizeString("1' OR 1=1 --", { sql: 'escape' })).toBe("1'' OR 1=1 __");
      expect(sanitizeString('SELECT /* inline */ 1', { sql: 'escape' })).toBe('SELECT /+ inline +/ 1');
    });

    it('escapeHtml should encode the five significant characters', () => {
      expect(escapeHtml(`<a href="x" title='y'>&</a>`)).toBe('&lt;a href=&quot;x&quot; title=&#39;y&#39;&gt;&amp;&lt;/a&gt;');
    });

    it('stripHtmlTags should be usable on its own', () => {
      expect(stripHtmlTags('<p>Hi</p>')).toBe('Hi');
    });
  });

  describe('sanitize (Deep Sanitization)', () => {
    it('should recursively sanitize arrays and nested objects', () => {
      const result = sanitize({
        name: '<b>John</b>',
        hobbies: ['<script>alert(1)</script>', 'reading'],
        nested: { bio: "I'm a developer" },
      });

      expect(result.name).toBe('John');
      expect(result.hobbies).toEqual(['', 'reading']);
      expect(result.nested.bio).toBe("I'm a developer");
    });

    it('should strip NoSQL keys starting with $', () => {
      const result = sanitize({
        username: 'john_doe',
        credentials: { $ne: 'secret' },
        profile: { name: 'John', $where: 'some js' },
      }) as any;

      expect(result.credentials).toEqual({});
      expect(result.profile).toEqual({ name: 'John' });
    });

    it('should not let a tag prefix rebuild a NoSQL operator key', () => {
      const result = sanitize(JSON.parse('{"<b>$where":"sleep(5000)","filter":{"<x>$ne":null},"<i>__proto__</i>":{"a":1}}'));
      expect(JSON.stringify(result)).toBe('{"filter":{}}');
    });

    it('should drop keys that carry markup so they cannot collide with clean keys', () => {
      expect(sanitize({ role: 'user', '<b>role': 'admin' })).toEqual({ role: 'user' });
    });

    it('should not create a prototype from a "__proto__" key', () => {
      const result = sanitize(JSON.parse('{"user":"bob","__proto__":{"isAdmin":true},"constructor":{"prototype":{"x":1}},"prototype":1}')) as any;
      expect(result.isAdmin).toBeUndefined();
      expect(Object.getPrototypeOf(result)).toBe(Object.prototype);
      expect(Object.keys(result)).toEqual(['user']);
      expect(({} as any).isAdmin).toBeUndefined();
    });

    it('should never modify password fields', () => {
      const secret = `p<a>ss'--"w0rd<script>`;
      const result = sanitize({ password: secret, newPassword: secret, new_password: secret, note: '<b>x</b>' });
      expect(result).toEqual({ password: secret, newPassword: secret, new_password: secret, note: 'x' });
    });

    it('should honour a custom skipFields list', () => {
      const result = sanitize({ html: '<p>kept</p>', password: '<b>p</b>' }, { skipFields: ['html'] });
      expect(result).toEqual({ html: '<p>kept</p>', password: 'p' });
    });

    it('should pass built-in and class instances through unchanged', () => {
      class Money { constructor(public amount: number) {} format() { return `${this.amount} TL`; } }
      const input = { date: new Date(0), regex: /test/g, map: new Map([['a', 1]]), set: new Set([1]), money: new Money(5), bytes: new Uint8Array([1]) };
      const result = sanitize(input);
      for (const key of Object.keys(input) as (keyof typeof input)[]) {
        expect(result[key]).toBe(input[key]);
      }
      expect(result.money.format()).toBe('5 TL');
    });

    it('should keep primitives as they are', () => {
      expect(sanitize(null)).toBeNull();
      expect(sanitize(undefined)).toBeUndefined();
      expect(sanitize(42)).toBe(42);
      expect(sanitize(false)).toBe(false);
    });

    it('should reject input nested deeper than maxDepth', () => {
      let deep: any = 'x';
      for (let i = 0; i < 20000; i++) deep = { a: deep };
      expect(() => sanitize(deep)).toThrow(VibeShieldSanitizationError);
      expect(() => sanitize({ a: { b: { c: 1 } } }, { maxDepth: 2 })).toThrow(/maximum depth/);
      expect(sanitize({ a: { b: 1 } }, { maxDepth: 2 })).toEqual({ a: { b: 1 } });
    });

    it('should only accept an integer maxDepth and clamp it', () => {
      const nested = (levels: number) => { let v: any = 'x'; for (let i = 0; i < levels; i++) v = [v]; return v; };
      expect(() => sanitize(nested(70), { maxDepth: 2.5 })).toThrow(VibeShieldSanitizationError);
      expect(sanitize(nested(60), { maxDepth: 2.5 })).toEqual(nested(60));
      for (const maxDepth of [Infinity, 1e9, 100000]) {
        expect(() => sanitize(nested(20000), { maxDepth })).toThrow(VibeShieldSanitizationError);
      }
      expect(sanitize(nested(200), { maxDepth: 1e9 })).toEqual(nested(200));
    });

    it('should sanitize heavily shared (non-cyclic) structures in linear time', () => {
      let shared: any = ['<b>x</b>'];
      for (let i = 0; i < 40; i++) shared = [shared, shared];
      const start = performance.now();
      const result = sanitize(shared) as any;
      expect(performance.now() - start).toBeLessThan(500);
      expect(result[0][0]).toBe(result[1][1]);
    });

    it('should reject circular structures but allow shared references', () => {
      const loop: any = { name: 'x' };
      loop.self = loop;
      expect(() => sanitize(loop)).toThrow(/Circular/);

      const shared = { v: '<b>1</b>' };
      expect(sanitize({ a: shared, b: shared })).toEqual({ a: { v: '1' }, b: { v: '1' } });
    });
  });

  describe('sanitizeUrl', () => {
    describe('shared vectors (test-vectors/sanitize-url.json)', () => {
      const { cases } = JSON.parse(readFileSync(new URL('../../../test-vectors/sanitize-url.json', import.meta.url), 'utf8'));
      it.each(cases as Array<{ input: string; options?: Record<string, unknown>; expected: string }>)('$input', (testCase) => {
        expect(sanitizeUrl(testCase.input, testCase.options as never)).toBe(testCase.expected);
      });
    });

    it('keeps the path when the fragment is empty (`?x=1#` used to lose the end of the path)', () => {
      expect(sanitizeUrl('http://a/p?x=1#')).toBe('http://a/p?x=1');
      expect(sanitizeUrl('http://a/p?x=<b>1</b>#')).toBe('http://a/p?x=1');
      expect(sanitizeUrl('http://a/p?#')).toBe('http://a/p');
    });

    it('should sanitize query parameters in URL strings', () => {
      const parsed = new URL(sanitizeUrl('https://example.com/api?user=<b>admin</b>&role=user&id[$ne]=5&$top=1'));
      expect(parsed.searchParams.get('user')).toBe('admin');
      expect([...parsed.searchParams.keys()]).toEqual(['user', 'role']);
    });

    it('should drop nested operator and prototype keys', () => {
      expect(sanitizeUrl('https://e.com/?a[__proto__][x]=1&constructor[prototype][y]=2&a.$ne=1&%24where=1&a%5B%24ne%5D=2&ok=1')).toBe('https://e.com/?ok=1');
    });

    it('should return harmless URLs byte-for-byte', () => {
      for (const url of ['https://example.com/?price$=5&q=ok', 'https://e.com/p#%2541', 'https://e.com/p#100%25', '/p?flag', '/p?x=%E0%A4%A', 'https://e.com/?tab=javascript', 'https://e.com/#javascript-basics', 'https://user:pw@e.com/a?b=1&b=2#c']) {
        expect(sanitizeUrl(url)).toBe(url);
      }
    });

    it('should keep relative URLs relative and unchanged in shape', () => {
      expect(sanitizeUrl('/search?q=<script>alert(1)</script>ok&a[$ne]=1')).toBe('/search?q=ok');
      for (const url of ['/plain/path', 'foo/bar?x=1', '../a', '?x=1', '#frag', '', '/.//evil.com', '/a/..//evil.com']) {
        expect(sanitizeUrl(url)).toBe(url);
      }
    });

    it('should refuse relative forms that can resolve to another host', () => {
      for (const url of ['//evil.com/x', '\\\\evil.com/x', '/\\evil.com', '\\/evil.com', '/a\\b', '/a\nb']) {
        expect(sanitizeUrl(url)).toBe('about:blank');
      }
    });

    it('should sanitize the fragment', () => {
      expect(sanitizeUrl('https://example.com/p#<img src=x onerror=alert(1)>')).toBe('https://example.com/p');
      expect(sanitizeUrl('https://example.com/p#a<b>c</b> 100%')).toBe('https://example.com/p#ac%20100%25');
    });

    it('should fail closed for dangerous or unparseable URLs', () => {
      for (const url of ['javascript:alert(document.cookie)', 'data:text/html,<script>1</script>', 'vbscript:x', 'file:///etc/passwd', 'http://[bad', 'item:42', 42 as any]) {
        expect(sanitizeUrl(url)).toBe('about:blank');
      }
    });
  });
});
