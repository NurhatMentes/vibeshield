import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';
import {
  validatePassword,
  calculateShannonEntropy,
  generatePasswordPolicyReport,
  COMMON_PASSWORDS,
  PASSWORD_MESSAGES,
} from '../src/core/auth/password-protector.js';
import { parseRequestBody, validatePasswordMiddleware } from '../src/adapters/http/password-validator.js';
import { PUBLISHED_PHRASES } from '../src/core/auth/published-phrases.js';

const VECTORS = JSON.parse(readFileSync(new URL('../../../test-vectors/password.json', import.meta.url), 'utf8'));

const STRONG = 'Tr0ub4dor&3Secure!';
const COMMON_ERROR = PASSWORD_MESSAGES.common;

describe('Password Policy Protector', () => {
  describe('shared vectors (test-vectors/password.json)', () => {
    for (const testCase of VECTORS.cases) {
      it(testCase.name, () => {
        if (testCase.setupError) {
          expect(() => validatePassword('Xk9$mQ2#vL5@wZ8!', testCase.context, testCase.options)).toThrow(/\[VibeShield\] password/);
          if (testCase.options) expect(() => validatePasswordMiddleware(testCase.options)).toThrow(/\[VibeShield\] password policy/);
          return;
        }
        const result = validatePassword(testCase.password, testCase.context, testCase.options);
        expect(result).toEqual(testCase.expected);
        expect(result.valid).toBe(testCase.accept);
        if (testCase.expectedReport !== undefined) {
          expect(generatePasswordPolicyReport(testCase.password, testCase.context, testCase.options)).toBe(testCase.expectedReport);
        }
      });
    }

    it('the embedded list matches the pinned hash', () => {
      const hash = createHash('sha256').update([...COMMON_PASSWORDS].sort().join('\n'), 'utf8').digest('hex');
      expect(hash).toBe(VECTORS.commonPasswordsSha256);
    });
  });

  describe('calculateShannonEntropy', () => {
    it('1. should return 0 for empty string', () => {
      expect(calculateShannonEntropy('')).toBe(0);
    });

    it('2. should return 0 for single repeated character', () => {
      expect(calculateShannonEntropy('aaaaa')).toBe(0);
    });

    it('3. should calculate correct entropy for simple mixed string', () => {
      // "ab" should have 1 bit of entropy per char
      expect(calculateShannonEntropy('ab')).toBe(1);
    });

    it('4. should calculate entropy for a diverse password', () => {
      const entropy = calculateShannonEntropy('P@ssw0rd123!');
      expect(entropy).toBeGreaterThan(3);
    });

    it('counts astral characters once (JWT-7)', () => {
      expect(calculateShannonEntropy('😀😁😂🤣')).toBe(2);
    });

    it('returns 0 for a non-string', () => {
      expect(calculateShannonEntropy(42 as any)).toBe(0);
    });
  });

  describe('validatePassword - Basic Validation & Length', () => {
    it('5. should fail with very_weak on empty password', () => {
      const result = validatePassword('');
      expect(result.valid).toBe(false);
      expect(result.score).toBe(0);
      expect(result.errors).toContain('Password cannot be empty');
      expect(result.strength).toBe('very_weak');
    });

    it('6. should fail if password exceeds 128 characters', () => {
      const longPassword = 'a'.repeat(129);
      const result = validatePassword(longPassword);
      expect(result.valid).toBe(false);
      expect(result.errors).toContain('Password length exceeds maximum limit of 128 characters');
    });

    it('7. should fail if password is shorter than default minLength (12)', () => {
      const result = validatePassword('Short1!');
      expect(result.valid).toBe(false);
      expect(result.errors).toContain('Password is too short (minimum 12 characters required)');
    });

    it('8. should respect custom minLength options', () => {
      expect(validatePassword('Kq7!vTx2', undefined, { minLength: 8 }).valid).toBe(true);
      expect(validatePassword('Kq7!vTx2').valid).toBe(false);
    });

    it('respects maxLength (G-24)', () => {
      const password = 'Kq7!vTx2Lm9#pWz4R';
      expect(validatePassword(password, undefined, { maxLength: 16 }).errors).toEqual([
        'Password length exceeds maximum limit of 16 characters',
      ]);
      expect(validatePassword(password, undefined, { maxLength: 17 }).valid).toBe(true);
    });

    it.each([[123456789012], [['x']], [{ a: 1 }], [null], [undefined], [true], [Symbol('p')], [() => STRONG]])(
      'rejects a non-string password without throwing (PW-3): %s',
      (value) => {
        const result = validatePassword(value as any);
        expect(result.valid).toBe(false);
        expect(result.errors).toEqual(['Password must be a string']);
        expect(result.score).toBe(0);
      },
    );
  });

  describe('validatePassword - options are validated (PW-5)', () => {
    it.each([[NaN], [0], [7], [129], [200], [12.5], ['12'], [Infinity], [null]])('rejects minLength %s', (minLength) => {
      expect(() => validatePassword(STRONG, undefined, { minLength: minLength as any })).toThrow();
    });

    it.each([[NaN], [11], [1025], [64.5], ['128']])('rejects maxLength %s', (maxLength) => {
      expect(() => validatePassword(STRONG, undefined, { minLength: 12, maxLength: maxLength as any })).toThrow();
    });

    it('rejects a non-boolean requireComplexity and unknown options', () => {
      expect(() => validatePassword(STRONG, undefined, { requireComplexity: 0 as any })).toThrow(TypeError);
      expect(() => validatePassword(STRONG, undefined, { minLenght: 4 } as any)).toThrow(TypeError);
      expect(() => validatePassword(STRONG, undefined, 'strict' as any)).toThrow(TypeError);
    });

    it('rejects a context that is not an object', () => {
      expect(() => validatePassword(STRONG, 'john' as any)).toThrow(TypeError);
    });

    it('whitespace-only and single-character passwords are invalid without complexity', () => {
      expect(validatePassword(' '.repeat(12), undefined, { requireComplexity: false }).valid).toBe(false);
      expect(validatePassword('a'.repeat(12), undefined, { requireComplexity: false }).valid).toBe(false);
    });
  });

  describe('validatePassword - Common Passwords (PW-1, R16)', () => {
    it('9. should fail for common password in list', () => {
      const result = validatePassword('password123');
      expect(result.valid).toBe(false);
      expect(result.errors).toContain(COMMON_ERROR);
    });

    it('10. should perform case-insensitive common password check', () => {
      const result = validatePassword('PASSWORD123');
      expect(result.valid).toBe(false);
      expect(result.errors).toContain(COMMON_ERROR);
    });

    it('11. the list holds well-known passwords and none of the old filler entries', () => {
      expect(COMMON_PASSWORDS.size).toBeGreaterThan(300);
      for (const known of ['123456', 'password', 'qwerty', 'letmein', 'iloveyou', 'welcome', 'admin', 'dragon', 'monkey', 'summer', '1q2w3e4r', 'trustno1']) {
        expect(COMMON_PASSWORDS.has(known)).toBe(true);
      }
      for (const junk of ['frosinone', 'salernitana', 'aufwiedersehen', '123456q', 'konnichiwa']) {
        expect(COMMON_PASSWORDS.has(junk)).toBe(false);
      }
      for (const entry of COMMON_PASSWORDS) expect(entry).toMatch(/^[a-z0-9]{3,}$/);
    });

    it.each([['Password123!'], ['P@ssw0rd1234'], ['Welcome2025!'], ['Qwertyuiop1!'], ['Admin@123456'], ['Summer2025!!']])(
      'rejects the decorated common password %s',
      (password) => {
        const result = validatePassword(password);
        expect(result.valid).toBe(false);
        expect(result.errors).toContain(COMMON_ERROR);
        expect(result.score).toBeLessThanOrEqual(10);
        expect(result.strength).toBe('very_weak');
      },
    );

    it('does not reject a strong password that merely contains a common word', () => {
      expect(validatePassword(STRONG).valid).toBe(true);
      expect(validatePassword('Plum-Tangle-Vortex-93').valid).toBe(true);
    });
  });

  describe('validatePassword - Complexity Groups', () => {
    const complexity = PASSWORD_MESSAGES.complexity;

    it('12. should fail if complexity requirement is unmet (only lowercase)', () => {
      const result = validatePassword('vkqmzwpxhgtbnr', undefined, { minLength: 12, requireComplexity: true });
      expect(result.valid).toBe(false);
      expect(result.errors).toContain(complexity);
    });

    it('13. should fail if complexity requirement is unmet (lowercase + uppercase)', () => {
      const result = validatePassword('VkqmZwpxHgtbNr', undefined, { minLength: 12, requireComplexity: true });
      expect(result.valid).toBe(false);
    });

    it('14. should pass complexity with lowercase + uppercase + digits', () => {
      expect(validatePassword('VkqmZwpx4gtbNr').valid).toBe(true);
    });

    it('15. should pass complexity with lowercase + uppercase + special', () => {
      expect(validatePassword('VkqmZwpx#gtbNr').valid).toBe(true);
    });

    it('16. should pass complexity with lowercase + digits + special', () => {
      expect(validatePassword('vkqm#wpx4gtbnr').valid).toBe(true);
    });

    it('17. should pass complexity with uppercase + digits + special', () => {
      expect(validatePassword('VKQM#WPX4GTBNR').valid).toBe(true);
    });

    it('18. should skip complexity validation if requireComplexity is false', () => {
      const result = validatePassword('vkqmzwpxhgtbnr', undefined, { minLength: 12, requireComplexity: false });
      expect(result.valid).toBe(true);
    });

    it('classifies non-ASCII digits and letters (G-24)', () => {
      expect(validatePassword('Vkqmzwpxhgt١').valid).toBe(true);
      expect(validatePassword('жъщйфывбюэзґ').errors).toContain(complexity);
      expect(validatePassword('ЖъщйФывбюЭ7ґ').valid).toBe(true);
    });
  });

  describe('validatePassword - Context Leak Checks (PW-4)', () => {
    const context = {
      username: 'john_doe',
      firstName: 'John',
      lastName: 'Doering',
      email: 'john.doe@example.com',
      birthDate: '1990-05-15',
    };

    it('19. should fail if password contains username', () => {
      const result = validatePassword('Passjohn_doe123!', context);
      expect(result.valid).toBe(false);
      expect(result.errors.some((e) => e.includes('username'))).toBe(true);
    });

    it('20. should fail if password contains firstName', () => {
      const result = validatePassword('Kq7!john-Tx2vLm', context);
      expect(result.valid).toBe(false);
      expect(result.errors.some((e) => e.includes('firstName'))).toBe(true);
    });

    it('21. should fail if password contains lastName', () => {
      const result = validatePassword('Kq7!doering-Tx2v', context);
      expect(result.valid).toBe(false);
      expect(result.errors.some((e) => e.includes('lastName'))).toBe(true);
    });

    it('22. should fail if password contains the e-mail local part', () => {
      const result = validatePassword('Kq7!zoey.k-Tx2vLm', { email: 'zoey.k@example.com' });
      expect(result.errors).toEqual(['Password contains predictable user context information: email']);
    });

    it('23. should fail if password contains the birth year', () => {
      const result = validatePassword('Kq7!vTx2-1990-Lm', context);
      expect(result.valid).toBe(false);
      expect(result.errors.some((e) => e.includes('birthDate'))).toBe(true);
    });

    it('24. should ignore short username context (less than 4 chars)', () => {
      expect(validatePassword('Kq7!jdo-Tx2vLm9', { username: 'jdo' }).valid).toBe(true);
    });

    it('25. ignores the e-mail domain and TLD', () => {
      expect(validatePassword('Overcoming-Fear7!', { email: 'zoe@mail.com' }).valid).toBe(true);
      expect(validatePassword('Kq7!zanzibar-Tx2', { email: 'ab.cd@zanzibar.com' }).valid).toBe(true);
    });

    it('26. ignores two-digit date fragments', () => {
      expect(validatePassword('Kq7!vTx2-15-Lm9#', { birthDate: '1990-05-15' }).valid).toBe(true);
    });

    it('catches separators, leetspeak, reversal and numeric usernames', () => {
      const leak = ['Password contains predictable user context information: username'];
      expect(validatePassword('JDoe-2025-xyzK!', { username: 'j.doe' }).errors).toEqual(leak);
      expect(validatePassword('4lice-2025-xyzK!', { username: 'alice' }).errors).toEqual(leak);
      expect(validatePassword('okibu-2025-xyzK!', { username: 'ubiko' }).errors).toEqual(leak);
      expect(validatePassword('Zk-90417-xyzK!w', { username: 90417 }).errors).toEqual(leak);
    });

    it('never puts the context value or the password into the message', () => {
      const result = validatePassword('Kq7!zanzibar-Tx2v', { username: 'Zanzibar' });
      expect(JSON.stringify(result).toLowerCase()).not.toContain('zanzibar');
    });
  });

  describe('validatePassword - Repetitive and Sequential Checks (R17)', () => {
    const patterns = PASSWORD_MESSAGES.patterns;

    it('27. should warn on repetitive characters', () => {
      const result = validatePassword('Kq7!vTaaax2Lm9');
      expect(result.valid).toBe(true);
      expect(result.warnings).toEqual(['Password contains repetitive characters']);
    });

    it('28. should warn on sequential characters (ascending)', () => {
      const result = validatePassword('Kq7!vTxyz2Lm9#');
      expect(result.valid).toBe(true);
      expect(result.warnings).toEqual(['Password contains sequential characters']);
    });

    it('29. should warn on sequential characters (descending)', () => {
      const result = validatePassword('Kq7!vT321x2Lm#');
      expect(result.warnings).toEqual(['Password contains sequential characters']);
    });

    it('30. should not warn if no sequential/repetitive characters exist', () => {
      const result = validatePassword('Ab1Cd2Ef3Gh4');
      expect(result.warnings.length).toBe(0);
    });

    it.each([['Aaaaaaaaaaa1'], ['Aa1Aa1Aa1Aa1'], ['Abcd1234!!!xyz'], ['Abc123xyz!!!'], ['Abcdefghijkl1234'], ['1qaz2wsx3edc!Q'], ['Kq7!-asdfgh-Tx2']])(
      'rejects %s: repetition and sequences are errors, not warnings',
      (password) => {
        const result = validatePassword(password);
        expect(result.valid).toBe(false);
        expect(result.strength === 'weak' || result.strength === 'very_weak').toBe(true);
      },
    );

    it('names the reason', () => {
      expect(validatePassword('Kq7!vTx2-fedcba').errors).toContain(patterns);
      expect(validatePassword('Kq7!vTKq7!vTKq').errors).toEqual([PASSWORD_MESSAGES.repeatedUnit]);
      expect(validatePassword('Zaaaaaaa1!bZ').errors).toContain(PASSWORD_MESSAGES.dominant);
    });

    it('the R17 example keeps its warnings and is no longer "very_strong"', () => {
      const result = validatePassword('Xaaa9!kLmQwz7#');
      expect(result.warnings).toHaveLength(2);
      expect(result.score).toBeLessThan(60);
    });
  });

  describe('validatePassword - Strength Scoring & Classification', () => {
    it('31. should calculate appropriate score and very_strong strength', () => {
      const result = validatePassword(STRONG);
      expect(result.score).toBeGreaterThanOrEqual(80);
      expect(result.strength).toBe('very_strong');
    });

    it('32. should score common passwords very low', () => {
      const result = validatePassword('password123');
      expect(result.score).toBeLessThanOrEqual(10);
    });

    it('33. should apply penalty for context leak', () => {
      const context = { username: 'zanzi_bar' };
      const withLeak = validatePassword('zanzi_barKq7!vTx', context);
      const withoutLeak = validatePassword('zanzi_barKq7!vTx', undefined);
      expect(withLeak.score).toBeLessThan(withoutLeak.score);
    });

    it('34. should apply penalty for repetitive characters', () => {
      const withRep = validatePassword('Kq7!vTaaax2Lm9');
      const withoutRep = validatePassword('Kq7!vTabax2Lm9');
      expect(withRep.score).toBeLessThan(withoutRep.score);
    });

    it('a rejected password is never labelled medium or stronger (PW-1, E4)', () => {
      for (const testCase of VECTORS.cases) {
        if (testCase.setupError || testCase.expected.valid) continue;
        expect(testCase.expected.score).toBeLessThan(40);
        expect(['very_weak', 'weak']).toContain(testCase.expected.strength);
      }
    });

    it('the score grows with length instead of saturating at 10 characters', () => {
      const scores = ['Kq7!vTx2Lm9#', 'Kq7!vTx2Lm9#pW', 'Kq7!vTx2Lm9#pWz4', 'Kq7!vTx2Lm9#pWz4Rb'].map((p) => validatePassword(p).score);
      expect(scores).toEqual([...scores].sort((a, b) => a - b));
      expect(new Set(scores).size).toBe(scores.length);
    });

    it('reports estimated bits as length x log2(pool) (PW-6)', () => {
      const result = validatePassword('Xk9$mQ2#vL5@wZ8!');
      expect(result.estimatedBits).toBe(Math.floor(16 * Math.log2(95)));
    });
  });

  describe('generatePasswordPolicyReport (E4, PW-6)', () => {
    it('35. should generate a report string with the verdict', () => {
      const accepted = generatePasswordPolicyReport(STRONG);
      expect(accepted).toContain('✅ ACCEPTED');
      expect(accepted).toContain('Strength Score:');
      expect(accepted).toContain('Errors: None');
      expect(accepted).toContain('Warnings: None');

      const rejected = generatePasswordPolicyReport('123456');
      expect(rejected).toContain('❌ REJECTED');
      expect(rejected).toContain('Errors:\n  - ');
    });

    it('does not contradict itself: a rejected password is never reported as strong', () => {
      const context = { username: 'john_doe' };
      for (const password of ['Securejohn_doe12!', 'abcdefghijklmnop', 'Abcd1234!!!xyz', 'Password123!']) {
        const report = generatePasswordPolicyReport(password, context);
        expect(report).toContain('❌ REJECTED');
        expect(report).toContain('Validation Status: Fail');
        expect(report).toMatch(/\((VERY WEAK|WEAK)\)/);
      }
    });

    it('labels the units correctly and never prints the password', () => {
      const report = generatePasswordPolicyReport('Xk9$mQ2#vL5@wZ8!');
      expect(report).toContain('bits per character');
      expect(report).toMatch(/Estimated Strength: \d+ bits/);
      expect(report).not.toContain('Xk9$mQ2#vL5@wZ8!');
    });

    it('accepts policy options', () => {
      expect(generatePasswordPolicyReport('Kq7!vTx2', undefined, { minLength: 8 })).toContain('✅ ACCEPTED');
    });
  });

  describe('linear time', () => {
    it('does not analyse input beyond maxLength', () => {
      const before = performance.now();
      for (const size of [100_000, 1_000_000]) {
        expect(validatePassword('aB1!'.repeat(size / 4)).errors).toEqual(['Password length exceeds maximum limit of 128 characters']);
        expect(validatePassword('😀'.repeat(size / 2)).valid).toBe(false);
      }
      expect(performance.now() - before).toBeLessThan(200);
    });

    it('handles hostile input at the largest maxLength quickly', () => {
      const hostile = ['password'.repeat(128), 'pass'.repeat(256), 'a1'.repeat(512), '1qaz2wsx'.repeat(128), 'aB3!xK9$'.repeat(128)];
      const before = performance.now();
      for (const password of hostile) validatePassword(password, { username: 'pass'.repeat(200) }, { maxLength: 1024 });
      expect(performance.now() - before).toBeLessThan(1000);
    });
  });

  describe('review findings', () => {
    const CORPUS: string[] = JSON.parse(readFileSync(new URL('../../../test-vectors/weak-corpus.json', import.meta.url), 'utf8')).passwords;
    const KNOWN_ACCEPTED = new Set<string>(VECTORS.weakCorpusAccepted);

    /** Deterministic generator (mulberry32). */
    function seeded(seed: number): (bound: number) => number {
      let state = seed >>> 0;
      return (bound) => {
        state = (state + 0x6d2b79f5) >>> 0;
        let t = state;
        t = Math.imul(t ^ (t >>> 15), t | 1);
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
        return ((t ^ (t >>> 14)) >>> 0) % bound;
      };
    }
    const LOWER = 'abcdefghijklmnopqrstuvwxyz';
    const DIGITS = '0123456789';
    const PUNCTUATION = '!@#$%^&*()-_=+[]{};:,.<>?/';
    const draw = (alphabet: string, length: number, next: (bound: number) => number): string =>
      Array.from({ length }, () => alphabet[next(alphabet.length)]).join('');

    it('rejects the weak corpus except for the pinned known limits (below 1%)', () => {
      expect(CORPUS.length).toBeGreaterThan(700);
      const accepted = CORPUS.filter((password) => validatePassword(password).valid);
      expect(accepted.sort()).toEqual([...KNOWN_ACCEPTED].sort());
      expect(accepted.length / CORPUS.length).toBeLessThan(0.01);
    });

    it('H3: padding a weak password with up to three random characters never makes it valid', () => {
      const next = seeded(4242);
      const alphabet = LOWER + LOWER.toUpperCase() + DIGITS + PUNCTUATION;
      const rescued: string[] = [];
      for (const password of CORPUS) {
        if (KNOWN_ACCEPTED.has(password)) continue;
        for (let round = 0; round < 6; round++) {
          const padding = draw(alphabet, 1 + next(3), next);
          const candidate = round % 2 === 0 ? password + padding : padding + password;
          if (validatePassword(candidate).valid) rescued.push(candidate);
        }
      }
      expect(rescued).toEqual([]);
    });

    it.each([['Summer2025!!x'], ['ThePassword123!'], ['BigPassword2024!'], ['Password4ever!!'], ['NotPassword123!'], ['Admin@2468#97'], ['Dragon2025#?=+']])(
      'H3: %s is as common as its base word',
      (password) => {
        const result = validatePassword(password);
        expect(result.errors).toContain(COMMON_ERROR);
        expect(result.strength).toBe('very_weak');
      },
    );

    it.each([['Zaq12wsxCde3'], ['1qazXSW@3edc'], ['ZAQ!2wsxCDE#'], ['!@#$%^&*()Aa1'], ['qpwoeirutyQ1!'], ['azsxdcfvgbhn1A'], ['A1s2d3f4g5h6!'], ['1A2b3C4d5E6f!']])(
      'M4: keyboard walk %s is rejected',
      (password) => {
        expect(validatePassword(password).errors).toContain(PASSWORD_MESSAGES.patterns);
      },
    );

    it.each([
      ['zero-width split', 'pa\u200bss\u200bwo\u200brd\u200b123!A'],
      ['dotted', 'P.a.s.s.w.o.r.d.1'],
      ['NFC accent', 'P\u00e1ssword123!'],
      ['NFD accent', 'Pa\u0301ssword123!'],
      ['fullwidth', '\uff30\uff41\uff53\uff53\uff57\uff4f\uff52\uff44123!'],
      ['Turkish capital dotted I', 'İSTANBUL1453!a'],
    ])('M5: disguised common password (%s) is rejected', (_name, password) => {
      expect(validatePassword(password).errors).toContain(COMMON_ERROR);
    });

    it('M5: NFC and NFD spellings get the same verdict and invisible characters do not add length', () => {
      for (const password of ['Zo\u00eb-Kq7!vTx2Lm', 'Cr\u00e8me-Br\u00fbl\u00e9e-7391', 'P\u00e1ssword123!']) {
        const nfc = validatePassword(password.normalize('NFC'));
        const nfd = validatePassword(password.normalize('NFD'));
        expect(nfd.valid).toBe(nfc.valid);
        expect(nfd.errors).toEqual(nfc.errors);
      }
      expect(validatePassword('Kq7!vTx2\u200b\u200b\u200b\u200b').errors).toContain('Password is too short (minimum 12 characters required)');
    });

    it('L1a: characters outside the frozen tables are plain "other" characters', () => {
      // U+1C89 (Unicode 16) ve atanmamış U+0378: tablo dışı, iki dilde de aynı sınıf.
      for (const ch of ['\u1c89', '\u0378', '\ua7cb']) {
        const result = validatePassword(`Kq7vTx2Lm9p${ch}`);
        expect(result.valid).toBe(true);
        expect(validatePassword(`kqvtxlmpwzrb${ch}`).errors).toContain(PASSWORD_MESSAGES.complexity);
      }
    });

    it('M6: context comparison folds accents and Turkish letters on both sides', () => {
      const leak = (field: string) => [`Password contains predictable user context information: ${field}`];
      expect(validatePassword('Kq7!alice-Tx2vLm', { username: '@alice' }).errors).toEqual(leak('username'));
      expect(validatePassword('Kq7!jose-Tx2vLm9', { name: 'José Müller' }).errors).toEqual(leak('name'));
      expect(validatePassword('Kq7!Müller-Tx2vL', { name: 'Jose Muller' }).errors).toEqual(leak('name'));
      expect(validatePassword('Kq7!ışık-Tx2vLm9', { name: 'IŞIK' }).errors).toEqual(leak('name'));
      expect(validatePassword('Kq7!ISIK-Tx2vLm9', { name: 'ışık' }).errors).toEqual(leak('name'));
    });

    it('M6: unusable context values throw, null and undefined are skipped, integers are text', () => {
      for (const value of [['alice'], { a: 1 }, true, 1.5, NaN, Symbol('x'), () => 'alice', 2 ** 60]) {
        expect(() => validatePassword(STRONG, { username: value })).toThrow(TypeError);
      }
      expect(validatePassword(STRONG, { username: null, email: undefined }).valid).toBe(true);
      expect(validatePassword('Zk-90417-xyzK!w', { username: 90417.0 }).valid).toBe(false);
    });

    it('L1b: context errors come in field-name order, whatever the insertion order', () => {
      const a = validatePassword('zeta-Kq7!vTx2-alfa', { zeta: 'zeta', 10: 'alfa', alfa: 'alfa' });
      const b = validatePassword('zeta-Kq7!vTx2-alfa', { alfa: 'alfa', zeta: 'zeta', 10: 'alfa' });
      expect(a.errors).toEqual(b.errors);
      expect(a.errors.map((error) => error.split(': ')[1])).toEqual(['10', 'alfa', 'zeta']);
    });

    it('H2: a huge context value costs no more than a short one', () => {
      const huge = { username: 'ab '.repeat(350_000), email: `${'x'.repeat(1_000_000)}@example.com`, name: 'é'.repeat(1_000_000) };
      const before = performance.now();
      for (let i = 0; i < 20; i++) validatePassword('Kq7!vTx2Lm9#pWz4', huge);
      expect(performance.now() - before).toBeLessThan(1000);
    });

    it('published passphrases are rejected in every usual spelling, with the common-password reason', () => {
      const capitalise = (phrase: string) => phrase.replace(/(^| )(\S)/g, (_m, space, letter) => space + letter.toUpperCase());
      for (const phrase of PUBLISHED_PHRASES) {
        const spellings = [phrase, phrase.replace(/ /g, '-'), phrase.replace(/ /g, '_'), capitalise(phrase).replace(/ /g, ''), `${capitalise(phrase)} 2024!`, phrase.toUpperCase(), phrase.normalize('NFD')];
        for (const password of spellings) {
          const result = validatePassword(password, undefined, { maxLength: 256 });
          expect(result.valid).toBe(false);
          if ([...password].length >= 12) expect(result.errors).toContain(COMMON_ERROR);
        }
      }
      expect(validatePassword('correct horse battery staple').strength).toBe('very_weak');
    });

    it('M7: from passphraseMinLength on, composition rules are waived', () => {
      expect(validatePassword('plum tangle vortex harbor').valid).toBe(true);
      expect(validatePassword('plumtanglevortexhar').errors).toEqual([PASSWORD_MESSAGES.complexity]);
      expect(validatePassword('plumtanglevortex', undefined, { passphraseMinLength: 16 }).valid).toBe(true);
      expect(validatePassword('plum tangle vortex harbor', undefined, { passphraseMinLength: 30 }).valid).toBe(false);
      // Uzunluk diğer kuralları kaldırmaz.
      expect(validatePassword('passwordpasswordpassword').valid).toBe(false);
      expect(validatePassword('abcdefghijklmnopqrstuvwxyz').valid).toBe(false);
      expect(validatePassword('aaaaaaaaaaaaaaaaaaaaaaaaaa').valid).toBe(false);
    });

    it('M7: random four-to-six-word passphrases are accepted', () => {
      const words = ['plum', 'tangle', 'vortex', 'harbor', 'lantern', 'quartz', 'meadow', 'copper', 'thistle', 'barley', 'cinder', 'orbit', 'velvet', 'gravel', 'maple', 'ember', 'tundra', 'pebble', 'walnut', 'saffron'];
      const next = seeded(99);
      for (let i = 0; i < 2000; i++) {
        const count = 4 + next(3);
        const phrase = Array.from({ length: count }, () => words[next(words.length)]).join(['-', ' ', '.'][next(3)]);
        if (new Set(phrase.split(/[-. ]/)).size < 3) continue;
        expect(validatePassword(phrase).errors).toEqual([]);
      }
    });

    it.each([[100], ['x'], [11], [1025]])('rejects passphraseMinLength %s when it is out of range for minLength 12', (value) => {
      if (value === 100) expect(validatePassword(STRONG, undefined, { passphraseMinLength: 100 }).valid).toBe(true);
      else expect(() => validatePassword(STRONG, undefined, { passphraseMinLength: value as any })).toThrow();
    });

    it('L2: an accepted password is never labelled weak', () => {
      for (const testCase of VECTORS.cases) {
        if (testCase.setupError || !testCase.expected.valid) continue;
        expect(testCase.expected.score).toBeGreaterThanOrEqual(40);
        expect(['medium', 'strong', 'very_strong']).toContain(testCase.expected.strength);
      }
      const warned = validatePassword('Xaaa9!kLmQw#');
      expect(warned.valid).toBe(true);
      expect(warned.warnings).toHaveLength(2);
      expect(warned.strength).toBe('medium');
    });

    it('L3: symbols are not read as digit-only list entries, and two short runs are only a warning', () => {
      expect(validatePassword('Kq7vTx2Lm9pW!!!').errors).toEqual([]);
      const twoRuns = validatePassword('Kq7aaaTx2bbb');
      expect(twoRuns.valid).toBe(true);
      expect(twoRuns.warnings).toEqual([PASSWORD_MESSAGES.repetitiveWarning]);
    });

    it('word and date rules: a name or a date with decoration is rejected, generator output is not', () => {
      for (const password of ['Elizabeth123!', 'JohnSmith123!', 'John.Smith1!', 'HelloWorld123!', 'Cumhuriyet1923!', 'Zanzibar#2931!']) {
        expect(validatePassword(password).valid).toBe(false);
      }
      for (const password of ['01011990Aa!!', '01/01/1990Aa', '1990-01-01Aa!', '19901990Aa!!', '29101923Aa!!']) {
        expect(validatePassword(password).errors).toContain(PASSWORD_MESSAGES.dateBased);
      }
      const next = seeded(20261201);
      const all = LOWER + LOWER.toUpperCase() + DIGITS + PUNCTUATION;
      let rejected12 = 0;
      const rejected16: string[] = [];
      for (let i = 0; i < 20000; i++) {
        const twelve = validatePassword(draw(all, 12, next), undefined, { requireComplexity: false });
        if (!twelve.valid) rejected12++;
        const sixteenText = draw(all, 16, next);
        const sixteen = validatePassword(sixteenText, undefined, { requireComplexity: false });
        if (!sixteen.valid) rejected16.push(sixteenText);
      }
      // 12 karakterlik rastgele parolalarda kabul edilen yanlış ret oranı: binde birin altında.
      expect(rejected12).toBeLessThan(20);
      expect(rejected16).toEqual([]);
    });
  });

  describe('validatePasswordMiddleware - Express mode', () => {
    function createRes() {
      const res: any = {
        statusCode: 200,
        body: undefined,
        status(code: number) {
          res.statusCode = code;
          return res;
        },
        json(data: any) {
          res.body = data;
          return res;
        },
      };
      return res;
    }

    function run(middleware: any, body: unknown) {
      const res = createRes();
      const nextCalls: unknown[][] = [];
      middleware({ body }, res, (...args: unknown[]) => nextCalls.push(args));
      return { res, nextCalls };
    }

    it('36. should behave as Express middleware: allow valid passwords', () => {
      const { res, nextCalls } = run(validatePasswordMiddleware(), { password: STRONG, username: 'john' });
      expect(nextCalls).toEqual([[]]);
      expect(res.body).toBeUndefined();
    });

    it('37. should behave as Express middleware: block invalid passwords', () => {
      const { res, nextCalls } = run(validatePasswordMiddleware(), { password: '123', username: 'john' });
      expect(nextCalls).toEqual([]);
      expect(res.statusCode).toBe(400);
      expect(res.body.error).toBe('Bad Request');
      expect(res.body.details.valid).toBe(false);
    });

    it('takes the context from the request fields; a client-supplied context is ignored (PW-2)', () => {
      const middleware = validatePasswordMiddleware();
      const body = { username: 'ubiko', password: 'Ubiko-2025-xyzK!' };
      expect(run(middleware, body).res.statusCode).toBe(400);
      for (const context of [{ x: 1 }, {}, { username: 'bob' }, 'none', null, []]) {
        const { res, nextCalls } = run(middleware, { ...body, context });
        expect(res.statusCode).toBe(400);
        expect(nextCalls).toEqual([]);
        expect(res.body.details.errors).toEqual(['Password contains predictable user context information: username']);
      }
    });

    it('checks the default context fields username, email and name', () => {
      const middleware = validatePasswordMiddleware();
      expect(run(middleware, { email: 'zoey.k@example.com', password: 'Kq7!zoey-Tx2vLm' }).res.statusCode).toBe(400);
      expect(run(middleware, { name: 'Quixley Smith', password: 'Kq7!quixley-Tx2' }).res.statusCode).toBe(400);
      expect(run(middleware, { nickname: 'quixley', password: 'Kq7!quixley-Tx2' }).nextCalls).toEqual([[]]);
    });

    it('supports contextFields and a custom password field (PW-6)', () => {
      const middleware = validatePasswordMiddleware({ field: 'newPassword', contextFields: ['login', 'nickname'] });
      expect(run(middleware, { newPassword: STRONG }).nextCalls).toEqual([[]]);
      expect(run(middleware, { password: STRONG }).res.statusCode).toBe(400);
      expect(run(middleware, { newPassword: 'Kq7!quixley-Tx2', nickname: 'quixley' }).res.body.details.errors).toEqual([
        'Password contains predictable user context information: nickname',
      ]);
      expect(run(middleware, { newPassword: 'Kq7!quixley-Tx2', username: 'quixley' }).nextCalls).toEqual([[]]);
    });

    it('accepts a URL-encoded body parsed by express.urlencoded (PW-6)', () => {
      const parsed = Object.fromEntries(new URLSearchParams(`password=${encodeURIComponent(STRONG)}&username=john`));
      expect(run(validatePasswordMiddleware(), parsed).nextCalls).toEqual([[]]);
    });

    it.each([
      ['a number', { password: 123456789012 }],
      ['an array', { password: ['x'] }],
      ['an object', { password: { $ne: '' } }],
      ['null', { password: null }],
      ['missing', { username: 'john' }],
      ['a numeric username', { password: 'Zk-90417-xyzK!w', username: 90417 }],
    ])('answers 400 when the password is %s (PW-3)', (_name, body) => {
      const { res, nextCalls } = run(validatePasswordMiddleware(), body);
      expect(res.statusCode).toBe(400);
      expect(nextCalls).toEqual([]);
    });

    it.each([[undefined], [null], ['password=x'], [[{ password: STRONG }]], [42], [new Map([['password', STRONG]])]])(
      'answers 400 when req.body is %s',
      (body) => {
        const { res, nextCalls } = run(validatePasswordMiddleware(), body);
        expect(res.statusCode).toBe(400);
        expect(res.body.error).toBe('Bad Request');
        expect(nextCalls).toEqual([]);
      },
    );

    it('ignores inherited properties of the body', () => {
      const body = Object.create({ password: STRONG });
      expect(run(validatePasswordMiddleware(), body).res.statusCode).toBe(400);
    });

    it('never echoes the submitted password', () => {
      const { res } = run(validatePasswordMiddleware(), { password: 'Zanzibar-123', username: 'zanzibar' });
      expect(JSON.stringify(res.body).toLowerCase()).not.toContain('zanzibar');
    });

    it('passes the error to next(err) when res is not usable (PW-6)', () => {
      const middleware = validatePasswordMiddleware();
      for (const res of [undefined, null, {}, { status: () => undefined }]) {
        const nextCalls: any[][] = [];
        middleware({ body: { password: '123' } }, res, (...args: unknown[]) => nextCalls.push(args));
        expect(nextCalls).toHaveLength(1);
        expect(nextCalls[0][0]).toBeInstanceOf(Error);
        expect(nextCalls[0][0].status).toBe(400);
      }
      const valid: any[][] = [];
      middleware({ body: { password: STRONG } }, undefined, (...args: unknown[]) => valid.push(args));
      expect(valid).toEqual([[]]);
    });

    it('throws instead of silently passing when neither res nor next is usable', () => {
      const middleware = validatePasswordMiddleware();
      expect(() => middleware({ body: { password: '123' } })).toThrow(/Password does not meet/);
      expect(() => middleware(undefined)).toThrow();
    });
  });

  describe('validatePasswordMiddleware - Next.js route handler mode', () => {
    const URL_ = 'https://app.test/api/register';

    function jsonRequest(body: unknown, contentType = 'application/json'): Request {
      return new Request(URL_, { method: 'POST', headers: { 'content-type': contentType }, body: JSON.stringify(body) });
    }

    function wrap(options?: Parameters<typeof validatePasswordMiddleware>[0]) {
      const calls: Request[] = [];
      const handler = async (req: Request) => {
        calls.push(req);
        return Response.json({ ok: true, body: await req.text() });
      };
      return { calls, wrapped: validatePasswordMiddleware(options)(handler) as (req: any, ...args: any[]) => Promise<Response> };
    }

    it('38. should behave as Next.js route wrapper: allow valid passwords', async () => {
      const { calls, wrapped } = wrap();
      const response = await wrapped(jsonRequest({ password: STRONG }));
      expect(response.status).toBe(200);
      expect(calls).toHaveLength(1);
      // İşleyici gövdeyi hâlâ okuyabilmeli.
      expect((await response.json()).body).toBe(JSON.stringify({ password: STRONG }));
    });

    it('39. should behave as Next.js route wrapper: block invalid passwords', async () => {
      const { calls, wrapped } = wrap();
      const response = await wrapped(jsonRequest({ password: '123' }));
      expect(response).toBeInstanceOf(Response);
      expect(response.status).toBe(400);
      const body = await response.json();
      expect(body.error).toBe('Bad Request');
      expect(body.message).toBe('Password does not meet security requirements');
      expect(calls).toHaveLength(0);
    });

    it('ignores a client-supplied context (PW-2)', async () => {
      const { calls, wrapped } = wrap();
      const response = await wrapped(jsonRequest({ username: 'ubiko', password: 'Ubiko-2025-xyzK!', context: { x: 1 } }));
      expect(response.status).toBe(400);
      expect(calls).toHaveLength(0);
    });

    it.each([
      ['null', 'null'],
      ['an array', '[1,2]'],
      ['a string', '"password"'],
      ['a number', '42'],
      ['malformed JSON', '{"password":'],
      ['empty', ''],
      ['a numeric password', '{"password":123456789012}'],
      ['an array password', '{"password":["x"]}'],
    ])('answers 400 for a body that is %s (PW-3)', async (_name, raw) => {
      const { calls, wrapped } = wrap();
      const response = await wrapped(new Request(URL_, { method: 'POST', headers: { 'content-type': 'application/json' }, body: raw }));
      expect(response.status).toBe(400);
      expect((await response.json()).error).toBe('Bad Request');
      expect(calls).toHaveLength(0);
    });

    it('answers 400 for a GET without a body and for a request that cannot be read', async () => {
      const { calls, wrapped } = wrap();
      expect((await wrapped(new Request(URL_))).status).toBe(400);
      expect((await wrapped(undefined)).status).toBe(400);
      expect((await wrapped({ json: async () => ({ password: STRONG }) })).status).toBe(400);
      const consumed = jsonRequest({ password: STRONG });
      await consumed.text();
      expect((await wrapped(consumed)).status).toBe(400);
      expect(calls).toHaveLength(0);
    });

    it('supports URL-encoded forms and a custom field (PW-6)', async () => {
      const form = (fields: Record<string, string>) =>
        new Request(URL_, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded; charset=UTF-8' },
          body: new URLSearchParams(fields).toString(),
        });
      const { calls, wrapped } = wrap();
      expect((await wrapped(form({ password: STRONG, username: 'john' }))).status).toBe(200);
      expect((await wrapped(form({ password: 'Kq7!john-Tx2vLm', username: 'john' }))).status).toBe(400);
      expect((await wrapped(form({ password: 'short' }))).status).toBe(400);
      expect(calls).toHaveLength(1);

      const custom = wrap({ field: 'newPassword' });
      expect((await custom.wrapped(form({ newPassword: STRONG }))).status).toBe(200);
      expect((await custom.wrapped(jsonRequest({ newPassword: STRONG }))).status).toBe(200);
      expect((await custom.wrapped(jsonRequest({ password: STRONG }))).status).toBe(400);
    });

    it('rejects a duplicated form field', async () => {
      const { wrapped } = wrap();
      const response = await wrapped(
        new Request(URL_, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: `password=${encodeURIComponent(STRONG)}&password=x`,
        }),
      );
      expect(response.status).toBe(400);
    });

    it('validates JSON sent with another content type instead of skipping it', async () => {
      const { calls, wrapped } = wrap();
      expect((await wrapped(jsonRequest({ password: '123' }, 'text/plain'))).status).toBe(400);
      expect((await wrapped(jsonRequest({ password: STRONG }, 'text/plain'))).status).toBe(200);
      expect(calls).toHaveLength(1);
    });

    it('passes extra arguments (route context) to the handler', async () => {
      const seen: unknown[] = [];
      const wrapped = validatePasswordMiddleware()(async (_req: Request, context: unknown) => {
        seen.push(context);
        return new Response('ok');
      }) as (req: Request, context: unknown) => Promise<Response>;
      await wrapped(jsonRequest({ password: STRONG }), { params: { id: '1' } });
      expect(seen).toEqual([{ params: { id: '1' } }]);
    });
  });

  describe('validatePasswordMiddleware - review findings', () => {
    const URL_ = 'https://app.test/api/register';
    const handlerCalls: string[] = [];
    const wrapped = validatePasswordMiddleware()(async (req: Request) => {
      handlerCalls.push(await req.text());
      return new Response('ok');
    }) as (req: Request) => Promise<Response>;
    const post = (body: string, contentType: string) =>
      wrapped(new Request(URL_, { method: 'POST', headers: { 'content-type': contentType }, body }));

    it('H1: a form-typed body that is really JSON is rejected instead of being validated as a form', async () => {
      handlerCalls.length = 0;
      const smuggled = JSON.stringify({ password: '123456', username: 'alice', x: `=&password=${encodeURIComponent(STRONG)}&y=` });
      for (const body of [smuggled, ` \n\t${smuggled}`, `\ufeff${smuggled}`, `[${smuggled}]`]) {
        for (const type of ['application/x-www-form-urlencoded', 'application/x-www-form-urlencoded; charset=utf-8', 'APPLICATION/X-WWW-FORM-URLENCODED']) {
          expect((await post(body, type)).status).toBe(400);
        }
      }
      expect(handlerCalls).toEqual([]);
    });

    it('H1: a JSON-typed body that is a form, and JSON that is not an object, are rejected', async () => {
      handlerCalls.length = 0;
      expect((await post(`password=${encodeURIComponent(STRONG)}`, 'application/json')).status).toBe(400);
      expect((await post(JSON.stringify([{ password: STRONG }]), 'application/json')).status).toBe(400);
      expect(handlerCalls).toEqual([]);
    });

    it('L1e: a UTF-8 BOM is removed before the body is classified', async () => {
      const bom = new Uint8Array([0xef, 0xbb, 0xbf]);
      const json = new TextEncoder().encode(JSON.stringify({ password: STRONG }));
      const body = new Uint8Array([...bom, ...json]);
      const response = await wrapped(new Request(URL_, { method: 'POST', headers: { 'content-type': 'application/json' }, body }));
      expect(response.status).toBe(200);
      expect(parseRequestBody(`\ufeff{"password":"x"}`, 'application/json')).toEqual({ password: 'x' });
      expect(parseRequestBody(`\ufeff{"password":"x"}`, 'application/x-www-form-urlencoded')).toBeUndefined();
      expect(parseRequestBody(`\ufeffpassword=x`, 'application/x-www-form-urlencoded')).toEqual({ password: 'x' });
    });

    it('form bodies use & as the only separator', () => {
      expect(parseRequestBody('password=a;b&username=c', 'application/x-www-form-urlencoded')).toEqual({ password: 'a;b', username: 'c' });
    });

    it('M6: a context field with an unusable type is a 400, not a silently skipped check', async () => {
      handlerCalls.length = 0;
      for (const username of [['alice'], { name: 'alice' }, true, 1.5]) {
        const response = await post(JSON.stringify({ password: 'Ubiko-2025-xyzK!', username }), 'application/json');
        expect(response.status).toBe(400);
        expect((await response.json()).message).toBe('Request fields used for the password check must be strings');
      }
      const duplicated = await post(`password=${encodeURIComponent('Ubiko-2025-xyzK!')}&username=bob&username=alice`, 'application/x-www-form-urlencoded');
      expect(duplicated.status).toBe(400);
      expect(handlerCalls).toEqual([]);
      const express = validatePasswordMiddleware();
      let status = 0;
      const next: unknown[][] = [];
      express({ body: { password: 'Ubiko-2025-xyzK!', username: ['alice'] } }, { status: (code: number) => ((status = code), { json: () => undefined }) }, (...args: unknown[]) => next.push(args));
      expect(status).toBe(400);
      expect(next).toEqual([]);
    });

    it('H2: megabyte-sized context fields are handled in constant time', async () => {
      const body = JSON.stringify({ password: STRONG, username: 'ab '.repeat(350_000), email: `${'x'.repeat(1_000_000)}@example.com`, name: 'q'.repeat(1_000_000) });
      await post(body, 'application/json');
      const before = performance.now();
      for (let i = 0; i < 5; i++) expect((await post(body, 'application/json')).status).toBe(200);
      const elapsed = performance.now() - before;
      const small = JSON.stringify({ password: STRONG, username: 'ab', email: 'x@example.com', name: 'q' });
      const reference = performance.now();
      for (let i = 0; i < 5; i++) await post(small, 'application/json');
      // Süre gövdeyi okuyup ayrıştırmaya gider; parola denetimi istemcinin gönderdiği uzunlukla büyümez.
      expect(elapsed).toBeLessThan(Math.max(1500, (performance.now() - reference) * 400));
    });

    it('a leaked context value is found even when megabytes follow it', async () => {
      const response = await post(JSON.stringify({ password: 'Kq7!zanzibar-Tx2', username: `zanzibar ${'x'.repeat(1_000_000)}` }), 'application/json');
      expect(response.status).toBe(400);
    });
  });

  describe('validatePasswordMiddleware - options are validated at setup', () => {
    it.each([
      [{ field: '' }],
      [{ field: 42 }],
      [{ contextFields: 'username' }],
      [{ contextFields: ['username', 7] }],
      [{ contextFields: [''] }],
      [{ minLength: 4 }],
      [{ minLength: NaN }],
      [{ requireComplexity: 'no' }],
      [{ contextField: ['username'] }],
      ['strict'],
      [null],
    ])('throws for %j', (options) => {
      expect(() => validatePasswordMiddleware(options as any)).toThrow();
    });
  });
});
