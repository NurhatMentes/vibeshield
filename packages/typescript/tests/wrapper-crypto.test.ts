import nodeCrypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import * as api from '../src/index.js';
import { vibeShield, encryptAES, processCryptoFields } from '../src/index.js';

const vectors = JSON.parse(readFileSync(new URL('../../../test-vectors/crypto.json', import.meta.url), 'utf8'));

const SECRET = 'a-test-secret-key-of-32-bytes!!!';
const OTHER_SECRET = 'another-secret-key-of-32-bytes!!';
const CRYPTO = { secretKey: SECRET, encryptFields: ['ssn', 'card', 'flag', 'nul', 'zip'] };
const STRICT = { ...CRYPTO, allowPlaintext: false };

const post = (body: unknown, headers: Record<string, string> = {}) =>
  new Request('http://localhost/api', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });

const get = () => new Request('http://localhost/api');

/** İşleyicinin gördüğünü saklayan ve aynen geri dönen sarmalanmış rota. */
function echo(options: Parameters<typeof vibeShield>[1]) {
  const seen: any[] = [];
  const wrapped = vibeShield(async (req: Request) => {
    const body = await req.json();
    seen.push(body);
    return Response.json(body);
  }, options);
  return { wrapped, seen };
}

const silently = async <T>(run: () => Promise<T>): Promise<T> => {
  const spies = [vi.spyOn(console, 'error').mockImplementation(() => {}), vi.spyOn(console, 'warn').mockImplementation(() => {})];
  try {
    return await run();
  } finally {
    for (const spy of spies) spy.mockRestore();
  }
};

afterEach(() => {
  vi.restoreAllMocks();
});

describe('I-01 / R26 — crypto helpers are exported from the package root', () => {
  it('the documented helpers work when imported from the entry point', async () => {
    const cipherText = api.encryptAES('123', SECRET, { context: 'ssn' });
    expect(api.decryptAES(cipherText, SECRET, { context: 'ssn' })).toBe('123');
    expect(() => api.decryptAES(cipherText, OTHER_SECRET, { context: 'ssn' })).toThrow(api.VibeShieldCryptoError);
    expect(api.verifyHMAC('data', api.generateHMAC('data', SECRET), SECRET)).toBe(true);
    const hash = await api.hashPasswordAsync('pw', { iterations: 100_000 });
    expect(await api.verifyPasswordAsync('pw', hash)).toBe(true);
    expect(api.verifyPassword('pw', hash)).toBe(true);
    expect(api.needsRehash(hash)).toBe(true);
    expect(api.needsRehash(api.hashPassword('pw'))).toBe(false);
    expect(api.processCryptoFields({ ssn: 1 }, ['ssn'], false, SECRET)).toEqual({ ssn: 1 });
  });
});

describe('W-04 / P-34 — field encryption needs a usable secret at setup', () => {
  it.each([
    ['empty string', ''],
    ['unset environment variable', process.env.VIBESHIELD_TEST_UNSET_SECRET],
    ['31 characters', 'a'.repeat(31)],
    ['31 bytes', Buffer.alloc(31, 1)],
    ['number', 42],
    ['null', null],
  ])('throws for %s', (_name, secretKey) => {
    expect(() => vibeShield(async () => new Response(''), { crypto: { secretKey: secretKey as any, encryptFields: ['ssn'] } })).toThrow(TypeError);
    expect(() => vibeShield(async () => new Response(''), { crypto: { secretKey: secretKey as any, encryptFields: ['ssn'] } })).toThrow(
      /crypto\.secretKey is not a string of at least 32 characters/
    );
  });

  it('the setup error does not contain the secret', () => {
    expect.assertions(1);
    try {
      vibeShield(async () => new Response(''), { crypto: { secretKey: 'hunter2-short-secret', encryptFields: ['ssn'] } });
    } catch (error) {
      expect((error as Error).message).not.toContain('hunter2');
    }
  });

  it('accepts a 32-byte Buffer as the secret, end to end', async () => {
    const secretKey = nodeCrypto.randomBytes(32);
    const { wrapped, seen } = echo({ crypto: { secretKey, encryptFields: ['ssn'] } });
    const response = await wrapped(post({ ssn: '123' }));
    expect(seen[0].ssn.startsWith('vs2:s:')).toBe(true);
    expect(await response.text()).toBe('{"ssn":"123"}');
  });

  it.each([
    ['encryptFields as a string', { secretKey: SECRET, encryptFields: 'ssn' }],
    ['a non-string field', { secretKey: SECRET, encryptFields: ['ssn', 5] }],
    ['an empty field name', { secretKey: SECRET, encryptFields: [''] }],
    ['a non-boolean allowPlaintext', { secretKey: SECRET, encryptFields: ['ssn'], allowPlaintext: 'false' }],
    ['a non-boolean allowLegacyCiphertext', { secretKey: SECRET, encryptFields: ['ssn'], allowLegacyCiphertext: 0 }],
    ['a non-boolean flag without fields', { secretKey: SECRET, allowPlaintext: 1 }],
    ['a field named __proto__ (F5)', { secretKey: SECRET, encryptFields: ['ssn', '__proto__'] }],
    ['a field named constructor (F5)', { secretKey: SECRET, encryptFields: ['constructor'] }],
    ['a field named prototype (F5)', { secretKey: SECRET, encryptFields: ['prototype'] }],
    ['maxResponseBytes: 0 (F10)', { secretKey: SECRET, encryptFields: ['ssn'], maxResponseBytes: 0 }],
    ['maxResponseBytes as a string (F10)', { secretKey: SECRET, encryptFields: ['ssn'], maxResponseBytes: '1000' }],
    ['maxResponseBytes: Infinity (F10)', { secretKey: SECRET, maxResponseBytes: Infinity }],
    ['an unknown option', { secretKey: SECRET, encryptFields: ['ssn'], encryptfields: ['card'] }],
    ['a misspelt option', { secretKey: SECRET, fields: ['ssn'] }],
    ['not an object', 'secret'],
    ['null', null],
  ])('rejects %s instead of silently not encrypting', (_name, crypto) => {
    expect(() => vibeShield(async () => new Response(''), { crypto: crypto as any })).toThrow(TypeError);
  });
});

describe('W-05 — field encryption does not depend on sanitizeBody', () => {
  it.each([[undefined], [true], [false]])('sanitizeBody: %s — the handler receives ciphertext, never plaintext', async (sanitizeBody) => {
    const seen: any[] = [];
    const wrapped = vibeShield(
      async (req: Request) => {
        seen.push(await req.clone().json(), await req.json(), await req.json());
        return Response.json(seen[0]);
      },
      { crypto: CRYPTO, security: { sanitizeBody } }
    );
    const response = await wrapped(post({ ssn: '123-45-6789', name: 'Ada' }));
    for (const body of seen) {
      expect(body.name).toBe('Ada');
      expect(body.ssn.startsWith('vs2:s:')).toBe(true);
      expect(JSON.stringify(body)).not.toContain('123-45-6789');
    }
    expect(await response.json()).toEqual({ ssn: '123-45-6789', name: 'Ada' });
  });

  it('text() stays the raw request (for signature checks); only the parsed JSON body is encrypted', async () => {
    const raw = '{"ssn":"123-45-6789"}';
    const wrapped = vibeShield(async (req: Request) => new Response(await req.text()), { crypto: CRYPTO });
    expect(await (await wrapped(post(raw))).text()).toBe(raw);
  });
});

describe('K-01 / R28 — types survive the request/response round trip', () => {
  it('all-string fields come back as the same strings', async () => {
    const body = { ssn: '123456789', card: '4111111111111111111', flag: 'true', nul: 'null', zip: '1e3' };
    const { wrapped, seen } = echo({ crypto: CRYPTO });
    const response = await wrapped(post(body));
    for (const key of Object.keys(body)) expect(seen[0][key].startsWith('vs2:s:')).toBe(true);
    expect(await response.text()).toBe(JSON.stringify(body));
  });

  it('{"ssn":"123"} round-trips as {"ssn":"123"} and {"ssn":123} as {"ssn":123}', async () => {
    const { wrapped } = echo({ crypto: CRYPTO });
    expect(await (await wrapped(post('{"ssn":"123"}'))).text()).toBe('{"ssn":"123"}');
    expect(await (await wrapped(post('{"ssn":123}'))).text()).toBe('{"ssn":123}');
  });

  it('non-string JSON values keep their type', async () => {
    const body = { ssn: 123, card: [4111, '4111'], flag: true, nul: null, zip: { code: '01000', n: 1.5 }, plain: 'x' };
    const { wrapped, seen } = echo({ crypto: CRYPTO });
    const response = await wrapped(post(body));
    for (const key of CRYPTO.encryptFields) expect(seen[0][key].startsWith('vs2:j:')).toBe(true);
    expect(await response.json()).toStrictEqual(body);
  });
});

describe('K-03 — failures are explicit', () => {
  const respond = (body: unknown, options?: Parameters<typeof vibeShield>[1]) =>
    silently(() => vibeShield(async () => Response.json(body), options ?? { crypto: CRYPTO })(get()));

  const stored = (value: unknown, field = 'ssn', secret = SECRET) => processCryptoFields({ [field]: value }, [field], true, secret)[field] as string;

  async function expectMasked500(response: Response, forbidden: string[]) {
    expect(response.status).toBe(500);
    const text = await response.text();
    expect(JSON.parse(text).error).toBe('Internal Server Error');
    expect(text).not.toContain('DECRYPTION_FAILED');
    expect(text).not.toContain('vs2:');
    expect(text).not.toContain('gcm:');
    for (const value of forbidden) expect(text).not.toContain(value);
  }

  const undecryptable = () => {
    const good = stored('ALICE-SSN');
    const tampered = `${good.slice(0, -2)}${good.endsWith('AA') ? 'BB' : 'AA'}`;
    const parts = good.split(':');
    const shortTag = [...parts.slice(0, 5), Buffer.from(parts[5], 'base64url').subarray(0, 12).toString('base64url')].join(':');
    return [tampered, shortTag, 'gcm:enc:AAAA:AAAA:AAAA:AAAA', 'vs2:s:AAAA:AAAA:AAAA:AAAA', 'vs2:', 'vs2:hello', `${good}:x`, stored('ALICE-SSN', 'ssn', OTHER_SECRET)];
  };

  it('strict mode: a response field that cannot be decrypted is a masked 500, not a 200 with a placeholder', async () => {
    for (const value of undecryptable()) {
      await expectMasked500(await respond({ id: 1, ssn: value }, { crypto: STRICT }), ['ALICE-SSN']);
      await expectMasked500(await respond([{ nested: { ssn: value } }], { crypto: STRICT }), ['ALICE-SSN']);
    }
  });

  it('default mode: such a value is returned as the text it is — never a placeholder, never a plaintext', async () => {
    for (const value of undecryptable()) {
      const response = await respond({ id: 1, ssn: value });
      expect(response.status).toBe(200);
      const text = await response.text();
      expect(JSON.parse(text)).toStrictEqual({ id: 1, ssn: value });
      expect(text).not.toContain('ALICE-SSN');
      expect(text).not.toContain('DECRYPTION_FAILED');
    }
  });

  it('K-05: a ciphertext copied into another encrypted field is never decrypted', async () => {
    const swapped = { ssn: stored('MALLORY-CARD', 'card'), card: stored('ALICE-SSN', 'ssn') };
    await expectMasked500(await respond(swapped, { crypto: STRICT }), ['ALICE-SSN', 'MALLORY-CARD']);
    const lenient = await respond(swapped);
    expect(await lenient.json()).toStrictEqual(swapped);
  });

  it('F4: one poisoned row does not break a list response for everyone else; it is logged without the value', async () => {
    const rows = [{ id: 1, ssn: stored('111') }, { id: 2, ssn: 'vs2:hello-POISON' }, { id: 3, ssn: stored('333') }, { id: 4, ssn: 'gcm:POISON' }];
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const response = await vibeShield(async () => Response.json(rows), { crypto: CRYPTO })(get());
    expect(response.status).toBe(200);
    expect(await response.json()).toStrictEqual([{ id: 1, ssn: '111' }, { id: 2, ssn: 'vs2:hello-POISON' }, { id: 3, ssn: '333' }, { id: 4, ssn: 'gcm:POISON' }]);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0][0])).toContain('"ssn" (2)');
    expect(String(warn.mock.calls[0][0])).not.toContain('POISON');
    warn.mockRestore();
    await expectMasked500(await respond(rows, { crypto: STRICT }), ['111', '333']);
  });

  it('an encryption failure on the request path is a masked 500 and the handler never receives plaintext', async () => {
    let received: unknown = 'handler did not finish';
    const wrapped = vibeShield(
      async (req: Request) => {
        received = await req.json();
        return Response.json({ ok: true });
      },
      { crypto: CRYPTO }
    );
    vi.spyOn(nodeCrypto, 'randomBytes').mockImplementation(() => {
      throw new Error('entropy source unavailable');
    });
    const response = await silently(() => wrapped(post({ ssn: '123-45-6789' })));
    vi.restoreAllMocks();
    expect(response.status).toBe(500);
    expect(received).toBe('handler did not finish');
    const text = await response.text();
    expect(text).not.toContain('123-45-6789');
    expect(text).not.toContain('entropy');
  });

  it('a handler that swallows the failure still does not get the plaintext', async () => {
    let received: unknown = 'nothing';
    const wrapped = vibeShield(
      async (req: Request) => {
        received = await req.json().catch(() => 'rejected');
        return Response.json({ received });
      },
      { crypto: CRYPTO }
    );
    vi.spyOn(nodeCrypto, 'randomBytes').mockImplementation(() => {
      throw new Error('entropy source unavailable');
    });
    const response = await wrapped(post({ ssn: '123-45-6789' }));
    vi.restoreAllMocks();
    expect(received).toBe('rejected');
    expect(await response.text()).not.toContain('123-45-6789');
  });

  it('a lone surrogate in an encrypted field is a 400 (it cannot be stored losslessly)', async () => {
    const { wrapped, seen } = echo({ crypto: CRYPTO, security: { sanitizeBody: false } });
    const response = await wrapped(post('{"ssn":"a\\ud800"}'));
    expect(response.status).toBe(400);
    expect(seen).toEqual([]);
    const text = await response.text();
    expect(text).not.toContain('ud800');
    expect(JSON.parse(text).errors).toEqual([{ source: 'body', field: '', message: 'Request body must be valid JSON' }]);
  });

  it('allowPlaintext (default true) lets rows written before encryption through; false makes them a masked 500', async () => {
    const row = { id: 7, ssn: '123-45-6789', card: 4111 };
    expect(await (await respond(row)).json()).toStrictEqual(row);
    expect(await (await respond(row, { crypto: { ...CRYPTO, allowPlaintext: true } })).json()).toStrictEqual(row);
    await expectMasked500(await respond(row, { crypto: { ...CRYPTO, allowPlaintext: false } }), ['123-45-6789']);
    // şifreli ve `null` alanlar katı kipte de geçer
    const strict = await respond({ ssn: stored('1'), card: null }, { crypto: { ...CRYPTO, allowPlaintext: false } });
    expect(await strict.json()).toStrictEqual({ ssn: '1', card: null });
  });

  it('legacy ciphertexts are opt-in (F3/F4): off by default, decrypted to the string they hold when enabled', async () => {
    const legacy = vectors.legacy.valid.find((entry: any) => entry.value === '123');
    const crypto = { secretKey: vectors.secret, encryptFields: ['ssn'] };
    const enabled = await respond({ ssn: legacy.ciphertext }, { crypto: { ...crypto, allowLegacyCiphertext: true } });
    expect(await enabled.text()).toBe('{"ssn":"123"}');
    const byDefault = await respond({ ssn: legacy.ciphertext }, { crypto });
    expect(await byDefault.json()).toStrictEqual({ ssn: legacy.ciphertext });
    await expectMasked500(await respond({ ssn: legacy.ciphertext }, { crypto: { ...crypto, allowPlaintext: false } }), []);
  });

  it('F2: a stolen ciphertext submitted as the attacker\'s own field comes back as that ciphertext, never as the plaintext', async () => {
    const victim = stored('VICTIM-SSN');
    const { wrapped, seen } = echo({ crypto: CRYPTO });
    const response = await wrapped(post({ ssn: victim, card: victim }));
    expect(seen[0].ssn).not.toBe(victim);
    expect(seen[0].ssn.startsWith('vs2:s:')).toBe(true);
    const text = await response.text();
    expect(text).not.toContain('VICTIM-SSN');
    expect(JSON.parse(text)).toStrictEqual({ ssn: victim, card: victim });
  });

  it('F3: form fields named like an encrypted field are encrypted too; other fields and files are not', async () => {
    const victim = stored('VICTIM-SSN');
    for (const kind of ['urlencoded', 'multipart']) {
      let body: BodyInit;
      if (kind === 'urlencoded') {
        body = new URLSearchParams([['ssn', '123-45-6789'], ['ssn', victim], ['name', 'Ada'], ['card', 'vs2:hello']]);
      } else {
        const form = new FormData();
        form.append('ssn', '123-45-6789');
        form.append('ssn', victim);
        form.append('name', 'Ada');
        form.append('card', 'vs2:hello');
        form.append('ssn', new File(['file bytes'], 'ssn.txt'));
        body = form;
      }
      for (const sanitizeBody of [true, false]) {
        const seen: [string, unknown][] = [];
        const wrapped = vibeShield(
          async (req: Request) => {
            for (const [key, value] of (await req.formData()) as any) seen.push([key, typeof value === 'string' ? value : await value.text()]);
            // Uygulama sakladığını JSON olarak geri verir.
            const rows = seen.filter(([key, value]) => key === 'ssn' && String(value).startsWith('vs2:')).map(([, ssn]) => ({ ssn }));
            return Response.json({ rows, card: seen.find(([key]) => key === 'card')![1] });
          },
          { crypto: CRYPTO, security: { sanitizeBody } }
        );
        const response = await wrapped(new Request('http://localhost/api', { method: 'POST', body }));
        const strings = seen.filter(([key, value]) => key === 'ssn' && value !== 'file bytes');
        expect(strings).toHaveLength(2);
        for (const [, value] of strings) {
          expect(String(value).startsWith('vs2:s:')).toBe(true);
          expect(value).not.toBe(victim);
        }
        expect(seen.find(([key]) => key === 'name')![1]).toBe('Ada');
        if (kind === 'multipart') expect(seen.some(([key, value]) => key === 'ssn' && value === 'file bytes')).toBe(true);
        const text = await response.text();
        expect(text).not.toContain('VICTIM-SSN');
        expect(JSON.parse(text)).toStrictEqual({ rows: [{ ssn: '123-45-6789' }, { ssn: victim }], card: 'vs2:hello' });
      }
    }
  });

  it('a ciphertext look-alike sent by the client is stored as text and comes back unchanged', async () => {
    const { wrapped, seen } = echo({ crypto: CRYPTO });
    for (const value of ['vs2:s:AAAA:AAAA:AAAA:AAAA', 'gcm:enc:AAAA:AAAA:AAAA:AAAA', '[[DECRYPTION_FAILED]]', encryptAES('x', SECRET, { context: 'card' })]) {
      const response = await wrapped(post({ ssn: value }));
      expect(seen.at(-1).ssn).not.toBe(value);
      expect(response.status).toBe(200);
      expect(await response.json()).toStrictEqual({ ssn: value });
    }
  });
});

describe('W-11 — response rewriting', () => {
  const encrypted = () => JSON.stringify(processCryptoFields({ ssn: '123-45-6789', name: 'Çağrı 🔐' }, ['ssn'], true, SECRET));
  const expectedBody = '{"ssn":"123-45-6789","name":"Çağrı 🔐"}';

  it.each(['application/json', 'application/json; charset=utf-8', 'application/vnd.api+json', 'Application/Problem+JSON', 'application/ld+json; profile="x"'])(
    'decrypts every JSON media type: %s',
    async (contentType) => {
      const wrapped = vibeShield(async () => new Response(encrypted(), { headers: { 'content-type': contentType } }), { crypto: CRYPTO });
      const response = await wrapped(get());
      expect(response.headers.get('content-type')).toBe(contentType);
      expect(await response.text()).toBe(expectedBody);
    }
  );

  it('replaces a stale Content-Length and keeps status, statusText and the other headers', async () => {
    const wrapped = vibeShield(
      async () => {
        const body = encrypted();
        const headers = new Headers({
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(body)),
          'x-request-id': 'abc',
          'cache-control': 'no-store',
        });
        headers.append('set-cookie', 'a=1; Path=/');
        headers.append('set-cookie', 'b=2; Path=/');
        return new Response(body, { status: 201, statusText: 'Created', headers });
      },
      { crypto: CRYPTO }
    );
    const response = await wrapped(get());
    const bytes = new Uint8Array(await response.arrayBuffer());
    expect(new TextDecoder().decode(bytes)).toBe(expectedBody);
    expect(response.headers.get('content-length')).toBe(String(bytes.byteLength));
    expect(bytes.byteLength).toBe(Buffer.byteLength(expectedBody));
    expect(response.status).toBe(201);
    expect(response.statusText).toBe('Created');
    expect(response.headers.get('x-request-id')).toBe('abc');
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(response.headers.getSetCookie()).toEqual(['a=1; Path=/', 'b=2; Path=/']);
  });

  it.each(['text/plain', 'text/event-stream', 'application/octet-stream', 'application/jsonl', 'text/json', 'application/x-ndjson', null])(
    'a non-JSON response (%s) is returned untouched and its body is never read',
    async (contentType) => {
      let pulled = 0;
      const stream = new ReadableStream<Uint8Array>(
        {
          pull(controller) {
            pulled++;
            controller.enqueue(new TextEncoder().encode(`{"ssn":"${encryptAES('1', SECRET, { context: 'ssn' })}"}`));
            controller.close();
          },
        },
        { highWaterMark: 0 }
      );
      const original = new Response(stream, { headers: contentType ? { 'content-type': contentType, 'content-length': '999' } : {} });
      if (!contentType) original.headers.delete('content-type');
      const response = await vibeShield(async () => original, { crypto: CRYPTO })(get());
      expect(response).toBe(original);
      expect(response.bodyUsed).toBe(false);
      expect(pulled).toBe(0);
      expect(await response.text()).toContain('vs2:');
    }
  );

  it('a JSON-typed body that is not JSON holds nothing to decrypt and is passed on unchanged', async () => {
    for (const body of ['', 'not json', '{"ssn":', '{"ssn":"vs2:', `{"ssn":"${encryptAES('1', SECRET, { context: 'ssn' })}",}`]) {
      for (const crypto of [CRYPTO, STRICT]) {
        const original = new Response(body, { status: 203, statusText: 'Custom', headers: { 'content-type': 'application/json', 'x-a': '1' } });
        const response = await vibeShield(async () => original, { crypto })(get());
        expect(await response.text()).toBe(body);
        expect([response.status, response.statusText, response.headers.get('x-a')]).toEqual([203, 'Custom', '1']);
      }
    }
    const empty = new Response(null, { status: 204, headers: { 'content-type': 'application/json' } });
    expect(await vibeShield(async () => empty, { crypto: CRYPTO })(get())).toBe(empty);
    const invalidUtf8 = await vibeShield(async () => new Response(new Uint8Array([0x7b, 0xff, 0x7d]), { headers: { 'content-type': 'application/json' } }), { crypto: CRYPTO })(get());
    expect([...new Uint8Array(await invalidUtf8.arrayBuffer())]).toEqual([0x7b, 0xff, 0x7d]);
  });

  it('F5: a response without an encrypted value keeps its exact bytes', async () => {
    const body = '{ "constructor": 1, "prototype": [2], "__proto__": {"a": 1}, "big": 12345678901234567890, "huge": 1e999,\n "z": 1, "a": 2, "ssn": null, "card": "plain", "dup": 1, "dup": 2 }';
    const headers = { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(body)), etag: '"v1"' };
    const response = await vibeShield(async () => new Response(body, { headers }), { crypto: CRYPTO })(get());
    expect(await response.text()).toBe(body);
    expect(response.headers.get('content-length')).toBe(String(Buffer.byteLength(body)));
    expect(response.headers.get('etag')).toBe('"v1"');
  });

  it('F5: when a value is decrypted, every other key, number and byte of the response is preserved', async () => {
    const cipher = encryptAES('123-45-6789', SECRET, { context: 'ssn' });
    const template = (ssn: string) =>
      `{ "constructor": 1, "prototype": [2], "__proto__": {"a": 1}, "big": 12345678901234567890, "huge": 1e999,\n "z": 1, "ssn": ${ssn}, "a": 2.50, "dup": 1, "dup": 2, "ş": "🔐" }`;
    const response = await vibeShield(async () => new Response(template(JSON.stringify(cipher)), { headers: { 'content-type': 'application/json', 'content-length': '5' } }), {
      crypto: CRYPTO,
    })(get());
    const bytes = new Uint8Array(await response.arrayBuffer());
    expect(new TextDecoder().decode(bytes)).toBe(template('"123-45-6789"'));
    expect(response.headers.get('content-length')).toBe(String(bytes.byteLength));
  });

  it('F9: a failure while processing the response is a masked 500, never a 400 that blames the client', async () => {
    const cipher = encryptAES('1', SECRET, { context: 'ssn' });
    for (const depth of [300, 5000]) {
      const body = `${'['.repeat(depth)}{"ssn":"${cipher}"}${']'.repeat(depth)}`;
      const response = await silently(() => vibeShield(async () => new Response(body, { headers: { 'content-type': 'application/json' } }), { crypto: CRYPTO })(get()));
      expect(response.status).toBe(500);
      expect((await response.json()).error).toBe('Internal Server Error');
    }
  });

  describe('F10 — maxResponseBytes', () => {
    const cipher = encryptAES('123', SECRET, { context: 'ssn' });
    const big = JSON.stringify({ ssn: cipher, pad: 'x'.repeat(5000) });
    const jsonHeaders = { 'content-type': 'application/json' };

    it('a response within the limit is decrypted; the default limit is 10 MiB', async () => {
      const response = await vibeShield(async () => new Response(big, { headers: jsonHeaders }), { crypto: { ...CRYPTO, maxResponseBytes: big.length } })(get());
      expect((await response.json()).ssn).toBe('123');
      const large = JSON.stringify({ ssn: cipher, pad: 'x'.repeat(9 * 1024 * 1024) });
      const byDefault = await vibeShield(async () => new Response(large, { headers: jsonHeaders }), { crypto: CRYPTO })(get());
      expect((await byDefault.text()).startsWith('{"ssn":"123"')).toBe(true);
    });

    it('a declared length above the limit: passed through unread with a warning; strict mode answers 500', async () => {
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
      const original = new Response(big, { headers: { ...jsonHeaders, 'content-length': String(big.length) } });
      const response = await vibeShield(async () => original, { crypto: { ...CRYPTO, maxResponseBytes: 1000 } })(get());
      expect(response).toBe(original);
      expect(response.bodyUsed).toBe(false);
      expect(await response.text()).toBe(big);
      expect(warn).toHaveBeenCalledTimes(1);
      expect(String(warn.mock.calls[0][0])).not.toContain(cipher);
      warn.mockRestore();
      const strict = await silently(() =>
        vibeShield(async () => new Response(big, { headers: { ...jsonHeaders, 'content-length': String(big.length) } }), { crypto: { ...STRICT, maxResponseBytes: 1000 } })(get())
      );
      expect(strict.status).toBe(500);
      expect(await strict.text()).not.toContain('vs2:');
    });

    it('an undeclared body that grows past the limit is passed through byte-for-byte; strict mode answers 500', async () => {
      const chunks = [big.slice(0, 700), big.slice(700, 1500), big.slice(1500)];
      const streamed = () =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(controller) {
              for (const chunk of chunks) controller.enqueue(new TextEncoder().encode(chunk));
              controller.close();
            },
          }),
          { status: 201, headers: { ...jsonHeaders, 'x-a': '1' } }
        );
      const response = await silently(() => vibeShield(async () => streamed(), { crypto: { ...CRYPTO, maxResponseBytes: 1000 } })(get()));
      expect([response.status, response.headers.get('x-a')]).toEqual([201, '1']);
      expect(await response.text()).toBe(big);
      const strict = await silently(() => vibeShield(async () => streamed(), { crypto: { ...STRICT, maxResponseBytes: 1000 } })(get()));
      expect(strict.status).toBe(500);
    });

    it('an endless JSON-typed stream is answered after at most the limit and is not pulled further than the client reads', async () => {
      let produced = 0;
      let cancelled = false;
      const endless = new Response(
        new ReadableStream<Uint8Array>(
          {
            pull(controller) {
              produced++;
              controller.enqueue(new Uint8Array(1024).fill(0x20));
            },
            cancel() {
              cancelled = true;
            },
          },
          { highWaterMark: 0 }
        ),
        { headers: jsonHeaders }
      );
      const response = await silently(() => vibeShield(async () => endless, { crypto: { ...CRYPTO, maxResponseBytes: 16 * 1024 } })(get()));
      expect(response.status).toBe(200);
      expect(produced).toBeLessThanOrEqual(20);
      const reader = response.body!.getReader();
      let received = 0;
      while (received < 64 * 1024) received += (await reader.read()).value!.byteLength;
      await reader.cancel();
      expect(cancelled).toBe(true);
      expect(produced).toBeLessThanOrEqual(80);
    });
  });

  it('without encryptFields responses are not touched at all', async () => {
    const original = Response.json({ ssn: 'vs2:s:AAAA:AAAA:AAAA:AAAA' });
    expect(await vibeShield(async () => original, { crypto: { secretKey: SECRET } })(get())).toBe(original);
    expect(await vibeShield(async () => original)(get())).toBe(original);
  });

  it('a decrypted response is what the cache stores and serves', async () => {
    let calls = 0;
    const wrapped = vibeShield(
      async () => {
        calls++;
        return new Response(encrypted(), { headers: { 'content-type': 'application/json' } });
      },
      { crypto: CRYPTO, cache: { enabled: true } }
    );
    expect(await (await wrapped(get())).text()).toBe(expectedBody);
    const second = await wrapped(get());
    expect(await second.text()).toBe(expectedBody);
    expect(calls).toBe(1);
  });
});
