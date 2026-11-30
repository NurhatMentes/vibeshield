import nodeCrypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import * as api from '../src/index.js';
import { vibeShield, encryptAES, processCryptoFields } from '../src/index.js';

const vectors = JSON.parse(readFileSync(new URL('../../../test-vectors/crypto.json', import.meta.url), 'utf8'));

const SECRET = 'a-test-secret-key-of-32-bytes!!!';
const OTHER_SECRET = 'another-secret-key-of-32-bytes!!';
const CRYPTO = { secretKey: SECRET, encryptFields: ['ssn', 'card', 'flag', 'nul', 'zip'] };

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
  const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
  try {
    return await run();
  } finally {
    spy.mockRestore();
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
    expect(JSON.parse(text).code).toBe('INTERNAL_SERVER_ERROR');
    expect(text).not.toContain('DECRYPTION_FAILED');
    expect(text).not.toContain('vs2:');
    expect(text).not.toContain('gcm:');
    for (const value of forbidden) expect(text).not.toContain(value);
  }

  it('a response field that cannot be decrypted is a masked 500, not a 200 with a placeholder', async () => {
    const good = stored('ALICE-SSN');
    const tampered = `${good.slice(0, -2)}${good.endsWith('AA') ? 'BB' : 'AA'}`;
    for (const value of [tampered, 'gcm:enc:AAAA:AAAA:AAAA:AAAA', 'vs2:s:AAAA:AAAA:AAAA:AAAA', 'vs2:', `${good}:x`, stored('ALICE-SSN', 'ssn', OTHER_SECRET)]) {
      await expectMasked500(await respond({ id: 1, ssn: value }), ['ALICE-SSN']);
      await expectMasked500(await respond([{ nested: { ssn: value } }]), ['ALICE-SSN']);
    }
  });

  it('K-05: a ciphertext copied into another encrypted field is a masked 500', async () => {
    const response = await respond({ ssn: stored('MALLORY-CARD', 'card'), card: stored('ALICE-SSN', 'ssn') });
    await expectMasked500(response, ['ALICE-SSN', 'MALLORY-CARD']);
  });

  it('a truncated tag is a masked 500', async () => {
    const parts = stored('ALICE-SSN').split(':');
    const short = Buffer.from(parts[5], 'base64url').subarray(0, 12).toString('base64url');
    await expectMasked500(await respond({ ssn: [...parts.slice(0, 5), short].join(':') }), ['ALICE-SSN']);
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

  it('legacy ciphertexts decrypt to the string they hold by default and are a masked 500 when disabled', async () => {
    const legacy = vectors.legacy.valid.find((entry: any) => entry.value === '123');
    const crypto = { secretKey: vectors.secret, encryptFields: ['ssn'] };
    const ok = await respond({ ssn: legacy.ciphertext }, { crypto });
    expect(await ok.text()).toBe('{"ssn":"123"}');
    await expectMasked500(await respond({ ssn: legacy.ciphertext }, { crypto: { ...crypto, allowLegacyCiphertext: false } }), []);
  });

  it('a value the client sends that is already a valid ciphertext for the field is not encrypted twice', async () => {
    const value = encryptAES('123', SECRET, { context: 'ssn' });
    const { wrapped, seen } = echo({ crypto: CRYPTO });
    const response = await wrapped(post({ ssn: value }));
    expect(seen[0].ssn).toBe(value);
    expect(await response.text()).toBe('{"ssn":"123"}');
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
    for (const body of ['', 'not json', '{"ssn":']) {
      const original = new Response(body, { status: 200, headers: { 'content-type': 'application/json', 'x-a': '1' } });
      const response = await vibeShield(async () => original, { crypto: CRYPTO })(get());
      expect(response).toBe(original);
      expect(await response.text()).toBe(body);
    }
    const empty = new Response(null, { status: 204, headers: { 'content-type': 'application/json' } });
    expect(await vibeShield(async () => empty, { crypto: CRYPTO })(get())).toBe(empty);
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
