import { describe, it, expect, vi, beforeEach, afterEach, type Mock } from 'vitest';
import {
  BudgetTracker, createBudgetTracker, extractTokenUsage, globalBudgetTracker, MAX_IMPLICIT_BUDGETS, resetBudgetRegistry, trackerForOptions,
  validateBudgetOptions, VibeShieldBudgetError,
} from '../src/core/ai/budget.js';
import { vibeFetch, MAX_USAGE_BODY_BYTES } from '../src/core/network/fetch.js';
import type { BudgetOptions, VibeFetchOptions } from '../src/types/index.js';

const jsonResponse = (body: unknown, headers: Record<string, string> = {}): Response =>
  new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json', ...headers } });

/** Options for a mocked upstream: the SSRF check stays on, DNS is answered by an injected resolver. */
const withBudget = (budget: BudgetOptions): VibeFetchOptions => ({ budget, ssrf: { lookup: async () => ['93.184.216.34'] } });

const deferred = <T>(): { promise: Promise<T>; resolve: (value: T) => void } => {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  return { promise, resolve };
};
const settleMicrotasks = async (): Promise<void> => {
  for (let i = 0; i < 20; i++) await Promise.resolve();
};

describe('VibeBudgeter (Financial Circuit Breaker)', () => {
  let fetchMock: Mock<(...args: unknown[]) => Promise<Response>>;

  beforeEach(() => {
    fetchMock = vi.fn<(...args: unknown[]) => Promise<Response>>(async () => jsonResponse({ ok: true }));
    vi.stubGlobal('fetch', fetchMock);
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    globalBudgetTracker.reset();
    resetBudgetRegistry();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  describe('BudgetTracker', () => {
    it('should throw an error when maxDailyRequests is exceeded', () => {
      const tracker = new BudgetTracker();
      const options = { enabled: true, maxDailyRequests: 2 };
      tracker.trackRequest(options);
      tracker.trackRequest(options);
      expect(tracker.getRequests()).toBe(2);
      expect(() => tracker.trackRequest(options)).toThrowError('VIBESHIELD BUDGET EXCEEDED');
      expect(() => tracker.trackRequest(options)).toThrow(VibeShieldBudgetError);
    });

    it('should throw an error when dailyDollarLimit is exceeded', () => {
      const tracker = new BudgetTracker();
      const options = { enabled: true, dailyDollarLimit: 1.0, estimatedCostPerToken: 0.01 };
      tracker.trackCost(options, 50);
      expect(tracker.getCost()).toBe(0.5);
      tracker.recordUsage(60, options);
      expect(tracker.getCost()).toBe(1.1);
      expect(() => tracker.trackRequest(options)).toThrowError('VIBESHIELD BUDGET EXCEEDED');
    });

    it('should not track if disabled', () => {
      const tracker = new BudgetTracker();
      const options = { enabled: false, maxDailyRequests: 1 };
      tracker.trackRequest(options);
      tracker.trackRequest(options);
      expect(tracker.getRequests()).toBe(0);
    });

    it('keeps globalBudgetTracker available for explicit use', () => {
      const options = { enabled: true, maxDailyRequests: 1 };
      globalBudgetTracker.trackRequest(options);
      expect(() => globalBudgetTracker.trackRequest(options)).toThrow(VibeShieldBudgetError);
    });

    it('rolls over on the full UTC date, not the day of the month (T10)', () => {
      let now = Date.UTC(2026, 0, 31, 23, 59, 0);
      const tracker = createBudgetTracker({ enabled: true, maxDailyRequests: 1, dailyDollarLimit: 1, estimatedCostPerToken: 1 }, { now: () => now });
      tracker.trackRequest();
      tracker.recordUsage(5);
      expect(() => tracker.trackRequest()).toThrow(VibeShieldBudgetError);

      // Aynı UTC günü: sayaçlar durur.
      now = Date.UTC(2026, 0, 31, 23, 59, 59);
      expect(tracker.getRequests()).toBe(1);

      // Bir ay sonra, ayın aynı günü: eski kod sıfırlamıyordu.
      now = Date.UTC(2026, 2, 31, 0, 0, 1);
      expect(tracker.getRequests()).toBe(0);
      expect(tracker.getCost()).toBe(0);
      tracker.trackRequest();

      // Ertesi gün, gece yarısından hemen sonra.
      now = Date.UTC(2026, 3, 1, 0, 0, 0);
      expect(tracker.getRequests()).toBe(0);
      // Bir yıl sonra aynı gün ve ay.
      tracker.trackRequest();
      now = Date.UTC(2027, 3, 1, 12, 0, 0);
      expect(tracker.getRequests()).toBe(0);
    });

    it('accepts a Date-returning clock and rejects a broken one', () => {
      const tracker = new BudgetTracker({ now: () => new Date('2026-05-05T10:00:00Z') });
      tracker.trackRequest({ enabled: true, maxDailyRequests: 1 });
      expect(tracker.getRequests()).toBe(1);
      expect(() => new BudgetTracker({ now: () => Number.NaN })).toThrow(TypeError);
      expect(() => new BudgetTracker({ now: 5 as never })).toThrow(TypeError);
    });

    it('warns once per day instead of once per blocked call (P-43)', () => {
      const tracker = new BudgetTracker();
      const options = { enabled: true, maxDailyRequests: 0 };
      for (let i = 0; i < 5; i++) expect(() => tracker.trackRequest(options)).toThrow(VibeShieldBudgetError);
      expect(console.warn).toHaveBeenCalledTimes(1);
    });

    it('recordUsage rejects values that are not finite, non-negative numbers', () => {
      const tracker = createBudgetTracker({ enabled: true, dailyDollarLimit: 10, estimatedCostPerToken: 1 });
      for (const tokens of [-1, Number.NaN, Infinity, '5', null, undefined]) {
        expect(() => tracker.recordUsage(tokens as never), String(tokens)).toThrow(TypeError);
      }
      expect(tracker.getCost()).toBe(0);
      tracker.recordUsage(1.5);
      expect(tracker.getCost()).toBe(1.5);
    });

    it('requires options when the tracker is not bound to any', () => {
      expect(() => new BudgetTracker().trackRequest()).toThrow(TypeError);
    });
  });

  describe('option validation (FETCH-2)', () => {
    it.each<[string, unknown]>([
      ['dailyDollarLimit without estimatedCostPerToken', { enabled: true, dailyDollarLimit: 1 }],
      ['negative maxDailyRequests', { enabled: true, maxDailyRequests: -1 }],
      ['NaN maxDailyRequests', { enabled: true, maxDailyRequests: Number.NaN }],
      ['fractional maxDailyRequests', { enabled: true, maxDailyRequests: 1.5 }],
      ['string maxDailyRequests', { enabled: true, maxDailyRequests: '5' }],
      ['negative dailyDollarLimit', { enabled: true, dailyDollarLimit: -1, estimatedCostPerToken: 1 }],
      ['infinite dailyDollarLimit', { enabled: true, dailyDollarLimit: Infinity, estimatedCostPerToken: 1 }],
      ['negative estimatedCostPerToken', { enabled: true, dailyDollarLimit: 1, estimatedCostPerToken: -0.1 }],
      ['NaN estimatedCostPerToken', { enabled: true, estimatedCostPerToken: Number.NaN }],
      ['missing enabled', { maxDailyRequests: 5 }],
      ['non-boolean enabled', { enabled: 'yes', maxDailyRequests: 5 }],
      ['unknown key', { enabled: true, maxDailyRequest: 5 }],
      ['snake_case key', { enabled: true, max_daily_requests: 5 }],
      ['wrong tracker', { enabled: true, tracker: {} }],
      ['empty name', { enabled: true, name: '' }],
      ['over-long name', { enabled: true, name: 'x'.repeat(201) }],
      ['non-string name', { enabled: true, name: 5 }],
      ['not an object', 'budget'],
      ['null', null],
    ])('rejects %s', async (_name, budget) => {
      expect(() => validateBudgetOptions(budget as BudgetOptions)).toThrow(TypeError);
      expect(() => new BudgetTracker().trackRequest(budget as BudgetOptions)).toThrow(TypeError);
      await expect(vibeFetch('https://api.test/', undefined, withBudget(budget as BudgetOptions))).rejects.toBeInstanceOf(TypeError);
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it('accepts zero limits and blocks everything with them', async () => {
      await expect(vibeFetch('https://api.test/', undefined, withBudget({ enabled: true, maxDailyRequests: 0 }))).rejects.toBeInstanceOf(VibeShieldBudgetError);
      expect(fetchMock).not.toHaveBeenCalled();
    });
  });

  describe('extractTokenUsage (FETCH-1, B-03, G-35)', () => {
    it.each<[string, unknown, number | null]>([
      ['usage.total_tokens', { usage: { total_tokens: 100 } }, 100],
      ['float total_tokens', { usage: { total_tokens: 1000.5 } }, 1000.5],
      ['input + output tokens', { usage: { input_tokens: 500000, output_tokens: 500000 } }, 1000000],
      ['prompt + completion tokens', { usage: { prompt_tokens: 7, completion_tokens: 5 } }, 12],
      ['only output tokens', { usage: { output_tokens: 9 } }, 9],
      ['total_tokens wins over the parts', { usage: { total_tokens: 10, input_tokens: 500, output_tokens: 500 } }, 10],
      ['usageMetadata.totalTokenCount', { usageMetadata: { totalTokenCount: 42 } }, 42],
      ['zero', { usage: { total_tokens: 0 } }, 0],
      ['negative total falls back to the parts', { usage: { total_tokens: -5, input_tokens: 3, output_tokens: 4 } }, 7],
      ['negative total_tokens', { usage: { total_tokens: -1e9 } }, null],
      ['string total_tokens', { usage: { total_tokens: '100' } }, null],
      ['boolean total_tokens', { usage: { total_tokens: true } }, null],
      ['null usage', { usage: null }, null],
      ['array usage', { usage: [100] }, null],
      ['missing usage', { ok: true }, null],
      ['negative parts', { usage: { input_tokens: -1, output_tokens: -1 } }, null],
      ['array body', [1, 2], null],
      ['string body', 'usage', null],
      ['null body', null, null],
    ])('%s', (_name, body, expected) => {
      expect(extractTokenUsage(body)).toBe(expected);
    });

    it('ignores a sum that overflows', () => {
      expect(extractTokenUsage({ usage: { input_tokens: 1.7e308, output_tokens: 1.7e308 } })).toBeNull();
    });

    it('ignores non-finite numbers', () => {
      expect(extractTokenUsage({ usage: { total_tokens: Infinity } })).toBeNull();
      expect(extractTokenUsage({ usage: { total_tokens: Number.NaN } })).toBeNull();
      expect(extractTokenUsage(JSON.parse('{"usage":{"total_tokens":1e999}}'))).toBeNull();
    });
  });

  describe('vibeFetch Wrapper', () => {
    it('should pass through to native fetch when within budget', async () => {
      const budget = { enabled: true, maxDailyRequests: 5 };
      const tracker = createBudgetTracker(budget);
      const res = await vibeFetch('https://api.openai.com/v1/chat', undefined, withBudget({ ...budget, tracker }));
      expect(res.ok).toBe(true);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(tracker.getRequests()).toBe(1);
    });

    it('should short-circuit and block when budget is exceeded', async () => {
      const options = withBudget({ enabled: true, maxDailyRequests: 1 });
      await vibeFetch('https://api.test/1', undefined, options);
      await expect(vibeFetch('https://api.test/2', undefined, options)).rejects.toThrowError('VIBESHIELD BUDGET EXCEEDED');
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    it('records the cost before the response is returned (B-02)', async () => {
      fetchMock.mockImplementation(async () => jsonResponse({ usage: { total_tokens: 100 } }));
      const budget = { enabled: true, dailyDollarLimit: 10.0, estimatedCostPerToken: 0.01 };
      const tracker = createBudgetTracker(budget);
      const response = await vibeFetch('https://api.openai.com', undefined, withBudget({ ...budget, tracker }));
      // Bekleme yok: yanıt döndüğünde maliyet zaten yazılmış olmalı.
      expect(tracker.getCost()).toBe(1.0);
      // Çağıran taraf gövdeyi hâlâ okuyabilir.
      expect(await response.json()).toEqual({ usage: { total_tokens: 100 } });
    });

    it('blocks the very next sequential call once the dollar limit is spent (B-02)', async () => {
      fetchMock.mockImplementation(async () => jsonResponse({ usage: { total_tokens: 1 } }));
      const options = withBudget({ enabled: true, dailyDollarLimit: 1, estimatedCostPerToken: 1 });
      await vibeFetch('https://api.test/', undefined, options);
      for (let i = 0; i < 4; i++) await expect(vibeFetch('https://api.test/', undefined, options)).rejects.toBeInstanceOf(VibeShieldBudgetError);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    it('two different option objects never consume each other\'s quota (B-01)', async () => {
      const wide = withBudget({ enabled: true, maxDailyRequests: 1000 });
      const narrow = withBudget({ enabled: true, maxDailyRequests: 3 });
      for (let i = 0; i < 5; i++) await vibeFetch('https://api.test/', undefined, wide);
      for (let i = 0; i < 3; i++) await vibeFetch('https://api.test/', undefined, narrow);
      await expect(vibeFetch('https://api.test/', undefined, narrow)).rejects.toBeInstanceOf(VibeShieldBudgetError);
      await vibeFetch('https://api.test/', undefined, wide);
      expect(fetchMock).toHaveBeenCalledTimes(9);
      // Süreç geneli izleyici, açıkça verilmedikçe kullanılmaz.
      expect(globalBudgetTracker.getRequests()).toBe(0);
    });

    it('M3: an inline budget literal is enforced across calls', async () => {
      for (let i = 0; i < 20; i++) {
        // Her çağrıda yeni bir nesne: en doğal yazım.
        await vibeFetch('https://api.test/', undefined, { budget: { enabled: true, maxDailyRequests: 2 }, ssrf: { lookup: async () => ['93.184.216.34'] } }).catch(error => {
          expect(error).toBeInstanceOf(VibeShieldBudgetError);
        });
      }
      expect(fetchMock).toHaveBeenCalledTimes(2);
    });

    it('M3: the implicit tracker is found by name, otherwise by limit values', () => {
      const limits = { enabled: true, maxDailyRequests: 1 };
      expect(trackerForOptions(limits)).toBe(trackerForOptions({ enabled: true, maxDailyRequests: 1 }));
      expect(trackerForOptions(limits)).not.toBe(trackerForOptions({ enabled: true, maxDailyRequests: 2 }));
      expect(trackerForOptions(limits)).not.toBe(trackerForOptions({ enabled: true, maxDailyRequests: 1, dailyDollarLimit: 1, estimatedCostPerToken: 1 }));
      // Aynı limitler, farklı adlar: ayrı bütçeler. Aynı ad: tek bütçe.
      const search = trackerForOptions({ ...limits, name: 'search' });
      expect(search).not.toBe(trackerForOptions({ ...limits, name: 'chat' }));
      expect(search).not.toBe(trackerForOptions(limits));
      expect(search).toBe(trackerForOptions({ enabled: true, name: 'search', maxDailyRequests: 50 }));
      const explicit = createBudgetTracker(limits);
      expect(trackerForOptions({ ...limits, tracker: explicit })).toBe(explicit);
    });

    it('M3: other budgets never reset a live one and the registry is capped', async () => {
      const live = (): VibeFetchOptions => withBudget({ enabled: true, maxDailyRequests: 3, name: 'live' });
      for (let i = 0; i < 3; i++) await vibeFetch('https://api.test/', undefined, live());
      await expect(vibeFetch('https://api.test/', undefined, live())).rejects.toBeInstanceOf(VibeShieldBudgetError);
      for (let i = 0; i < MAX_IMPLICIT_BUDGETS - 1; i++) trackerForOptions({ enabled: true, name: `other-${i}` });
      // 1.024 başka bütçe: canlı bütçe sıfırlanmadı.
      await expect(vibeFetch('https://api.test/', undefined, live())).rejects.toBeInstanceOf(VibeShieldBudgetError);
      expect(fetchMock).toHaveBeenCalledTimes(3);
      // Sınırın ötesinde yeni bütçe sessizce birini düşürmez; açık bir hata verir.
      expect(() => trackerForOptions({ enabled: true, name: 'one-too-many' })).toThrow(RangeError);
      await expect(vibeFetch('https://api.test/', undefined, withBudget({ enabled: true, maxDailyRequests: 77 }))).rejects.toThrow(/distinct budgets/);
      // Açık izleyici kayıt defterine girmez.
      expect(() => trackerForOptions({ enabled: true, name: 'explicit', tracker: createBudgetTracker({ enabled: true }) })).not.toThrow();
    });

    it('the same options object keeps its budget; a shared tracker spans objects', async () => {
      const budget = { enabled: true, maxDailyRequests: 2 };
      const tracker = createBudgetTracker(budget);
      await vibeFetch('https://api.test/', undefined, withBudget({ ...budget, tracker }));
      await vibeFetch('https://api.test/', undefined, withBudget({ ...budget, tracker }));
      await expect(vibeFetch('https://api.test/', undefined, withBudget({ ...budget, tracker }))).rejects.toBeInstanceOf(VibeShieldBudgetError);
      expect(tracker.getRequests()).toBe(2);
    });

    it('N parallel calls against a 1-request limit make exactly one upstream call', async () => {
      const options = withBudget({ enabled: true, maxDailyRequests: 1 });
      const results = await Promise.allSettled(Array.from({ length: 50 }, () => vibeFetch('https://api.test/', undefined, options)));
      expect(results.filter(result => result.status === 'fulfilled')).toHaveLength(1);
      expect(results.filter(result => result.status === 'rejected').every(result => (result as PromiseRejectedResult).reason instanceof VibeShieldBudgetError)).toBe(true);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    it('N parallel calls against a $1 limit make exactly one upstream call (FETCH-2, B-02)', async () => {
      fetchMock.mockImplementation(async () => {
        await new Promise(resolve => setTimeout(resolve, 5));
        return jsonResponse({ usage: { total_tokens: 10 } });
      });
      const budget = { enabled: true, dailyDollarLimit: 1, estimatedCostPerToken: 1 };
      const tracker = createBudgetTracker(budget);
      const options = withBudget({ ...budget, tracker });
      const results = await Promise.allSettled(Array.from({ length: 50 }, () => vibeFetch('https://api.test/', undefined, options)));
      expect(results.filter(result => result.status === 'fulfilled')).toHaveLength(1);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(tracker.getCost()).toBe(10);
      expect(tracker.getRequests()).toBe(1);
    });

    it('N parallel calls at $1 each against a $5 limit make exactly five upstream calls', async () => {
      fetchMock.mockImplementation(async () => {
        await new Promise(resolve => setTimeout(resolve, 2));
        return jsonResponse({ usage: { input_tokens: 600, output_tokens: 400 } });
      });
      const budget = { enabled: true, dailyDollarLimit: 5, estimatedCostPerToken: 0.001 };
      const tracker = createBudgetTracker(budget);
      const results = await Promise.allSettled(Array.from({ length: 40 }, () => vibeFetch('https://api.test/', undefined, withBudget({ ...budget, tracker }))));
      expect(results.filter(result => result.status === 'fulfilled')).toHaveLength(5);
      expect(fetchMock).toHaveBeenCalledTimes(5);
      expect(tracker.getCost()).toBeCloseTo(5, 9);
    });

    it('runs calls concurrently once the per-call cost is known', async () => {
      const gates: Array<{ promise: Promise<Response>; resolve: (value: Response) => void }> = [];
      fetchMock.mockImplementation(() => {
        const gate = deferred<Response>();
        gates.push(gate);
        return gate.promise;
      });
      const budget = { enabled: true, dailyDollarLimit: 100, estimatedCostPerToken: 1 };
      const tracker = createBudgetTracker(budget);
      const options = withBudget({ ...budget, tracker });
      const first = vibeFetch('https://api.test/', undefined, options);
      const second = vibeFetch('https://api.test/', undefined, options);
      await settleMicrotasks();
      // Maliyet henüz bilinmiyor: ikinci çağrı ilkini bekler.
      expect(gates).toHaveLength(1);
      gates[0].resolve(jsonResponse({ usage: { total_tokens: 1 } }));
      await first;
      await settleMicrotasks();
      expect(gates).toHaveLength(2);
      const third = vibeFetch('https://api.test/', undefined, options);
      await settleMicrotasks();
      // Artık çağrı başına 1 $ ayrılıyor; 100 $ limitte ikisi birlikte çalışabilir.
      expect(gates).toHaveLength(3);
      gates[1].resolve(jsonResponse({ usage: { total_tokens: 1 } }));
      gates[2].resolve(jsonResponse({ usage: { total_tokens: 1 } }));
      await Promise.all([second, third]);
      expect(tracker.getCost()).toBe(3);
    });

    describe('dollar gate (H2, L3)', () => {
      /** Upstream that records how many calls are in flight; `respond` builds each response. */
      const upstream = (respond: () => Response, delayMs = 5) => {
        const state = { calls: 0, inFlight: 0, maxInFlight: 0, respond };
        fetchMock.mockImplementation(async () => {
          state.calls++;
          state.inFlight++;
          state.maxInFlight = Math.max(state.maxInFlight, state.inFlight);
          await new Promise(resolve => setTimeout(resolve, delayMs));
          state.inFlight--;
          return state.respond();
        });
        return state;
      };
      const dollars = (limit: number, now?: () => number) => {
        const budget = { enabled: true, dailyDollarLimit: limit, estimatedCostPerToken: 0.001 };
        const tracker = now ? new BudgetTracker({ options: budget, now }) : createBudgetTracker(budget);
        return { tracker, options: withBudget({ ...budget, tracker }) };
      };
      const usage = (tokens: number) => (): Response => jsonResponse({ usage: { total_tokens: tokens } });
      const fulfilled = (results: PromiseSettledResult<unknown>[]): number => results.filter(result => result.status === 'fulfilled').length;

      it.each<[string, () => Response | never]>([
        ['an error response', () => new Response('boom', { status: 500, headers: { 'content-type': 'text/plain' } })],
        ['a JSON body without usage', () => jsonResponse({ ok: true })],
        ['a stream', () => new Response('data: {}\n\n', { headers: { 'content-type': 'text/event-stream' } })],
        ['a connection reset', () => { throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNRESET' } }); }],
        ['a refused connection', () => { throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } }); }],
      ])('a call with unknown usage (%s) does not open the gate', async (_name, first) => {
        const { tracker, options } = dollars(1);
        const state = upstream(first, 1);
        await vibeFetch('https://api.test/', undefined, options).catch(() => undefined);
        state.calls = 0;
        state.maxInFlight = 0;
        state.respond = usage(1000); // 1 $ per call
        const results = await Promise.allSettled(Array.from({ length: 200 }, () => vibeFetch('https://api.test/', undefined, options)));
        expect(fulfilled(results)).toBe(1);
        expect(state.calls).toBe(1);
        expect(state.maxInFlight).toBe(1);
        expect(tracker.getCost()).toBeCloseTo(1, 9);
      });

      it('runs one call at a time until a call with real usage has settled', async () => {
        const { tracker, options } = dollars(100);
        const state = upstream(() => new Response('no usage here'), 3);
        await Promise.all(Array.from({ length: 6 }, () => vibeFetch('https://api.test/', undefined, options)));
        expect(state.maxInFlight).toBe(1);
        state.respond = usage(1000);
        await vibeFetch('https://api.test/', undefined, options);
        state.maxInFlight = 0;
        await Promise.all(Array.from({ length: 10 }, () => vibeFetch('https://api.test/', undefined, options)));
        expect(state.maxInFlight).toBeGreaterThan(1);
        expect(tracker.getCost()).toBeCloseTo(11, 9);
      });

      it('keeps the calls in flight within ceil(remaining / highest cost seen)', async () => {
        // Limit 10 $, çağrı başına 2 $: maliyet öğrenildikten sonra kalan 8 $ ile en fazla 4 çağrı uçuşta olabilir.
        const { tracker, options } = dollars(10);
        const state = upstream(usage(2000), 10);
        await vibeFetch('https://api.test/', undefined, options);
        state.maxInFlight = 0;
        const results = await Promise.allSettled(Array.from({ length: 50 }, () => vibeFetch('https://api.test/', undefined, options)));
        expect(state.maxInFlight).toBeLessThanOrEqual(4);
        expect(fulfilled(results)).toBe(4);
        expect(state.calls).toBe(5);
        expect(tracker.getCost()).toBeCloseTo(10, 9);
      });

      it('a cheap first call bounds later calls by the highest cost seen', async () => {
        const { tracker, options } = dollars(3);
        const state = upstream(usage(1), 1);
        await vibeFetch('https://api.test/', undefined, options);
        state.respond = usage(1000);
        await vibeFetch('https://api.test/', undefined, options); // görülen en yüksek maliyet artık 1 $
        state.calls = 0;
        state.maxInFlight = 0;
        const results = await Promise.allSettled(Array.from({ length: 40 }, () => vibeFetch('https://api.test/', undefined, options)));
        expect(state.maxInFlight).toBeLessThanOrEqual(2);
        expect(state.calls).toBe(2);
        expect(fulfilled(results)).toBe(2);
        expect(tracker.getCost()).toBeCloseTo(3.001, 9);
      });

      it('L3: the estimate is capped at the limit and cleared on day rollover', async () => {
        let now = Date.UTC(2026, 0, 1, 12);
        const { tracker, options } = dollars(1, () => now);
        const state = upstream(usage(2000), 1); // 2 $: limitin iki katı
        await vibeFetch('https://api.test/', undefined, options);
        expect((tracker as unknown as { costEstimate: number }).costEstimate).toBe(1);
        await expect(vibeFetch('https://api.test/', undefined, options)).rejects.toBeInstanceOf(VibeShieldBudgetError);

        // Ertesi gün: dünün pahalı çağrısı bugünü tek sıraya mahkûm etmez.
        now = Date.UTC(2026, 0, 2, 0, 0, 1);
        expect(tracker.getCost()).toBe(0);
        expect((tracker as unknown as { costEstimate?: number }).costEstimate).toBeUndefined();
        state.respond = usage(10);
        await vibeFetch('https://api.test/', undefined, options);
        state.maxInFlight = 0;
        const results = await Promise.allSettled(Array.from({ length: 20 }, () => vibeFetch('https://api.test/', undefined, options)));
        expect(fulfilled(results)).toBe(20);
        expect(state.maxInFlight).toBeGreaterThan(1);
      });

      it('a free price never makes calls wait', async () => {
        const tracker = createBudgetTracker({ enabled: true, dailyDollarLimit: 1, estimatedCostPerToken: 0 });
        const first = await tracker.acquire();
        const second = await tracker.acquire();
        first.settle(5);
        second.settle();
        expect(tracker.getCost()).toBe(0);
      });

      it('a cost that overflows is ignored instead of poisoning the spend', async () => {
        const tracker = createBudgetTracker({ enabled: true, dailyDollarLimit: 10, estimatedCostPerToken: 1e300 });
        expect(() => tracker.recordUsage(1e300)).toThrow(TypeError);
        const reservation = await tracker.acquire();
        reservation.settle(1e300);
        expect(tracker.getCost()).toBe(0);
      });
    });

    it('counts Anthropic, OpenAI and Gemini usage shapes (FETCH-1, B-03)', async () => {
      const bodies = [
        { usage: { input_tokens: 2, output_tokens: 3 } },
        { usage: { prompt_tokens: 4, completion_tokens: 6 } },
        { usageMetadata: { totalTokenCount: 7 } },
        { usage: { total_tokens: 8.5 } },
      ];
      const budget = { enabled: true, dailyDollarLimit: 1000, estimatedCostPerToken: 1 };
      const tracker = createBudgetTracker(budget);
      for (const body of bodies) {
        fetchMock.mockImplementationOnce(async () => jsonResponse(body));
        await vibeFetch('https://api.test/', undefined, withBudget({ ...budget, tracker }));
      }
      expect(tracker.getCost()).toBe(5 + 10 + 7 + 8.5);
    });

    it('a negative or non-numeric upstream value never reduces the recorded spend (B-03)', async () => {
      const budget = { enabled: true, dailyDollarLimit: 1000, estimatedCostPerToken: 1 };
      const tracker = createBudgetTracker(budget);
      tracker.recordUsage(5);
      for (const body of [{ usage: { total_tokens: -1e9 } }, { usage: { total_tokens: '7' } }, { usage: null }, {}]) {
        fetchMock.mockImplementationOnce(async () => jsonResponse(body));
        await vibeFetch('https://api.test/', undefined, withBudget({ ...budget, tracker }));
      }
      expect(tracker.getCost()).toBe(5);
      expect(tracker.getRequests()).toBe(4);
    });

    it('does not parse non-JSON, streaming or oversized responses (T10)', async () => {
      const budget = { enabled: true, dailyDollarLimit: 1000, estimatedCostPerToken: 1 };
      const tracker = createBudgetTracker(budget);
      const usage = JSON.stringify({ usage: { total_tokens: 50 } });
      const huge = JSON.stringify({ usage: { total_tokens: 50 }, padding: 'x'.repeat(MAX_USAGE_BODY_BYTES) });
      let pulled = 0;
      const endless = new ReadableStream<Uint8Array>({
        pull(controller) {
          pulled++;
          controller.enqueue(new TextEncoder().encode(`data: ${usage}\n\n`));
        },
      });
      const responses = [
        new Response(usage, { headers: { 'content-type': 'text/plain' } }),
        new Response(usage),
        new Response('not json', { headers: { 'content-type': 'application/json' } }),
        new Response(endless, { headers: { 'content-type': 'text/event-stream' } }),
        new Response(huge, { headers: { 'content-type': 'application/json' } }),
        new Response(huge, { headers: { 'content-type': 'application/json', 'content-length': String(huge.length) } }),
        new Response(null, { status: 204, headers: { 'content-type': 'application/json' } }),
      ];
      for (const response of responses) {
        fetchMock.mockImplementationOnce(async () => response);
        const returned = await vibeFetch('https://api.test/', undefined, withBudget({ ...budget, tracker }));
        expect(returned).toBe(response);
        expect(returned.bodyUsed).toBe(false);
      }
      expect(tracker.getCost()).toBe(0);
      expect(tracker.getRequests()).toBe(responses.length);
      // Akış gövdesi tüketilmedi (yalnızca akışın kendi ön belleği kadar çekildi).
      expect(pulled).toBeLessThan(5);
      // Sınırı aşan gövde çağırana eksiksiz kalır.
      expect((await responses[4].text()).length).toBe(huge.length);
    });

    it('stops reading an unbounded JSON body at the size limit', async () => {
      let produced = 0;
      const chunk = new TextEncoder().encode('x'.repeat(64 * 1024));
      const endless = new ReadableStream<Uint8Array>({
        pull(controller) {
          produced += chunk.byteLength;
          controller.enqueue(chunk);
        },
      });
      fetchMock.mockImplementationOnce(async () => new Response(endless, { headers: { 'content-type': 'application/json' } }));
      const budget = { enabled: true, dailyDollarLimit: 10, estimatedCostPerToken: 1 };
      const response = await vibeFetch('https://api.test/', undefined, withBudget(budget));
      expect(produced).toBeLessThanOrEqual(MAX_USAGE_BODY_BYTES + 4 * chunk.byteLength);
      await response.body?.cancel();
    });

    it('tracker.recordUsage covers streaming responses', async () => {
      const budget = { enabled: true, dailyDollarLimit: 1, estimatedCostPerToken: 0.5 };
      const tracker = createBudgetTracker(budget);
      fetchMock.mockImplementation(async () => new Response('data: {}\n\n', { headers: { 'content-type': 'text/event-stream' } }));
      await vibeFetch('https://api.test/stream', undefined, withBudget({ ...budget, tracker }));
      tracker.recordUsage(2); // akış bittiğinde çağıranın bildirdiği kullanım
      await expect(vibeFetch('https://api.test/stream', undefined, withBudget({ ...budget, tracker }))).rejects.toBeInstanceOf(VibeShieldBudgetError);
    });

    it('a call that never reached the upstream does not use up the request budget', async () => {
      const budget = { enabled: true, maxDailyRequests: 1 };
      const tracker = createBudgetTracker(budget);
      await expect(vibeFetch('http://127.0.0.1/', undefined, { budget: { ...budget, tracker } })).rejects.toThrow('SSRF');
      const failingDns = { budget: { ...budget, tracker }, ssrf: { lookup: async () => { throw new Error('ENOTFOUND'); } } };
      await expect(vibeFetch('https://api.test/', undefined, failingDns)).rejects.toThrow('SSRF');
      expect(tracker.getRequests()).toBe(0);
      // L4: bağlantı kurulamadıysa hiçbir şey gönderilmedi; çağrı sayılmaz.
      for (const code of ['ECONNREFUSED', 'ENOTFOUND', 'EHOSTUNREACH', 'UND_ERR_CONNECT_TIMEOUT']) {
        fetchMock.mockImplementationOnce(async () => { throw Object.assign(new TypeError('fetch failed'), { cause: { code } }); });
        await expect(vibeFetch('https://api.test/', undefined, withBudget({ ...budget, tracker }))).rejects.toThrow('fetch failed');
      }
      expect(tracker.getRequests()).toBe(0);
      // Bağlantı kurulduktan sonra kopan ya da nedeni bilinmeyen hata sayılır.
      fetchMock.mockImplementationOnce(async () => { throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNRESET' } }); });
      await expect(vibeFetch('https://api.test/', undefined, withBudget({ ...budget, tracker }))).rejects.toThrow('fetch failed');
      expect(tracker.getRequests()).toBe(1);
    });

    it('a disabled budget neither counts nor blocks', async () => {
      const budget = { enabled: false, maxDailyRequests: 0 };
      const tracker = createBudgetTracker(budget);
      await vibeFetch('https://api.test/', undefined, withBudget({ ...budget, tracker }));
      expect(tracker.getRequests()).toBe(0);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });
  });
});
