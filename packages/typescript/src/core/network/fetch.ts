import { extractTokenUsage, trackerForOptions, validateBudgetOptions } from '../ai/budget.js';
import type { BudgetOptions, BudgetReservation, VibeFetchOptions } from '../../types/index.js';
import { analyzeUrl, normalizeSsrfOptions } from './ssrf-protector.js';
import type { NormalizedSsrfOptions } from './ssrf-protector.js';
import { VibeShieldSSRFError, resolveAnalysis } from './ssrf-security.js';

/** Redirect hops `vibeFetch` follows before giving up. */
export const MAX_REDIRECTS = 5;
/** Default for `timeoutMs`. */
export const DEFAULT_TIMEOUT_MS = 30_000;
/** Largest JSON body that is read to look for token usage. */
export const MAX_USAGE_BODY_BYTES = 1024 * 1024;

const FETCH_OPTION_KEYS: ReadonlySet<string> = new Set(['budget', 'ssrf', 'timeoutMs', 'forwardHeadersOnRedirect']);
const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);
/** Request headers that may follow a redirect to another origin. Everything else is dropped. */
const CROSS_ORIGIN_HEADERS: ReadonlySet<string> = new Set(['accept', 'accept-language', 'accept-encoding', 'user-agent']);
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
// U+0000-U+001F ve U+007F; boşluk hariç (boşluk kodlanarak izlenir).
const LOCATION_CONTROL = /[\u0000-\u001f\u007f]/;
/** `fetch` failure codes (on `error.cause.code`) that mean no connection was established. */
const CONNECT_PHASE_ERROR_CODES: ReadonlySet<string> = new Set([
  'ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'EHOSTUNREACH', 'ENETUNREACH', 'EADDRNOTAVAIL', 'UND_ERR_CONNECT_TIMEOUT',
]);
const BODY_HEADERS = ['content-type', 'content-length', 'content-encoding', 'content-language', 'content-location'];

export type VibeFetchErrorCode = 'timeout' | 'too_many_redirects' | 'invalid_redirect' | 'redirect_body';

/** Thrown by `vibeFetch` for a timeout or a redirect it refuses to follow. */
export class VibeShieldFetchError extends Error {
  public readonly code: VibeFetchErrorCode;

  constructor(code: VibeFetchErrorCode, message: string) {
    super(`[VibeShield] ${message}`);
    this.name = 'VibeShieldFetchError';
    this.code = code;
    Object.setPrototypeOf(this, VibeShieldFetchError.prototype);
  }
}

interface FetchPlan {
  ssrf: NormalizedSsrfOptions | null;
  budget?: BudgetOptions;
  timeoutMs: number;
  /** Lowercase names of extra headers the caller lets cross origins on a redirect. */
  forwardHeaders: ReadonlySet<string>;
}

const NO_HEADERS: ReadonlySet<string> = new Set();

function planFor(options?: VibeFetchOptions): FetchPlan {
  if (options === undefined) return { ssrf: normalizeSsrfOptions(), timeoutMs: DEFAULT_TIMEOUT_MS, forwardHeaders: NO_HEADERS };
  if (typeof options !== 'object' || options === null || Array.isArray(options)) {
    throw new TypeError('[VibeShield] vibeFetch options must be an object');
  }
  for (const key of Object.keys(options)) {
    if (!FETCH_OPTION_KEYS.has(key)) throw new TypeError(`[VibeShield] Unknown vibeFetch option: ${key}`);
  }
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new TypeError('[VibeShield] vibeFetch option timeoutMs must be a positive, finite number');
  }
  // Yalnızca açıkça yazılmış `false` denetimi kapatır; null, 0 veya yanlış tip hata verir.
  const ssrf = options.ssrf === false ? null : normalizeSsrfOptions(options.ssrf);
  const forward = options.forwardHeadersOnRedirect;
  if (forward !== undefined && (!Array.isArray(forward) || !forward.every(name => typeof name === 'string' && HEADER_NAME.test(name)))) {
    throw new TypeError('[VibeShield] vibeFetch option forwardHeadersOnRedirect must be an array of header names');
  }
  if (options.budget !== undefined) validateBudgetOptions(options.budget);
  return { ssrf, budget: options.budget, timeoutMs, forwardHeaders: new Set((forward ?? []).map(name => name.toLowerCase())) };
}

interface OutboundRequest {
  url: string;
  method: string;
  headers: Headers;
  body: BodyInit | null | undefined;
  /** False for a stream: it can be sent once, so a 307/308 redirect cannot repeat it. */
  replayable: boolean;
  redirect: RequestRedirect;
  signal?: AbortSignal | null;
  passthrough: RequestInit;
}

function isReplayableBody(body: unknown): boolean {
  return body === null || body === undefined || typeof body === 'string' || body instanceof URLSearchParams
    || body instanceof ArrayBuffer || ArrayBuffer.isView(body) || body instanceof Blob || body instanceof FormData;
}

function describeRequest(input: RequestInfo | URL, init?: RequestInit): OutboundRequest {
  if (typeof input === 'string' || input instanceof URL) {
    const { method, headers, body, redirect, signal, ...passthrough } = init ?? {};
    return {
      url: String(input),
      method: method ?? 'GET',
      headers: new Headers(headers),
      body,
      replayable: isReplayableBody(body),
      redirect: redirect ?? 'follow',
      signal,
      passthrough,
    };
  }
  const request = init === undefined ? input : new Request(input, init);
  return {
    url: request.url,
    method: request.method,
    headers: new Headers(request.headers),
    body: request.body,
    replayable: request.body === null,
    redirect: request.redirect,
    signal: request.signal,
    passthrough: {},
  };
}

/** Applies the method and header changes a redirect requires. */
function followRedirect(request: OutboundRequest, status: number, nextUrl: string, plan: FetchPlan): void {
  const method = request.method.toUpperCase();
  const becomesGet = (status === 303 && method !== 'GET' && method !== 'HEAD') || ((status === 301 || status === 302) && method === 'POST');
  if (becomesGet) {
    request.method = 'GET';
    request.body = undefined;
    request.replayable = true;
    for (const name of BODY_HEADERS) request.headers.delete(name);
  } else if (!request.replayable) {
    throw new VibeShieldFetchError('redirect_body', 'Cannot follow the redirect: the request body is a stream and cannot be sent again');
  }
  if (new URL(nextUrl).origin !== new URL(request.url).origin) {
    // Başka origin'e yalnızca zararsız başlıklar taşınır: API anahtarı başlıklarının adı sınırsız çeşitlidir
    // (X-Api-Key, x-goog-api-key, api-key ...), bu yüzden yasak listesi yerine izin listesi kullanılır.
    const kept = new Headers();
    const replaysBody = request.body !== undefined && request.body !== null;
    request.headers.forEach((value, name) => {
      if (CROSS_ORIGIN_HEADERS.has(name) || plan.forwardHeaders.has(name) || (name === 'content-type' && replaysBody)) kept.append(name, value);
    });
    request.headers = kept;
  }
  request.url = nextUrl;
}

/** Settles like `promise`, but rejects as soon as `signal` aborts (the promise itself may never settle). */
function abortable<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) return Promise.reject(signal.reason);
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => reject(signal.reason);
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(resolve, reject).finally(() => signal.removeEventListener('abort', onAbort));
  });
}

async function checkedUrl(url: string, ssrf: NormalizedSsrfOptions | null, signal: AbortSignal): Promise<string> {
  if (ssrf === null) {
    // SSRF denetimi kapalıyken bile yönlendirme http(s) dışına çıkamaz.
    const protocol = new URL(url).protocol;
    if (protocol !== 'http:' && protocol !== 'https:') throw new VibeShieldSSRFError(url, 'Forbidden protocol', 'forbidden_protocol');
    return url;
  }
  // Çözümleyici hiç yanıt vermeyebilir; denetim de süre sınırına ve iptale tabidir.
  const verdict = await abortable(resolveAnalysis(analyzeUrl(url, ssrf), ssrf), signal);
  if (!verdict.safe) throw new VibeShieldSSRFError(url, verdict.reason || 'Blocked by SSRF policy', verdict.code);
  return verdict.url as string;
}

/** True for a `fetch` failure that happened before a connection existed: nothing was sent. */
function failedBeforeConnecting(error: unknown): boolean {
  const code = (error as { cause?: { code?: unknown } } | null)?.cause?.code;
  return typeof code === 'string' && CONNECT_PHASE_ERROR_CODES.has(code);
}

/**
 * Reads token usage from a JSON response without consuming the caller's body.
 * Streaming, non-JSON and oversized responses are not read.
 */
async function readTokenUsage(response: Response): Promise<number | null> {
  const mediaType = (response.headers.get('content-type') ?? '').split(';')[0].trim().toLowerCase();
  if (mediaType !== 'application/json' && !mediaType.endsWith('+json')) return null;
  const declared = response.headers.get('content-length');
  if (declared !== null && !(Number(declared) <= MAX_USAGE_BODY_BYTES)) return null;
  if (response.body === null || response.bodyUsed) return null;

  const reader = response.clone().body?.getReader();
  if (reader === undefined) return null;
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_USAGE_BODY_BYTES) {
      // Beklenmez: tee edilmiş akışta iptal sözü, çağıranın kopyası da kapanana kadar çözülmez.
      void reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return extractTokenUsage(JSON.parse(new TextDecoder().decode(bytes)));
  } catch {
    return null;
  }
}

async function send(request: OutboundRequest, plan: FetchPlan, signal: AbortSignal, onUpstreamCall: () => void): Promise<Response> {
  request.url = await checkedUrl(request.url, plan.ssrf, signal);
  for (let hop = 0; ; hop++) {
    const init: RequestInit & { duplex?: string } = {
      ...request.passthrough,
      method: request.method,
      headers: request.headers,
      body: request.body,
      redirect: 'manual',
      signal,
    };
    if (request.body instanceof ReadableStream) init.duplex = 'half';
    let response: Response;
    try {
      response = await fetch(request.url, init);
    } catch (error) {
      // Bağlantı kurulamadıysa hiçbir şey gönderilmedi; bu çağrı kotadan düşülmez.
      if (!failedBeforeConnecting(error)) onUpstreamCall();
      throw error;
    }
    onUpstreamCall();

    if (response.type === 'opaqueredirect') {
      throw new VibeShieldFetchError('invalid_redirect', 'Cannot inspect the redirect target in this runtime');
    }
    if (!REDIRECT_STATUSES.has(response.status) || request.redirect === 'manual') return response;
    const location = response.headers.get('location');
    if (location === null) return response;
    await response.body?.cancel();
    if (request.redirect === 'error') throw new VibeShieldFetchError('invalid_redirect', 'Redirect received while redirect mode is "error"');
    if (hop >= MAX_REDIRECTS) throw new VibeShieldFetchError('too_many_redirects', `Too many redirects (limit ${MAX_REDIRECTS})`);

    // URL sınıfı sekme / satır sonu karakterlerini siler ve "\" işaretini "/" yapar; Python tarafıyla aynı
    // kararı vermek için bunlar çözümlemeden önce reddedilir. Boşluk ve ASCII dışı karakterler kodlanır.
    if (LOCATION_CONTROL.test(location)) throw new VibeShieldSSRFError(location, 'URL contains control characters or whitespace', 'control_characters');
    if (location.includes('\\')) throw new VibeShieldSSRFError(location, 'URL contains a backslash', 'backslash');
    let target: string;
    try {
      target = new URL(location, request.url).href;
    } catch {
      throw new VibeShieldFetchError('invalid_redirect', 'Redirect location is not a valid URL');
    }
    // Her sıçrama ilk istekle aynı denetimden geçer.
    followRedirect(request, response.status, await checkedUrl(target, plan.ssrf, signal), plan);
  }
}

/**
 * One signal that aborts when the caller's signal or the timeout does. `dispose` detaches from the
 * caller's signal so a long-lived signal does not collect one listener per call.
 */
function linkSignals(timeout: AbortSignal, caller?: AbortSignal): { signal: AbortSignal; dispose: () => void } {
  if (caller === undefined) return { signal: timeout, dispose: () => undefined };
  const any = (AbortSignal as unknown as { any?: (signals: AbortSignal[]) => AbortSignal }).any;
  // AbortSignal.any kaynak sinyallere zayıf bağlanır: dinleyici birikmez ve dönen gövde çağıranın sinyaliyle iptal edilebilir.
  if (typeof any === 'function') return { signal: any.call(AbortSignal, [caller, timeout]), dispose: () => undefined };
  const controller = new AbortController();
  const forward = (event: Event): void => controller.abort((event.target as AbortSignal).reason);
  if (caller.aborted) controller.abort(caller.reason);
  else if (timeout.aborted) controller.abort(timeout.reason);
  caller.addEventListener('abort', forward, { once: true });
  timeout.addEventListener('abort', forward, { once: true });
  return {
    signal: controller.signal,
    dispose: () => {
      caller.removeEventListener('abort', forward);
      timeout.removeEventListener('abort', forward);
    },
  };
}

/**
 * A guarded replacement for `fetch` for server-side outbound calls.
 *
 * - SSRF: the URL is validated and its hostname resolved before the request (`resolveAndValidateUrl`);
 *   redirects are followed manually (at most 5), each hop is validated the same way, and only a short
 *   list of harmless headers follows a redirect to another origin. `ssrf: false` opts out.
 * - Timeout: 30 s until the final response headers by default (`timeoutMs`).
 * - Budget: with `budget.enabled`, a daily request / dollar limit is enforced before the call and the
 *   cost of a JSON response is recorded before the response is returned.
 *
 * Limitation: the global `fetch` resolves the hostname again when it connects. A DNS answer that changes
 * between the check and the connection (DNS rebinding) is not caught; the connection cannot be pinned
 * to the checked address through `fetch`.
 *
 * @throws {VibeShieldSSRFError} When the URL or a redirect target is blocked.
 * @throws {VibeShieldBudgetError} When a budget limit is reached.
 * @throws {VibeShieldFetchError} On timeout, too many redirects or a redirect that cannot be followed.
 */
export async function vibeFetch(input: RequestInfo | URL, init?: RequestInit, options?: VibeFetchOptions): Promise<Response> {
  const plan = planFor(options);
  const request = describeRequest(input, init);
  const budget = plan.budget;

  // Statik denetim bütçeden önce: engellenen bir URL kota harcamaz ve kuyruğa girmez.
  if (plan.ssrf !== null) {
    const analysis = analyzeUrl(request.url, plan.ssrf);
    if (!analysis.safe) throw new VibeShieldSSRFError(request.url, analysis.reason || 'Blocked by SSRF policy', analysis.code);
  }

  const timeoutController = new AbortController();
  const timer = setTimeout(
    () => timeoutController.abort(new VibeShieldFetchError('timeout', `Request timed out after ${plan.timeoutMs} ms`)),
    plan.timeoutMs,
  );
  const { signal, dispose } = linkSignals(timeoutController.signal, request.signal ?? undefined);

  let reservation: BudgetReservation | undefined;
  let upstreamCalled = false;
  try {
    reservation = budget?.enabled ? await trackerForOptions(budget).acquire(budget, signal) : undefined;
    const response = await send(request, plan, signal, () => { upstreamCalled = true; });
    let tokens: number | null = null;
    if (reservation !== undefined && budget?.estimatedCostPerToken !== undefined) {
      try {
        tokens = await abortable(readTokenUsage(response), signal);
      } catch (error) {
        if (signal.aborted) throw error;
      }
    }
    reservation?.settle(tokens ?? undefined);
    return response;
  } catch (error) {
    // Üst servise ulaşmamış bir çağrı kotadan düşülmez; ulaşmış olabilecek çağrı sayılır.
    if (upstreamCalled) reservation?.settle();
    else reservation?.release();
    throw signal.aborted && signal.reason !== undefined ? signal.reason : error;
  } finally {
    clearTimeout(timer);
    dispose();
  }
}
