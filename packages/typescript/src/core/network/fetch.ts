import { extractTokenUsage, trackerForOptions } from '../ai/budget.js';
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

const FETCH_OPTION_KEYS: ReadonlySet<string> = new Set(['budget', 'ssrf', 'timeoutMs']);
const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);
const CREDENTIAL_HEADERS = ['authorization', 'cookie', 'proxy-authorization'];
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
}

function planFor(options?: VibeFetchOptions): FetchPlan {
  if (options === undefined) return { ssrf: normalizeSsrfOptions(), timeoutMs: DEFAULT_TIMEOUT_MS };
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
  return { ssrf, budget: options.budget, timeoutMs };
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
function followRedirect(request: OutboundRequest, status: number, nextUrl: string): void {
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
  // Kimlik bilgisi başka bir origin'e taşınmaz.
  if (new URL(nextUrl).origin !== new URL(request.url).origin) {
    for (const name of CREDENTIAL_HEADERS) request.headers.delete(name);
  }
  request.url = nextUrl;
}

async function checkedUrl(url: string, ssrf: NormalizedSsrfOptions | null): Promise<string> {
  if (ssrf === null) {
    // SSRF denetimi kapalıyken bile yönlendirme http(s) dışına çıkamaz.
    const protocol = new URL(url).protocol;
    if (protocol !== 'http:' && protocol !== 'https:') throw new VibeShieldSSRFError(url, 'Forbidden protocol', 'forbidden_protocol');
    return url;
  }
  const verdict = await resolveAnalysis(analyzeUrl(url, ssrf), ssrf);
  if (!verdict.safe) throw new VibeShieldSSRFError(url, verdict.reason || 'Blocked by SSRF policy', verdict.code);
  return verdict.url as string;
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
  request.url = await checkedUrl(request.url, plan.ssrf);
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
    onUpstreamCall();
    const response = await fetch(request.url, init);

    if (response.type === 'opaqueredirect') {
      throw new VibeShieldFetchError('invalid_redirect', 'Cannot inspect the redirect target in this runtime');
    }
    if (!REDIRECT_STATUSES.has(response.status) || request.redirect === 'manual') return response;
    const location = response.headers.get('location');
    if (location === null) return response;
    await response.body?.cancel();
    if (request.redirect === 'error') throw new VibeShieldFetchError('invalid_redirect', 'Redirect received while redirect mode is "error"');
    if (hop >= MAX_REDIRECTS) throw new VibeShieldFetchError('too_many_redirects', `Too many redirects (limit ${MAX_REDIRECTS})`);

    let target: string;
    try {
      target = new URL(location, request.url).href;
    } catch {
      throw new VibeShieldFetchError('invalid_redirect', 'Redirect location is not a valid URL');
    }
    // Her sıçrama ilk istekle aynı denetimden geçer.
    followRedirect(request, response.status, await checkedUrl(target, plan.ssrf));
  }
}

/**
 * A guarded replacement for `fetch` for server-side outbound calls.
 *
 * - SSRF: the URL is validated and its hostname resolved before the request (`resolveAndValidateUrl`);
 *   redirects are followed manually (at most 5), each hop is validated the same way, and
 *   `Authorization` / `Cookie` headers are dropped when a redirect changes origin. `ssrf: false` opts out.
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
  const tracker = budget === undefined ? undefined : trackerForOptions(budget);

  // Statik denetim bütçeden önce: engellenen bir URL kota harcamaz ve kuyruğa girmez.
  if (plan.ssrf !== null) {
    const analysis = analyzeUrl(request.url, plan.ssrf);
    if (!analysis.safe) throw new VibeShieldSSRFError(request.url, analysis.reason || 'Blocked by SSRF policy', analysis.code);
  }

  const controller = new AbortController();
  const userSignal = request.signal ?? undefined;
  const onUserAbort = (): void => controller.abort(userSignal?.reason);
  if (userSignal?.aborted) onUserAbort();
  else userSignal?.addEventListener('abort', onUserAbort, { once: true });
  const timer = setTimeout(
    () => controller.abort(new VibeShieldFetchError('timeout', `Request timed out after ${plan.timeoutMs} ms`)),
    plan.timeoutMs,
  );

  let reservation: BudgetReservation | undefined;
  let upstreamCalled = false;
  try {
    reservation = budget !== undefined && tracker !== undefined ? await tracker.acquire(budget, controller.signal) : undefined;
    const response = await send(request, plan, controller.signal, () => { upstreamCalled = true; });
    let tokens: number | null = null;
    if (reservation !== undefined && budget?.enabled && budget.estimatedCostPerToken !== undefined) {
      try {
        tokens = await readTokenUsage(response);
      } catch (error) {
        if (controller.signal.aborted) throw error;
      }
    }
    reservation?.settle(tokens ?? undefined);
    return response;
  } catch (error) {
    // Üst servise ulaşmamış bir çağrı kotadan düşülmez; ulaşmış olabilecek çağrı sayılır.
    if (upstreamCalled) reservation?.settle();
    else reservation?.release();
    throw controller.signal.aborted && controller.signal.reason !== undefined ? controller.signal.reason : error;
  } finally {
    clearTimeout(timer);
  }
}
