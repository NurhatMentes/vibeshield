import type { ResolvedUrlValidationResult, SsrfLookupAddress, SsrfOptions } from '../../types/index.js';
import { classifyAddress } from './ip-classifier.js';
import { analyzeUrl, blockedVerdict, isCategoryAllowed, normalizeSsrfOptions } from './ssrf-protector.js';
import type { NormalizedSsrfOptions, UrlAnalysis } from './ssrf-protector.js';

/**
 * Custom error thrown when an SSRF validation check fails.
 *
 * The message carries the fixed reason only. The blocked URL is available on `url` for server-side
 * handling, but it is not part of the message and not enumerable, so it does not leak into responses
 * or serialized logs by accident (a URL can hold tokens in its query string).
 */
export class VibeShieldSSRFError extends Error {
  public declare readonly url: string;
  public readonly reason: string;
  public readonly code?: string;

  constructor(url: string, reason: string, code?: string) {
    super(`[VibeShield] SSRF Protection: URL blocked. Reason: ${reason}`);
    this.name = 'VibeShieldSSRFError';
    this.reason = reason;
    this.code = code;
    Object.defineProperty(this, 'url', { value: url, enumerable: false, writable: false });
    Object.setPrototypeOf(this, VibeShieldSSRFError.prototype);
  }
}

/**
 * Enforces that the given URL passes the static SSRF check (`validateUrl`).
 * It does not resolve the hostname; use `resolveAndValidateUrl` or `vibeFetch` for a DNS-aware check.
 *
 * @throws {VibeShieldSSRFError} If the URL is not safe.
 */
export function enforceSafeUrl(targetUrl: string, options?: SsrfOptions): void {
  const analysis = analyzeUrl(targetUrl, normalizeSsrfOptions(options));
  if (!analysis.safe) {
    throw new VibeShieldSSRFError(targetUrl, analysis.reason || 'Blocked by SSRF policy', analysis.code);
  }
}

async function systemLookup(hostname: string): Promise<SsrfLookupAddress[]> {
  // Tembel içe aktarma: statik denetim Node'a özgü modül gerektirmeden her çalışma zamanında yüklenebilsin.
  const dns = await import('node:dns');
  return dns.promises.lookup(hostname, { all: true, verbatim: true });
}

/**
 * DNS-aware check on an already analysed URL. Shared by `resolveAndValidateUrl` and `vibeFetch`.
 */
export async function resolveAnalysis(analysis: UrlAnalysis, options: NormalizedSsrfOptions): Promise<ResolvedUrlValidationResult> {
  if (!analysis.safe) return { safe: false, reason: analysis.reason, code: analysis.code };
  const hostname = analysis.hostname as string;
  // IP yazımı statik denetimden zaten geçti; izin listesindeki ad ise bilerek çözümlenmez.
  if (analysis.allowListed || analysis.hostKind !== 'domain') {
    return { safe: true, url: analysis.url, addresses: analysis.hostKind === 'domain' ? [] : [hostname] };
  }

  let answers: SsrfLookupAddress[];
  try {
    answers = await (options.lookup ?? systemLookup)(hostname);
  } catch {
    return blockedVerdict('dns_failure');
  }
  if (!Array.isArray(answers) || answers.length === 0) return blockedVerdict('dns_failure');

  const addresses: string[] = [];
  for (const answer of answers) {
    const address = typeof answer === 'string' ? answer : answer?.address;
    // Tek bir yasak adres yeterlidir: bağlantının hangi kayda gideceğini biz seçemiyoruz.
    if (!isCategoryAllowed(classifyAddress(address), options)) return blockedVerdict('resolved_address');
    addresses.push(address as string);
  }
  return { safe: true, url: analysis.url, addresses };
}

/**
 * Validates a URL like `validateUrl`, then resolves the hostname and rejects the URL if ANY resolved
 * address is in a blocked range. A name that cannot be resolved is rejected.
 *
 * Limitation: the answer can change between this check and the connection made later (DNS rebinding).
 * The check narrows that window; it cannot close it for a client that resolves the name again.
 *
 * @param targetUrl - The URL string to validate.
 * @param options - `allowHosts`, `allowPrivateNetworks`, `allowInternationalHosts`, `lookup` (injectable resolver).
 */
export async function resolveAndValidateUrl(targetUrl: string, options?: SsrfOptions): Promise<ResolvedUrlValidationResult> {
  const normalized = normalizeSsrfOptions(options);
  return resolveAnalysis(analyzeUrl(targetUrl, normalized), normalized);
}
