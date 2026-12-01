import {
  PromptShield,
  generateCanaryToken,
  hasUnscannedInput,
  resolvePayloadScanOptions,
} from '../../core/ai/prompt-shield.js';
import type { PromptShieldOptions, PromptShieldResult } from '../../core/ai/prompt-shield.js';

export interface PromptShieldMiddlewareOptions extends PromptShieldOptions {
  /**
   * Field names whose values are scanned at any depth (strings, arrays, chat-style `messages[].content`),
   * compared without case, `_` and `-`. `'*'` scans every string. Default: `DEFAULT_PROMPT_FIELDS`.
   */
  fields?: readonly string[] | '*';
  /** Also scan query parameters. Default false. */
  scanQuery?: boolean;
  /** Combined score from which the request counts as an attack. Default: `thresholdHigh` (80). */
  threshold?: number;
  /** Default true. With false the handler runs and reads the verdict from `req.promptShieldResult`. */
  blockOnDetection?: boolean;
  /** Called for every detection. An exception thrown here does not change the decision. */
  onDetection?: (result: PromptShieldResult, req: any) => void;
  /**
   * Bodies that are neither JSON nor form-urlencoded cannot be scanned. Default false: they are rejected
   * with 415. With true they reach the handler unscanned.
   */
  allowUnscannedContentTypes?: boolean;
  /** Nesting depth that is scanned. Default 32. */
  maxDepth?: number;
  /** Total characters scanned per request. Default 1000000. */
  maxTotalLength?: number;
  /** Largest body the route-handler wrapper reads. Larger bodies are rejected with 413. Default 1048576. */
  maxBodyBytes?: number;
}

const DEFAULT_MAX_BODY_BYTES = 1048576;
const SHIELD_KEYS = ['thresholdMedium', 'thresholdHigh', 'thresholdCritical', 'maxLength', 'customPatterns'] as const;
const OWN_KEYS = [
  'fields', 'scanQuery', 'threshold', 'blockOnDetection', 'onDetection', 'allowUnscannedContentTypes',
  'maxDepth', 'maxTotalLength', 'maxBodyBytes',
];

interface Rejection {
  status: number;
  body: Record<string, unknown>;
}

const NOT_SCANNABLE: Rejection = { status: 400, body: { error: 'Bad Request', message: 'Request body could not be scanned' } };
const TOO_LARGE: Rejection = { status: 413, body: { error: 'Payload Too Large', message: 'Request body exceeds the scan limit' } };
const UNSUPPORTED: Rejection = { status: 415, body: { error: 'Unsupported Media Type', message: 'Request content type cannot be scanned' } };

type BodyKind = 'json' | 'form' | 'other';

function bodyKind(contentType: unknown): BodyKind {
  const mime = typeof contentType === 'string' ? contentType.split(';')[0].trim().toLowerCase() : '';
  if (mime === 'application/json' || mime.endsWith('+json')) return 'json';
  if (mime === 'application/x-www-form-urlencoded') return 'form';
  return 'other';
}

/** Query-string or form pairs as an object; repeated names become arrays. */
function pairsToObject(params: URLSearchParams): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = Object.create(null);
  for (const [name, value] of params) {
    const current = out[name];
    if (current === undefined) out[name] = value;
    else if (Array.isArray(current)) current.push(value);
    else out[name] = [current, value];
  }
  return out;
}

/** Parses raw body text (a leading byte-order mark is ignored). Returns `undefined` when it cannot be parsed. */
function parseBody(kind: BodyKind, raw: string): { value: unknown } | undefined {
  const text = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
  if (kind === 'form') return { value: pairsToObject(new URLSearchParams(text)) };
  try {
    return { value: JSON.parse(text) };
  } catch {
    return undefined;
  }
}

function boolOption(name: string, value: unknown, fallback: boolean): boolean {
  if (value === undefined) return fallback;
  if (typeof value !== 'boolean') throw new TypeError(`promptShieldMiddleware: ${name} must be a boolean`);
  return value;
}

function headerOf(req: any, name: string): string | undefined {
  const headers = req?.headers;
  if (!headers) return undefined;
  const value = typeof headers.get === 'function' ? headers.get(name) : headers[name];
  if (Array.isArray(value)) return value[0];
  return typeof value === 'string' ? value : undefined;
}

function sendJson(res: any, rejection: Rejection): unknown {
  if (res && typeof res.status === 'function') return res.status(rejection.status).json(rejection.body);
  // Plain node:http response
  res.statusCode = rejection.status;
  res.setHeader('Content-Type', 'application/json');
  return res.end(JSON.stringify(rejection.body));
}

function toResponse(rejection: Rejection): Response {
  return new Response(JSON.stringify(rejection.body), {
    status: rejection.status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function attach(req: any, name: string, value: unknown): void {
  try {
    req[name] = value;
  } catch {
    // A frozen request object cannot carry the value; the decision itself is not affected.
  }
}

/**
 * Prompt-injection guard for Express (`app.post(path, promptShieldMiddleware(), handler)`, after a body
 * parser) and for Next.js route handlers (`export const POST = promptShieldMiddleware()(handler)`).
 *
 * The request is never modified. A fresh canary is generated per request and exposed as
 * `req.promptShieldCanary`; the scan result is exposed as `req.promptShieldResult`.
 */
export function promptShieldMiddleware(options: PromptShieldMiddlewareOptions = {}) {
  if (typeof options !== 'object' || options === null || Array.isArray(options)) {
    throw new TypeError('promptShieldMiddleware: options must be an object');
  }
  for (const key of Object.keys(options)) {
    if (!OWN_KEYS.includes(key) && !(SHIELD_KEYS as readonly string[]).includes(key)) {
      throw new TypeError(`promptShieldMiddleware: unknown option "${key}"`);
    }
  }
  const shieldOptions: PromptShieldOptions = {};
  for (const key of SHIELD_KEYS) {
    if (options[key] !== undefined) (shieldOptions as Record<string, unknown>)[key] = options[key];
  }
  const shield = new PromptShield(shieldOptions);

  const scanOptions = { fields: options.fields, maxDepth: options.maxDepth, maxTotalLength: options.maxTotalLength };
  resolvePayloadScanOptions(scanOptions);

  const threshold = options.threshold ?? shield.blockThreshold;
  if (typeof threshold !== 'number' || !Number.isFinite(threshold) || threshold <= 0) {
    throw new TypeError('promptShieldMiddleware: threshold must be a finite number greater than 0');
  }
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  if (typeof maxBodyBytes !== 'number' || !Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    throw new TypeError('promptShieldMiddleware: maxBodyBytes must be a positive integer');
  }
  const scanQuery = boolOption('scanQuery', options.scanQuery, false);
  const blockOnDetection = boolOption('blockOnDetection', options.blockOnDetection, true);
  const allowUnscanned = boolOption('allowUnscannedContentTypes', options.allowUnscannedContentTypes, false);
  const onDetection = options.onDetection;
  if (onDetection !== undefined && typeof onDetection !== 'function') {
    throw new TypeError('promptShieldMiddleware: onDetection must be a function');
  }

  let warned = false;

  /** Scans the payloads and decides. Returns the rejection, or `undefined` to continue. */
  const decide = (payloads: unknown[], req: any): Rejection | undefined => {
    const report = shield.scanPayloadsDetailed(payloads, scanOptions);
    const result = report.result;
    if (report.strings > 0 && report.selected === 0 && !warned) {
      warned = true;
      // Once per middleware instance; no request data in the message.
      console.warn(
        "[VibeShield] promptShieldMiddleware: a request contained text, but none of it is in the configured fields, so nothing was scanned. "
        + "Field names are matched exactly (ignoring case, '_' and '-'); object keys are never scanned. Set `fields` to the names your API uses, or to '*'.",
      );
    }
    attach(req, 'promptShieldCanary', generateCanaryToken());
    attach(req, 'promptShieldResult', result);
    // Input that could not be scanned (over a limit, or not text) blocks whatever the threshold.
    if (result.score < threshold && !hasUnscannedInput(result)) return undefined;
    if (onDetection) {
      try {
        const pending: unknown = onDetection(result, req);
        // A rejected promise from an async callback must not become an unhandled rejection.
        if (pending && typeof (pending as Promise<unknown>).then === 'function') (pending as Promise<unknown>).then(undefined, () => undefined);
      } catch {
        // The callback is for reporting only: its failure must not let the request through.
      }
    }
    if (!blockOnDetection) return undefined;
    return {
      status: 403,
      body: { error: 'Forbidden', message: 'Potential prompt injection or jailbreak detected', details: result },
    };
  };

  /** Body of an Express-style request as a scannable payload. */
  const expressPayload = (req: any): { payloads: unknown[] } | Rejection => {
    const body = req.body;
    const kind = bodyKind(headerOf(req, 'content-type'));
    const declaredLength = Number(headerOf(req, 'content-length') ?? '0');
    const hasBody = declaredLength > 0 || headerOf(req, 'transfer-encoding') !== undefined;
    const isBytes = body instanceof Uint8Array;

    if (hasBody && kind === 'other') {
      if (!allowUnscanned) return UNSUPPORTED;
      // Allowed through; whatever a parser (for example multer) left in req.body is still scanned.
      return { payloads: isBytes || body === undefined || body === null ? [] : [body] };
    }
    if (body === undefined) {
      // A declared JSON/form body that no parser has read cannot be scanned: fail closed.
      return hasBody ? NOT_SCANNABLE : { payloads: [] };
    }
    if (isBytes || (typeof body === 'string' && kind !== 'other')) {
      // Raw bytes, or text from a text parser on a JSON/form request: parse it the way the handler will.
      const text = isBytes ? Buffer.from(body).toString('utf8') : body;
      if (Buffer.byteLength(text, 'utf8') > maxBodyBytes) return TOO_LARGE;
      const parsed = parseBody(kind === 'form' ? 'form' : 'json', text);
      if (parsed) return { payloads: [parsed.value] };
      // Bytes that do not parse cannot be scanned. A string that is not JSON is a JSON string primitive
      // (express.json({ strict: false })) or broken text: either way all of it is scanned as it is.
      return isBytes ? NOT_SCANNABLE : { payloads: [text] };
    }
    // A parsed value: object, array, primitive or `null` (an empty object is an empty payload).
    return { payloads: [body] };
  };

  const expressQuery = (req: any): unknown => {
    if (req.query && typeof req.query === 'object') return req.query;
    const url = typeof req.url === 'string' ? req.url : '';
    const at = url.indexOf('?');
    return at < 0 ? {} : pairsToObject(new URLSearchParams(url.slice(at + 1)));
  };

  /** Body of a Fetch API request (Next.js route handler). The request itself stays readable. */
  const fetchPayload = async (webReq: any): Promise<{ payloads: unknown[] } | Rejection> => {
    const method = typeof webReq?.method === 'string' ? webReq.method.toUpperCase() : 'GET';
    if (method === 'GET' || method === 'HEAD' || webReq.body === null) return { payloads: [] };
    if (Number(headerOf(webReq, 'content-length') ?? '0') > maxBodyBytes) return TOO_LARGE;
    const kind = bodyKind(headerOf(webReq, 'content-type'));
    let text: string;
    try {
      text = await webReq.clone().text();
    } catch {
      return NOT_SCANNABLE;
    }
    if (text === '') return { payloads: [] };
    if (Buffer.byteLength(text, 'utf8') > maxBodyBytes) return TOO_LARGE;
    if (kind === 'other') return allowUnscanned ? { payloads: [] } : UNSUPPORTED;
    const parsed = parseBody(kind, text);
    return parsed ? { payloads: [parsed.value] } : NOT_SCANNABLE;
  };

  const fetchQuery = (webReq: any): unknown => {
    try {
      return pairsToObject(new URL(webReq.url, 'http://localhost').searchParams);
    } catch {
      return {};
    }
  };

  return (req: any, res?: any, next?: any): any => {
    // Next.js route-handler form: promptShieldMiddleware(options)(handler)
    if (typeof req === 'function') {
      const handler = req;
      return async (webReq: any, ...args: any[]) => {
        const body = await fetchPayload(webReq);
        if ('status' in body) return toResponse(body);
        if (scanQuery) body.payloads.push(fetchQuery(webReq));
        const rejection = decide(body.payloads, webReq);
        if (rejection) return toResponse(rejection);
        return handler(webReq, ...args);
      };
    }

    // Express form: (req, res, next)
    const body = expressPayload(req);
    if ('status' in body) return sendJson(res, body);
    if (scanQuery) body.payloads.push(expressQuery(req));
    const rejection = decide(body.payloads, req);
    if (rejection) return sendJson(res, rejection);
    if (typeof next === 'function') next();
    return undefined;
  };
}
