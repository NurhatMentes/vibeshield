import {
  validatePassword,
  resolvePasswordPolicy,
  PasswordContext,
  PasswordPolicyOptions,
  PasswordValidationResult,
} from '../../core/auth/password-protector.js';

/** Options of {@link validatePasswordMiddleware}: the password policy plus where to find the data. */
export interface PasswordMiddlewareOptions extends PasswordPolicyOptions {
  /** Name of the body field that carries the password. Default `password` (e.g. `newPassword`). */
  field?: string;
  /**
   * Names of the request's own body fields the password is compared against.
   * Default `['username', 'email', 'name']`. A client-supplied `context` object is ignored:
   * the client must not be able to choose what its password is checked against.
   */
  contextFields?: string[];
}

const DEFAULT_FIELD = 'password';
const DEFAULT_CONTEXT_FIELDS: ReadonlyArray<string> = ['username', 'email', 'name'];
const REJECTION_MESSAGE = 'Password does not meet security requirements';
const UNREADABLE_BODY_MESSAGE = 'Request body must be a JSON object or a URL-encoded form';

interface ResolvedMiddlewareOptions {
  policy: PasswordPolicyOptions;
  field: string;
  contextFields: ReadonlyArray<string>;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0;
}

function resolveOptions(options: unknown): ResolvedMiddlewareOptions {
  if (options !== undefined && (options === null || typeof options !== 'object' || Array.isArray(options))) {
    throw new TypeError('[VibeShield] validatePasswordMiddleware options must be an object');
  }
  const { field = DEFAULT_FIELD, contextFields = DEFAULT_CONTEXT_FIELDS, ...policy } = (options ?? {}) as PasswordMiddlewareOptions;
  if (!isNonEmptyString(field)) {
    throw new TypeError('[VibeShield] validatePasswordMiddleware: field must be a non-empty string');
  }
  if (!Array.isArray(contextFields) || !contextFields.every(isNonEmptyString)) {
    throw new TypeError('[VibeShield] validatePasswordMiddleware: contextFields must be an array of non-empty strings');
  }
  // Politika seçenekleri kurulumda doğrulanır; hatalı yapılandırma ilk istekte değil burada patlar.
  resolvePasswordPolicy(policy);
  return { policy, field, contextFields: [...contextFields] };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function ownValue(body: Record<string, unknown>, key: string): unknown {
  return Object.prototype.hasOwnProperty.call(body, key) ? body[key] : undefined;
}

function evaluateBody(body: Record<string, unknown>, options: ResolvedMiddlewareOptions): PasswordValidationResult {
  const context: PasswordContext = {};
  for (const name of options.contextFields) {
    if (name !== options.field) context[name] = ownValue(body, name);
  }
  return validatePassword(ownValue(body, options.field), context, options.policy);
}

function rejectionBody(result: PasswordValidationResult): Record<string, unknown> {
  return { error: 'Bad Request', message: REJECTION_MESSAGE, details: result };
}

function unreadableBody(): Record<string, unknown> {
  return { error: 'Bad Request', message: UNREADABLE_BODY_MESSAGE };
}

function jsonResponse(payload: Record<string, unknown>): Response {
  return new Response(JSON.stringify(payload), { status: 400, headers: { 'Content-Type': 'application/json' } });
}

function mediaType(request: any): string {
  const header = request?.headers?.get?.('content-type');
  return typeof header === 'string' ? header.split(';')[0].trim().toLowerCase() : '';
}

function formToObject(text: string): Record<string, unknown> {
  const out: Record<string, unknown> = Object.create(null);
  for (const [key, value] of new URLSearchParams(text)) {
    // Yinelenen alan belirsizdir; dizi olarak bırakılır ve tip denetiminde reddedilir.
    out[key] = key in out ? ([] as unknown[]).concat(out[key], value) : value;
  }
  return out;
}

/** Reads a JSON or URL-encoded body from a clone, so the handler can still read the original. */
async function readWebBody(request: any): Promise<Record<string, unknown> | undefined> {
  if (!request || typeof request.clone !== 'function') return undefined;
  let text: string;
  try {
    text = await request.clone().text();
  } catch {
    return undefined;
  }
  if (mediaType(request) === 'application/x-www-form-urlencoded') return formToObject(text);
  try {
    const parsed: unknown = JSON.parse(text);
    return isPlainObject(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Password policy middleware, in two modes:
 *
 * - Express: `app.post('/register', validatePasswordMiddleware(), handler)`; reads the parsed
 *   `req.body` (JSON or URL-encoded).
 * - Next.js route handler: `export const POST = validatePasswordMiddleware()(handler)`; reads a
 *   clone of the request (JSON or URL-encoded).
 *
 * A missing, unreadable or non-object body and a rejected password are answered with `400`;
 * the handler does not run. Invalid options throw at setup.
 */
export function validatePasswordMiddleware(options?: PasswordMiddlewareOptions) {
  const resolved = resolveOptions(options);

  return (req: any, res?: any, next?: any): any => {
    // Next.js Route Handler Wrapper check: arg1 is a function
    if (typeof req === 'function') {
      const handler = req;
      return async (webReq: any, ...args: any[]) => {
        const body = await readWebBody(webReq);
        if (body === undefined) return jsonResponse(unreadableBody());
        const result = evaluateBody(body, resolved);
        if (!result.valid) return jsonResponse(rejectionBody(result));
        return handler(webReq, ...args);
      };
    }

    // Express middleware
    const body: unknown = req?.body;
    const payload = !isPlainObject(body) ? unreadableBody() : undefined;
    const result = isPlainObject(body) ? evaluateBody(body, resolved) : undefined;
    if (payload === undefined && result?.valid) {
      if (typeof next === 'function') next();
      return undefined;
    }

    const rejection = payload ?? rejectionBody(result as PasswordValidationResult);
    if (res && typeof res.status === 'function') {
      const sent = res.status(400);
      if (sent && typeof sent.json === 'function') return sent.json(rejection);
    }
    // Kullanılabilir bir `res` yok: istek asla doğrulanmamış geçmez, hata zincire verilir.
    const error = Object.assign(new Error(`[VibeShield] ${String(rejection.message)}`), { status: 400, statusCode: 400 });
    if (typeof next === 'function') return next(error);
    throw error;
  };
}
