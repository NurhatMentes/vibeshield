import { ErrorOptions } from '../../types/index.js';
import { toSingleLine } from './log-format.js';
import { describeThrowable, sanitizeText } from './stack-sanitizer.js';
import { generateTrackingId } from './tracking-id.js';

/** How many `error.cause` links are followed when logging. */
const MAX_CAUSE_DEPTH = 5;

/** The one client-facing shape of a masked error (identical in the Python package). */
export interface MaskedErrorBody {
  error: 'Internal Server Error';
  message: string;
  trackingId: string;
}

function causeOf(value: unknown): unknown {
  try {
    return typeof value === 'object' && value !== null ? (value as { cause?: unknown }).cause : undefined;
  } catch {
    return undefined;
  }
}

/** The thrown value followed by its `cause` chain (bounded, cycle-safe), sanitized and bounded in size. */
function describeWithCauses(error: unknown): string {
  const parts = [describeThrowable(error)];
  const seen = new Set<unknown>([error]);
  let current = causeOf(error);
  while (current !== undefined && current !== null && !seen.has(current) && parts.length <= MAX_CAUSE_DEPTH) {
    seen.add(current);
    parts.push(`Caused by: ${describeThrowable(current)}`);
    current = causeOf(current);
  }
  return sanitizeText(parts.join('\n'));
}

function messageOf(error: unknown): string {
  try {
    if (error instanceof Error) {
      const message: unknown = error.message;
      return typeof message === 'string' ? message : describeThrowable(message);
    }
  } catch {
    // Mesaj okunamıyorsa genel tanıma düşülür.
  }
  return describeThrowable(error);
}

/**
 * Builds the masked payload for an unhandled error and logs it.
 *
 * The server log gets one line: tracking ID, sanitized stack trace and `cause` chain
 * (credentials, paths, IPs and SQL redacted; line breaks escaped so entries cannot be forged).
 * The client gets the tracking ID only. With `maskErrors: false` the client also gets the error
 * message, passed through the same sanitizer and cut to the same length (after redaction).
 */
export function maskError(error: unknown, options?: ErrorOptions): MaskedErrorBody {
  const trackingId = generateTrackingId('VS-');
  // Yalnızca açıkça `false` verilirse kapatılır; hatalı türde bir değer korumayı devre dışı bırakmaz.
  const mask = options?.maskErrors !== false;
  const log = options?.logErrors !== false;

  if (log) {
    console.error(`[VibeShield] [${trackingId}] Unhandled exception captured: ${toSingleLine(describeWithCauses(error))}`);
  }

  return {
    error: 'Internal Server Error',
    message: mask ? `An unexpected error occurred. Reference: ${trackingId}` : sanitizeText(messageOf(error)),
    trackingId,
  };
}

/**
 * Handles unhandled errors by logging them internally and returning a sanitized client-side error
 * (`500`, body `{ error, message, trackingId }`).
 */
export function handleError(error: unknown, options?: ErrorOptions): Response {
  return new Response(JSON.stringify(maskError(error, options)), {
    status: 500,
    headers: {
      'Content-Type': 'application/json',
    },
  });
}
