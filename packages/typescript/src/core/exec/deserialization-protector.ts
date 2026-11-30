/**
 * Error class thrown when a deserialization or prototype pollution violation occurs.
 */
export class VibeShieldDeserializationError extends Error {
  /**
   * Creates an instance of VibeShieldDeserializationError.
   * @param message - The error message.
   */
  constructor(message: string) {
    super(`[VibeShield] Deserialization Protection: ${message}`);
    this.name = 'VibeShieldDeserializationError';
    Object.setPrototypeOf(this, VibeShieldDeserializationError.prototype);
  }
}

/**
 * Finding representing a security vulnerability detected by static analysis.
 */
export interface Finding {
  line: number;
  pattern: string;
  severity: 'critical' | 'high' | 'warning';
  suggestion: string;
  originalCode: string;
}

/**
 * Detection result containing safety assessment and specific findings.
 */
export interface DetectionResult {
  safe: boolean;
  findings: Finding[];
}

export const DEFAULT_JSON_MAX_DEPTH = 64;
/** Upper clamp for `maxDepth`: beyond this the parser's own recursion would become the limit. */
export const JSON_MAX_DEPTH_LIMIT = 256;
export const DEFAULT_JSON_MAX_BYTES = 1024 * 1024;

/** Options of `safeJsonParse`. `null` or `undefined` means "use the default". */
export interface SafeJsonOptions {
  /** Maximum nesting depth (default 64; values above 256 are clamped to 256). */
  maxDepth?: number | null;
  /** Maximum size of the UTF-8 encoded text in bytes (default 1 MiB). */
  maxBytes?: number | null;
}

interface JsonLimits {
  maxDepth: number;
  maxBytes: number;
}

function resolveJsonLimits(options: SafeJsonOptions | null | undefined): JsonLimits {
  // null ve undefined "ayarlanmadı, varsayılanı kullan" demektir (Python'daki None gibi).
  if (options !== undefined && options !== null && (typeof options !== 'object' || Array.isArray(options))) {
    throw new VibeShieldDeserializationError('Options must be an object.');
  }
  for (const key of Object.keys(options ?? {})) {
    if (key !== 'maxDepth' && key !== 'maxBytes') {
      throw new VibeShieldDeserializationError('Unknown option; supported options: maxDepth, maxBytes.');
    }
  }
  const maxDepth = options?.maxDepth ?? DEFAULT_JSON_MAX_DEPTH;
  const maxBytes = options?.maxBytes ?? DEFAULT_JSON_MAX_BYTES;
  // NaN, kesirli sayı veya metin sınırı sessizce devre dışı bırakmasın.
  if (typeof maxDepth !== 'number' || !Number.isSafeInteger(maxDepth) || maxDepth < 1) {
    throw new VibeShieldDeserializationError('maxDepth must be a positive integer.');
  }
  if (typeof maxBytes !== 'number' || !Number.isSafeInteger(maxBytes) || maxBytes < 1) {
    throw new VibeShieldDeserializationError('maxBytes must be a positive integer.');
  }
  return { maxDepth: Math.min(maxDepth, JSON_MAX_DEPTH_LIMIT), maxBytes };
}

/**
 * Validates the options, the input type and the size, in that order, and returns the effective limits.
 * Shared by `safeJsonParse` and `enforceSafeJson` so both apply the same checks before looking at the text.
 */
export function checkJsonInput(text: unknown, options?: SafeJsonOptions | null): JsonLimits {
  const limits = resolveJsonLimits(options);
  // JSON.parse girdiyi metne çevirir (Buffer, tek elemanlı dizi); sınır denetimleri ise metin varsayar.
  if (typeof text !== 'string') {
    throw new VibeShieldDeserializationError('Input must be a string.');
  }
  if (text.length > limits.maxBytes || Buffer.byteLength(text, 'utf8') > limits.maxBytes) {
    throw new VibeShieldDeserializationError(`Payload exceeds the maximum size of ${limits.maxBytes} bytes.`);
  }
  return limits;
}

/**
 * Checks the depth of JSON structures in a text payload.
 * @param text - The raw JSON string.
 * @param maxDepth - The maximum allowed nesting depth.
 * @throws VibeShieldDeserializationError if depth limit is exceeded.
 */
function checkJsonDepth(text: string, maxDepth: number): void {
  let depth = 0;
  let inString = false;
  let escape = false;

  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inString) {
      if (escape) {
        escape = false;
      } else if (c === 92) {
        escape = true;
      } else if (c === 34) {
        inString = false;
      }
    } else if (c === 34) {
      inString = true;
    } else if (c === 123 || c === 91) {
      depth++;
      if (depth > maxDepth) {
        throw new VibeShieldDeserializationError(`Maximum JSON depth of ${maxDepth} exceeded.`);
      }
    } else if (c === 125 || c === 93) {
      depth--;
    }
  }
}

/**
 * Copies a parsed value into fresh objects. `__proto__` keys are dropped; every other key,
 * including `constructor` and `prototype`, is kept as an own data property (defined, never
 * assigned, so no setter or prototype is touched). Non-finite numbers (`1e999`) are rejected.
 */
function cleanJsonValue(value: unknown): unknown {
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new VibeShieldDeserializationError('Non-finite numbers are not allowed.');
    }
    return value;
  }
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) {
    const items: unknown[] = new Array(value.length);
    for (let i = 0; i < value.length; i++) items[i] = cleanJsonValue(value[i]);
    return items;
  }
  const clean: Record<string, unknown> = {};
  for (const key of Object.keys(value)) {
    if (key === '__proto__') continue;
    Object.defineProperty(clean, key, {
      value: cleanJsonValue((value as Record<string, unknown>)[key]),
      enumerable: true,
      writable: true,
      configurable: true
    });
  }
  return clean;
}

/**
 * Safely parses a JSON string: size and nesting limits, no `__proto__` keys, no non-finite numbers.
 *
 * Keys named `constructor` or `prototype` are ordinary data and are preserved as own properties.
 * Code that later deep-merges the result into another object must still guard those keys itself.
 *
 * @param text - The JSON text. Only strings are accepted.
 * @param options - `maxDepth` (default 64) and `maxBytes` (default 1 MiB).
 * @returns The parsed and sanitized value.
 * @throws VibeShieldDeserializationError on a non-string input, an invalid option, a limit or malformed JSON.
 */
export function safeJsonParse<T>(text: string, options?: SafeJsonOptions | null): T {
  const { maxDepth } = checkJsonInput(text, options);
  checkJsonDepth(text, maxDepth);

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    // Motorun hata metni girdiden bir parça içerir; geri yansıtılmaz.
    throw new VibeShieldDeserializationError('Malformed JSON payload.');
  }
  return cleanJsonValue(parsed) as T;
}

/**
 * Statically scans code for unsafe deserialization patterns.
 * @param code - The JavaScript/TypeScript source code to scan.
 * @returns The detection results including vulnerability findings.
 */
export function detectUnsafeDeserialization(code: string): DetectionResult {
  const findings: Finding[] = [];
  if (!code) return { safe: true, findings };

  const lines = code.split('\n');
  
  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const line = lines[i];

    // Rule 1: node-serialize / serialize-to-js / funcserialize
    const libRegex = /\b(node-serialize|serialize-to-js|funcserialize)\b/;
    const libMatch = libRegex.exec(line);
    if (libMatch) {
      findings.push({
        line: lineNum,
        pattern: libMatch[1],
        severity: 'critical',
        suggestion: `Avoid using insecure deserialization library "${libMatch[1]}". Refactor to use safeJsonParse().`,
        originalCode: line.trim()
      });
    }

    // Rule 2: eval() with serialization/unserialize references
    const evalUnsafe = /\beval\s*\(\s*.*unserialize/;
    const evalMatch = evalUnsafe.exec(line);
    if (evalMatch) {
      findings.push({
        line: lineNum,
        pattern: 'eval() with unserialize',
        severity: 'critical',
        suggestion: 'Do not use eval() to execute serialized payloads.',
        originalCode: line.trim()
      });
    }
  }

  // Sort by line number
  findings.sort((a, b) => a.line - b.line);

  return {
    safe: findings.length === 0,
    findings
  };
}
