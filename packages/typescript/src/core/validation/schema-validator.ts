/**
 * Tek doğrulama motoru: `validateSchema`, `vibeShield({ validationSchema, querySchema })`
 * ve `validateRequest` aynı kuralları buradan uygular.
 *
 * İlkeler:
 * - Fail-closed: bilinmeyen `type`, `format` ya da kural anahtarı şema hatasıdır (sessizce atlanmaz).
 * - Yalnızca nesnenin kendi alanlarına bakılır; prototip zincirindeki adlar (`constructor`,
 *   `toString`) ne bir kuralı karşılar ne de beyaz listeden kaçar.
 * - Hata kayıtları gönderilen değeri taşımaz (alan yolu + mesaj); 400 yanıtına ve loglara sır sızmaz.
 * - Mesajlar ve kararlar Python `schema_validator.py` ile aynıdır (`test-vectors/schema-validator.json`).
 */

import { FORMAT_VALIDATORS, FormatName, codePointLength } from './formats.js';
import { DEFAULT_MAX_DEPTH } from '../sanitization/sanitizer.js';

export interface ValidationError {
  field: string;
  message: string;
  expected?: string;
}

export interface ValidationResult {
  valid: boolean;
  errors: ValidationError[];
  sanitizedData?: any;
}

export interface SchemaDefinition {
  [fieldName: string]: FieldSchema;
}

export type FieldType = 'string' | 'number' | 'boolean' | 'object' | 'array';

export interface FieldSchema {
  type: FieldType;
  required?: boolean;
  format?: FormatName;
  min?: number;
  max?: number;
  /** A RegExp or a pattern source string. `g`/`y` flags are ignored so results never depend on `lastIndex`. */
  pattern?: RegExp | string;
  enum?: Array<string | number | boolean>;
  schema?: SchemaDefinition;
  elementSchema?: FieldSchema;
  allowNull?: boolean;
  trim?: boolean;
}

export interface ValidateSchemaOptions {
  /**
   * What to do with fields that are not in the schema.
   * - `'reject'`: report them as errors (strict whitelist).
   * - `'strip'`: drop them silently from `sanitizedData`.
   * @default 'reject'
   */
  unknownFields?: 'reject' | 'strip';
}

/** Thrown for a schema that cannot be enforced (unknown type/format, misplaced rule, typo in a rule name). */
export class VibeShieldSchemaError extends Error {
  constructor(message: string) {
    super(`[VibeShield] Schema: ${message}`);
    this.name = 'VibeShieldSchemaError';
    Object.setPrototypeOf(this, VibeShieldSchemaError.prototype);
  }
}

// Hangi kural hangi tipte anlamlıdır: yanlış yere yazılan kural sessizce yok sayılmaz.
const RULES_BY_TYPE: Readonly<Record<FieldType, ReadonlySet<string>>> = {
  string: new Set(['min', 'max', 'format', 'pattern', 'enum', 'trim']),
  number: new Set(['min', 'max', 'enum']),
  boolean: new Set(['enum']),
  object: new Set(['schema']),
  array: new Set(['min', 'max', 'elementSchema']),
};
const COMMON_RULES: ReadonlySet<string> = new Set(['type', 'required', 'allowNull']);
const ENUM_VALUE_TYPES: ReadonlySet<string> = new Set(['string', 'number', 'boolean']);

const hasOwn = (target: object, key: string): boolean => Object.prototype.hasOwnProperty.call(target, key);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}

/** JSON tip adı: hata mesajlarında iki dilde de aynı sözcükler kullanılır. */
function typeName(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  if (typeof value === 'number' && !Number.isFinite(value)) return String(value);
  if (typeof value === 'object' && !isPlainObject(value)) return value.constructor?.name ?? 'object';
  return typeof value;
}

const describe = (value: unknown): string => JSON.stringify(value) ?? String(value);

// `/g` ve `/y` bayrakları `lastIndex` üzerinden durum taşır; derlenmiş kopya bayraksızdır.
const compiledPatterns = new WeakMap<FieldSchema, RegExp>();

function compilePattern(rule: FieldSchema): RegExp {
  let compiled = compiledPatterns.get(rule);
  if (!compiled) {
    const pattern = rule.pattern as RegExp | string;
    compiled =
      typeof pattern === 'string' ? new RegExp(pattern) : new RegExp(pattern.source, pattern.flags.replace(/[gy]/g, ''));
    compiledPatterns.set(rule, compiled);
  }
  return compiled;
}

function assertValidRule(rule: unknown, path: string): void {
  if (!isPlainObject(rule)) throw new VibeShieldSchemaError(`rule for "${path}" must be an object`);
  const type = rule.type;
  if (typeof type !== 'string' || !hasOwn(RULES_BY_TYPE, type)) {
    throw new VibeShieldSchemaError(`"${path}" has an unknown type ${describe(type)}`);
  }
  const allowed = RULES_BY_TYPE[type as FieldType];
  for (const key of Object.keys(rule)) {
    if (rule[key] !== undefined && !COMMON_RULES.has(key) && !allowed.has(key)) {
      throw new VibeShieldSchemaError(`"${path}" has rule "${key}" which is not supported for type "${type}"`);
    }
  }
  for (const flag of ['required', 'allowNull', 'trim']) {
    if (rule[flag] !== undefined && typeof rule[flag] !== 'boolean') {
      throw new VibeShieldSchemaError(`"${path}.${flag}" must be a boolean`);
    }
  }
  for (const bound of ['min', 'max']) {
    if (rule[bound] !== undefined && !isFiniteNumber(rule[bound])) {
      throw new VibeShieldSchemaError(`"${path}.${bound}" must be a finite number`);
    }
  }
  if (rule.format !== undefined && !(typeof rule.format === 'string' && hasOwn(FORMAT_VALIDATORS, rule.format))) {
    throw new VibeShieldSchemaError(`"${path}" has an unknown format ${describe(rule.format)}`);
  }
  if (rule.pattern !== undefined) {
    if (!(rule.pattern instanceof RegExp) && typeof rule.pattern !== 'string') {
      throw new VibeShieldSchemaError(`"${path}.pattern" must be a RegExp or a string`);
    }
    try {
      compilePattern(rule as unknown as FieldSchema);
    } catch {
      throw new VibeShieldSchemaError(`"${path}.pattern" is not a valid regular expression`);
    }
  }
  if (rule.enum !== undefined) {
    const values = rule.enum;
    if (!Array.isArray(values) || !values.every((item) => ENUM_VALUE_TYPES.has(typeof item))) {
      throw new VibeShieldSchemaError(`"${path}.enum" must be an array of strings, numbers or booleans`);
    }
  }
  if (rule.schema !== undefined) assertValidSchema(rule.schema, path);
  if (rule.elementSchema !== undefined) assertValidRule(rule.elementSchema, `${path}[]`);
}

/**
 * Throws `VibeShieldSchemaError` when the schema cannot be enforced exactly as written.
 * `vibeShield()` and `validateRequest()` call it once at setup so mistakes surface at startup.
 */
export function assertValidSchema(schema: unknown, path = ''): asserts schema is SchemaDefinition {
  if (!isPlainObject(schema)) {
    throw new VibeShieldSchemaError(`${path ? `"${path}.schema"` : 'schema'} must be an object of field rules`);
  }
  for (const key of Object.keys(schema)) {
    // `__proto__` alanı çıktı nesnesinin prototipini değiştirirdi.
    if (key === '__proto__') throw new VibeShieldSchemaError('"__proto__" cannot be used as a field name');
    assertValidRule(schema[key], path ? `${path}.${key}` : key);
  }
}

const REQUIRED = 'Field is required';
const NON_FINITE_NUMBER = 'Number must be finite';

/** En fazla bu kadar hata toplanır; fazlası tek bir "çok fazla hata" kaydıyla kesilir. */
export const MAX_VALIDATION_ERRORS = 100;
export const TOO_MANY_ERRORS = 'Too many validation errors';
const MAX_FIELD_PATH_LENGTH = 100;

/** Alan yolu saldırganın gönderdiği anahtarlardan oluşur; yanıtı şişirmemesi için kısaltılır. */
function truncateFieldPath(path: string): string {
  if (path.length <= MAX_FIELD_PATH_LENGTH) return path;
  let end = 0;
  let count = 0;
  for (const char of path) {
    if (count === MAX_FIELD_PATH_LENGTH) return `${path.slice(0, end)}…`;
    end += char.length;
    count++;
  }
  return path;
}

const ERROR_LIMIT_REACHED = Symbol('error-limit');

/**
 * Sınırlı hata listesi. Sınır aşılınca doğrulama tümüyle durdurulur (istisna ile): yüz binlerce
 * hatalı öğe taşıyan bir gövde ne dev bir yanıt üretir ne de sonuna kadar dolaşılır.
 */
class ErrorCollector {
  readonly items: ValidationError[] = [];

  push(error: ValidationError): void {
    if (this.items.length >= MAX_VALIDATION_ERRORS) throw ERROR_LIMIT_REACHED;
    this.items.push({ ...error, field: truncateFieldPath(error.field) });
  }

  get length(): number {
    return this.items.length;
  }
}

/** Şeması olmayan `object` / `array` değerlerini kopyalar; `__proto__` anahtarı taşınmaz. */
function cloneFreeform(value: unknown, path: string, depth: number, errors: ErrorCollector): unknown {
  if (typeof value === 'number' && !Number.isFinite(value)) {
    // `1e999` JSON'da geçerlidir ama Infinity olarak ayrıştırılır; hiçbir yerde kabul edilmez.
    errors.push({ field: path, message: NON_FINITE_NUMBER });
    return undefined;
  }
  const isArray = Array.isArray(value);
  if (!isArray && !isPlainObject(value)) return value;
  if (depth >= DEFAULT_MAX_DEPTH) {
    errors.push({ field: path, message: `Nesting exceeds the maximum depth of ${DEFAULT_MAX_DEPTH}` });
    return undefined;
  }
  if (isArray) {
    return (value as unknown[]).map((item, index) => {
      const itemPath = `${path}[${index}]`;
      // Dizide boşluk / undefined öğe olamaz (JSON'da karşılığı yoktur).
      if (item === undefined) errors.push({ field: itemPath, message: REQUIRED });
      return cloneFreeform(item, itemPath, depth + 1, errors);
    });
  }
  const copy: Record<string, unknown> = {};
  for (const key of Object.keys(value as object)) {
    if (key === '__proto__') continue;
    copy[key] = cloneFreeform((value as Record<string, unknown>)[key], `${path}.${key}`, depth + 1, errors);
  }
  return copy;
}

const ABSENT = Symbol('absent');

interface Context {
  errors: ErrorCollector;
  rejectUnknown: boolean;
}

function validateObject(data: Record<string, unknown>, schema: SchemaDefinition, path: string, ctx: Context): Record<string, unknown> {
  const sanitized: Record<string, unknown> = {};
  const childPath = (key: string) => (path ? `${path}.${key}` : key);

  if (ctx.rejectUnknown) {
    for (const key of Object.keys(data)) {
      if (!hasOwn(schema, key)) {
        // Anahtar metni mesajda yinelenmez: alan yolu onu (kısaltılmış olarak) zaten taşır.
        ctx.errors.push({ field: childPath(key), message: 'Unknown field is not allowed' });
      }
    }
  }

  for (const key of Object.keys(schema)) {
    const value = hasOwn(data, key) ? data[key] : undefined;
    const result = validateField(value, schema[key], childPath(key), ctx);
    if (result !== ABSENT) sanitized[key] = result;
  }
  return sanitized;
}

/** Değeri doğrular; temizlenmiş değeri ya da alan çıktıya yazılmayacaksa `ABSENT` döner. */
function validateField(input: unknown, rule: FieldSchema, path: string, ctx: Context): unknown {
  const { errors } = ctx;
  const { type } = rule;

  if (input === undefined) {
    if (rule.required) errors.push({ field: path, message: REQUIRED, expected: type });
    return ABSENT;
  }
  if (input === null) {
    if (rule.allowNull) return null;
    errors.push({ field: path, message: 'Value cannot be null', expected: type });
    return ABSENT;
  }

  const typeError = (): typeof ABSENT => {
    errors.push({ field: path, message: `Expected type ${type}, got ${typeName(input)}`, expected: type });
    return ABSENT;
  };
  const errorCountBefore = errors.length;
  let value: unknown = input;

  if (type === 'string') {
    if (typeof input !== 'string') return typeError();
    const text = rule.trim ? input.trim() : input;
    value = text;
    // Zorunlu bir metin boş olamaz ("   " kırpıldıktan sonra da boştur).
    if (rule.required && text === '') {
      errors.push({ field: path, message: REQUIRED, expected: type });
      return ABSENT;
    }
    if (rule.min !== undefined || rule.max !== undefined) {
      const length = codePointLength(text);
      if (rule.min !== undefined && length < rule.min) {
        errors.push({ field: path, message: `Length must be at least ${rule.min}` });
      }
      if (rule.max !== undefined && length > rule.max) {
        errors.push({ field: path, message: `Length must be at most ${rule.max}` });
      }
    }
    if (rule.format !== undefined && !FORMAT_VALIDATORS[rule.format](text)) {
      errors.push({ field: path, message: `Invalid ${rule.format} format` });
    }
    if (rule.pattern !== undefined && !compilePattern(rule).test(text)) {
      errors.push({ field: path, message: 'Value does not match pattern' });
    }
  } else if (type === 'number') {
    if (!isFiniteNumber(input)) return typeError();
    if (rule.min !== undefined && input < rule.min) {
      errors.push({ field: path, message: `Value must be at least ${rule.min}` });
    }
    if (rule.max !== undefined && input > rule.max) {
      errors.push({ field: path, message: `Value must be at most ${rule.max}` });
    }
  } else if (type === 'boolean') {
    if (typeof input !== 'boolean') return typeError();
  } else if (type === 'object') {
    if (!isPlainObject(input)) return typeError();
    value = rule.schema ? validateObject(input, rule.schema, path, ctx) : cloneFreeform(input, path, 0, errors);
  } else if (type === 'array') {
    if (!Array.isArray(input)) return typeError();
    if (rule.min !== undefined && input.length < rule.min) {
      errors.push({ field: path, message: `Array must contain at least ${rule.min} items` });
    }
    if (rule.max !== undefined && input.length > rule.max) {
      errors.push({ field: path, message: `Array must contain at most ${rule.max} items` });
    }
    const elementRule = rule.elementSchema;
    if (elementRule) {
      const items: unknown[] = [];
      for (let index = 0; index < input.length; index++) {
        const elementPath = `${path}[${index}]`;
        if (input[index] === undefined) {
          errors.push({ field: elementPath, message: REQUIRED, expected: elementRule.type });
          continue;
        }
        const item = validateField(input[index], elementRule, elementPath, ctx);
        if (item !== ABSENT) items.push(item);
      }
      value = items;
    } else {
      value = cloneFreeform(input, path, 0, errors);
    }
  } else {
    throw new VibeShieldSchemaError(`"${path}" has an unknown type ${describe(type)}`);
  }

  if (rule.enum !== undefined && !rule.enum.includes(value as string | number | boolean)) {
    errors.push({ field: path, message: `Value must be one of: [${rule.enum.join(', ')}]` });
  }

  return errors.length === errorCountBefore ? value : ABSENT;
}

/**
 * Validates `data` against `schema` without type coercion and returns the whitelisted copy in
 * `sanitizedData` (only when valid). Throws `VibeShieldSchemaError` for an unenforceable schema.
 */
export function validateSchema(data: unknown, schema: SchemaDefinition, options?: ValidateSchemaOptions): ValidationResult {
  assertValidSchema(schema);

  if (!isPlainObject(data)) {
    return { valid: false, errors: [{ field: '', message: 'Root data must be an object' }] };
  }

  const ctx: Context = { errors: new ErrorCollector(), rejectUnknown: options?.unknownFields !== 'strip' };
  let sanitizedData: Record<string, unknown> | undefined;
  try {
    sanitizedData = validateObject(data, schema, '', ctx);
  } catch (signal) {
    if (signal !== ERROR_LIMIT_REACHED) throw signal;
    return { valid: false, errors: [...ctx.errors.items, { field: '', message: TOO_MANY_ERRORS }] };
  }
  const valid = ctx.errors.length === 0;
  return { valid, errors: ctx.errors.items, sanitizedData: valid ? sanitizedData : undefined };
}
