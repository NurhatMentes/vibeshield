/**
 * İstek doğrulamanın çatıdan bağımsız adımları. `vibeShield()` ve `validateRequest()`
 * aynı işlevleri kullanır; Python karşılığı `request_validation.py` dosyasıdır.
 *
 * Kaynaklar (body / query / params) asla tek bir ad alanında birleştirilmez: her biri kendi
 * şemasıyla doğrulanır, böylece gövdedeki bir alan rota parametresini gölgeleyemez.
 */

import {
  assertValidSchema,
  FieldSchema,
  SchemaDefinition,
  validateSchema,
  ValidationError,
  ValidationResult,
} from './schema-validator.js';

export type RequestSource = 'body' | 'query' | 'params';

export interface SourceSchemas {
  body?: SchemaDefinition;
  query?: SchemaDefinition;
  params?: SchemaDefinition;
}

export interface ValidatedSources {
  body?: any;
  query?: Record<string, unknown>;
  params?: Record<string, unknown>;
}

export interface RequestValidationError extends ValidationError {
  source: RequestSource;
}

export type StringRecord = Record<string, unknown>;

const SOURCES: readonly RequestSource[] = ['params', 'query', 'body'];
// JSON sayı yazımı (üs, onaltılık, boşluk yok); 15 haneyle sınırlıdır ki iki dilde de aynı değer çıksın.
const NUMERIC = /^-?(?:0|[1-9][0-9]{0,14})(?:\.[0-9]{1,15})?$/;
const BOOLEANS: Readonly<Record<string, boolean>> = { true: true, false: false };

/** Gövdesi olmadan şemayı karşılayamayacak metotlar. */
const BODY_REQUIRED_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH']);
/** Gövde taşıması beklenmeyen metotlar: zorunlu alanı olan şema bile gövde aratmaz. */
const BODYLESS_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS']);

export const INVALID_JSON_BODY = 'Request body must be valid JSON';
export const INVALID_CONTENT_TYPE = 'Content-Type must be application/json';

const hasOwn = (target: object, key: string): boolean => Object.prototype.hasOwnProperty.call(target, key);

/**
 * `application/json` ve alt tipi `+json` ile biten her `application/…` tipi. Kural bilerek
 * gevşektir (çatıların JSON saydığı her şeyi kapsar: `application/a+b+json`, `application/*+json`);
 * dar bir kural, çatının ayrıştıracağı gövdenin temizlenmeden geçmesine yol açardı.
 * Büyük/küçük harf ve parametreler (`; charset=`) önemsizdir.
 */
export function isJsonContentType(contentType: string | null | undefined): boolean {
  if (typeof contentType !== 'string') return false;
  const mediaType = contentType.split(';', 1)[0].trim().toLowerCase();
  if (!mediaType.startsWith('application/')) return false;
  const subtype = mediaType.slice('application/'.length);
  return subtype === 'json' || subtype.endsWith('+json');
}

/** Şemanın en az bir zorunlu üst düzey alanı var mı? (Gövdesiz istek onu karşılayamaz.) */
export function schemaRequiresBody(schema: SchemaDefinition | undefined): boolean {
  return schema !== undefined && Object.keys(schema).some((key) => schema[key]?.required === true);
}

/** Tekrarlanan anahtarlar diziye dönüşür; hiçbir değer sessizce ötekinin üzerine yazılmaz. */
export function pairsToRecord(pairs: Iterable<readonly [string, string]>): StringRecord {
  const record: StringRecord = Object.create(null);
  for (const [key, value] of pairs) {
    if (!hasOwn(record, key)) {
      record[key] = value;
    } else if (Array.isArray(record[key])) {
      (record[key] as string[]).push(value);
    } else {
      record[key] = [record[key] as string, value];
    }
  }
  return record;
}

function coerceScalar(value: unknown, rule: FieldSchema): unknown {
  if (typeof value !== 'string') return value;
  if (rule.type === 'number') return NUMERIC.test(value) ? Number(value) : value;
  if (rule.type === 'boolean') return hasOwn(BOOLEANS, value) ? BOOLEANS[value] : value;
  return value;
}

function coerceValue(value: unknown, rule: FieldSchema): unknown {
  if (rule.type !== 'array') return coerceScalar(value, rule);
  const items = Array.isArray(value) ? value : [value];
  const elementRule = rule.elementSchema;
  return elementRule ? items.map((item) => coerceScalar(item, elementRule)) : items;
}

/**
 * Sorgu / rota parametreleri her zaman metindir: şemanın `number` ve `boolean` alanları
 * denetimden önce dönüştürülür. Dönüştürülemeyen değer metin kalır ve tip hatası verir.
 */
export function coerceStringRecord(record: StringRecord, schema: SchemaDefinition): StringRecord {
  const coerced: StringRecord = Object.create(null);
  for (const key of Object.keys(record)) {
    coerced[key] = hasOwn(schema, key) ? coerceValue(record[key], schema[key]) : record[key];
  }
  return coerced;
}

/** Metin kaynağını (sorgu, rota parametreleri) doğrular; şemada olmayan anahtarlar atılır. */
export function validateStringRecord(record: unknown, schema: SchemaDefinition): ValidationResult {
  assertValidSchema(schema);
  const input = record !== null && typeof record === 'object' && !Array.isArray(record) ? (record as StringRecord) : {};
  return validateSchema(coerceStringRecord(input, schema), schema, { unknownFields: 'strip' });
}

export function validateQueryPairs(pairs: Iterable<readonly [string, string]>, schema: SchemaDefinition): ValidationResult {
  return validateStringRecord(pairsToRecord(pairs), schema);
}

export type JsonBody =
  | { kind: 'absent' }
  | { kind: 'invalid'; message: string }
  | { kind: 'json'; data: unknown };

/**
 * Şema tanımlıyken gövdenin durumu. Fail-closed: gövde varsa JSON içerik tipiyle gelmeli ve
 * ayrıştırılabilmelidir. Gövdesiz istek: POST/PUT/PATCH her zaman reddedilir; şemanın zorunlu
 * alanı varsa GET/HEAD/OPTIONS dışındaki her metot (ör. DELETE) reddedilir.
 */
export function readJsonBody(
  method: string,
  contentType: string | null | undefined,
  rawText: string,
  schema?: SchemaDefinition
): JsonBody {
  if (rawText === '') {
    const verb = method.toUpperCase();
    const bodyNeeded = BODY_REQUIRED_METHODS.has(verb) || (!BODYLESS_METHODS.has(verb) && schemaRequiresBody(schema));
    return bodyNeeded ? { kind: 'invalid', message: INVALID_JSON_BODY } : { kind: 'absent' };
  }
  if (!isJsonContentType(contentType)) return { kind: 'invalid', message: INVALID_CONTENT_TYPE };
  try {
    return { kind: 'json', data: JSON.parse(rawText) };
  } catch {
    return { kind: 'invalid', message: INVALID_JSON_BODY };
  }
}

export function assertValidSourceSchemas(schemas: SourceSchemas): void {
  for (const source of SOURCES) {
    const schema = schemas[source];
    if (schema !== undefined) assertValidSchema(schema);
  }
}

export interface SourceInputs {
  /** Omit when the request carries no body to validate. */
  body?: JsonBody;
  query?: unknown;
  params?: unknown;
}

export interface SourcesResult {
  errors: RequestValidationError[];
  validated: ValidatedSources;
}

/** Her kaynağı kendi şemasıyla doğrular ve sonuçları ayrı ayrı döner. */
export function validateSources(schemas: SourceSchemas, inputs: SourceInputs): SourcesResult {
  const errors: RequestValidationError[] = [];
  const validated: ValidatedSources = {};
  const collect = (source: RequestSource, result: ValidationResult) => {
    if (result.valid) validated[source] = result.sanitizedData;
    for (const error of result.errors) errors.push({ source, ...error });
  };

  if (schemas.params) collect('params', validateStringRecord(inputs.params, schemas.params));
  if (schemas.query) collect('query', validateStringRecord(inputs.query, schemas.query));
  if (schemas.body && inputs.body && inputs.body.kind !== 'absent') {
    if (inputs.body.kind === 'invalid') {
      errors.push({ source: 'body', field: '', message: inputs.body.message });
    } else {
      collect('body', validateSchema(inputs.body.data, schemas.body));
    }
  }
  return { errors, validated };
}

/** 400 yanıtının gövdesi: kaynak + alan yolu + mesaj. Gönderilen değerler asla yer almaz. */
export function validationErrorBody(errors: ReadonlyArray<RequestValidationError>, message = 'Schema validation failed') {
  return {
    status: 'error',
    error: 'Bad Request',
    message,
    errors: errors.map(({ source, field, message: detail }) => ({ source, field, message: detail })),
  };
}

export function validationErrorResponse(errors: ReadonlyArray<RequestValidationError>, message?: string): Response {
  return new Response(JSON.stringify(validationErrorBody(errors, message)), {
    status: 400,
    headers: { 'Content-Type': 'application/json' },
  });
}
