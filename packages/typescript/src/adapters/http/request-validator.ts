import { SchemaDefinition } from '../../core/validation/schema-validator.js';
import {
  assertValidSourceSchemas,
  JsonBody,
  pairsToRecord,
  readJsonBody,
  SourceSchemas,
  ValidatedSources,
  validateSources,
  validationErrorBody,
  validationErrorResponse,
  INVALID_JSON_BODY,
  INVALID_CONTENT_TYPE,
  isJsonContentType,
} from '../../core/validation/request-validation.js';

export type { SourceSchemas, ValidatedSources } from '../../core/validation/request-validation.js';

const SOURCE_KEYS: ReadonlySet<string> = new Set(['body', 'query', 'params']);
const RELATIVE_BASE = 'http://vibeshield.invalid';

/**
 * `{ body, query, params }` biçimi ile düz gövde şemasını ayırır. Alan kuralının `type`
 * değeri metindir; kaynak şemasının (alan adı -> kural) öyle bir alanı olamaz.
 */
function toSourceSchemas(input: SchemaDefinition | SourceSchemas): SourceSchemas {
  const keys = Object.keys(input);
  const isSourceMap =
    keys.length > 0 &&
    keys.every((key) => {
      const value = (input as Record<string, unknown>)[key];
      return SOURCE_KEYS.has(key) && typeof value === 'object' && value !== null && typeof (value as { type?: unknown }).type !== 'string';
    });
  return isSourceMap ? (input as SourceSchemas) : { body: input as SchemaDefinition };
}

function queryOf(url: unknown): Record<string, unknown> {
  if (typeof url !== 'string') return {};
  try {
    // Göreli URL'lerin de sorgusu okunur (Express `req.url`, test istekleri).
    return pairsToRecord(new URL(url, RELATIVE_BASE).searchParams.entries());
  } catch {
    return {};
  }
}

async function readWebBody(req: any, schema: SchemaDefinition): Promise<JsonBody> {
  let text: string;
  try {
    // Kopya okunur: asıl gövde işleyiciye kalır. Tüketilmiş gövde kopyalanamaz -> reddedilir.
    text = await req.clone().text();
  } catch {
    return { kind: 'invalid', message: INVALID_JSON_BODY };
  }
  return readJsonBody(String(req.method ?? 'POST'), req.headers?.get?.('content-type'), text, schema);
}

function expressContentType(req: any): string | undefined {
  const header = typeof req.get === 'function' ? req.get('content-type') : req.headers?.['content-type'];
  return typeof header === 'string' ? header : undefined;
}

/**
 * Express gövde ayrıştırıcısı gövdeyi çoktan nesneye çevirmiştir; ayrıştırılmamış gövde "gövde yok"
 * sayılır. Ayrıştırılmış gövde yalnızca JSON içerik tipiyle kabul edilir: form ya da düz metin
 * ayrıştırıcısının ürettiği nesne JSON şemasından geçirilmez (Next.js kipiyle aynı kural).
 */
function expressBody(req: any, schema: SchemaDefinition): JsonBody {
  if (req.body === undefined) return readJsonBody(String(req.method ?? 'POST'), null, '', schema);
  if (!isJsonContentType(expressContentType(req))) return { kind: 'invalid', message: INVALID_CONTENT_TYPE };
  return { kind: 'json', data: req.body };
}

function exposeOnRequest(req: any, validated: ValidatedSources, hasBodySchema: boolean): void {
  // Dondurulmuş istek nesnelerinde atama hata fırlatmamalı; sonuçlar ayrıca `context.validated` ile verilir.
  if (!req || !Object.isExtensible(req)) return;
  try {
    req.validated = validated;
    if (hasBodySchema) req.sanitizedBody = validated.body;
  } catch {
    // salt-okunur özellik: yok sayılır
  }
}

/**
 * Validates a request against strict schemas.
 *
 * - `validateRequest(schema)` validates the JSON body.
 * - `validateRequest({ body, query, params })` validates each source against its own schema.
 *   Sources are never merged: a body field cannot shadow a route param or a query value.
 *
 * Next.js: `export const POST = validateRequest(schema)(async (req, ctx) => { ctx.validated.body ... })`.
 * Express: `app.post('/x', validateRequest(schema), (req, res) => { req.validated.body ... })`.
 *
 * Results: `validated.body` (unknown fields rejected), `validated.query` and `validated.params`
 * (string values coerced to the schema's `number`/`boolean` types, unknown keys dropped).
 * Invalid, malformed or missing input is answered with 400; the handler does not run.
 */
export function validateRequest(schema: SchemaDefinition | SourceSchemas) {
  const schemas = toSourceSchemas(schema);
  assertValidSourceSchemas(schemas);
  const hasBodySchema = schemas.body !== undefined;

  return (arg1: any, arg2?: any, arg3?: any): any => {
    // Next.js Route Handler Wrapper check: arg1 is a function
    if (typeof arg1 === 'function') {
      const handler = arg1;
      return async (req: any, context?: any, ...rest: any[]) => {
        const { errors, validated } = validateSources(schemas, {
          body: schemas.body ? await readWebBody(req, schemas.body) : undefined,
          query: schemas.query ? queryOf(req?.url) : undefined,
          // Next.js 15'te `params` bir Promise'tir.
          params: schemas.params ? await context?.params : undefined,
        });
        if (errors.length > 0) return validationErrorResponse(errors);

        exposeOnRequest(req, validated, hasBodySchema);
        return handler(req, { ...context, validated }, ...rest);
      };
    }

    // Express middleware
    const req = arg1;
    const res = arg2;
    const next = arg3;

    const { errors, validated } = validateSources(schemas, {
      body: schemas.body ? expressBody(req, schemas.body) : undefined,
      query: req.query,
      params: req.params,
    });
    if (errors.length > 0) {
      return res.status(400).json(validationErrorBody(errors));
    }

    exposeOnRequest(req, validated, hasBodySchema);
    if (hasBodySchema && 'body' in validated) {
      try {
        req.body = validated.body;
      } catch {
        // dondurulmuş istek nesnesi: gövde zaten şemadan geçti, atama atlanır
      }
    }

    if (typeof next === 'function') {
      next();
    }
  };
}
