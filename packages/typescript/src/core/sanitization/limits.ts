/**
 * Derinlik sınırları. Ayrı bir dosyadadır; böylece `types` -> `validation` -> `sanitization`
 * -> `types` döngüsü oluşmadan hem sanitizer hem şema doğrulayıcı hem de crypto kullanabilir.
 */

export const DEFAULT_MAX_DEPTH = 64;
/** `maxDepth` için üst sınır: daha büyük değerler yığın taşmasına yol açabilir. */
export const MAX_DEPTH_LIMIT = 256;
