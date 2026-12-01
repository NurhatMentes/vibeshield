/**
 * Code-point arithmetic on UTF-16 strings. The Python implementation counts code points natively;
 * every length, column and limit the detectors expose is counted the same way here.
 */

/** Offset just after the code point that starts at `index`. */
function nextCodePoint(text: string, index: number, end: number): number {
  const code = text.charCodeAt(index);
  if (code >= 0xd800 && code <= 0xdbff && index + 1 < end) {
    const low = text.charCodeAt(index + 1);
    if (low >= 0xdc00 && low <= 0xdfff) return index + 2;
  }
  return index + 1;
}

/**
 * Number of code points in `text.slice(start, end)`. Counting stops once the count passes `limit`,
 * so the result is exact up to `limit` and `limit + 1` for anything longer.
 */
export function countCodePoints(text: string, start: number, end: number, limit: number): number {
  const units = end - start;
  if (units <= 0) return 0;
  // Her kod noktası en az bir, en çok iki birimdir.
  if (units > limit * 2) return limit + 1;
  let count = 0;
  let i = start;
  while (i < end && count <= limit) {
    i = nextCodePoint(text, i, end);
    count++;
  }
  return count;
}

/** Offset just after the first `count` code points of `text.slice(start)`. */
export function codePointOffset(text: string, start: number, count: number): number {
  let i = start;
  for (let seen = 0; seen < count && i < text.length; seen++) i = nextCodePoint(text, i, text.length);
  return i;
}

/** Cuts `text` to at most `max` code points; a cut text ends in `…`. */
export function truncateCodePoints(text: string, max: number): string {
  if (text.length <= max || countCodePoints(text, 0, text.length, max) <= max) return text;
  return text.slice(0, codePointOffset(text, 0, max - 1)) + '…';
}
