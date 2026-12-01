/**
 * The published passphrases in their comparison form (folded, without separators),
 * ready for the shared word-coverage helper. Used by the password policy and the JWT
 * secret validator, so both judge a published phrase the same way.
 */

import { PUBLISHED_PHRASES } from './published-phrases.js';
import { buildWordLookup, toCodePoints, WordLookup } from './secret-heuristics.js';
import { isSkeletonAlphanumeric, skeletonOf } from './text-folding.js';

/** Folded text with everything but letters and digits removed, one character per element. */
export function compactSkeletonOf(codePoints: ReadonlyArray<number>): string[] {
  return skeletonOf(codePoints).filter(isSkeletonAlphanumeric);
}

export const PUBLISHED_PHRASE_LOOKUP: WordLookup = buildWordLookup(
  PUBLISHED_PHRASES.map((phrase) => compactSkeletonOf(toCodePoints(phrase)).join('')),
);
