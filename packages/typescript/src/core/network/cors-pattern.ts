/**
 * VibeShield CORS origin pattern inspection.
 *
 * Gerçek CORS yapılandırmalarında origin olarak düzenli ifade vermek yaygındır ve en sık hata
 * çapasız (`/example\.com$/`) ya da gevşek (`/^https:\/\/.*example\.com$/`) desenlerdir; ikisi de
 * `https://evil-example.com` gibi saldırgan alan adlarını kabul eder. Desen kaynağı sözcüklere
 * ayrılır ve yapısal kurallarla denetlenir; ardından birkaç ilgisiz origin ile sınanır.
 * Sezgiseldir: geçen bir desen kanıtlanmış güvenli değildir, yakalanan desen kesin hatalıdır.
 *
 * @module cors-pattern
 */

export type PatternRejection = 'unanchored' | 'unescaped-dot' | 'wildcard' | 'matches-unrelated' | 'malformed';

type TokenKind = 'start' | 'end' | 'any' | 'class' | 'escape' | 'literal' | 'quantifier' | 'open' | 'close' | 'alternation';

interface Token {
  kind: TokenKind;
  text: string;
  depth: number;
}

/** Origins that no sane allow-list pattern should accept. */
export const UNRELATED_ORIGIN_PROBES: ReadonlyArray<string> = [
  'https://evil.example',
  'https://evil.com',
  'https://a.evil.com',
  'http://evil.com',
  'https://evil.com:8443',
  'https://vibeshield-probe.invalid',
  'null',
];

const BRACE_QUANTIFIER = /^\{[0-9]*,?[0-9]*\}/;
const DIGIT_ONLY_ATOMS: ReadonlySet<string> = new Set(['\\d', '[0-9]', '[\\d]']);
/** Escapes that stand for a whole character class rather than one literal character. */
const CLASS_ESCAPES = 'dDwWsS';
const MAX_PATTERN_LENGTH = 2048;

function tokenize(source: string): Token[] | null {
  const tokens: Token[] = [];
  let depth = 0;
  let index = 0;
  while (index < source.length) {
    const character = source[index];
    if (character === '\\') {
      if (index + 1 >= source.length) return null;
      tokens.push({ kind: 'escape', text: source.slice(index, index + 2), depth });
      index += 2;
    } else if (character === '[') {
      let end = index + 1;
      if (source[end] === '^') end++;
      if (source[end] === ']') end++;
      while (end < source.length && source[end] !== ']') end += source[end] === '\\' ? 2 : 1;
      if (end >= source.length) return null;
      tokens.push({ kind: 'class', text: source.slice(index, end + 1), depth });
      index = end + 1;
    } else if (character === '(') {
      depth++;
      tokens.push({ kind: 'open', text: character, depth });
      index++;
      if (source[index] === '?') {
        // Grup öneki (`?:`, `?=`, `?<ad>`, `?P<ad>` ...) desenin parçası değildir, atlanır.
        index++;
        if (source[index] === 'P') index++;
        if (source[index] === '<' && source[index + 1] !== '=' && source[index + 1] !== '!') {
          const close = source.indexOf('>', index);
          if (close === -1) return null;
          index = close + 1;
        } else {
          if (source[index] === '<') index++;
          index++;
        }
      }
    } else if (character === ')') {
      if (depth === 0) return null;
      tokens.push({ kind: 'close', text: character, depth });
      depth--;
      index++;
    } else if (character === '|') {
      tokens.push({ kind: 'alternation', text: character, depth });
      index++;
    } else if (character === '^' || character === '$') {
      tokens.push({ kind: character === '^' ? 'start' : 'end', text: character, depth });
      index++;
    } else if (character === '.') {
      tokens.push({ kind: 'any', text: character, depth });
      index++;
    } else if (character === '*' || character === '+' || character === '?') {
      let end = index + 1;
      if (source[end] === '?' || source[end] === '+') end++;
      tokens.push({ kind: 'quantifier', text: source.slice(index, end), depth });
      index = end;
    } else {
      const brace = character === '{' ? BRACE_QUANTIFIER.exec(source.slice(index, index + 24)) : null;
      if (brace !== null) {
        tokens.push({ kind: 'quantifier', text: brace[0], depth });
        index += brace[0].length;
      } else {
        tokens.push({ kind: 'literal', text: character, depth });
        index++;
      }
    }
  }
  return depth === 0 ? tokens : null;
}

function isRepeating(token: Token | undefined): boolean {
  return token !== undefined && token.kind === 'quantifier' && !token.text.startsWith('?');
}

function isWideAtom(token: Token): boolean {
  if (DIGIT_ONLY_ATOMS.has(token.text)) return false;
  if (token.kind === 'any' || token.kind === 'class') return true;
  return token.kind === 'escape' && CLASS_ESCAPES.includes(token.text[1]);
}

/**
 * Structural checks on the pattern source.
 *
 * @param startAnchors - Escapes that anchor the start in this regex dialect besides `^`
 * @param endAnchors - Escapes that anchor the end in this regex dialect besides `$`
 */
export function inspectPatternSource(
  source: string,
  startAnchors: ReadonlyArray<string> = [],
  endAnchors: ReadonlyArray<string> = [],
): PatternRejection | null {
  if (source.length > MAX_PATTERN_LENGTH) return 'malformed';
  const tokens = tokenize(source);
  if (tokens === null || tokens.length === 0) return tokens === null ? 'malformed' : 'unanchored';

  const first = tokens[0];
  const last = tokens[tokens.length - 1];
  const anchoredStart = first.kind === 'start' || (first.kind === 'escape' && startAnchors.includes(first.text));
  const anchoredEnd = last.kind === 'end' || (last.kind === 'escape' && endAnchors.includes(last.text));
  // `^a|b$` her dalın yalnızca bir ucunu çapalar.
  if (!anchoredStart || !anchoredEnd || tokens.some((token) => token.kind === 'alternation' && token.depth === 0)) {
    return 'unanchored';
  }

  for (let index = 0; index < tokens.length; index++) {
    const token = tokens[index];
    const next = tokens[index + 1];
    if (token.kind === 'any' && !isRepeating(next)) return 'unescaped-dot';
    if (isRepeating(next) && isWideAtom(token)) {
      // Tekrarlanan geniş bir atom yalnızca bir etiketin tamamıysa (hemen ardından `\.`) güvenlidir;
      // aksi halde alan adına ön ek/son ek eklenebilir (`[a-z]+example\.com`, `example\.[a-z]+`).
      const after = tokens[index + 2];
      if (after === undefined || after.text !== '\\.') return 'wildcard';
    }
  }
  return null;
}

/** Runs the unrelated-origin probes; `matches` must not keep state between calls. */
export function matchesUnrelatedOrigin(matches: (origin: string) => boolean): boolean {
  return UNRELATED_ORIGIN_PROBES.some((probe) => matches(probe));
}
