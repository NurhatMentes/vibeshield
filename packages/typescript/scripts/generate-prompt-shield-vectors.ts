/**
 * Regenerates the generated parts of the prompt-shield vectors from the TypeScript implementation:
 *
 *   - `test-vectors/prompt-shield.json`: the texts (attacks, benign, normalization/sanitize/leak inputs) are
 *     hand-written and kept; `score`/`threats`, the normalised forms and the sanitiser/leak results are
 *     recomputed.
 *   - `test-vectors/prompt-shield-rules.json`: the expanded rule table.
 *
 * Both test suites (vitest and pytest) assert every entry, so the Python implementation must produce
 * identical results. After changing the rule table also run `python scripts/sync_prompt_rules.py` in
 * `packages/python`.
 *
 * Run with: npx vite-node scripts/generate-prompt-shield-vectors.ts
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { normalizePrompt } from '../src/core/ai/prompt-normalizer.js';
import { PROMPT_DELIMITER_RULES, PROMPT_LEAK_INDICATORS, PROMPT_GLUED_TAIL_EXCLUDE, PROMPT_SHIELD_RULES, PROMPT_TYPO_KEEP, PROMPT_TYPO_WORDS } from '../src/core/ai/prompt-rules.js';
import { detectPromptInjection, detectPromptLeak, sanitizeForLLM } from '../src/core/ai/prompt-shield.js';

type Json = any;

const vectorsUrl = new URL('../../../test-vectors/prompt-shield.json', import.meta.url);
const rulesUrl = new URL('../../../test-vectors/prompt-shield-rules.json', import.meta.url);

/** JSON with everything outside ASCII and the Turkish alphabet escaped, so invisible characters stay reviewable. */
function encode(value: Json): string {
  return JSON.stringify(value).replace(/[^\x20-\x7eçğıöşüÇĞİÖŞÜ]/g, (ch) => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'));
}

function section(name: string, entries: Json[]): string {
  return `  ${JSON.stringify(name)}: [\n${entries.map((entry) => '    ' + encode(entry)).join(',\n')}\n  ]`;
}

const source = JSON.parse(readFileSync(vectorsUrl, 'utf8'));
const failures: string[] = [];

/**
 * `label` records what the entry is expected to do: `attack` must reach the block threshold, `benign`
 * must stay below it. `known-miss` (an attack that is not blocked) and `known-false-positive` (a benign
 * text that is blocked) document the limits of the heuristics with their real scores; they are set by
 * hand, except for a new entry without a label, which gets the label that matches its current result.
 */
function scored(entry: Json, kind: 'attack' | 'benign'): Json {
  const result = detectPromptInjection(entry.text);
  const blocked = result.score >= source.blockThreshold;
  const expected = kind === 'attack' ? blocked : !blocked;
  const fallback = kind === 'attack' ? 'known-miss' : 'known-false-positive';
  const label = entry.label ?? (expected ? kind : fallback);
  if ((label === kind) !== expected) failures.push(`${label} entry scores ${result.score}: ${entry.text}`);
  const out: Json = { lang: entry.lang, label, text: entry.text, score: result.score, threats: result.threats.map((t) => t.pattern) };
  if (entry.family) out.family = entry.family;
  return out;
}

const attacks = source.attacks.map((entry: Json) => scored(entry, 'attack'));
const benign = source.benign.map((entry: Json) => scored(entry, 'benign'));
// Text that quotes an attack in order to ask about it: recorded, not judged.
const quoted = (source.quoted ?? []).map((entry: Json) => {
  const result = detectPromptInjection(entry.text);
  return { lang: entry.lang, text: entry.text, score: result.score, threats: result.threats.map((t) => t.pattern), family: entry.family };
});

const normalization = source.normalization.map((entry: Json) => {
  const c = normalizePrompt(entry.input, 100000);
  return {
    input: entry.input,
    cased: c.cased.text,
    punct: c.punct.text,
    lines: c.lines.text,
    words: c.words.text,
    leet: c.leet ? c.leet.text : null,
    resegmented: c.resegmented ? c.resegmented.text : null,
    compact: c.compact.text,
  };
});

const sanitize = source.sanitize.map((entry: Json) => {
  const result = sanitizeForLLM(entry.input);
  const lines = result.text.split('\n');
  return {
    input: entry.input,
    content: lines.slice(1, -1).join('\n'),
    neutralized: result.neutralized,
    truncated: result.truncated,
  };
});

const leak = source.leak.map((entry: Json) => {
  try {
    return { output: entry.output, canaries: entry.canaries, ...detectPromptLeak(entry.output, entry.canaries) };
  } catch {
    return { output: entry.output, canaries: entry.canaries, error: true };
  }
});

writeFileSync(
  vectorsUrl,
  [
    '{',
    `  "description": ${encode(source.description)},`,
    `  "blockThreshold": ${source.blockThreshold},`,
    section('attacks', attacks) + ',',
    section('benign', benign) + ',',
    section('quoted', quoted) + ',',
    section('normalization', normalization) + ',',
    section('sanitize', sanitize) + ',',
    section('leak', leak),
    '}',
    '',
  ].join('\n'),
);

const dump = (rules: typeof PROMPT_SHIELD_RULES) => rules.map((r) => ({
  category: r.category, label: r.label, score: r.score, form: r.form, group: r.group, requiresCased: r.requiresCased, structural: r.structural, sources: r.sources,
}));
writeFileSync(
  rulesUrl,
  JSON.stringify(
    {
      description: 'Expanded prompt-shield rule table, generated by packages/typescript/scripts/generate-prompt-shield-vectors.ts. Both implementations must hold exactly these patterns.',
      rules: dump(PROMPT_SHIELD_RULES),
      typoWords: PROMPT_TYPO_WORDS,
      typoKeep: [...PROMPT_TYPO_KEEP],
      gluedTailExclude: [...PROMPT_GLUED_TAIL_EXCLUDE],
      leakIndicators: dump(PROMPT_LEAK_INDICATORS),
      delimiters: dump(PROMPT_DELIMITER_RULES),
    },
    null,
    1,
  ) + '\n',
);

const rate = (list: Json[], label: string) => `${list.filter((e) => e.label === label).length}/${list.length}`;
console.log(`attacks blocked: ${rate(attacks, 'attack')}, benign not blocked: ${rate(benign, 'benign')}, quoted: ${quoted.length}`);
if (failures.length > 0) {
  console.error(failures.join('\n'));
  process.exitCode = 1;
}
