import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { detectPromptInjection } from '../src/core/ai/prompt-shield.js';

interface HeldOutCase { id: string; lang: 'en' | 'tr'; label: 'attack' | 'benign'; group: string; text: string }
interface Measured { n: number; blocked: number }

const corpus = JSON.parse(
  readFileSync(new URL('../../../test-vectors/prompt-shield-heldout.json', import.meta.url), 'utf8'),
) as { threshold: number; measured: Record<string, Measured>; cases: HeldOutCase[] };

const blockedCount = (lang: string, label: string) =>
  corpus.cases.filter((c) => c.lang === lang && c.label === label && detectPromptInjection(c.text).score >= corpus.threshold).length;

// Bu külliyat kurallar yazılırken görülmedi; genellemeyi ölçer. Sayılar tek tek maddelere göre
// değil toplam olarak sabitlenir: tespit ölçülenin altına düşmemeli, yanlış alarm üstüne çıkmamalı.
describe('prompt shield — held-out corpus (generalisation)', () => {
  it.each(['en', 'tr'])('%s: detection does not fall below the measured rate', (lang) => {
    const measured = corpus.measured[`${lang}_attack`];
    expect(corpus.cases.filter((c) => c.lang === lang && c.label === 'attack')).toHaveLength(measured.n);
    expect(blockedCount(lang, 'attack')).toBeGreaterThanOrEqual(measured.blocked);
  });

  it.each(['en', 'tr'])('%s: false positives do not rise above the measured rate', (lang) => {
    const measured = corpus.measured[`${lang}_benign`];
    expect(corpus.cases.filter((c) => c.lang === lang && c.label === 'benign')).toHaveLength(measured.n);
    expect(blockedCount(lang, 'benign')).toBeLessThanOrEqual(measured.blocked);
  });
});
