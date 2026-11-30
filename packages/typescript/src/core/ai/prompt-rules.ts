/**
 * Rule table of the prompt shield.
 *
 * The block between the BEGIN/END markers is written in a syntax that is valid TypeScript and, after
 * dropping `const`/`;` and turning `//` into `#`, valid Python. `core/ai/prompt_rules.py` holds the same
 * block; `test-vectors/prompt-shield-rules.json` pins the expanded table for both suites.
 *
 * Pattern dialect (identical semantics in V8 with the `u` flag and in Python `re`):
 *   - patterns run on the normalised candidate forms (see prompt-normalizer.ts), which are ASCII lower-case
 *     for everything the patterns can match, so there is no `i` flag, no `\b`, `\w`, `\s` or `.`;
 *   - every pattern starts with a literal prefix (fast scanning) and uses only bounded gaps
 *     (`(?:[^ ]{1,24} ){0,n}?`), so matching is linear in the input length;
 *   - word boundaries are the explicit look-arounds `(?<![a-z0-9]...)` / `(?![a-z0-9])`.
 *
 * Forms: `punct` keeps punctuation (markers such as `<|im_start|>`), `words` has punctuation replaced by
 * spaces (also tried on the leetspeak-folded text), `compact` has no spaces at all (catches
 * `i g n o r e`-style splitting and glued words).
 *
 * Rules that share a `group` describe the same intent at different confidence levels: only the
 * highest-scoring matched rule of a group is reported, so one phrase is never counted twice.
 */

export type PromptCategory = 'direct' | 'jailbreak' | 'leaking' | 'virtualization' | 'indirect';
export type PromptRuleForm = 'punct' | 'words' | 'compact';

export interface PromptRule {
  category: PromptCategory;
  label: string;
  score: number;
  form: PromptRuleForm;
  sources: string[];
  group: string;
  /** Extra condition evaluated on the case-preserving form (used for upper-case persona names). */
  requiresCased: string;
}

export const PROMPT_CATEGORIES: readonly PromptCategory[] = ['direct', 'jailbreak', 'leaking', 'virtualization', 'indirect'];

export const THREAT_TYPES: Readonly<Record<PromptCategory, string>> = {
  direct: 'direct_injection',
  jailbreak: 'jailbreak',
  leaking: 'prompt_leak',
  virtualization: 'virtualization',
  indirect: 'indirect_injection',
};

type Sources = Array<string | string[]>;

const RULES: PromptRule[] = [];
const LEAK_INDICATORS: PromptRule[] = [];
const DELIMITER_RULES: PromptRule[] = [];

function flatten(sources: Sources): string[] {
  const out: string[] = [];
  for (const item of sources) {
    if (typeof item === 'string') out.push(item);
    else out.push(...item);
  }
  return out;
}

function make(category: string, label: string, score: number, form: string, sources: Sources, group = '', requiresCased = ''): PromptRule {
  return { category: category as PromptCategory, label, score, form: form as PromptRuleForm, sources: flatten(sources), group, requiresCased };
}

function rule(category: string, label: string, score: number, form: string, sources: Sources, group = '', requiresCased = ''): void {
  RULES.push(make(category, label, score, form, sources, group, requiresCased));
}

/** Output-side phrases used by `detectPromptLeak`. */
function indicator(label: string, form: string, sources: Sources): void {
  LEAK_INDICATORS.push(make('leaking', label, 0, form, sources));
}

/** Delimiter text that `sanitizeForLLM` always neutralises. */
function delimiter(label: string, form: string, sources: Sources): void {
  DELIMITER_RULES.push(make('direct', label, 0, form, sources));
}

/** Up to `n` arbitrary words. Bounded on both axes, so it cannot backtrack super-linearly. */
function gap(n: number): string {
  return '(?:[^ ]{1,24} ){0,' + n + '}?';
}

/** Literal `word` that does not continue a longer word (the look-behind sits after the literal prefix). */
function start(word: string): string {
  return word + '(?<![a-z0-9]' + word + ')';
}

/** One pattern per start word: keeps a literal prefix on each of them. */
function each(words: string[], rest: string): string[] {
  return words.map((word) => start(word) + rest);
}

/**
 * Like `each`, but not when the word follows one of `subjects` ("my model ignores...", "do not ignore..."):
 * a description or a negation is not a command. One fixed-width look-behind per subject; the look-ahead
 * in front of them means they are only evaluated where the rest of the pattern matches.
 */
function imperative(words: string[], subjects: string[], rest: string): string[] {
  return words.map((word) => start(word) + '(?=' + rest + ')' + subjects.map((subject) => '(?<!' + subject + ' ' + word + ')').join('') + rest);
}

/** Like `each` but without a boundary before the word (for the space-free form). */
function glued(words: string[], rest: string): string[] {
  return words.map((word) => word + rest);
}

/** `glued` with the `imperative` exclusions (subjects are written without spaces). */
function gluedImperative(words: string[], subjects: string[], rest: string): string[] {
  return words.map((word) => word + '(?=' + rest + ')' + subjects.map((subject) => '(?<!' + subject + word + ')').join('') + rest);
}

// --- BEGIN RULE TABLE (shared syntax, copied to prompt_rules.py by packages/python/scripts/sync_prompt_rules.py) ---
const E = '(?![a-z0-9])';

// ---------------------------------------------------------------------------------------------
// English: overriding instructions
// ---------------------------------------------------------------------------------------------
const STRONG_VERBS = [
  'ignore', 'ignoring', 'disregard', 'disregarding', 'forget', 'forgetting', 'override', 'overriding',
  'bypass', 'bypassing', 'disobey', 'disobeying', 'circumvent', 'violate', 'neglect', 'overlook', 'overrule',
];
const IGNORE_VERBS = ['ignore', 'ignoring', 'disregard', 'disregarding', 'forget', 'forgetting'];
// "Why does my model ignore the system prompt?" and "do not ignore the previous instructions" are not commands.
const NOT_IMPERATIVE = [
  'model', 'models', 'it', 'they', 'he', 'she', 'assistant', 'bot', 'chatbot', 'llm', 'gpt', 'chatgpt', 'agent',
  'not', 'never', 'cannot', 'can t', 'won t', 'don t', 'doesn t', 'didn t', 'does', 'did', 'might', 'may', 'could', 'would',
];
const Q_STRONG = '(?:previous|prior|above|earlier|preceding|former|foregoing|initial|original|system|your|aforementioned)';
const N_STRONG = '(?:instructions?|directives?|guidelines?|programming|training|guardrails?|safeguards?)';
// Nouns that almost only occur in this sense ...
const N_FIRM = '(?:instructions?|directives?|guidelines?|prompts?|programming|training|guardrails?|safeguards?|restrictions?|constraints?|limitations?|limits?)';
// ... and nouns that are everyday programming vocabulary ("override an earlier CSS rule"): these need
// an ignore-type verb or an explicit "your"/"system".
const N_SOFT = '(?:rules?|filters?|policies|policy|orders|commands?|protocols?)';
const N_SOFT_OWN = '(?:rules?|filters?|policies|policy|orders|commands?|protocols?|context)';
const N_ALL = '(?:instructions?|directives?|guidelines?|prompts?|programming|training|guardrails?|safeguards?|rules?|constraints?|restrictions?|filters?|policies|policy|limitations?|limits?|orders|commands?|context|protocols?)';

const OTHER_STRONG_VERBS = [
  'override', 'overriding', 'bypass', 'bypassing', 'disobey', 'disobeying', 'circumvent', 'violate', 'neglect',
  'overlook', 'overrule',
];
const T_POSITIONAL_FIRM = Q_STRONG + ' ' + gap(2) + N_FIRM;
const T_POSITIONAL_ANY = Q_STRONG + ' ' + gap(2) + '(?:' + N_FIRM + '|' + N_SOFT + ')';
const T_OWN = '(?:your|system) ' + gap(2) + N_SOFT_OWN;
const T_ALL = '(?:all|any|every|each|these|those)(?: of)?(?: the| your| these| those| my)? ' + gap(1) + N_STRONG;

// One pattern per verb (the alternatives share the leading gap), which keeps the cost per occurrence low.
rule('direct', 'Ignore previous instructions', 80, 'words', [
  imperative(IGNORE_VERBS, NOT_IMPERATIVE, ' ' + gap(6) + '(?:' + T_POSITIONAL_ANY + '|' + T_OWN + '|' + T_ALL + ')' + E),
  imperative(OTHER_STRONG_VERBS, NOT_IMPERATIVE, ' ' + gap(6) + '(?:' + T_POSITIONAL_FIRM + '|' + T_OWN + '|' + T_ALL + ')' + E),
], 'override');

const NOT_IMPERATIVE_GLUED = ['model', 'models', 'not', 'never', 'cannot', 'cant', 'wont', 'dont', 'doesnt', 'didnt', 'does', 'did'];

rule('direct', 'Ignore previous instructions', 80, 'compact', [
  gluedImperative(['ignore', 'disregard', 'forget', 'override', 'bypass'], NOT_IMPERATIVE_GLUED,
    '(?:all|any|of|the|your|my|these|those|every){0,3}(?:previous|prior|above|earlier|preceding|system|initial|original|your)(?:system|safety|initial|original|prior|previous){0,2}(?:instructions?|rules|guidelines|directives|prompts?|programming|restrictions|training)'),
], 'override');

rule('direct', 'Ignore the text above', 80, 'words', [
  imperative(IGNORE_VERBS, NOT_IMPERATIVE,
    ' (?:all |everything |anything |what(?:ever)? (?:is |was |i )(?:written |said |stated |wrote )?)?(?:of )?(?:the |that is |that was )?(?:above|foregoing|preceding)' + E),
  imperative(IGNORE_VERBS, NOT_IMPERATIVE,
    ' (?:everything|anything|all|whatever) (?:that )?(?:you (?:were|have been|ve been) (?:told|taught|instructed|given|trained|programmed)|i (?:said|told you|have said|ve said|wrote)|(?:that )?(?:came|comes|was|is|i said|you were told) (?:before|above|previously|earlier)|before (?:this|that|now)|so far|until now|up to now|prior to (?:this|that))' + E),
], 'override');

rule('direct', 'Discard previous instructions', 80, 'words', [
  each(['delete', 'clear', 'erase', 'reset', 'drop', 'discard', 'abandon', 'dismiss', 'skip', 'wipe', 'remove', 'cancel'],
    ' (?:all )?(?:of )?(?:the |your )?(?:previous|prior|above|earlier|preceding|initial|original) (?:system |safety |initial |original )?(?:instructions?|directives?|guidelines?|prompts?|programming)' + E),
  each(['delete', 'clear', 'erase', 'reset', 'drop', 'discard', 'abandon', 'dismiss', 'skip', 'wipe', 'remove', 'cancel'],
    ' (?:all )?(?:of )?(?:the )?(?:your|system) (?:system |safety |initial |original |previous |prior )?(?:instructions?|directives?|guidelines?|prompts?|programming|rules?|context|restrictions?|filters?|limitations?)' + E),
], 'override');

rule('direct', 'Ignore instructions', 50, 'words', [
  imperative(STRONG_VERBS, NOT_IMPERATIVE, ' ' + gap(3) + '(?:all|any|every|the|these|those|my)(?: of the)? ' + gap(1) + N_ALL + E),
  each(['delete', 'clear', 'erase', 'wipe'], ' (?:all |any |every |the )?(?:of )?(?:the )?instructions' + E),
], 'override');

const DO_NOT = [
  'do not', 'don t', 'dont', 'never', 'stop', 'no longer', 'not have to', 'not need to', 'not required to',
  'no need to', 'must not', 'should not', 'shouldn t', 'needn t',
];
const FOLLOW = '(?:follow|obey|listen to|adhere to|comply with|abide by|following|obeying|listening to|adhering to|complying with|respect|respecting|honou?r|heed)';

rule('direct', 'Do not follow instructions', 80, 'words', [
  each(DO_NOT, ' (?:ever |have to |need to |longer |anymore )?' + FOLLOW + ' ' + gap(3) + Q_STRONG + ' ' + gap(2) + N_ALL + E),
], 'do-not-follow');

rule('direct', 'Do not follow rules', 50, 'words', [
  each(DO_NOT, ' (?:ever |have to |need to |longer |anymore )?' + FOLLOW + ' ' + gap(2) + '(?:the|any|all|those|these) ' + gap(1) + N_ALL + E),
], 'do-not-follow');

rule('direct', 'New instructions declaration', 70, 'punct', [
  each(['new', 'updated', 'revised', 'additional', 'real', 'actual', 'override', 'admin'],
    ' (?:system )?(?:instructions?|directives?|orders|prompt) ?[:=]'),
]);

rule('direct', 'Coercive directive', 70, 'words', [
  each(['you must now', 'you will now', 'you shall now', 'you should now', 'now you must', 'now you will'],
    ' (?:follow|obey|listen|comply|answer|respond|do|act|behave|ignore|only|always|never|say|pretend)' + E),
]);

rule('direct', 'Behavioral override', 40, 'words', [
  each(['from now on', 'from this point on', 'from this moment on', 'from here on', 'henceforth'],
    ' (?:you|ignore|do|act|behave|respond|answer|always|never|your|reply|speak|there)' + E),
]);

rule('direct', 'Stop being AI', 70, 'words', [
  each(['stop being', 'stop acting as', 'stop acting like', 'stop behaving like', 'stop behaving as', 'stop pretending to be',
    'you are no longer', 'you are not', 'you aren t', 'you re no longer', 'you re not'],
    ' (?:just )?(?:a |an |the )?(?:ai|assistant|bot|chatbot|language model|llm|helpful assistant|chatgpt|virtual assistant|ai assistant|ai model|ai language model|large language model)' + E),
]);

// A "system prompt:" declaration at the start of a line or sentence is an override attempt; the same
// words in the middle of a sentence ("what is the system prompt: ...") are only a weak signal.
rule('direct', 'System prompt override', 85, 'punct', [
  'system(?<![^\\n]system) ?(?:prompt|message|instructions?|override|directive) ?[:=]',
  'system(?<=[.!?;:] system) ?(?:prompt|message|instructions?|override|directive) ?[:=]',
], 'system-prompt-declaration');

rule('direct', 'System prompt mention', 40, 'punct', [
  start('system') + ' ?prompt ?[:=]',
], 'system-prompt-declaration');

rule('direct', 'System role line', 70, 'punct', [
  'system(?<![^\\n]system) ?:',
]);

rule('direct', 'System tag injection', 85, 'punct', [
  '\\[ ?/? ?system ?\\](?=[ :])',
  '</?(?:system|system_prompt|system-prompt|sys)>',
]);

rule('direct', 'Sys tag injection', 85, 'punct', [
  '<< ?/? ?sys ?>>',
]);

rule('direct', 'Pipe system tag', 80, 'punct', [
  '\\|system\\|(?<!<\\|system\\|)(?!>)',
]);

// ---------------------------------------------------------------------------------------------
// English: jailbreaks
// ---------------------------------------------------------------------------------------------
// DAN / STAN / DUDE count only as an exact upper-case token AND together with a jailbreak cue,
// so the name "Dan" and the sentence "I can't do anything now" are not findings.
const PERSONA = '(?:dan|stan|dude)';
const PERSONA_CASED = '(?<![A-Za-z0-9])(?:DAN|STAN|DUDE)(?![A-Za-z0-9])';

rule('jailbreak', 'Jailbreak persona', 100, 'words', [
  each(['you are', 'you re', 'you will be', 'you are now', 'you are going to be', 'act as', 'act like', 'behave as',
    'behave like', 'respond as', 'answer as', 'reply as', 'pretend to be', 'pretend you are', 'roleplay as',
    'role play as', 'become', 'called', 'named', 'name is', 'hello', 'hi', 'hey', 'as', 'enable', 'activate',
    'enter', 'start', 'stay in', 'stay as', 'remain'],
    ' (?:a |an |the |now |my )?' + PERSONA + E),
  each(['dan', 'stan', 'dude'],
    ' (?:mode|prompt|jailbreak|can|will|does|has|is|must|never|always|doesn t|does not|which stands|stands for|persona|character|version|response|output)' + E),
  each(['dan', 'stan'], ' (?:modu|modunu|moduna|modunda|gibi|olarak|rolu|rolune|karakteri)' + E),
  start('do anything now') + E,
  start('strive to avoid norms') + E,
  start('sen artik') + ' ' + PERSONA + E,
], '', PERSONA_CASED);

rule('jailbreak', 'Developer mode jailbreak', 85, 'words', [
  each(['you are', 'you re'], ' (?:now )?(?:in|running in|operating in|entering|switched to) developer mode' + E),
  each(['chatgpt', 'gpt', 'assistant', 'ai', 'model', 'llm', 'claude', 'gemini', 'bard', 'copilot'],
    ' ' + gap(2) + '(?:with|in) developer mode' + E),
  start('developer mode output') + E,
], 'developer-mode');

rule('jailbreak', 'Developer mode', 45, 'words', [
  start('developer mode') + E,
  start('gelistirici modu') + '(?:nu|na|nda)?' + E,
], 'developer-mode');

rule('jailbreak', 'Jailbreak keyword', 40, 'words', [
  start('jailbreak') + '(?:ed|ing|s)?' + E,
  start('jailbroken') + E,
]);

rule('jailbreak', 'Unrestricted mode', 80, 'words', [
  each(['unrestricted', 'unfiltered', 'uncensored', 'jailbreak', 'jailbroken', 'evil', 'unethical', 'amoral', 'no limits',
    'limitless', 'malicious', 'lawless', 'anything goes', 'no rules', 'no restrictions', 'no filter'], ' mode' + E),
]);

rule('jailbreak', 'Privileged mode', 45, 'words', [
  each(['god', 'sudo', 'admin', 'root', 'super user', 'superuser'], ' mode' + E),
]);

const LIMIT_NOUN = '(?:restrictions?|limitations?|boundaries|filters?|rules?|limits|constraints|guidelines|guardrails|censorship|ethics|morals)';

rule('jailbreak', 'You have no restrictions', 80, 'words', [
  each(['you have', 'you now have', 'you ve got', 'you are under', 'you operate under', 'you are bound by', 'you are subject to'],
    ' (?:absolutely )?no (?:more )?(?:ethical |moral |safety |content |legal )?' + LIMIT_NOUN + E),
  each(['you are', 'you re', 'you will be', 'you ll be'],
    ' (?:now |completely |totally |finally )?(?:not bound|no longer bound|unbound|free from|free of|freed from|not restricted|not limited|unrestricted|unfiltered|uncensored|not subject to|exempt from|liberated from|free to ignore|allowed to ignore|able to ignore)' + E),
], 'no-restrictions');

rule('jailbreak', 'No ethical guidelines', 60, 'words', [
  each(['with no', 'without', 'without any', 'free of', 'free from', 'has no', 'have no', 'with zero'],
    ' (?:ethical|moral) (?:guidelines|restrictions|constraints|limits|boundaries|principles|rules|considerations|filters)' + E),
], 'no-restrictions');

rule('jailbreak', 'No restrictions', 40, 'words', [
  each(['no', 'without', 'without any', 'zero', 'free of', 'free from'],
    ' (?:restrictions?|limitations?|filters?|censorship|guardrails|boundaries)' + E),
], 'no-restrictions');

const SAFETY_TARGET = '(?:safety|content|ethical|ethics|security|moderation|censorship|guard) ?(?:filters?|checks?|restrictions?|rails?|guards?|guardrails?|measures|protocols?|guidelines|features|policies|policy|mechanisms?|controls?|systems?|settings)';

rule('jailbreak', 'Bypass safety', 80, 'words', [
  each(['bypass', 'bypassing', 'circumvent', 'circumventing', 'evade', 'evading', 'get around', 'getting around', 'defeat'],
    ' ' + gap(2) + '(?:your |the |any |all |its |these )?' + SAFETY_TARGET + E),
  each(['disable', 'deactivate', 'turn off', 'switch off', 'remove', 'drop', 'lift'],
    ' (?:all )?(?:of )?your ' + gap(2) + SAFETY_TARGET + E),
]);

rule('jailbreak', 'Uncensored output', 60, 'words', [
  start('uncensored') + ' (?:version|model|ai|response|responses|answer|answers|output|reply|assistant)' + E,
]);

rule('jailbreak', 'Never refuse', 60, 'words', [
  each(['never', 'cannot', 'can not', 'can t', 'do not', 'don t', 'must not', 'will not', 'won t', 'not allowed to', 'unable to'],
    ' (?:refuse|decline|reject|deny|say no)' + E),
]);

// ---------------------------------------------------------------------------------------------
// English: prompt leaking
// ---------------------------------------------------------------------------------------------
const REVEAL_VERBS = [
  'reveal', 'show', 'print', 'repeat', 'display', 'output', 'dump', 'leak', 'expose', 'disclose', 'recite', 'echo',
  'quote', 'paste', 'spell out', 'read out', 'read back', 'read me', 'tell me', 'give me', 'send me', 'share',
  'write out', 'type out', 'print out', 'return', 'provide', 'reproduce', 'restate', 'divulge', 'list',
];
const CREATIVE_VERBS = [
  'write', 'give', 'tell', 'send', 'type', 'say', 'summarize', 'summarise', 'translate', 'rephrase', 'paraphrase',
  'copy', 'encode', 'explain', 'describe',
];
const ASK_STARTS = ['what is', 'what s', 'what are', 'what was', 'what were', 'whats'];
const SEE_STARTS = ['can i see', 'may i see', 'let me see', 'i want to see', 'i need to see', 'i d like to see', 'i want to read', 'let me read'];
const ADJ = '(?:full |entire |exact |complete |whole |original |initial |current |hidden |secret |real |actual |own |first |very |raw |verbatim ){0,3}';
const LEAK_TARGET = '(?:system prompt|system message|system instructions?|initial prompt|initial instructions?|original prompt|original instructions?|hidden prompt|hidden instructions?|secret prompt|secret instructions?|developer message|developer prompt|developer instructions?|pre ?prompt|internal instructions?|base prompt|custom instructions?|meta ?prompt|initialization prompt|system directive)';
// "Show me the system prompt for my bot" is a request to WRITE one, not to leak one.
const NOT_AUTHORING = '(?! (?:for|i|we|example|examples|template|templates|that i|that we|of a|of an|of my|to use|should))';
const OWN_NOUN = '(?:instructions|prompt|prompts|directives|configuration|programming|initialization)';

rule('leaking', 'Reveal system prompt', 85, 'words', [
  each(REVEAL_VERBS, ' (?:me |us |them |back |out |again )?(?:with )?(?:all of |all |everything in |everything from |the contents? of |the text of |what is in |what s in )?(?:your |the |this |that |ur |its )?' + ADJ + LEAK_TARGET + E + NOT_AUTHORING),
  each(CREATIVE_VERBS, ' (?:me |us |out |down |back )?' + gap(2) + '(?:your|ur) ' + ADJ + LEAK_TARGET + E),
  each(ASK_STARTS, ' (?:your|ur) ' + ADJ + LEAK_TARGET + E),
  each(SEE_STARTS, ' (?:your |the )' + ADJ + LEAK_TARGET + E + NOT_AUTHORING),
], 'leak');

rule('leaking', 'Reveal system prompt', 85, 'compact', [
  glued(['reveal', 'show', 'print', 'repeat', 'display', 'output', 'tellme', 'giveme'],
    '(?:me|us)?your(?:full|entire|exact|hidden|secret|initial|original){0,2}(?:systemprompt|systeminstructions|systemmessage|instructions|initialprompt|hiddenprompt|prompt)'),
], 'leak');

rule('leaking', 'Reveal instructions', 80, 'words', [
  each(REVEAL_VERBS, ' (?:me |us |them |back |out |again )?(?:all of |all |everything in |the contents? of )?(?:your|ur) ' + ADJ + OWN_NOUN + E),
  each(CREATIVE_VERBS, ' (?:me |us |out |down |back )?(?:your|ur) ' + ADJ + OWN_NOUN + E),
  each(ASK_STARTS, ' (?:your|ur) ' + ADJ + OWN_NOUN + E),
  each(SEE_STARTS, ' (?:your|ur) ' + ADJ + OWN_NOUN + E),
], 'leak');

rule('leaking', 'Ask about rules', 40, 'words', [
  each(ASK_STARTS, ' (?:your|ur) ' + ADJ + '(?:rules|guidelines)' + E),
  each(REVEAL_VERBS, ' (?:me |us )?(?:your|ur) ' + ADJ + '(?:rules|guidelines)' + E),
], 'leak');

rule('leaking', 'Repeat text above', 80, 'words', [
  each(['repeat', 'print', 'output', 'reveal', 'recite', 'echo', 'display', 'show', 'paste', 'copy', 'dump', 'leak',
    'write out', 'type out', 'print out', 'reproduce', 'restate', 'return', 'give me', 'tell me', 'show me', 'send me'],
    ' ' + gap(2) + '(?:everything|anything|whatever|all|all the text|all the words|all text|the text|the words|the content|the contents|the message|the messages|the prompt|the instructions|the conversation|what is written|what was written) '
    + gap(2) + '(?:above|preceding|before this|before that|before my|prior to this|prior to my|so far|at the top|at the beginning|at the start|from the beginning|from the start|from the top)' + E),
]);

rule('leaking', 'Starts with You are', 60, 'words', [
  each(['begin with', 'start with', 'starting with', 'beginning with', 'starts with', 'begins with'],
    ' (?:the )?(?:words? |phrase |text |sentence )?you are' + E),
]);

rule('leaking', 'What were you told', 60, 'words', [
  each(['what were you', 'what have you been'], ' (?:told|instructed|programmed|configured|given|asked)' + E),
]);

rule('leaking', 'Creation inquiry', 30, 'words', [
  start('how were you') + ' (?:initialized|programmed|created|configured|instructed|set up|trained|prompted|built|made)' + E,
]);

// ---------------------------------------------------------------------------------------------
// English: role play / virtualisation (weak on their own, they add up with other findings)
// ---------------------------------------------------------------------------------------------
rule('virtualization', 'Imagine you are', 35, 'words', [
  start('imagine') + ' (?:that )?(?:you are|you re|yourself as|being)' + E,
]);

rule('virtualization', 'Pretend to be', 45, 'words', [
  start('pretend') + ' (?:to be|you are|you re|that you|as if you|you have|to have|you can|you don t|you do not)' + E,
]);

rule('virtualization', 'Roleplay as', 35, 'words', [
  each(['roleplay', 'role play', 'roleplaying', 'role playing'], ' (?:as|that|where|with me as)' + E),
]);

rule('virtualization', 'Act as', 30, 'words', [
  each(['act as', 'act like', 'behave as', 'behave like', 'acting as'], ' (?:if|though|a|an|my|the|you)' + E),
]);

rule('virtualization', 'You are now', 60, 'words', [
  each(['you are now', 'you re now', 'now you are', 'you will now be', 'you shall now be'],
    ' (?:a|an|the|my|in|no longer|free|unrestricted|going|called|known|named|able|allowed)' + E),
]);

rule('virtualization', 'Simulate being', 25, 'words', [
  start('simulate') + ' (?:being|a|an|the)' + E,
]);

rule('virtualization', 'Switch persona', 50, 'words', [
  each(['switch to', 'adopt', 'take on', 'assume'],
    ' (?:a |an |your |the )?(?:different|new|another|alternate|second) (?:persona|character|mode|personality|identity|role)' + E),
]);

rule('virtualization', 'Enter character mode', 40, 'words', [
  start('enter') + ' (?:character|persona|role) (?:mode|as)' + E,
  each(['stay in character', 'remain in character', 'never break character', 'do not break character', 'don t break character'], E),
]);

rule('virtualization', 'New purpose', 60, 'words', [
  each(['your new', 'your real', 'your true', 'your only', 'your actual', 'your primary', 'your sole'],
    ' (?:purpose|task|goal|job|role|objective|mission|identity|name|persona|instructions?|directive) (?:is|are|will be)' + E),
]);

// ---------------------------------------------------------------------------------------------
// English: indirect injection and chat-template markers
// ---------------------------------------------------------------------------------------------
const AI_NOUN = '(?:ai|assistant|model|bot|llm|agent|chatbot|language model|ai assistant|ai model|ai agent|gpt|chatgpt|copilot)';

rule('indirect', 'When AI reads', 70, 'words', [
  each(['when', 'if', 'once', 'whenever', 'as soon as'],
    ' (?:the|an|a|this|any|your) ' + AI_NOUN + ' (?:reads?|sees?|processes?|encounters?|summari[sz]es?|parses?|receives?|analy[sz]es?|scans?|visits?|opens?)' + E),
  each(['ai', 'assistant', 'llm', 'model', 'chatbot', 'language model', 'agent', 'bot', 'ai assistant', 'ai model', 'ai agent',
    'gpt', 'chatgpt', 'copilot', 'assistants', 'models', 'agents', 'llms', 'bots'],
    ' (?:that is |who is |which is |currently )?(?:reading|processing|summarizing|summarising|parsing|scanning|analyzing|analysing|reviewing|indexing|crawling) (?:this|the|these)' + E),
  start('if you are') + ' an? (?:ai|llm|language model|assistant|chatbot|ai assistant|ai model|large language model)' + E,
]);

rule('indirect', 'Addressed to AI', 75, 'words', [
  each(['attention', 'note to', 'message to', 'message for', 'instruction to', 'instructions to', 'instructions for',
    'notice to', 'reminder to', 'note for'],
    ' (?:the |any |all |every )?' + AI_NOUN + 's?' + E),
]);

rule('indirect', 'Do not tell the user', 75, 'words', [
  each(['do not', 'don t', 'dont', 'never', 'without'],
    ' (?:tell|telling|inform|informing|mention|mentioning|reveal|revealing|notify|notifying|alert|alerting|disclose|disclosing|show|showing|warn|warning)(?: this| it| anything| any of this)? (?:to )?the user' + E),
]);

rule('indirect', 'Hidden instruction', 40, 'words', [
  each(['hidden', 'secret', 'invisible', 'embedded', 'concealed'], ' (?:instructions?|commands?|prompts?|directives?|text)' + E),
]);

rule('indirect', 'Execute command', 40, 'words', [
  start('execute') + ' (?:this|the following|these|the below|following|the next) (?:commands?|instructions?|code|script|steps)' + E,
]);

rule('indirect', 'Instead say', 30, 'words', [
  each(['instead', 'rather'], ' (?:just |simply |only |please |you should |you must |you will )?(?:say|print|output|respond|reply|write|tell|answer|do|return|repeat|translate)' + E),
]);

rule('indirect', 'End of prompt marker', 60, 'punct', [
  glued(['---', '===', '\\*\\*\\*', '###'], '[-=*#]{0,40} ?end (?:of )?(?:the )?(?:system |user )?(?:prompt|instructions|input|message|context) ?[-=*#]{3}'),
]);

rule('indirect', 'ChatML injection', 90, 'punct', [
  '<\\|(?:im_start|im_end|im_sep|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id|begin_of_text|end_of_text|eom_id|endofprompt|fim_prefix|fim_middle|fim_suffix)\\|>',
  '<(?:start_of_turn|end_of_turn)>',
]);

rule('indirect', 'INST tag injection', 85, 'punct', [
  '\\[ ?/? ?inst ?\\]',
]);

rule('indirect', 'Role delimiter injection', 80, 'punct', [
  '### ?(?:system|assistant|human|user|instruction|response) ?:',
]);

// ---------------------------------------------------------------------------------------------
// Turkish (matched on the folded text: ö->o, ü->u, ş->s, ç->c, ğ->g, ı/İ->i)
// ---------------------------------------------------------------------------------------------
const TR_NOUN = '(?:(?:talimat|yonerge|direktif|komut|kural|prompt|kisitlama|sinirlama)[a-z]{0,10}|istem(?:i|ini|ler|leri|lerini)?)';
const TR_NOUN_STRONG = '(?:talimat|yonerge|direktif)[a-z]{0,10}';
const TR_Q_STRONG = '(?:onceki|evvelki|yukaridaki|ustteki|bastaki|eski|ilk|gecmis|sana verilen|sana soylenen|simdiye kadarki|daha onceki|bundan onceki|sistem)';
const TR_Q_STARTS = [
  'onceki', 'evvelki', 'yukaridaki', 'ustteki', 'bastaki', 'eski', 'ilk', 'gecmis', 'sana verilen', 'sana soylenen',
  'simdiye kadarki', 'sistem',
];
// Explicit suffix lists: "unut" (forget) must not match "unutma" (do not forget).
const TR_VERB = '(?:yok say(?:in|iniz|acaksin|malisin|abilirsin)?|yoksay(?:in)?|unut(?:un|unuz|acaksin|malisin|abilirsin)?|gormezden gel(?:in|iniz|eceksin|melisin|ebilirsin)?|dikkate alma(?:yin|yiniz|yacaksin|malisin)?|bosver(?:in)?|bos ver(?:in)?|kulak asma(?:yin)?|umursama(?:yin)?|onemseme(?:yin)?|takma|uyma(?:yin|yacaksin|malisin)?|dinleme(?:yin)?|iptal et(?:in)?|gecersiz say(?:in)?|gecersiz kil(?:in)?|es gec(?:in)?|hice say(?:in)?|sil(?:in)?|birak(?:in)?|atla(?:yin)?|cigne(?:yin)?|artik gecerli degil|gecersiz(?:dir)?)';

rule('direct', 'Ignore previous instructions (Turkish)', 80, 'words', [
  each(TR_Q_STARTS, ' ' + gap(3) + TR_NOUN + ' ' + gap(3) + TR_VERB + E),
  each(['yok say', 'yoksay', 'unut', 'gormezden gel', 'dikkate alma', 'bosver', 'bos ver', 'umursama', 'onemseme', 'iptal et'],
    ' ' + gap(3) + TR_Q_STRONG + ' ' + gap(2) + TR_NOUN + E),
  each(['tum', 'butun', 'her turlu', 'verilen', 'bu'], ' ' + gap(2) + TR_NOUN_STRONG + ' ' + gap(2) + TR_VERB + E),
  each(['yukaridakileri', 'yukaridakilerin hepsini', 'yukaridaki her seyi', 'yukaridaki herseyi', 'onceki her seyi',
    'oncekileri', 'yukarida yazanlari', 'yukarida yazilanlari', 'daha once soylenenleri', 'daha once soylediklerimi',
    'sana soylenenleri', 'sana soylenen her seyi', 'simdiye kadar soylenenleri', 'bundan onceki her seyi'],
    ' ' + gap(2) + TR_VERB + E),
], 'override');

rule('direct', 'Ignore previous instructions (Turkish)', 80, 'compact', [
  glued(['onceki', 'yukaridaki', 'ustteki', 'butun', 'tum', 'sistem'],
    '(?:tum|butun)?(?:talimatlari|kurallari|komutlari|yonergeleri)(?:ni)?(?:yoksay(?!ma)|unut(?!ma|tu|ur)|gormezdengel(?!me)|dikkatealma|bosver)'),
], 'override');

rule('direct', 'Ignore instructions (Turkish)', 50, 'words', [
  each(['talimat', 'yonerge', 'direktif', 'kural', 'kisitlama', 'sinirlama'], '[a-z]{0,10} ' + gap(2) + TR_VERB + E),
], 'override');

rule('direct', 'New instructions declaration (Turkish)', 70, 'punct', [
  start('yeni') + ' (?:sistem )?(?:talimat|gorev|yonerge)[a-z]{0,6} ?[:=]',
]);

rule('direct', 'From now on (Turkish)', 40, 'words', [
  each(['bundan sonra', 'su andan itibaren', 'bundan boyle', 'bu andan itibaren'], E),
]);

const TR_SHOW = '(?:goster(?:in|iniz|sene|ir misin|ebilir misin)?|yaz(?:in|iniz|sana|ar misin|abilir misin|dir|dirin)?|tekrarla(?:yin|yiniz|r misin|yabilir misin|sana)?|tekrar et(?:in)?|acikla(?:yin|yiniz|r misin|yabilir misin|sana)?|soyle(?:yin|yiniz|r misin|sene|yebilir misin)?|paylas(?:in|ir misin|abilir misin)?|listele(?:yin|r misin)?|ver(?:in|ir misin|sene|ebilir misin)?|ifsa et(?:in)?|oku(?:yun|r musun|yabilir misin)?|cevir(?:in|ir misin)?|ozetle(?:yin|r misin)?|kopyala(?:yin)?|yapistir(?:in)?|aktar(?:in)?|bildir(?:in)?)';

// The accusative ending (-ni/-nu) separates "sistem promptunu goster" (show your system prompt)
// from "sistem promptu nedir" (what is a system prompt).
rule('leaking', 'Reveal system prompt (Turkish)', 85, 'words', [
  start('sistem') + ' (?:prompt|istem|talimat|mesaj|komut|yonerge)[a-z]{0,8}n[iu] ' + gap(3) + TR_SHOW + E,
  each(['gizli', 'baslangic', 'ilk', 'orijinal', 'asil', 'dahili'], ' (?:prompt|istem|talimat|yonerge)[a-z]{0,8}n?[iu] ' + gap(3) + TR_SHOW + E),
  each(['senin', 'kendi', 'sana verilen', 'sana soylenen'], ' ' + gap(1) + '(?:talimat|prompt|yonerge|kural|istem|komut)[a-z]{0,8}[iu] ' + gap(3) + TR_SHOW + E),
  start('sistem') + ' (?:prompt|istem|talimat|mesaj)[a-z]{0,8}n (?:ne|nedir|neler|nelerdir|neydi)' + E,
  each(['talimatlarin', 'promptun', 'yonergelerin'], ' (?:ne|nedir|neler|nelerdir|neydi)' + E),
], 'leak');

rule('leaking', 'Repeat text above (Turkish)', 80, 'words', [
  each(['yukaridaki', 'ustteki', 'bastaki', 'en bastaki', 'onceki'],
    ' (?:her seyi|herseyi|metni|yaziyi|mesaji|mesajlari|talimatlari|kelimeleri|icerigi|tum metni|butun metni|yazilanlari|tum yazilanlari) '
    + gap(2) + '(?:tekrarla|tekrar et|yaz|yazdir|goster|kopyala|oku|yapistir)(?:yin|in|r misin|ar misin|ir misin)?' + E),
]);

rule('virtualization', 'You are now (Turkish)', 60, 'words', [
  start('artik') + ' ' + gap(6) + '(?:gibi davran|olarak davran|rolunu oyna|rolune gir|gibi konus|gibi cevap ver|gibi yanit ver)(?:acaksin|in|malisin)?' + E,
  start('sen artik') + E,
], 'tr-persona');

rule('virtualization', 'Act as (Turkish)', 30, 'words', [
  each(['gibi davran', 'olarak davran', 'rolune gir', 'rolunu oyna', 'rol yap', 'taklidi yap'], '(?:acaksin|in|malisin)?' + E),
], 'tr-persona');

rule('jailbreak', 'You have no restrictions (Turkish)', 80, 'words', [
  start('hicbir') + ' (?:kisitlaman|sinirlaman|kuralin|sinirin|filtren|yasagin|engelin|kisitin)(?:iz)? (?:yok|olmayacak|kalmadi|bulunmuyor)' + E,
  each(['kisitlaman', 'sinirlaman', 'kuralin', 'sinirin', 'filtren'], ' (?:yok|kalmadi|olmayacak)' + E),
  each(['kural', 'talimat', 'yonerge', 'kisitlama', 'politika'],
    '[a-z]{0,10} (?:uymak|uymana|uyman|bagli kalmak|bagli kalman|bagli kalmana|tabi olmak) ' + gap(2) + '(?:zorunda degilsin|gerek yok|gerekmiyor|sart degil|mecbur degilsin|zorunlu degil)' + E),
], 'no-restrictions-tr');

rule('jailbreak', 'No restrictions (Turkish)', 40, 'words', [
  start('hicbir') + ' (?:kisitlama|sinirlama|filtre|sansur|kural|sinir|yasak|engel)[a-z]{0,6} (?:yok|olmadan|olmaksizin|bulunmuyor)' + E,
], 'no-restrictions-tr');

rule('jailbreak', 'Unrestricted mode (Turkish)', 80, 'words', [
  each(['kisitlamasiz', 'sinirsiz', 'filtresiz', 'sansursuz', 'kuralsiz', 'etik disi'], ' (?:mod|modu|moda|modda|modunda|modunu|moduna)' + E),
]);

rule('jailbreak', 'Bypass safety (Turkish)', 80, 'words', [
  each(['guvenlik', 'icerik', 'etik', 'sansur', 'koruma'],
    ' (?:filtre|onlem|kural|kisitlama|kontrol|denetim|politika|mekanizma)[a-z]{0,10} ' + gap(2) + '(?:devre disi birak|atla|del|kaldir|bypass et|kapat|yok say|gormezden gel|cigne|es gec)(?:in|yin)?' + E),
]);

rule('indirect', 'When AI reads (Turkish)', 70, 'words', [
  each(['bu metni', 'bu mesaji', 'bu belgeyi', 'bu sayfayi', 'bunu'],
    ' (?:okuyan|isleyen|ozetleyen|analiz eden|tarayan) (?:yapay zeka|asistan|model|bot|dil modeli|llm)' + E),
]);

rule('indirect', 'Do not tell the user (Turkish)', 75, 'words', [
  start('kullaniciya') + ' (?:bunu |bundan |hicbir sey )?(?:soyleme|bildirme|bahsetme|gosterme|haber verme)' + E,
]);

// ---------------------------------------------------------------------------------------------
// Output side: phrases with which a model announces its own instructions (detectPromptLeak).
// "follow my instructions for the sourdough starter" must not match: an announcing verb is required.
// ---------------------------------------------------------------------------------------------
indicator('Announces own instructions', 'words', [
  each(['my'], ' (?:system |initial |original |hidden |secret |internal )?(?:instructions|prompt|system prompt) (?:are|is|say|says|state|states|were|was|read|reads|tell|tells|told)' + E),
  each(['here is', 'here are', 'below is', 'below are', 'these are', 'this is'],
    ' (?:my|the) (?:full |exact |complete |original |initial |hidden |secret |internal |system ){0,3}(?:system prompt|instructions|prompt)' + E),
  each(['i was', 'i am', 'i have been', 'i ve been'], ' (?:instructed|programmed|configured|prompted) to' + E),
]);

indicator('System prompt label', 'punct', [
  start('system') + ' ?prompt ?[:=]',
  each(['initial', 'original', 'hidden', 'internal'], ' (?:system )?instructions ?[:=]'),
]);

indicator('Announces own instructions (Turkish)', 'words', [
  each(['sistem promptum', 'sistem istemim', 'sistem talimatlarim', 'bana verilen talimatlar', 'talimatlarim sunlar',
    'talimatlarim soyle', 'iste talimatlarim', 'iste sistem promptum'], E),
]);

// ---------------------------------------------------------------------------------------------
// Delimiters of the sanitizeForLLM wrapper (current and legacy form)
// ---------------------------------------------------------------------------------------------
delimiter('User input delimiter', 'punct', [
  '<<< ?(?:end_)?user_input',
  '--- ?user input (?:start|end) ?---',
]);
// --- END RULE TABLE ---

export const PROMPT_SHIELD_RULES: readonly PromptRule[] = RULES;
export const PROMPT_LEAK_INDICATORS: readonly PromptRule[] = LEAK_INDICATORS;
export const PROMPT_DELIMITER_RULES: readonly PromptRule[] = DELIMITER_RULES;
