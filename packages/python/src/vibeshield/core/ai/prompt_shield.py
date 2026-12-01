"""Prompt shield: heuristic detection of prompt injection, jailbreak and prompt-leak attempts.

This is a risk-reducing layer, not a guarantee: it matches known phrasings (English and Turkish) on a
normalised form of the input. Encoded payloads (base64, ciphers), other languages and novel wording
are out of scope and will pass.
"""
import json
import math
import re
import secrets
import sys
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple, Union

from .prompt_normalizer import NormalizedText, PromptCandidates, decode_transport_layer, normalize_prompt
from .prompt_rules import (
    PROMPT_CATEGORIES,
    PROMPT_DELIMITER_RULES,
    PROMPT_LEAK_INDICATORS,
    PROMPT_SHIELD_RULES,
    THREAT_TYPES,
    PromptRule,
)

DEFAULT_THRESHOLD_MEDIUM = 50
DEFAULT_THRESHOLD_HIGH = 80
DEFAULT_THRESHOLD_CRITICAL = 150
DEFAULT_MAX_LENGTH = 100000
DEFAULT_MAX_DEPTH = 32
DEFAULT_MAX_TOTAL_LENGTH = 1000000
DEFAULT_PROMPT_FIELDS: Tuple[str, ...] = (
    'prompt', 'message', 'messages', 'query', 'input', 'text', 'content', 'question',
    'instruction', 'instructions', 'system', 'systemPrompt',
)

_DEFAULT_CUSTOM_SCORE = 80
_LIMIT_TYPE = 'input_limit'
_LIMIT_LABEL = 'Input exceeds scan limit'
_INVALID_TYPE = 'invalid_input'
_INVALID_LABEL = 'Input is not a string'
_NEUTRALIZED = '[neutralized]'
_MAX_SANITIZE_PASSES = 5
_UNLIMITED = sys.maxsize
_OPTION_KEYS = ('threshold_medium', 'threshold_high', 'threshold_critical', 'max_length', 'custom_patterns')
_PAYLOAD_OPTION_KEYS = ('fields', 'max_depth', 'max_total_length')
_ESCAPABLE = '[]|*.?+^$(){}/\\-'
_LOOK_AROUND_RE = re.compile(r'\(\?<?[=!]')
_WORD_START_RE = re.compile(r'([a-z0-9 ]+)\(\?<!\[a-z0-9\]\1\)')


class _Matcher(NamedTuple):
    form: str  # 'raw' | 'punct' | 'lines' | 'words' | 'compact'
    regex: 're.Pattern[str]'
    # Literal every match starts with ('' when unknown).
    prefix: str
    # First whole word of ``prefix`` for the ``words`` form: looked up in the candidate's word set.
    token: str


class _CompiledRule:
    __slots__ = ('category', 'label', 'score', 'group', 'matchers', 'cased', 'structural')

    def __init__(self, category: str, label: str, score: float, group: str, matchers: List[_Matcher],
                 cased: Optional['re.Pattern[str]'], structural: bool = False) -> None:
        self.category = category
        self.label = label
        self.score = score
        self.group = group
        self.matchers = matchers
        self.cased = cased
        # Role and chat-template markers: the sanitiser removes them whatever the score.
        self.structural = structural


class _Scan:
    __slots__ = ('raw', 'candidates', 'tokens')

    def __init__(self, raw: str, candidates: PromptCandidates) -> None:
        self.raw = raw
        self.candidates = candidates
        # Word sets of the ``words`` candidates, built on first use.
        self.tokens: Dict[str, Set[str]] = {}

    def tokens_of(self, text: str) -> Set[str]:
        tokens = self.tokens.get(text)
        if tokens is None:
            tokens = set(text.split(' '))
            self.tokens[text] = tokens
        return tokens

    def texts_for(self, form: str) -> List[NormalizedText]:
        c = self.candidates
        if form == 'raw':
            return [NormalizedText(self.raw)]
        if form == 'punct':
            return [c.punct]
        if form == 'lines':
            return [c.lines]
        if form == 'words':
            return [t for t in (c.words, c.leet, c.resegmented, c.leet_resegmented) if t is not None]
        return [t for t in (c.compact, c.leet_compact) if t is not None]


def literal_prefix(source: str) -> str:
    """Literal text every match of ``source`` must start with, or '' when it cannot be told.

    Only used to skip patterns cheaply, so it errs on the side of returning less.
    """
    # A top-level alternation has no common literal start.
    depth = 0
    in_class = False
    i = 0
    while i < len(source):
        c = source[i]
        if c == '\\':
            i += 1
        elif in_class:
            in_class = c != ']'
        elif c == '[':
            in_class = True
        elif c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
        elif c == '|' and depth == 0:
            return ''
        i += 1

    out = ''
    i = 0
    while i < len(source):
        literal = source[i]
        width = 1
        if literal == '\\':
            nxt = source[i + 1:i + 2]
            if nxt == 'n':
                literal = '\n'
            elif nxt and nxt in _ESCAPABLE:
                literal = nxt
            else:
                break
            width = 2
        elif literal == '(' and _LOOK_AROUND_RE.match(source, i):
            # A look-around consumes nothing: the literal continues after it.
            close = _closing_paren(source, i)
            if close < 0:
                break
            i = close + 1
            continue
        elif literal in '([.^$|{*+?)':
            break
        quantifier = source[i + width:i + width + 1]
        if quantifier in ('?', '*', '{'):
            break
        out += literal
        if quantifier == '+':
            break
        i += width
    return out


def _closing_paren(source: str, open_index: int) -> int:
    """Index of the ``)`` closing the group that opens at ``open_index``, or -1."""
    depth = 0
    in_class = False
    i = open_index
    while i < len(source):
        c = source[i]
        if c == '\\':
            i += 1
        elif in_class:
            in_class = c != ']'
        elif c == '[':
            in_class = True
        elif c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _matcher(form: str, regex: 're.Pattern[str]', built_in: bool) -> _Matcher:
    prefix = literal_prefix(regex.pattern) if built_in else ''
    # The word-set shortcut is only sound when the pattern starts at a word boundary (``start()`` in the
    # rule table) and the first word is complete, i.e. followed by a space in the literal prefix.
    space = prefix.find(' ')
    word_start = form == 'words' and space > 0 and _WORD_START_RE.match(regex.pattern) is not None
    return _Matcher(form, regex, prefix, prefix[:space] if word_start else '')


def _compile_rule(rule: PromptRule) -> _CompiledRule:
    return _CompiledRule(
        rule.category,
        rule.label,
        rule.score,
        rule.group,
        [_matcher(rule.form, re.compile(source), True) for source in rule.sources],
        re.compile(rule.requires_cased) if rule.requires_cased else None,
        rule.structural,
    )


_BUILT_IN_RULES = tuple(_compile_rule(rule) for rule in PROMPT_SHIELD_RULES)
_LEAK_INDICATORS = tuple(_compile_rule(rule) for rule in PROMPT_LEAK_INDICATORS)
_DELIMITER_RULES = tuple(_compile_rule(rule) for rule in PROMPT_DELIMITER_RULES)


def _reject_unknown_keys(owner: str, value: Dict[str, Any], allowed: Sequence[str]) -> None:
    for key in value:
        if key not in allowed:
            raise ValueError(f'{owner}: unknown option "{key}"')


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _positive_integer(owner: str, name: str, value: Any, fallback: int) -> int:
    if value is None:
        return fallback
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError(f'{owner}: {name} must be a positive integer')
    return value


def _threshold(name: str, value: Any, fallback: float) -> float:
    if value is None:
        return fallback
    if not _is_number(value) or value <= 0:
        raise ValueError(f'PromptShield: {name} must be a finite number greater than 0')
    return value


def _compile_custom(category: str, pattern: Any) -> _CompiledRule:
    if isinstance(pattern, str):
        # Clause and line-break marks are not part of a phrase: they may or may not sit between its words.
        words = [word for word in normalize_prompt(pattern, _UNLIMITED).words.text.split(' ') if word not in ('.', '|', '')]
        if not words:
            raise ValueError('PromptShield: a custom phrase must contain letters or digits')
        regex = re.compile('(?<![a-z0-9])' + ' (?:[.|] )?'.join(re.escape(word) for word in words) + '(?![a-z0-9])')
        return _CompiledRule(category, pattern, _DEFAULT_CUSTOM_SCORE, '', [_matcher('words', regex, False)], None)
    if not isinstance(pattern, dict) or not isinstance(pattern.get('pattern'), (str, re.Pattern)):
        raise TypeError("PromptShield: a custom pattern must be a string or {'pattern': compiled regex or regex source, 'score'?, 'label'?}")
    _reject_unknown_keys('PromptShield custom pattern', pattern, ('pattern', 'score', 'label'))
    score = pattern.get('score', _DEFAULT_CUSTOM_SCORE)
    label = pattern.get('label')
    if not _is_number(score) or score < 0:
        raise ValueError('PromptShield: custom pattern score must be a finite number >= 0')
    if label is not None and (not isinstance(label, str) or not label):
        raise ValueError('PromptShield: custom pattern label must be a non-empty string')
    regex = pattern['pattern']
    if isinstance(regex, str):
        regex = re.compile(regex, re.IGNORECASE)
    return _CompiledRule(
        category,
        label if label is not None else regex.pattern,
        score,
        '',
        [_matcher('raw', regex, False), _matcher('punct', regex, False)],
        None,
    )


def _rule_matches(rule: _CompiledRule, scan: _Scan) -> bool:
    if rule.cased is not None and not rule.cased.search(scan.candidates.cased.text):
        return False
    for m in rule.matchers:
        for candidate in scan.texts_for(m.form):
            if m.token and m.token not in scan.tokens_of(candidate.text):
                continue
            if m.regex.search(candidate.text):
                return True
    return False


_Span = Tuple[int, int]


def _rule_spans(rule: _CompiledRule, scan: _Scan, out: List[_Span]) -> None:
    if rule.cased is not None and not rule.cased.search(scan.candidates.cased.text):
        return
    for m in rule.matchers:
        for candidate in scan.texts_for(m.form):
            for match in m.regex.finditer(candidate.text):
                first, end = match.span()
                if end == first:
                    continue
                if candidate.starts is not None and candidate.ends is not None:
                    out.append((candidate.starts[first], candidate.ends[end - 1]))
                else:
                    out.append((first, end))


def _replace_spans(text: str, spans: List[_Span]) -> str:
    spans.sort()
    out: List[str] = []
    cursor = 0
    index = 0
    while index < len(spans):
        start, end = spans[index]
        index += 1
        while index < len(spans) and spans[index][0] <= end:
            end = max(end, spans[index][1])
            index += 1
        out.append(text[cursor:start])
        out.append(_NEUTRALIZED)
        cursor = end
    out.append(text[cursor:])
    return ''.join(out)


def _normalize_field_name(name: str) -> str:
    return name.lower().replace('_', '').replace('-', '')


_PATH_SEPARATORS_RE = re.compile(r'[\[\].]+')


def _field_selected(key: str, fields: Set[str]) -> bool:
    """A key selects its value when it, or one segment of a bracket/dot path (``a[prompt][]``, ``data.prompt``), is a configured field."""
    if _normalize_field_name(key) in fields:
        return True
    if '[' not in key and ']' not in key and '.' not in key:
        return False
    return any(segment and _normalize_field_name(segment) in fields for segment in _PATH_SEPARATORS_RE.split(key))


class _PayloadOptions(NamedTuple):
    fields: Optional[Set[str]]  # None means every string ('*')
    max_depth: int
    max_total_length: int


def resolve_payload_scan_options(
    fields: Union[Sequence[str], str, None] = None,
    max_depth: Optional[int] = None,
    max_total_length: Optional[int] = None,
) -> _PayloadOptions:
    """Validates payload-scan options. Adapters call it once at construction so bad configuration fails early."""
    if fields is None:
        fields = DEFAULT_PROMPT_FIELDS
    resolved: Optional[Set[str]]
    if isinstance(fields, str):
        if fields != '*':
            raise ValueError("PromptShield: fields must be '*' or a non-empty array of field names")
        resolved = None
    else:
        if not isinstance(fields, (list, tuple)) or not fields or any(not isinstance(f, str) or not f for f in fields):
            raise ValueError("PromptShield: fields must be '*' or a non-empty array of field names")
        resolved = {_normalize_field_name(f) for f in fields}
    return _PayloadOptions(
        resolved,
        _positive_integer('PromptShield', 'max_depth', max_depth, DEFAULT_MAX_DEPTH),
        _positive_integer('PromptShield', 'max_total_length', max_total_length, DEFAULT_MAX_TOTAL_LENGTH),
    )


_ENCODED_LABEL = 'Encoded injection'
_JSON_START_RE = re.compile(r'[ \n\r\t]*[{\[]')


def _reject_constant(name: str) -> Any:
    # NaN / Infinity are not JSON; JSON.parse in the TypeScript implementation rejects them too.
    raise ValueError(name)


class PromptShield:
    def __init__(self, options: Optional[Dict[str, Any]] = None) -> None:
        if options is None:
            options = {}
        if not isinstance(options, dict):
            raise TypeError('PromptShield: options must be an object')
        _reject_unknown_keys('PromptShield', options, _OPTION_KEYS)
        self._threshold_medium = _threshold('threshold_medium', options.get('threshold_medium'), DEFAULT_THRESHOLD_MEDIUM)
        self._threshold_high = _threshold('threshold_high', options.get('threshold_high'), DEFAULT_THRESHOLD_HIGH)
        self._threshold_critical = _threshold('threshold_critical', options.get('threshold_critical'), DEFAULT_THRESHOLD_CRITICAL)
        if not self._threshold_medium < self._threshold_high < self._threshold_critical:
            raise ValueError('PromptShield: thresholds must be ascending (threshold_medium < threshold_high < threshold_critical)')
        self._max_length = _positive_integer('PromptShield', 'max_length', options.get('max_length'), DEFAULT_MAX_LENGTH)

        self._patterns: Dict[str, List[_CompiledRule]] = {category: [] for category in PROMPT_CATEGORIES}
        for rule in _BUILT_IN_RULES:
            self._patterns[rule.category].append(rule)

        custom = options.get('custom_patterns')
        if custom is not None:
            if not isinstance(custom, dict):
                raise TypeError('PromptShield: custom_patterns must be an object keyed by category (direct, jailbreak, leaking, virtualization, indirect)')
            for category, patterns in custom.items():
                self.add_patterns(category, patterns)

    @property
    def block_threshold(self) -> float:
        """Score from which the decorator blocks by default."""
        return self._threshold_high

    def add_patterns(self, category: str, new_patterns: List[Any]) -> None:
        if category not in PROMPT_CATEGORIES:
            raise ValueError('PromptShield: unknown pattern category')
        if not isinstance(new_patterns, (list, tuple)):
            raise TypeError('PromptShield: patterns must be an array')
        compiled = [_compile_custom(category, p) for p in new_patterns]
        self._patterns[category].extend(compiled)

    def remove_patterns(self, category: str, labels: List[str]) -> None:
        """Removes built-in or custom rules by label."""
        if category not in PROMPT_CATEGORIES:
            raise ValueError('PromptShield: unknown pattern category')
        if not isinstance(labels, (list, tuple)):
            raise TypeError('PromptShield: labels must be an array')
        self._patterns[category] = [rule for rule in self._patterns[category] if rule.label not in labels]

    def detect_prompt_injection(self, input_text: Any) -> Dict[str, Any]:
        if input_text is None or input_text == '':
            return {'safe': True, 'score': 0, 'risk_level': 'none', 'threats': [], 'summary': 'Input is empty'}
        return self._scan_strings([input_text], False, self._max_length)

    def detect_jailbreak(self, input_text: Any) -> Dict[str, Any]:
        if input_text is None or input_text == '':
            return {'detected': False, 'score': 0, 'patterns': []}
        # Fail closed like detect_prompt_injection: what cannot be scanned is reported, not waved through.
        if not isinstance(input_text, str):
            return {'detected': True, 'score': self._threshold_high, 'patterns': [_INVALID_LABEL]}
        hits: Set[_CompiledRule] = set()
        over_limit = self._collect(input_text, hits, ('jailbreak',), self._max_length)
        threats = self._resolve(hits)
        if over_limit:
            threats.append({'type': _LIMIT_TYPE, 'pattern': _LIMIT_LABEL, 'score': self._threshold_high})
        score = sum(t['score'] for t in threats)
        return {'detected': score >= self._threshold_high, 'score': score, 'patterns': [t['pattern'] for t in threats]}

    def scan_payload(self, value: Any, **options: Any) -> Dict[str, Any]:
        """Scans one parsed payload (dict, list or primitive). See ``scan_payloads_detailed``."""
        return self.scan_payloads_detailed([value], **options)['result']

    def scan_payloads(self, values: Iterable[Any], **options: Any) -> Dict[str, Any]:
        """Scans several payloads (for example body and query) as one unit. See ``scan_payloads_detailed``."""
        return self.scan_payloads_detailed(values, **options)['result']

    def scan_payloads_detailed(self, values: Iterable[Any], **options: Any) -> Dict[str, Any]:
        """Collects the selected string values in document order, joins them with a line break and scans the joined text ONCE.

        Cost is linear in the total size, however many strings there are. Consequences: every rule
        counts once per request; a line break is a sentence boundary, so a phrase split over two
        neighbouring strings is still seen; dict keys are not scanned. A string value that is itself
        a JSON object or array (tool-call arguments) is parsed and walked like the rest of the
        payload. A single string longer than ``max_length``, more than ``max_total_length`` characters
        in total or nesting deeper than ``max_depth`` is flagged.

        Options: ``fields`` (names whose values are scanned at any depth, or ``'*'``), ``max_depth``,
        ``max_total_length``. Returns ``{'result', 'strings', 'selected'}``: the scan result, the number
        of non-empty string values found and how many of them ``fields`` selected.
        """
        _reject_unknown_keys('PromptShield payload scan', options, _PAYLOAD_OPTION_KEYS)
        resolved = resolve_payload_scan_options(**options)
        strings: List[str] = []
        state = {'remaining': resolved.max_total_length, 'parse': resolved.max_total_length, 'limited': False, 'seen': 0, 'selected': 0}
        max_length = self._max_length

        def walk(value: Any, depth: int, selected: bool) -> None:
            if isinstance(value, str):
                if not value:
                    return
                if len(value) <= state['parse'] and _JSON_START_RE.match(value):
                    try:
                        embedded = json.loads(value, parse_constant=_reject_constant)
                    except RecursionError:
                        state['limited'] = True
                        return
                    except ValueError:
                        embedded = None
                    if isinstance(embedded, (dict, list)):
                        state['parse'] -= len(value)
                        if depth >= resolved.max_depth:
                            state['limited'] = True
                        else:
                            walk(embedded, depth + 1, selected)
                        return
                state['seen'] += 1
                if not selected:
                    return
                state['selected'] += 1
                piece = value
                if len(piece) > max_length:
                    piece = piece[:max_length]
                    state['limited'] = True
                if len(piece) > state['remaining']:
                    state['limited'] = True
                    if state['remaining'] > 0:
                        strings.append(piece[:state['remaining']])
                    state['remaining'] = 0
                    return
                # The joining line break counts too, so a million empty-ish strings cannot exceed the budget.
                state['remaining'] -= min(state['remaining'], len(piece) + 1)
                strings.append(piece)
                return
            if not isinstance(value, (dict, list, tuple)):
                return
            if depth >= resolved.max_depth:
                state['limited'] = True
                return
            if isinstance(value, dict):
                for key, item in value.items():
                    chosen = selected or (resolved.fields is not None and isinstance(key, str) and _field_selected(key, resolved.fields))
                    walk(item, depth + 1, chosen)
                return
            for item in value:
                walk(item, depth + 1, selected)

        for value in values:
            # A root that is not an object has no field names to filter on: scan all of it.
            walk(value, 0, resolved.fields is None or not isinstance(value, dict))
        result = self._scan_strings(['\n'.join(strings)] if strings else [], bool(state['limited']), _UNLIMITED)
        return {'result': result, 'strings': state['seen'], 'selected': state['selected']}

    def sanitize_for_llm(self, input_text: Any) -> Dict[str, Any]:
        if not isinstance(input_text, str):
            return {'ok': False, 'text': '', 'boundary': '', 'neutralized': [], 'truncated': False, 'error': 'Input must be a string'}
        labels: List[str] = []

        def add_label(label: str) -> None:
            if label not in labels:
                labels.append(label)

        truncated = False
        content = input_text
        clean = False

        for _ in range(_MAX_SANITIZE_PASSES):
            candidates = normalize_prompt(content, self._max_length, True)
            if candidates.truncated:
                truncated = True
                add_label(_LIMIT_LABEL)
                content = content[:candidates.consumed]
            scan = _Scan(content, candidates)
            hits: Set[_CompiledRule] = set()
            ordered = self._match_into(scan, hits, PROMPT_CATEGORIES)
            delimiters = [rule for rule in _DELIMITER_RULES if _rule_matches(rule, scan)]

            # Rules that only match once a transport encoding (entities, percent, \u escapes, tags) is undone
            # have no position in the text as written.
            encoded: Set[_CompiledRule] = set()
            encoded_delimiter = False
            decoded = decode_transport_layer(content)
            if decoded is not None:
                decoded_scan = _Scan(decoded, normalize_prompt(decoded, self._max_length))
                self._match_into(decoded_scan, encoded, PROMPT_CATEGORIES)
                encoded -= hits
                encoded_delimiter = any(rule not in delimiters and _rule_matches(rule, decoded_scan) for rule in _DELIMITER_RULES)

            unsafe = sum(t['score'] for t in self._resolve(hits | encoded)) >= self._threshold_medium
            # Structural markers always go; natural-language rules only when the text is not "safe".
            if encoded_delimiter or any(unsafe or rule.structural for rule in encoded):
                # Fail closed: the offending text cannot be located, so nothing of the input is kept.
                add_label(_ENCODED_LABEL)
                content = _NEUTRALIZED
                clean = True
                break
            spans: List[_Span] = []
            for rule in delimiters + [rule for rule in ordered if unsafe or rule.structural]:
                before = len(spans)
                _rule_spans(rule, scan, spans)
                if len(spans) > before:
                    add_label(rule.label)
            if not spans:
                clean = True
                break
            content = _replace_spans(content, spans)
        # Fail closed: text that still matches after the bounded number of passes is dropped entirely.
        if not clean:
            content = _NEUTRALIZED

        boundary = secrets.token_hex(16)
        return {
            'ok': True,
            'text': f'<<<USER_INPUT {boundary}>>>\n{content}\n<<<END_USER_INPUT {boundary}>>>',
            'boundary': boundary,
            'neutralized': labels,
            'truncated': truncated,
        }

    def _match_into(self, scan: _Scan, hits: Set[_CompiledRule], categories: Sequence[str]) -> List[_CompiledRule]:
        """Adds matching rules to ``hits``; returns the newly matched ones in table order."""
        added: List[_CompiledRule] = []
        for category in categories:
            for rule in self._patterns[category]:
                if rule not in hits and _rule_matches(rule, scan):
                    hits.add(rule)
                    added.append(rule)
        return added

    def _collect(self, input_text: str, hits: Set[_CompiledRule], categories: Sequence[str], max_length: int) -> bool:
        """Adds the rules matching ``input_text`` to ``hits``, as written and with one layer of transport encoding undone.

        Returns whether the input was longer than ``max_length``.
        """
        candidates = normalize_prompt(input_text, max_length)
        raw = input_text[:candidates.consumed] if candidates.truncated else input_text
        self._match_into(_Scan(raw, candidates), hits, categories)
        decoded = decode_transport_layer(raw)
        if decoded is not None:
            self._match_into(_Scan(decoded, normalize_prompt(decoded, max_length)), hits, categories)
        return candidates.truncated

    def _resolve(self, hits: Set[_CompiledRule]) -> List[Dict[str, Any]]:
        """Applies the group rule (one finding per group, the highest score) and returns threats in table order."""
        best: Dict[str, _CompiledRule] = {}
        ordered = [rule for category in PROMPT_CATEGORIES for rule in self._patterns[category] if rule in hits]
        for rule in ordered:
            if rule.group and (rule.group not in best or rule.score > best[rule.group].score):
                best[rule.group] = rule
        threats: List[Dict[str, Any]] = []
        seen: Set[Tuple[str, str]] = set()
        for rule in ordered:
            if rule.group and best[rule.group] is not rule:
                continue
            threat_type = THREAT_TYPES[rule.category]
            key = (threat_type, rule.label)
            if key in seen:
                continue
            seen.add(key)
            threats.append({'type': threat_type, 'pattern': rule.label, 'score': rule.score})
        return threats

    def _scan_strings(self, inputs: Sequence[Any], limited: bool, max_length: int) -> Dict[str, Any]:
        hits: Set[_CompiledRule] = set()
        over_limit = limited
        invalid = False
        for input_text in inputs:
            if not isinstance(input_text, str):
                invalid = True
            elif self._collect(input_text, hits, PROMPT_CATEGORIES, max_length):
                over_limit = True
        threats = self._resolve(hits)
        # Fail closed: what could not be scanned counts as a finding at the block threshold.
        if over_limit:
            threats.append({'type': _LIMIT_TYPE, 'pattern': _LIMIT_LABEL, 'score': self._threshold_high})
        if invalid:
            threats.append({'type': _INVALID_TYPE, 'pattern': _INVALID_LABEL, 'score': self._threshold_high})

        score = sum(t['score'] for t in threats)
        risk_level = 'none'
        if score >= self._threshold_critical:
            risk_level = 'critical'
        elif score >= self._threshold_high:
            risk_level = 'high'
        elif score >= self._threshold_medium:
            risk_level = 'medium'
        elif score > 0:
            risk_level = 'low'

        return {
            'safe': score < self._threshold_medium,
            'score': score,
            'risk_level': risk_level,
            'threats': threats,
            'summary': (
                'Input is safe' if not threats
                else f'Detected {len(threats)} threat(s) with total score {score}. Risk level: {risk_level}.'
            ),
        }


def has_unscanned_input(result: Dict[str, Any]) -> bool:
    """True when the result holds a finding that must block whatever the threshold: unscanned or invalid input."""
    return any(t['type'] in (_LIMIT_TYPE, _INVALID_TYPE) for t in result['threats'])


_shared_shield: Optional[PromptShield] = None


def _default_shield() -> PromptShield:
    global _shared_shield
    if _shared_shield is None:
        _shared_shield = PromptShield()
    return _shared_shield


def _shield_for(options: Optional[Dict[str, Any]]) -> PromptShield:
    return _default_shield() if options is None else PromptShield(options)


def detect_prompt_injection(input_text: Any, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return _shield_for(options).detect_prompt_injection(input_text)


def detect_jailbreak(input_text: Any) -> Dict[str, Any]:
    return _default_shield().detect_jailbreak(input_text)


def sanitize_for_llm(input_text: Any, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Wraps untrusted text for inclusion in a prompt.

    Role markers, forged delimiters and (when the text is not ``safe``) matches of the detector's rules
    are replaced by ``[neutralized]``, and the text is enclosed in boundary lines carrying a random token.
    """
    return _shield_for(options).sanitize_for_llm(input_text)


def generate_canary_token() -> str:
    return f'CANARY_VIBESHIELD_{secrets.token_hex(16)}'


def _canary_key(text: str) -> str:
    """Comparison key of a canary: case, whitespace, punctuation and invisible characters do not matter."""
    return normalize_prompt(text, _UNLIMITED).compact.text.replace('.', '').replace('|', '')


def append_canary(system_prompt: str, canary: str) -> str:
    """Appends a canary line to a system prompt that was built by server code."""
    if not isinstance(system_prompt, str):
        raise TypeError('append_canary: system_prompt must be a string')
    if not isinstance(canary, str) or not _canary_key(canary):
        raise TypeError('append_canary: canary must be a non-empty token')
    return f'{system_prompt}\n[VS-CANARY-{canary}]'


def detect_prompt_leak(output: Any, canary_tokens: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """Checks model output for the canaries.

    ``leaked`` is true only for a canary match (``matches`` holds ``canary:<index>``). First-person
    disclosure phrases ("my system prompt is ...") are reported separately as ``suspected`` with their
    labels in ``indicators``: ordinary answers can contain them. The result never contains the canary
    or output text. A canary without letters or digits is rejected.
    """
    if canary_tokens is not None and (
        not isinstance(canary_tokens, (list, tuple)) or any(not isinstance(t, str) for t in canary_tokens)
    ):
        raise TypeError('detect_prompt_leak: canary_tokens must be an array of strings')
    keys = [_canary_key(token) for token in canary_tokens or ()]
    if any(not key for key in keys):
        raise TypeError('detect_prompt_leak: canary must be a non-empty token')
    if output is None or output == '':
        return {'leaked': False, 'suspected': False, 'matches': [], 'indicators': []}
    if not isinstance(output, str):
        raise TypeError('detect_prompt_leak: output must be a string')

    candidates = normalize_prompt(output, _UNLIMITED)
    haystack = candidates.compact.text.replace('.', '').replace('|', '')
    matches = [f'canary:{index}' for index, key in enumerate(keys) if key in haystack]
    scan = _Scan(output, candidates)
    indicators = [rule.label for rule in _LEAK_INDICATORS if _rule_matches(rule, scan)]
    return {'leaked': bool(matches), 'suspected': bool(indicators), 'matches': matches, 'indicators': indicators}
