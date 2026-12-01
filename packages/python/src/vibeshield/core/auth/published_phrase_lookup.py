"""
The published passphrases in their comparison form (folded, without separators),
ready for the shared word-coverage helper. Used by the password policy and the JWT
secret validator, so both judge a published phrase the same way.
"""

from typing import List, Sequence

from .published_phrases import PUBLISHED_PHRASES
from .secret_heuristics import build_word_lookup, to_code_points
from .text_folding import is_skeleton_alphanumeric, skeleton_of


def compact_skeleton_of(code_points: Sequence[int]) -> List[str]:
    """Folded text with everything but letters and digits removed, one character per element."""
    return [ch for ch in skeleton_of(code_points) if is_skeleton_alphanumeric(ch)]


PUBLISHED_PHRASE_LOOKUP = build_word_lookup(
    "".join(compact_skeleton_of(to_code_points(phrase))) for phrase in PUBLISHED_PHRASES
)
