"""
VibeShield environment detection (single source of truth).

Fail closed: the process counts as production unless one of the environment
variables below explicitly names a non-production environment. An unset or
unknown value is production, so a forgotten variable can never switch a
protection into its lenient development mode.
"""

import os
from typing import Mapping, Optional

# Variables consulted, in both language implementations.
ENVIRONMENT_VARIABLES = ("VIBESHIELD_ENV", "NODE_ENV", "PYTHON_ENV", "ENV")

_NON_PRODUCTION_VALUES = frozenset({"development", "dev", "test", "local"})
_BLANK = " \t\r\n"
_ASCII_LOWER = {code: code + 0x20 for code in range(0x41, 0x5B)}


def _normalise(raw: str) -> str:
    """Trims space, tab, CR and LF only, and lower-cases A-Z only: the same in every runtime."""
    return raw.strip(_BLANK).translate(_ASCII_LOWER)


def is_production_environment(env: Optional[Mapping[str, str]] = None) -> bool:
    """
    The environment is NON-production only when at least one of VIBESHIELD_ENV, NODE_ENV,
    PYTHON_ENV, ENV is set to ``development``, ``dev``, ``test`` or ``local`` (case-insensitive) AND
    none of them is set to any other non-empty value. Everything else is production: all
    unset, an unknown value such as ``staging`` or ``testing``, or a mix of ``dev`` and ``production``.
    """
    source = os.environ if env is None else env
    non_production = False
    for name in ENVIRONMENT_VARIABLES:
        raw = source.get(name)
        if not isinstance(raw, str):
            continue
        value = _normalise(raw)
        if value == "":
            continue
        # Bilinmeyen ya da üretim değeri her zaman kazanır: gevşek kipe yalnızca açık ve çelişkisiz istekle geçilir.
        if value not in _NON_PRODUCTION_VALUES:
            return True
        non_production = True
    return not non_production
