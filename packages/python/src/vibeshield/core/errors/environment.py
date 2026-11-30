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
_PRODUCTION_VALUES = frozenset({"production", "prod"})


def is_production_environment(env: Optional[Mapping[str, str]] = None) -> bool:
    """
    Returns ``False`` only when NODE_ENV / ENV / PYTHON_ENV / VIBESHIELD_ENV is one of
    ``development``, ``dev``, ``test``, ``local`` (case-insensitive, surrounding whitespace
    ignored) and none of them says ``production`` / ``prod``. Everything else is production.
    """
    source = os.environ if env is None else env
    non_production = False
    for name in ENVIRONMENT_VARIABLES:
        raw = source.get(name)
        if not isinstance(raw, str):
            continue
        value = raw.strip().lower()
        # Çelişki durumunda üretim kazanır: NODE_ENV=production + ENV=dev gevşek moda düşmemeli.
        if value in _PRODUCTION_VALUES:
            return True
        if value in _NON_PRODUCTION_VALUES:
            non_production = True
    return not non_production
