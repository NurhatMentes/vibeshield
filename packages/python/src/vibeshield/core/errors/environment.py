"""
VibeShield environment detection.

Güvenli varsayılan: ortam açıkça "geliştirme" olarak işaretlenmedikçe üretim sayılır.
Eskiden yalnızca `PYTHON_ENV` / `FLASK_ENV` / `ENV` tam olarak `production` ise üretimdi;
değişken hiç ayarlanmadığında ya da `prod` / `staging` yazıldığında korumalar sessizce gevşiyordu.
"""

import os
from typing import Mapping, Optional

# Variables consulted, in order.
ENVIRONMENT_VARIABLES = ("NODE_ENV", "ENV", "PYTHON_ENV", "VIBESHIELD_ENV")

# Values (case-insensitive) that mark a non-production environment.
NON_PRODUCTION_VALUES = frozenset({"development", "dev", "test", "local"})


def is_production_environment(env: Optional[Mapping[str, str]] = None) -> bool:
    """
    Returns ``True`` unless the environment is explicitly marked as non-production.

    Non-production requires at least one of ``NODE_ENV``, ``ENV``, ``PYTHON_ENV``, ``VIBESHIELD_ENV``
    to be ``development``, ``dev``, ``test`` or ``local`` (case-insensitive) and none of them to hold
    any other value. Unset, empty and unknown values (``prod``, ``staging``, a typo) are production.
    """
    source = os.environ if env is None else env
    marked_non_production = False
    for name in ENVIRONMENT_VARIABLES:
        raw = source.get(name)
        if not isinstance(raw, str):
            continue
        value = raw.strip().lower()
        if value == "":
            continue
        # Değişkenlerden biri bile bilinmeyen bir değer taşıyorsa üretim kabul edilir (fail closed).
        if value not in NON_PRODUCTION_VALUES:
            return True
        marked_non_production = True
    return not marked_non_production
