"""Shared fixtures."""

import pytest

from vibeshield import global_cache


@pytest.fixture(autouse=True)
def clean_global_cache():
    """The process-wide cache is a module singleton: every test starts and ends with it empty (audit T16)."""
    global_cache.clear()
    yield
    global_cache.clear()
