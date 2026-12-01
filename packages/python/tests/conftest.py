"""Shared fixtures."""

import inspect
import re

import pytest

from vibeshield import global_cache

# Duvar saatiyle süre ölçen testler (doğrusal zaman kanıtları). Kapsam izleyicisi her satırı
# yavaşlattığı için bu testler kapsam koşusunda anlamlı değildir; normal koşularda hepsi çalışır.
_WALL_CLOCK = re.compile(r"\b(perf_counter|elapsed_ms|monotonic|process_time)\b")


def pytest_collection_modifyitems(items):
    for item in items:
        function = getattr(item, "function", None)
        try:
            source = inspect.getsource(function) if function else ""
        except (OSError, TypeError):
            source = ""
        if _WALL_CLOCK.search(source):
            item.add_marker(pytest.mark.timing)


@pytest.fixture(autouse=True)
def clean_global_cache():
    """The process-wide cache is a module singleton: every test starts and ends with it empty (audit T16)."""
    global_cache.clear()
    yield
    global_cache.clear()
