import time
from collections import OrderedDict
from threading import Lock
from typing import Any, Dict, List, Optional

from .cache_policy import (
    DEFAULT_CACHE_LIMIT,
    DEFAULT_CACHE_TTL_SECONDS,
    HeaderLookup,
    assert_cache_ttl,
    assert_positive_integer,
    vary_signature,
)

# Bir gövdenin biriktirilmesi için tanınan en uzun süre (saniye). Girdinin ömründen bağımsızdır: yavaş
# okunan ya da hiç tamamlanmayan yanıtlar, ömür ne kadar uzun olursa olsun yerleri en çok bu kadar tutar.
RESERVATION_TIMEOUT_SECONDS = 30.0


class CachedResponse:
    """
    Representation of a cached HTTP response, storing status, headers, and binary body.
    """
    def __init__(self, status_code: int, headers: list, body: bytes, status_line: Optional[str] = None):
        self.status = status_code
        self.headers = headers
        self.body = body
        # WSGI uygulamasının özgün durum satırı (`"200 OK"`); ASGI yanıtlarında yoktur.
        self.status_line = status_line


class CacheReservation:
    """
    Yanıt gövdesi biriktirilirken tutulan yer. `commit` girdiyi yazar, `release` yeri bırakır;
    süresi dolan ya da bırakılan yer yazamaz. Her ikisi de birden çok kez çağrılabilir.
    """

    def __init__(self, cache: "VibeShieldCache", ttl: float):
        self._cache = cache
        self._ttl = ttl

    def commit(self, key: str, val: Any, vary_names: Optional[List[str]] = None, request_headers: Optional[HeaderLookup] = None) -> bool:
        return self._cache._commit(self, key, val, self._ttl, vary_names, request_headers)

    def release(self) -> None:
        self._cache._release(self)

    @property
    def alive(self) -> bool:
        """Yer hâlâ geçerli mi? Geçersizse biriktirme hemen bırakılmalıdır (bellekte kopya tutulmaz)."""
        return self._cache._is_alive(self)


class VibeShieldCache:
    """
    Thread-safe In-Memory LRU Cache with TTL expiration.

    The entry limit holds under concurrency: entries are inserted under a lock, and at most
    `max_size` response bodies are being captured (`reserve`) at any moment.
    Raises `TypeError` unless `max_size` is a positive integer and `default_ttl` a positive number of
    at most one year.
    """
    def __init__(self, max_size: int = DEFAULT_CACHE_LIMIT, default_ttl: float = DEFAULT_CACHE_TTL_SECONDS):
        assert_positive_integer(max_size, "cache limit")
        assert_cache_ttl(default_ttl, "cache ttl")
        self.max_size = max_size
        self.default_ttl = default_ttl
        self.cache = OrderedDict()
        self.lock = Lock()
        self._pending: Dict[CacheReservation, float] = {}

    def get(self, key: str, request_headers: Optional[HeaderLookup] = None):
        """
        Returns the stored value or `None`. `request_headers` is needed for entries stored with `Vary`
        header names: such an entry is served only to a request whose listed headers have the same values.
        """
        with self.lock:
            if key not in self.cache:
                return None
            val, expiry, vary = self.cache[key]
            if time.monotonic() > expiry:
                del self.cache[key]
                return None
            if vary is not None and vary_signature(vary[0], request_headers) != vary[1]:
                return None
            # Move to end (Most Recently Used)
            self.cache.move_to_end(key)
            return val

    def set(self, key: str, val, ttl: float = None, vary_names: Optional[List[str]] = None, request_headers: Optional[HeaderLookup] = None):
        """Stores a value. Raises `TypeError` for a TTL that is not a positive number of at most one year."""
        with self.lock:
            self._insert(key, val, self._resolve_ttl(ttl), vary_names, request_headers)

    def reserve(self, ttl: float = None) -> Optional[CacheReservation]:
        """
        Gövde biriktirilmeden ÖNCE yer ayırır: aynı anda en çok `max_size` gövde biriktirilir. Yer yoksa
        `None` döner (yanıt önbelleğe alınmaz). Tamamlanmayan bir biriktirmenin yeri
        `RESERVATION_TIMEOUT_SECONDS` sonra kendiliğinden boşalır. `ttl` yazılacak girdinin ömrüdür.
        """
        ttl = self._resolve_ttl(ttl)
        with self.lock:
            now = time.monotonic()
            for reservation in [item for item, deadline in self._pending.items() if now > deadline]:
                del self._pending[reservation]
            if len(self._pending) >= self.max_size:
                return None
            reservation = CacheReservation(self, ttl)
            self._pending[reservation] = now + RESERVATION_TIMEOUT_SECONDS
            return reservation

    def size(self) -> int:
        with self.lock:
            now = time.monotonic()
            # Clean expired items during size check
            expired_keys = [k for k, (_, exp, _vary) in self.cache.items() if now > exp]
            for k in expired_keys:
                del self.cache[k]
            return len(self.cache)

    def clear(self):
        with self.lock:
            self.cache.clear()
            self._pending.clear()

    def _resolve_ttl(self, ttl: Optional[float]) -> float:
        if ttl is None:
            return self.default_ttl
        assert_cache_ttl(ttl, "cache ttl")
        return ttl

    def _commit(self, reservation: CacheReservation, key: str, val: Any, ttl: float, vary_names, request_headers) -> bool:
        with self.lock:
            deadline = self._pending.pop(reservation, None)
            if deadline is None or time.monotonic() > deadline:
                return False
            self._insert(key, val, ttl, vary_names, request_headers)
            return True

    def _is_alive(self, reservation: CacheReservation) -> bool:
        with self.lock:
            deadline = self._pending.get(reservation)
            return deadline is not None and time.monotonic() <= deadline

    def _release(self, reservation: CacheReservation) -> None:
        with self.lock:
            self._pending.pop(reservation, None)

    def _insert(self, key: str, val: Any, ttl: float, vary_names, request_headers) -> None:
        """Kilit altında çağrılır: boyut denetimi ile ekleme arasına başka bir yazma giremez."""
        # Ham başlık değerleri yerine özetleri saklanır.
        vary = (list(vary_names), vary_signature(vary_names, request_headers)) if vary_names else None
        self.cache.pop(key, None)
        while len(self.cache) >= self.max_size:
            # Evict oldest (Least Recently Used)
            self.cache.popitem(last=False)
        self.cache[key] = (val, time.monotonic() + ttl, vary)
