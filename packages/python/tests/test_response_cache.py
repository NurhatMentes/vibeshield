"""
Yanıt önbelleğinin testleri (denetim bulguları C-01..C-07, P-24, P-25, G-11, R21-R23, T5 ve kimlik
bilgisi / örnek başına depo bulguları). Aynı senaryolar elle kurulan ASGI iletileri ve gerçek WSGI
`environ` sözlükleriyle iki ara katmanda da çalışır; çatı düzeyindeki akışlar FastAPI / Flask ile sınanır.
"""

import asyncio
import json
import threading
import time
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from flask import Flask, jsonify
from werkzeug.test import create_environ

from vibeshield import VibeShieldASGIMiddleware, VibeShieldCache, VibeShieldWSGIMiddleware, global_cache, protect_flask_app
from vibeshield.adapters.request_pipeline import CacheCapture, MiddlewareOptions
from vibeshield.core.cache.cache import CachedResponse
from vibeshield.core.cache.cache_policy import (
    build_cache_key,
    cache_rejection,
    credential_digest,
    header_lookup,
    request_cache_key,
    vary_header_names,
    vary_signature,
)

VECTORS = json.loads((Path(__file__).resolve().parents[3] / "test-vectors" / "cache-key.json").read_text(encoding="utf-8"))


def _ids(items):
    return [item.get("name", str(index)) for index, item in enumerate(items)]


# ---------------------------------------------------------------------------
# Shared vectors (test-vectors/cache-key.json)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("item", VECTORS["keys"], ids=_ids(VECTORS["keys"]))
def test_vector_keys(item):
    assert build_cache_key(item["method"], item["host"], item["path"], item["query"]) == item["expected"]


@pytest.mark.parametrize("item", VECTORS["credentialDigests"], ids=_ids(VECTORS["credentialDigests"]))
def test_vector_credential_digests(item):
    assert credential_digest(item["authorization"], item["cookie"]) == item["expected"]


@pytest.mark.parametrize("item", VECTORS["requestKeys"], ids=_ids(VECTORS["requestKeys"]))
def test_vector_request_keys(item):
    key = request_cache_key(lambda: item["baseKey"], item["headers"].get, item["varyByCredentials"])
    assert key == item["expected"]


@pytest.mark.parametrize("item", VECTORS["vary"], ids=_ids(VECTORS["vary"]))
def test_vector_vary(item):
    names = vary_header_names(item["vary"])
    assert names == item["expectedNames"]
    if names is not None:
        assert vary_signature(names, item["headers"].get) == item["expectedSignature"]


@pytest.mark.parametrize("item", VECTORS["rejections"], ids=_ids(VECTORS["rejections"]))
def test_vector_rejections(item):
    assert cache_rejection(item["status"], item["headers"].get, item["maxEntryBytes"]) == item["expected"]


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

def test_distinct_queries_hosts_and_orders_never_share_a_key():
    def key(host, query):
        return build_cache_key("GET", host, "/api/data", query)

    assert key("a.example", "a=1%26b%3D2") != key("a.example", "a=1&b=2")
    assert key("a.example", "x=1&x=2") != key("a.example", "x=2&x=1")
    assert key("tenant-a.example", "") != key("tenant-b.example", "")
    assert key("a.example", "b=2&a=1") == key("a.example", "a=1&b=2")


def test_credential_digest_never_contains_the_credential():
    headers = {"authorization": "Bearer super-secret-token", "cookie": "session=super-secret-cookie"}
    digest = credential_digest(headers["authorization"], headers["cookie"])
    assert len(digest) == 64 and all(char in "0123456789abcdef" for char in digest)
    key = request_cache_key(lambda: "GET:h:/me", headers.get, True)
    assert key == f"GET:h:/me#{digest}"
    assert "super-secret" not in key


def test_throwing_key_generator_makes_the_request_uncached_and_is_skipped_for_credentials():
    def throwing():
        raise RuntimeError("boom")

    assert request_cache_key(throwing, {}.get, False) is None
    calls = []
    assert request_cache_key(lambda: calls.append(1) or "k", {"cookie": "a=b"}.get, False) is None
    assert calls == []


def test_unencodable_query_raises_instead_of_producing_a_lossy_key():
    with pytest.raises(UnicodeEncodeError):
        build_cache_key("GET", "h", "/\ud800", "")


def test_header_parsing_is_linear_time_on_hostile_input():
    hostile = [" " * 500_000 + "x" + " " * 500_000, "," * 1_000_000, "a ," * 300_000, "=" * 1_000_000, "0" * 1_000_000]
    started = time.perf_counter()
    for value in hostile:
        cache_rejection(200, {"cache-control": value, "vary": value, "content-type": value, "content-length": value}.get, 100)
        vary_header_names(value)
    build_cache_key("GET", "h", "/" * 200_000, "&=" * 200_000)
    assert time.perf_counter() - started < 3


def test_header_lookup_joins_repeated_headers_and_accepts_bytes_and_text():
    lookup = header_lookup([(b"Cache-Control", b"max-age=1"), ("cache-control", "no-store"), (b"X-\xff", b"\xff")])
    assert lookup("cache-control") == "max-age=1, no-store"
    assert lookup("x-\xff") == "\xff"
    assert lookup("missing") is None


# ---------------------------------------------------------------------------
# VibeShieldCache
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("limit", [0, -1, 1.5, float("nan"), float("inf"), "5", None, True])
def test_cache_rejects_invalid_limit(limit):
    with pytest.raises(TypeError):
        VibeShieldCache(max_size=limit)


@pytest.mark.parametrize("ttl", [0, -1, float("nan"), float("inf"), "60", None, True])
def test_cache_rejects_invalid_default_ttl(ttl):
    with pytest.raises(TypeError):
        VibeShieldCache(max_size=10, default_ttl=ttl)


@pytest.mark.parametrize("ttl", [float("nan"), -5, 0, float("inf"), "10"])
def test_cache_rejects_invalid_ttl_on_set(ttl):
    cache = VibeShieldCache()
    with pytest.raises(TypeError):
        cache.set("k", "v", ttl=ttl)
    with pytest.raises(TypeError):
        cache.reserve(ttl)
    assert cache.size() == 0 and cache.get("k") is None


def test_cache_honours_a_limit_above_500():
    cache = VibeShieldCache(max_size=600)
    for index in range(600):
        cache.set(f"key-{index}", index)
    assert cache.size() == 600


def test_cache_limit_holds_under_concurrent_writes():
    cache = VibeShieldCache(max_size=50, default_ttl=60)
    sizes = []

    def writer(worker):
        for index in range(500):
            reservation = cache.reserve()
            if reservation is not None:
                reservation.commit(f"{worker}-{index}", index)
            cache.set(f"direct-{worker}-{index}", index)
            sizes.append(len(cache.cache))

    threads = [threading.Thread(target=writer, args=(worker,)) for worker in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert max(sizes) <= 50
    assert cache.size() == 50


def test_at_most_limit_bodies_are_captured_at_once_and_released_slots_are_reused():
    cache = VibeShieldCache(max_size=2, default_ttl=60)
    first, second = cache.reserve(), cache.reserve()
    assert first is not None and second is not None
    assert cache.reserve() is None

    first.release()
    first.release()  # ikinci kez bırakmak zararsız
    assert first.commit("a", "late") is False  # bırakılan yer yazamaz
    third = cache.reserve()
    assert third is not None
    assert second.commit("b", "B") is True
    assert second.commit("b", "again") is False
    assert third.commit("c", "C") is True
    assert (cache.get("a"), cache.get("b"), cache.get("c")) == (None, "B", "C")


def test_a_reservation_that_is_never_finished_expires_with_the_ttl():
    cache = VibeShieldCache(max_size=1, default_ttl=0.05)
    stale = cache.reserve()
    assert cache.reserve() is None
    time.sleep(0.08)
    fresh = cache.reserve()
    assert fresh is not None
    assert stale.commit("stale", 1) is False
    assert fresh.commit("fresh", 2) is True


def test_cache_honours_vary_and_keeps_no_raw_header_values():
    cache = VibeShieldCache()
    cache.set("k", "json", vary_names=["accept", "cookie"], request_headers={"accept": "application/json", "cookie": "s=raw-secret"}.get)
    assert cache.get("k", {"accept": "text/csv", "cookie": "s=raw-secret"}.get) is None
    assert cache.get("k", {"accept": "application/json"}.get) is None
    assert cache.get("k") is None
    assert cache.get("k", {"accept": "application/json", "cookie": "s=raw-secret"}.get) == "json"
    assert "raw-secret" not in repr(cache.cache)


# ---------------------------------------------------------------------------
# Both middlewares, driven at protocol level
# ---------------------------------------------------------------------------

class Reply:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers  # ham liste: ASGI bayt, WSGI metin
        self.body = body

    def header(self, name):
        for key, value in self.headers:
            key = key.decode("latin-1") if isinstance(key, bytes) else key
            if key.lower() == name:
                return value.decode("latin-1") if isinstance(value, bytes) else value
        return None


class Site:
    """
    Aynı uygulamayı iki protokolde kurar. `respond(request, call)` -> `(durum, başlıklar, parçalar)`;
    `request` küçük harfli başlık sözlüğü, `path`, `query` ve `host` taşır.
    """

    def __init__(self, kind, respond, **options):
        self.kind = kind
        self.calls = 0
        self.respond = respond
        factory = VibeShieldASGIMiddleware if kind == "asgi" else VibeShieldWSGIMiddleware
        self.middleware = factory(self._asgi_app if kind == "asgi" else self._wsgi_app, **options)

    def _produce(self, headers, path, query):
        self.calls += 1
        request = {"headers": headers, "path": path, "query": query, "host": headers.get("host")}
        return self.respond(request, self.calls)

    async def _asgi_app(self, scope, receive, send):
        headers = {key.decode("latin-1").lower(): value.decode("latin-1") for key, value in scope["headers"]}
        status, response_headers, chunks = self._produce(headers, scope["path"], scope["query_string"].decode("utf-8"))
        raw = [(key.encode("latin-1"), value.encode("latin-1")) for key, value in response_headers]
        await send({"type": "http.response.start", "status": status, "headers": raw})
        chunks = list(chunks) or [b""]
        for index, chunk in enumerate(chunks):
            await send({"type": "http.response.body", "body": chunk, "more_body": index < len(chunks) - 1})

    def _wsgi_app(self, environ, start_response):
        headers = {key[5:].replace("_", "-").lower(): value for key, value in environ.items() if key.startswith("HTTP_")}
        status, response_headers, chunks = self._produce(headers, environ["PATH_INFO"], environ.get("QUERY_STRING", ""))
        start_response(f"{status} STATUS", list(response_headers))
        return iter(list(chunks))

    def get(self, path="/api", query="", headers=None, host="localhost", method="GET") -> Reply:
        headers = dict(headers or {})
        if self.kind == "asgi":
            raw = [(b"host", host.encode("latin-1"))] + [(key.lower().encode("latin-1"), value.encode("latin-1")) for key, value in headers.items()]
            scope = {"type": "http", "method": method, "path": path, "query_string": query.encode("utf-8"), "headers": raw}
            messages = []

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(message):
                messages.append(message)

            asyncio.run(self.middleware(scope, receive, send))
            start = next(message for message in messages if message["type"] == "http.response.start")
            body = b"".join(message.get("body", b"") for message in messages if message["type"] == "http.response.body")
            return Reply(start["status"], start["headers"], body)

        environ = create_environ(path, f"http://{host}", query_string=query, headers=headers, method=method)
        started = []

        def start_response(status, response_headers, exc_info=None):
            started[:] = [(status, response_headers)]
            return lambda data: None

        body = b"".join(self.middleware(environ, start_response))
        return Reply(int(started[0][0].split()[0]), started[0][1], body)


def counting(headers=(), status=200):
    """Her çağrıda farklı gövde üreten uygulama."""
    def respond(request, call):
        return status, list(headers), [f"call {call} ?{request['query']}".encode("utf-8")]

    return respond


@pytest.fixture(params=["asgi", "wsgi"])
def site(request):
    yield lambda respond=None, **options: Site(request.param, respond or counting(), **options)
    assert global_cache.size() == 0  # hiçbir sınama örtük olarak paylaşılan depoya yazmamalı


# --- what is stored (C-01, P-24, G-11) --------------------------------------

def test_set_cookie_is_never_replayed_to_the_next_caller(site):
    def respond(request, call):
        return 200, [("Set-Cookie", f"session=sess-for-user{call}"), ("Cache-Control", "private, no-store")], [b"hello"]

    app = site(respond, cache_enabled=True)
    first, second = app.get("/login"), app.get("/login")
    assert app.calls == 2
    assert first.header("set-cookie") == "session=sess-for-user1"
    assert second.header("set-cookie") == "session=sess-for-user2"


@pytest.mark.parametrize("headers", [
    [("Set-Cookie", "a=b")],
    [("Cache-Control", "no-store")],
    [("Cache-Control", "max-age=10, private")],
    [("Cache-Control", "no-cache")],
    [("Cache-Control", "max-age=10"), ("cache-control", "No-Store")],
    [("Vary", "*")],
    [("Content-Type", "text/event-stream")],
])
def test_unshareable_responses_are_not_cached(site, headers):
    app = site(counting(headers), cache_enabled=True)
    assert app.get().body == b"call 1 ?"
    assert app.get().body == b"call 2 ?"


@pytest.mark.parametrize("status", [201, 202, 203, 206, 301, 400, 404, 500])
def test_only_status_200_is_cached(site, status):
    app = site(counting(status=status), cache_enabled=True)
    app.get()
    app.get()
    assert app.calls == 2


def test_plain_200_get_is_cached_with_its_headers_and_other_methods_are_not(site):
    app = site(counting([("X-Custom", "kept")]), cache_enabled=True)
    app.get(method="POST")
    app.get(method="HEAD")
    assert app.get().body == b"call 3 ?"
    hit = app.get()
    assert (hit.status, hit.body, hit.header("x-custom")) == (200, b"call 3 ?", "kept")
    app.get(method="POST")
    assert app.calls == 4


def test_vary_is_honoured(site):
    def respond(request, call):
        csv = request["headers"].get("accept") == "text/csv"
        return 200, [("Vary", "Accept"), ("Content-Type", "text/csv" if csv else "application/json")], [b"a,b" if csv else b'{"a":"b"}']

    app = site(respond, cache_enabled=True)
    assert app.get(headers={"Accept": "application/json"}).body == b'{"a":"b"}'
    assert app.get(headers={"Accept": "application/json"}).body == b'{"a":"b"}'
    assert app.calls == 1
    assert app.get(headers={"Accept": "text/csv"}).body == b"a,b"
    assert app.get(headers={"Accept": "text/csv"}).body == b"a,b"
    assert app.calls == 2


# --- the default key (C-02, P-24, G-11, R22, R23, T5) -----------------------

def test_different_hosts_never_share_an_entry(site):
    def respond(request, call):
        return 200, [], [f"data for {request['host']}".encode()]

    app = site(respond, cache_enabled=True)
    assert app.get("/api/data", host="tenant-a.example").body == b"data for tenant-a.example"
    assert app.get("/api/data", host="tenant-b.example").body == b"data for tenant-b.example"
    assert app.get("/api/data", host="tenant-a.example:8080").body == b"data for tenant-a.example:8080"
    assert app.get("/api/data", host="TENANT-A.example").body == b"data for tenant-a.example"  # önbellekten
    assert app.calls == 3


def test_encoded_separator_does_not_collide_with_two_parameters(site):
    app = site(cache_enabled=True)
    assert app.get(query="a=1%26b%3D2").body == b"call 1 ?a=1%26b%3D2"
    assert app.get(query="a=1&b=2").body == b"call 2 ?a=1&b=2"


def test_parameter_order_is_ignored_across_names_and_kept_for_equal_names(site):
    app = site(cache_enabled=True)
    assert app.get(query="b=2&a=1").body == b"call 1 ?b=2&a=1"
    assert app.get(query="a=1&b=2").body == b"call 1 ?b=2&a=1"
    assert app.get(query="x=1&x=2").body == b"call 2 ?x=1&x=2"
    assert app.get(query="x=2&x=1").body == b"call 3 ?x=2&x=1"
    assert app.calls == 3


def test_different_paths_never_share_an_entry(site):
    app = site(cache_enabled=True)
    for path in ("/api/a", "/api/b", "/api/a/b", "/api/a:b"):
        app.get(path)
    assert app.calls == 4


# --- credentials ------------------------------------------------------------

def _profile(request, call):
    who = request["headers"].get("authorization") or request["headers"].get("cookie") or "nobody"
    return 200, [], [f"profile of {who}".encode()]


def test_user_b_never_receives_the_body_cached_for_user_a(site):
    app = site(_profile, cache_enabled=True)
    assert app.get("/me", headers={"Authorization": "Bearer alice"}).body == b"profile of Bearer alice"
    assert app.get("/me", headers={"Authorization": "Bearer bob"}).body == b"profile of Bearer bob"
    assert app.get("/me", headers={"Cookie": "session=carol"}).body == b"profile of session=carol"
    assert app.get("/me", headers={"Cookie": "session=dave"}).body == b"profile of session=dave"


def test_requests_with_credentials_bypass_the_cache_by_default(site):
    app = site(cache_enabled=True)
    app.get("/feed", headers={"Authorization": "Bearer alice"})
    app.get("/feed", headers={"Authorization": "Bearer alice"})
    assert app.calls == 2  # saklanmadı
    app.get("/feed")
    app.get("/feed")
    assert app.calls == 3  # kimliksiz istek saklanır
    assert app.get("/feed", headers={"Cookie": "session=x"}).body == b"call 4 ?"  # önbellekten yanıtlanmadı
    assert app.get("/feed").body == b"call 3 ?"


def test_credential_rule_applies_before_a_custom_key_generator(site):
    seen = []
    app = site(cache_enabled=True, key_generator=lambda request: seen.append(request) or "one-key-for-all")
    app.get("/feed", headers={"Authorization": "Bearer alice"})
    app.get("/feed", headers={"Cookie": "session=bob"})
    assert app.calls == 2
    assert seen == []


def test_vary_by_credentials_caches_per_credential(site):
    app = site(_profile, cache_enabled=True, vary_by_credentials=True)
    alice, bob = {"Authorization": "Bearer alice"}, {"Authorization": "Bearer bob"}
    for _ in range(2):
        assert app.get("/me", headers=alice).body == b"profile of Bearer alice"
        assert app.get("/me", headers=bob).body == b"profile of Bearer bob"
        assert app.get("/me").body == b"profile of nobody"
    assert app.calls == 3
    assert app.get("/me", headers={**alice, "Cookie": "theme=dark"}).body == b"profile of Bearer alice"
    assert app.calls == 4
    assert all("alice" not in key and "bob" not in key for key in app.middleware.options.cache.cache)


def test_vary_by_credentials_also_separates_credentials_under_a_custom_key_generator(site):
    app = site(_profile, cache_enabled=True, vary_by_credentials=True, key_generator=lambda request: "fixed")
    assert app.get("/me", headers={"Cookie": "session=alice"}).body == b"profile of session=alice"
    assert app.get("/me", headers={"Cookie": "session=bob"}).body == b"profile of session=bob"
    assert app.get("/me").body == b"profile of nobody"


# --- scope: one cache per middleware instance --------------------------------

def test_another_application_on_the_same_path_is_not_served_the_first_response(site):
    one = site(lambda request, call: (200, [], [b"app one"]), cache_enabled=True)
    two = site(lambda request, call: (200, [], [b"app two"]), cache_enabled=True)
    assert one.get("/data").body == b"app one"
    assert two.get("/data").body == b"app two"
    assert one.get("/data").body == b"app one"
    assert one.middleware.options.cache is not two.middleware.options.cache
    assert one.middleware.options.cache is not global_cache


def test_middlewares_given_the_same_store_share_entries(site):
    store = VibeShieldCache(max_size=10, default_ttl=30)
    one, two = site(cache_enabled=True, cache_store=store), site(cache_enabled=True, cache_store=store)
    assert one.get("/data").body == b"call 1 ?"
    assert two.get("/data").body == b"call 1 ?"
    assert two.calls == 0
    assert store.size() == 1


def test_global_cache_is_used_only_when_passed_as_the_store(site):
    try:
        app = site(cache_enabled=True, cache_store=global_cache)
        app.get("/data")
        app.get("/data")
        assert app.calls == 1
        assert global_cache.size() == 1
    finally:
        global_cache.clear()


def test_a_store_shared_between_asgi_and_wsgi_serves_each_protocol_its_header_type():
    store = VibeShieldCache()
    key = build_cache_key("GET", "localhost", "/shared", "")
    store.set(key, CachedResponse(200, [(b"content-type", b"text/plain"), ("x-mixed", b"1")], b"cached"))

    wsgi = Site("wsgi", counting(), cache_enabled=True, cache_store=store).get("/shared")
    assert (wsgi.body, wsgi.headers) == (b"cached", [("content-type", "text/plain"), ("x-mixed", "1")])
    asgi = Site("asgi", counting(), cache_enabled=True, cache_store=store).get("/shared")
    assert (asgi.body, asgi.headers) == (b"cached", [(b"content-type", b"text/plain"), (b"x-mixed", b"1")])


# --- limits (C-03, C-04, C-05, P-25, R21) ------------------------------------

def test_cache_limit_is_honoured(site):
    app = site(cache_enabled=True, cache_limit=2)
    for index in range(10):
        app.get(query=f"id={index}")
    assert app.calls == 10
    assert app.middleware.options.cache.size() == 2
    app.get(query="id=9")
    app.get(query="id=8")
    assert app.calls == 10
    app.get(query="id=0")
    assert app.calls == 11


def test_body_over_max_entry_bytes_reaches_the_client_and_is_not_cached(site):
    chunks = [b"x" * 100_000] * 30

    app = site(lambda request, call: (200, [("Content-Type", "application/octet-stream")], chunks), cache_enabled=True)
    assert len(app.get("/file").body) == 3_000_000
    assert len(app.get("/file").body) == 3_000_000
    assert app.calls == 2
    assert app.middleware.options.cache.size() == 0


def test_max_entry_bytes_option_and_declared_content_length(site):
    small = site(cache_enabled=True, max_entry_bytes=3)
    small.get()
    small.get()
    assert small.calls == 2

    fits = site(cache_enabled=True, max_entry_bytes=8)
    fits.get()
    fits.get()
    assert fits.calls == 1

    declared = site(counting([("Content-Length", "8")]), cache_enabled=True, max_entry_bytes=7)
    declared.get()
    declared.get()
    assert declared.calls == 2


def test_capture_stops_holding_chunks_once_the_limit_is_passed():
    """P-25: sınırı aşan (akış) yanıtın parçaları önbellek için bellekte tutulmaz."""
    options = MiddlewareOptions(cache_enabled=True, max_entry_bytes=250_000)
    capture = CacheCapture(options, "k", {}.get)
    capture.start(200, [(b"content-type", b"application/octet-stream")])
    assert capture.active
    for _ in range(2):
        capture.add(b"x" * 100_000)
    assert capture.active and len(capture._chunks) == 2
    capture.add(b"x" * 100_000)
    assert not capture.active and capture._chunks == []
    for _ in range(200):
        capture.add(b"x" * 100_000)
    assert capture._chunks == []
    capture.commit(200, [])
    assert options.cache.size() == 0
    assert options.cache.reserve() is not None  # ayrılan yer bırakıldı


def test_capture_does_not_start_for_unstorable_responses_or_without_a_key():
    options = MiddlewareOptions(cache_enabled=True)
    for status, headers in ((200, [("Content-Type", "text/event-stream")]), (201, []), (200, [(b"Set-Cookie", b"a=b")])):
        capture = CacheCapture(options, "k", {}.get)
        capture.start(status, headers)
        assert not capture.active
    no_key = CacheCapture(options, None, {}.get)
    no_key.start(200, [])
    assert not no_key.active
    disabled = CacheCapture(MiddlewareOptions(), "k", {}.get)
    disabled.start(200, [])
    assert not disabled.active


def test_wsgi_data_sent_through_write_is_part_of_the_cached_body():
    calls = []

    def app(environ, start_response):
        calls.append(True)
        write = start_response("200 OK", [("Content-Type", "text/plain")])
        write(b"written,")
        return [b"returned"]

    middleware = VibeShieldWSGIMiddleware(app, cache_enabled=True)
    written = []

    def start_response(status, headers, exc_info=None):
        return written.append

    assert b"".join(middleware(create_environ("/w"), start_response)) == b"returned"
    assert written == [b"written,"]
    assert b"".join(middleware(create_environ("/w"), start_response)) == b"written,returned"
    assert len(calls) == 1


# --- options are validated at setup (C-06, G-11) ------------------------------

@pytest.mark.parametrize("options", [
    {"cache_enabled": True, "cache_ttl": float("nan")},
    {"cache_enabled": True, "cache_ttl": -1},
    {"cache_enabled": True, "cache_ttl": 0},
    {"cache_enabled": True, "cache_ttl": float("inf")},
    {"cache_enabled": True, "cache_ttl": "10"},
    {"cache_enabled": False, "cache_ttl": float("nan")},
    {"cache_enabled": True, "cache_limit": 0},
    {"cache_enabled": True, "cache_limit": 2.5},
    {"cache_enabled": True, "cache_limit": True},
    {"cache_enabled": True, "max_entry_bytes": -1},
    {"cache_enabled": True, "max_entry_bytes": "1mb"},
    {"cache_enabled": True, "max_entry_bytes": None},
    {"cache_enabled": "yes"},
    {"cache_enabled": True, "vary_by_credentials": 1},
    {"cache_enabled": True, "key_generator": "method:url"},
    {"cache_enabled": True, "cache_store": {}},
    {"cache_enabled": True, "cache_store": VibeShieldCache(), "cache_limit": 10},
    {"cache_enabled": True, "max_age": 10},
])
@pytest.mark.parametrize("factory", [VibeShieldASGIMiddleware, VibeShieldWSGIMiddleware])
def test_invalid_cache_options_raise_at_setup(factory, options):
    with pytest.raises(TypeError) as raised:
        factory(lambda *args: None, **options)
    assert "1mb" not in str(raised.value) and "method:url" not in str(raised.value)


def test_ttl_above_60_seconds_is_honoured(site, monkeypatch):
    app = site(cache_enabled=True, cache_ttl=3600)
    app.get()
    real = time.monotonic
    monkeypatch.setattr(time, "monotonic", lambda: real() + 3500)
    app.get()
    assert app.calls == 1
    monkeypatch.setattr(time, "monotonic", lambda: real() + 3700)
    app.get()
    assert app.calls == 2


def _raise(request):
    raise RuntimeError("boom")


@pytest.mark.parametrize("key_generator", [_raise, lambda request: "", lambda request: None, lambda request: 42])
def test_key_generator_that_cannot_produce_a_key_leaves_the_request_uncached(site, key_generator):
    store = VibeShieldCache()
    app = site(cache_enabled=True, cache_store=store, key_generator=key_generator)
    assert app.get("/a").status == 200
    app.get("/a")
    app.get("/b")
    assert app.calls == 3
    assert store.size() == 0


def test_custom_key_generator_is_honoured_and_sees_the_host(site):
    seen = []

    def by_path(request):
        seen.append(dict(request))
        return request["path"]

    app = site(cache_enabled=True, key_generator=by_path)
    app.get("/a", query="x=1", host="one.example")
    app.get("/a", query="x=2", host="one.example")
    app.get("/b", host="one.example")
    assert app.calls == 2
    assert seen[0] == {"method": "GET", "host": "one.example", "path": "/a", "query_string": "x=1"}


# --- logging (C-07b) ----------------------------------------------------------

def test_cache_hits_are_audited_like_misses(site, capsys):
    app = site(cache_enabled=True, logging={"audit": True})
    for _ in range(3):
        app.get("/users", query="id=1")
    assert app.calls == 1
    lines = [line for line in capsys.readouterr().out.splitlines() if line.startswith("[VIBESHIELD AUDIT] GET /users - Status: 200")]
    assert len(lines) == 3


def test_cache_hits_go_through_the_performance_check(site, capsys):
    # Eşik ölçülebilecek her süreden küçük: isabet de eşiği aşar.
    app = site(cache_enabled=True, logging={"performance_threshold_ms": 1e-9})
    app.get("/slow")
    app.get("/slow")
    assert app.calls == 1
    assert capsys.readouterr().out.count("Route: GET /slow") == 2


# ---------------------------------------------------------------------------
# Through the frameworks
# ---------------------------------------------------------------------------

def test_fastapi_users_do_not_share_cached_responses():
    from fastapi import Request

    app = FastAPI()
    app.add_middleware(VibeShieldASGIMiddleware, cache_enabled=True)
    calls = []

    @app.get("/me")
    async def me(request: Request):
        calls.append(True)
        return {"user": request.headers.get("authorization", "anonymous")}

    client = TestClient(app)
    assert client.get("/me", headers={"Authorization": "Bearer alice"}).json() == {"user": "Bearer alice"}
    assert client.get("/me", headers={"Authorization": "Bearer bob"}).json() == {"user": "Bearer bob"}
    assert client.get("/me").json() == {"user": "anonymous"}
    assert client.get("/me").json() == {"user": "anonymous"}
    assert len(calls) == 3


def test_flask_session_cookie_is_not_cached_and_plain_json_is():
    app = Flask(__name__)
    middleware = protect_flask_app(app, cache_enabled=True)
    calls = []

    @app.route("/login")
    def login():
        calls.append("login")
        response = jsonify({"ok": True})
        response.set_cookie("session", f"sess-{len(calls)}")
        return response

    @app.route("/data")
    def data():
        calls.append("data")
        return jsonify({"n": len(calls)})

    client = app.test_client(use_cookies=False)
    assert "sess-1" in client.get("/login").headers["Set-Cookie"]
    assert "sess-2" in client.get("/login").headers["Set-Cookie"]
    assert client.get("/data").get_json() == {"n": 3}
    assert client.get("/data").get_json() == {"n": 3}
    assert calls == ["login", "login", "data"]
    assert middleware.options.cache.size() == 1
