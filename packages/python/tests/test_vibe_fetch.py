"""
vibe_fetch: SSRF check, manual redirects, timeout, headers. Every request goes to a loopback server
started by the test; nothing leaves the machine.
"""

import asyncio
import http.server
import socket
import threading
import time

import pytest

from vibeshield.core.network import fetch as fetch_module
from vibeshield.core.network.fetch import MAX_REDIRECTS, ResponseHeaders, VibeShieldFetchError, vibe_fetch
from vibeshield.core.network.ssrf_security import VibeShieldSSRFError


class Loopback:
    """A real HTTP server on 127.0.0.1 whose behaviour each test sets through ``handler``."""

    def __init__(self):
        self.requests = []
        self.handler = lambda request: request.reply(200, body=b"ok")
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _serve(self):
                length = int(self.headers.get("Content-Length") or 0)
                self.body = self.rfile.read(length) if length else b""
                owner.requests.append({
                    "method": self.command,
                    "path": self.path,
                    "headers": {name.lower(): value for name, value in self.headers.items()},
                    "body": self.body,
                })
                owner.handler(self)

            do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = _serve

            def reply(self, status, headers=(), body=b""):
                self.send_response(status)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.block_on_close = False
        self.port = self.server.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def first():
    server = Loopback()
    yield server
    server.close()


@pytest.fixture
def second():
    server = Loopback()
    yield server
    server.close()


# Loopback sunucularına yalnızca bu açık izinle ulaşılır; varsayılan politika onları engeller.
LOOPBACK = {"ssrf": {"allow_hosts": ["127.0.0.1"]}}


class TestSsrfCheck:
    @pytest.mark.asyncio
    async def test_internal_targets_are_blocked_by_default_before_any_connection(self, first, monkeypatch):
        opened = []
        monkeypatch.setattr(socket, "create_connection", lambda *args, **kwargs: opened.append(args) or (_ for _ in ()).throw(OSError()))
        for url in (
            "http://169.254.169.254/latest/meta-data/", "http://localhost/", f"{first.origin}/", "http://[::1]/",
            "http://metadata.google.internal/", "http://user:pw@example.com/", "http://2130706433/", f"http://127.0.0.%31:{first.port}/",
        ):
            with pytest.raises(VibeShieldSSRFError):
                await vibe_fetch(url)
        assert opened == []
        assert first.requests == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("url", ["file:///etc/passwd", "file:///definitely/missing", "ftp://example.com/", "gopher://127.0.0.1/", "data:text/plain,x"])
    async def test_p42_non_http_schemes_are_rejected_before_anything_is_opened(self, url):
        # Var olan ve olmayan dosya aynı hatayı verir: dosya varlığı sızmaz. ssrf=False ile de açılmaz.
        for options in (None, {"ssrf": False}):
            with pytest.raises(VibeShieldSSRFError) as exc_info:
                await vibe_fetch(url, options)
            assert exc_info.value.code == "forbidden_protocol"

    @pytest.mark.asyncio
    async def test_hostname_that_resolves_to_an_internal_address_is_blocked(self, first):
        lookup = lambda host: ["93.184.216.34", "127.0.0.1"]
        with pytest.raises(VibeShieldSSRFError) as exc_info:
            await vibe_fetch(f"http://rebind.example:{first.port}/", {"ssrf": {"lookup": lookup}})
        assert exc_info.value.code == "resolved_address"
        assert first.requests == []

    @pytest.mark.asyncio
    async def test_connection_is_pinned_to_the_checked_address(self, first, monkeypatch):
        # Denetimden sonra DNS cevabı değişse bile (rebinding) bağlantı denetlenen adrese gider:
        # ad yeniden çözümlenmez, Host başlığı ise özgün adı taşır.
        real_getaddrinfo = socket.getaddrinfo

        def no_second_resolution(host, *args, **kwargs):
            if host == "pinned.example":
                raise AssertionError("hostname was resolved again after the check")
            return real_getaddrinfo(host, *args, **kwargs)

        monkeypatch.setattr(socket, "getaddrinfo", no_second_resolution)
        connected = []
        real_create_connection = socket.create_connection

        def spy(address, *args, **kwargs):
            connected.append(address)
            # Test ortamında "kamuya açık" adresin yerine loopback sunucusu geçer.
            return real_create_connection(("127.0.0.1", address[1]), *args, **kwargs)

        monkeypatch.setattr(socket, "create_connection", spy)
        status, _headers, body = await vibe_fetch(
            f"http://pinned.example:{first.port}/path?q=1", {"ssrf": {"lookup": lambda host: ["93.184.216.34"]}}
        )
        assert (status, body) == (200, b"ok")
        assert connected == [("93.184.216.34", first.port)]
        assert first.requests[0]["headers"]["host"] == f"pinned.example:{first.port}"
        assert first.requests[0]["path"] == "/path?q=1"

    @pytest.mark.asyncio
    async def test_loopback_is_reachable_only_when_allowed(self, first):
        status, headers, body = await vibe_fetch(f"{first.origin}/hello", LOOPBACK)
        assert (status, body) == (200, b"ok")
        assert first.requests[0]["path"] == "/hello"

    @pytest.mark.asyncio
    async def test_ssrf_false_opts_out_explicitly(self, first):
        status, _headers, _body = await vibe_fetch(f"{first.origin}/unchecked", {"ssrf": False})
        assert status == 200
        for ssrf in (0, "", "off", True, []):
            with pytest.raises(TypeError):
                await vibe_fetch(f"{first.origin}/", {"ssrf": ssrf})
        assert len(first.requests) == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("options", [
        {"budgets": {}}, {"timeoutMs": 5}, {"timeout": 0}, {"timeout": -1}, {"timeout": float("nan")}, {"timeout": float("inf")},
        {"timeout": "5"}, {"timeout": True}, {"ssrf": {"allowHosts": ["127.0.0.1"]}}, {"ssrf": {"allow_hosts": "127.0.0.1"}}, "x", [],
    ])
    async def test_invalid_options_raise(self, first, options):
        with pytest.raises(TypeError):
            await vibe_fetch(f"{first.origin}/", options)
        assert first.requests == []

    @pytest.mark.asyncio
    async def test_unknown_keyword_arguments_raise(self, first):
        with pytest.raises(TypeError):
            await vibe_fetch(f"{first.origin}/", LOOPBACK, unverifiable=True)
        with pytest.raises(TypeError):
            await vibe_fetch(f"{first.origin}/", LOOPBACK, data="text")
        with pytest.raises(TypeError):
            await vibe_fetch(f"{first.origin}/", LOOPBACK, method="GET /x HTTP/1.1\r\nX: y")

    @pytest.mark.asyncio
    async def test_blocked_url_is_not_in_the_error_message(self):
        with pytest.raises(VibeShieldSSRFError) as exc_info:
            await vibe_fetch("http://10.0.0.1/?token=SECRET")
        assert "SECRET" not in str(exc_info.value) and "10.0.0.1" not in str(exc_info.value)


class TestRequestAndResponse:
    @pytest.mark.asyncio
    async def test_method_headers_and_body_are_sent(self, first):
        status, _headers, _body = await vibe_fetch(
            f"{first.origin}/items?x=1#fragment", LOOPBACK, method="post", headers={"X-Trace": "abc", "Content-Type": "application/json"}, data=b'{"a":1}'
        )
        assert status == 200
        request = first.requests[0]
        assert request["method"] == "POST"
        assert request["path"] == "/items?x=1"
        assert request["body"] == b'{"a":1}'
        assert request["headers"]["x-trace"] == "abc"
        assert request["headers"]["host"] == f"127.0.0.1:{first.port}"

    @pytest.mark.asyncio
    async def test_data_without_method_is_a_post(self, first):
        await vibe_fetch(f"{first.origin}/", LOOPBACK, data=b"x=1")
        assert first.requests[0]["method"] == "POST"

    @pytest.mark.asyncio
    async def test_p42_duplicate_response_headers_are_kept(self, first):
        first.handler = lambda request: request.reply(200, headers=[("Set-Cookie", "a=1"), ("Set-Cookie", "b=2"), ("X-One", "1")], body=b"{}")
        _status, headers, _body = await vibe_fetch(f"{first.origin}/", LOOPBACK)
        assert isinstance(headers, ResponseHeaders)
        assert headers.get_all("set-cookie") == ["a=1", "b=2"]
        assert headers["Set-Cookie"] == "a=1, b=2"
        assert headers["x-one"] == "1" and headers.get("X-ONE") == "1"
        assert "set-cookie" in headers and "missing" not in headers
        assert ("Set-Cookie", "a=1") in headers.raw and ("Set-Cookie", "b=2") in headers.raw
        assert dict(headers)["X-One"] == "1"

    @pytest.mark.asyncio
    async def test_error_statuses_are_returned_not_raised(self, first):
        first.handler = lambda request: request.reply(503, body=b"down")
        status, _headers, body = await vibe_fetch(f"{first.origin}/", LOOPBACK)
        assert (status, body) == (503, b"down")

    @pytest.mark.asyncio
    async def test_connection_failure_is_reported_without_the_target(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        with pytest.raises(VibeShieldFetchError) as exc_info:
            await vibe_fetch(f"http://127.0.0.1:{port}/?token=SECRET", LOOPBACK)
        assert exc_info.value.code == "request_failed"
        assert "SECRET" not in str(exc_info.value) and str(port) not in str(exc_info.value)


class TestRedirects:
    @pytest.mark.asyncio
    async def test_same_origin_redirect_keeps_credentials(self, first):
        first.handler = lambda request: (
            request.reply(302, headers=[("Location", "/end")]) if request.path == "/start" else request.reply(200, body=b"done")
        )
        status, _headers, body = await vibe_fetch(f"{first.origin}/start", LOOPBACK, headers={"Authorization": "Bearer t", "Cookie": "a=1"})
        assert (status, body) == (200, b"done")
        assert [request["path"] for request in first.requests] == ["/start", "/end"]
        assert first.requests[1]["headers"]["authorization"] == "Bearer t"
        assert first.requests[1]["headers"]["cookie"] == "a=1"

    @pytest.mark.asyncio
    async def test_credentials_are_dropped_when_the_origin_changes(self, first, second):
        first.handler = lambda request: request.reply(307, headers=[("Location", f"{second.origin}/landing")])
        status, _headers, _body = await vibe_fetch(
            f"{first.origin}/start", LOOPBACK, method="POST", data=b"payload",
            headers={"Authorization": "Bearer t", "Cookie": "a=1", "Proxy-Authorization": "Basic x", "X-Trace": "keep"},
        )
        assert status == 200
        landed = second.requests[0]
        assert landed["method"] == "POST" and landed["body"] == b"payload"
        assert "authorization" not in landed["headers"]
        assert "cookie" not in landed["headers"]
        assert "proxy-authorization" not in landed["headers"]
        assert landed["headers"]["x-trace"] == "keep"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("location", [
        "http://169.254.169.254/latest/meta-data/", "http://127.0.0.2:1/", "http://localhost/", "file:///etc/passwd", "http://[::ffff:10.0.0.1]/",
        "//169.254.169.254/", "ftp://example.com/",
    ])
    async def test_every_hop_is_validated(self, first, second, location):
        first.handler = lambda request: request.reply(302, headers=[("Location", location)])
        with pytest.raises(VibeShieldSSRFError):
            await vibe_fetch(f"{first.origin}/start", LOOPBACK)
        assert len(first.requests) == 1 and second.requests == []

    @pytest.mark.asyncio
    async def test_redirect_hops_use_the_injected_resolver(self, first):
        first.handler = lambda request: request.reply(302, headers=[("Location", "http://rebind.example/")])
        seen = []

        def lookup(hostname):
            seen.append(hostname)
            return ["10.0.0.9"]

        with pytest.raises(VibeShieldSSRFError) as exc_info:
            await vibe_fetch(f"{first.origin}/start", {"ssrf": {"allow_hosts": ["127.0.0.1"], "lookup": lookup}})
        assert exc_info.value.code == "resolved_address"
        assert seen == ["rebind.example"]

    @pytest.mark.asyncio
    async def test_redirects_are_never_followed_past_the_limit(self, first):
        def loop(request):
            hop = int(request.path.rsplit("=", 1)[1])
            request.reply(302, headers=[("Location", f"/loop?n={hop + 1}")])

        first.handler = loop
        with pytest.raises(VibeShieldFetchError) as exc_info:
            await vibe_fetch(f"{first.origin}/loop?n=0", LOOPBACK)
        assert exc_info.value.code == "too_many_redirects"
        assert len(first.requests) == MAX_REDIRECTS + 1

        first.requests.clear()

        def bounded(request):
            hop = int(request.path.rsplit("=", 1)[1])
            if hop < MAX_REDIRECTS:
                request.reply(302, headers=[("Location", f"/loop?n={hop + 1}")])
            else:
                request.reply(200, body=f"hop {hop}".encode())

        first.handler = bounded
        _status, _headers, body = await vibe_fetch(f"{first.origin}/loop?n=0", LOOPBACK)
        assert body == f"hop {MAX_REDIRECTS}".encode()

    @pytest.mark.asyncio
    async def test_303_turns_post_into_get_and_drops_the_body(self, first):
        first.handler = lambda request: (
            request.reply(303, headers=[("Location", "/result")]) if request.path == "/submit" else request.reply(200, body=b"result")
        )
        await vibe_fetch(f"{first.origin}/submit", LOOPBACK, method="POST", data=b'{"a":1}', headers={"Content-Type": "application/json"})
        followed = first.requests[1]
        assert (followed["method"], followed["path"], followed["body"]) == ("GET", "/result", b"")
        assert "content-type" not in followed["headers"]

    @pytest.mark.asyncio
    async def test_redirect_without_location_is_returned_as_is(self, first):
        first.handler = lambda request: request.reply(302, body=b"no location")
        status, _headers, body = await vibe_fetch(f"{first.origin}/", LOOPBACK)
        assert (status, body) == (302, b"no location")

    @pytest.mark.asyncio
    async def test_ssrf_false_still_follows_manually_and_only_over_http(self, first):
        first.handler = lambda request: request.reply(302, headers=[("Location", "file:///etc/passwd")])
        with pytest.raises(VibeShieldSSRFError):
            await vibe_fetch(f"{first.origin}/", {"ssrf": False})


class TestTimeout:
    @pytest.mark.asyncio
    async def test_p42_timeout_is_accepted_and_enforced(self, first):
        release = threading.Event()
        first.handler = lambda request: release.wait(5)  # no response
        started = time.monotonic()
        with pytest.raises(VibeShieldFetchError) as exc_info:
            await vibe_fetch(f"{first.origin}/hang", LOOPBACK, timeout=0.3)
        release.set()
        assert exc_info.value.code == "timeout"
        assert time.monotonic() - started < 3

    @pytest.mark.asyncio
    async def test_timeout_bounds_the_whole_call_not_each_read(self, first):
        # Yavaş damlatan sunucu: her okuma süre sınırının altında, toplam üstünde.
        def drip(request):
            request.send_response(200)
            request.send_header("Content-Length", "50")
            request.end_headers()
            try:
                for _ in range(50):
                    request.wfile.write(b"x")
                    request.wfile.flush()
                    time.sleep(0.1)
            except OSError:
                pass

        first.handler = drip
        started = time.monotonic()
        with pytest.raises(VibeShieldFetchError) as exc_info:
            await vibe_fetch(f"{first.origin}/drip", {"ssrf": {"allow_hosts": ["127.0.0.1"]}, "timeout": 0.5})
        assert exc_info.value.code == "timeout"
        assert time.monotonic() - started < 3

    @pytest.mark.asyncio
    async def test_worker_thread_ends_with_the_deadline(self, first, monkeypatch):
        # P-42: eskiden iptal edilen çağrının iş parçacığı asılı sunucuda süresiz bekliyordu.
        release = threading.Event()
        first.handler = lambda request: release.wait(5)
        finished = threading.Event()
        real_exchange = fetch_module._exchange

        def tracked(*args, **kwargs):
            try:
                return real_exchange(*args, **kwargs)
            finally:
                finished.set()

        monkeypatch.setattr(fetch_module, "_exchange", tracked)
        with pytest.raises(VibeShieldFetchError):
            await vibe_fetch(f"{first.origin}/hang", LOOPBACK, timeout=0.2)
        ended = await asyncio.to_thread(finished.wait, 2)
        release.set()
        assert ended is True

    def test_default_timeout_is_thirty_seconds(self):
        assert fetch_module.DEFAULT_TIMEOUT == 30.0
        assert fetch_module._parse_options(None, None)[2] == 30.0
        assert fetch_module._parse_options({"timeout": 5}, None)[2] == 5.0
        assert fetch_module._parse_options({"timeout": 5}, 2)[2] == 2.0


def _self_signed(hostname, directory):
    """Writes a self-signed certificate for ``hostname`` and returns ``(cert_path, key_path)``."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "cert.pem"
    key_path = directory / "key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
    ))
    return cert_path, key_path


class TestHttps:
    """TLS on a pinned connection: the certificate is checked against the hostname, not the address."""

    @pytest.fixture
    def tls_server(self, tmp_path, monkeypatch):
        import ssl

        cert_path, key_path = _self_signed("secure.example", tmp_path)
        server = Loopback()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path, key_path)
        seen = {}
        context.sni_callback = lambda sock, name, ctx: seen.__setitem__("sni", name)
        server.server.socket = context.wrap_socket(server.server.socket, server_side=True)
        server.sni = seen

        # The client trusts only this test certificate.
        monkeypatch.setattr(fetch_module, "_tls_context", lambda: ssl.create_default_context(cafile=str(cert_path)))
        yield server
        server.close()

    @pytest.mark.asyncio
    async def test_hostname_is_used_for_sni_and_certificate_while_the_address_is_pinned(self, tls_server):
        options = {"ssrf": {"lookup": lambda host: ["127.0.0.1"], "allow_private_networks": True}}
        status, _headers, body = await vibe_fetch(f"https://secure.example:{tls_server.port}/tls", options)
        assert (status, body) == (200, b"ok")
        assert tls_server.sni["sni"] == "secure.example"
        assert tls_server.requests[0]["headers"]["host"] == f"secure.example:{tls_server.port}"

    @pytest.mark.asyncio
    async def test_certificate_for_another_name_is_rejected(self, tls_server):
        options = {"ssrf": {"lookup": lambda host: ["127.0.0.1"], "allow_private_networks": True}}
        with pytest.raises(VibeShieldFetchError) as exc_info:
            await vibe_fetch(f"https://other.example:{tls_server.port}/tls", options)
        assert exc_info.value.code == "tls_error"
        assert tls_server.requests == []

    @pytest.mark.asyncio
    async def test_certificate_is_not_accepted_for_the_bare_address(self, tls_server):
        with pytest.raises(VibeShieldFetchError) as exc_info:
            await vibe_fetch(f"https://127.0.0.1:{tls_server.port}/tls", LOOPBACK)
        assert exc_info.value.code == "tls_error"

