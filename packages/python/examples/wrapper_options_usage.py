"""VibeShield middleware options: usage example.

`VibeShieldASGIMiddleware` (FastAPI/Starlette) and `VibeShieldWSGIMiddleware` / `protect_flask_app` (Flask) take the
same options. This example sends real requests to a FastAPI app through an in-process ASGI transport (no network) and
checks what each option does; the script exits non-zero when a claim does not hold.

1. `validation_schema` / `query_schema`: strict validation, 400 without echoing the submitted value.
2. `crypto_secret` / `crypto_fields`: encrypted before the application sees them, decrypted in the response.
3. `cache_enabled`: complete GET responses are cached; a request with a credential header bypasses the cache.
4. Error masking with a tracking ID (always on).
5. `logging`: audit lines.

Run with: python examples/wrapper_options_usage.py
"""
import asyncio
import contextlib
import io
import logging
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import httpx
from fastapi import FastAPI, Request

from vibeshield import VibeShieldASGIMiddleware

failures = 0


def check(label: str, ok: bool) -> None:
    global failures
    print(f"  {'✅' if ok else '❌'} {label}")
    if not ok:
        failures += 1


def build_app(**options) -> FastAPI:
    app = FastAPI()
    state = {"calls": 0, "seen": None}
    app.state.shared = state

    @app.post("/api/orders")
    async def create(request: Request):
        body = await request.json()
        state["seen"] = body
        return body

    @app.get("/api/catalog")
    async def catalog():
        state["calls"] += 1
        return {"call": state["calls"]}

    @app.get("/api/boom")
    async def boom():
        raise RuntimeError("connect ECONNREFUSED postgres://admin:hunter2@10.0.0.5/db")

    app.add_middleware(VibeShieldASGIMiddleware, **options)
    return app


def client(app: FastAPI) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, raise_app_exceptions=False), base_url="http://localhost")


async def main() -> None:
    print("1. validation_schema and query_schema")
    app = build_app(
        validation_schema={"email": {"type": "string", "format": "email", "required": True}, "amount": {"type": "number", "min": 1}},
        query_schema={"dryRun": {"type": "boolean"}},
    )
    async with client(app) as http:
        ok = await http.post("/api/orders", json={"email": "ada@example.com", "amount": 5})
        check("a valid body reaches the application", ok.status_code == 200)
        unknown = await http.post("/api/orders", json={"email": "ada@example.com", "isAdmin": True})
        check("an unknown field is rejected (400)", unknown.status_code == 400)
        wrong_type = await http.post("/api/orders", json={"email": "ada@example.com", "amount": "5"})
        check('"5" is not the number 5: no coercion in a body (400)', wrong_type.status_code == 400)
        leaked = await http.post("/api/orders", json={"email": "secret-value-123", "amount": 5})
        check("the 400 response never contains the submitted value", "secret-value-123" not in leaked.text)
        bad_query = await http.post("/api/orders?dryRun=maybe", json={"email": "ada@example.com"})
        check("a query value that is not a boolean is rejected (400)", bad_query.status_code == 400)

    print("\n2. crypto_secret / crypto_fields: encrypted before the application, decrypted in the response")
    app = build_app(crypto_secret="a-demo-secret-that-is-at-least-32-chars!", crypto_fields=["credit_card"])
    async with client(app) as http:
        response = await http.post("/api/orders", json={"name": "Ada", "credit_card": "4111-1111-1111-1111"})
        check("the application (and so your database) sees ciphertext", str(app.state.shared["seen"]["credit_card"]).startswith("vs2:"))
        check("the client gets the plain value back", response.json()["credit_card"] == "4111-1111-1111-1111")

    print("\n3. cache_enabled")
    app = build_app(cache_enabled=True, cache_ttl=30)
    async with client(app) as http:
        await http.get("/api/catalog?b=2&a=1")
        await http.get("/api/catalog?a=1&b=2")
        check("the same query in another parameter order is one cache entry", app.state.shared["calls"] == 1)
        await http.get("/api/catalog?a=1&b=2", headers={"authorization": "Bearer token-of-alice"})
        check("a request with a credential header bypasses the cache", app.state.shared["calls"] == 2)

    print("\n4. error masking")
    app = build_app()
    logging.getLogger("VibeShield").disabled = True  # the sanitized server-side line is not the point here
    async with client(app) as http:
        response = await http.get("/api/boom")
    logging.getLogger("VibeShield").disabled = False
    body = response.json()
    check("status 500 with a tracking ID", response.status_code == 500 and re.fullmatch(r"VS-[A-Z0-9]{8}", body["trackingId"]) is not None)
    check("neither the message nor the credentials reach the client", "hunter2" not in response.text)

    print("\n5. logging")
    app = build_app(logging={"audit": True})
    captured = io.StringIO()
    with contextlib.redirect_stdout(captured):
        async with client(app) as http:
            await http.get("/api/catalog")
    lines = captured.getvalue().splitlines()
    check("one audit line per request", len(lines) == 1 and lines[0].startswith("[VIBESHIELD AUDIT] GET /api/catalog"))


asyncio.run(main())
if failures:
    print(f"\n{failures} check(s) failed", file=sys.stderr)
    sys.exit(1)
