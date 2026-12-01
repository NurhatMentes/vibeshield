"""VibeShield `validate_request`: usage example.

`@validate_request(body=..., query=..., params=...)` validates the body, the query string and the route parameters of
a FastAPI endpoint, each against its own schema. The results are on `request.state.validated` and are never merged.
A request that does not match is answered with 400 and the endpoint does not run. Requests go through an in-process
ASGI transport (no network); the script exits non-zero when a claim does not hold.

Run with: python examples/request_validator_usage.py
"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import httpx
from fastapi import FastAPI, Request

from vibeshield import validate_request

failures = 0


def check(label: str, ok: bool) -> None:
    global failures
    print(f"  {'✅' if ok else '❌'} {label}")
    if not ok:
        failures += 1


app = FastAPI()
reached = []


@app.put("/api/posts/{post_id}")
@validate_request(
    params={"post_id": {"type": "string", "format": "uuid", "required": True}},
    query={"notify": {"type": "boolean"}},
    body={"title": {"type": "string", "required": True, "trim": True, "max": 120}},
)
async def update_post(request: Request, post_id: str):
    reached.append(True)
    validated = request.state.validated
    return {"params": validated["params"], "query": validated["query"], "body": validated["body"]}


POST_ID = "123e4567-e89b-42d3-a456-426614174000"


async def main() -> None:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as http:
        print("1. A valid request")
        response = await http.put(f"/api/posts/{POST_ID}?notify=true", json={"title": "  Hello  "})
        data = response.json()
        check("the endpoint runs (200)", response.status_code == 200)
        check("the query value is converted to the schema type (true, not 'true')", data["query"] == {"notify": True})
        check("the body is trimmed as the schema says", data["body"] == {"title": "Hello"})
        check("body, query and params stay separate", set(data) == {"params", "query", "body"})

        print("\n2. Invalid requests (the endpoint does not run)")
        runs = len(reached)
        bad_id = await http.put("/api/posts/not-a-uuid", json={"title": "x"})
        check("a route parameter that is not a uuid is rejected (400)", bad_id.status_code == 400 and bad_id.json()["errors"][0]["source"] == "params")
        bad_query = await http.put(f"/api/posts/{POST_ID}?notify=maybe", json={"title": "x"})
        check("a query value that is not a boolean is rejected (400)", bad_query.status_code == 400 and bad_query.json()["errors"][0]["source"] == "query")
        unknown = await http.put(f"/api/posts/{POST_ID}", json={"title": "x", "isAdmin": True})
        check("an unknown body field is rejected (400)", unknown.status_code == 400)
        secret = await http.put(f"/api/posts/{POST_ID}", json={"title": 5, "token": "secret-value-123"})
        check("the error response never contains the submitted value", "secret-value-123" not in secret.text)
        check("the endpoint did not run for any of them", len(reached) == runs)


asyncio.run(main())
if failures:
    print(f"\n{failures} check(s) failed", file=sys.stderr)
    sys.exit(1)
