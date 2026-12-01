"""VibeShield vibe_fetch and the daily budget: usage example.

`vibe_fetch` is a guarded HTTP client for outbound calls: SSRF check on the URL and every redirect, a timeout, and an
optional daily request / dollar budget. A real server on 127.0.0.1 stands in for the paid API, so no external network
is used; loopback is reachable only because it is allow-listed. The script exits non-zero when a claim fails.

Run with: python examples/vibe_fetch_budget_usage.py
"""
import asyncio
import http.server
import json
import os
import sys
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from vibeshield import VibeShieldBudgetError, VibeShieldSSRFError, create_budget_tracker, vibe_fetch

failures = 0


def check(label: str, ok: bool) -> None:
    global failures
    print(f"  {'✅' if ok else '❌'} {label}")
    if not ok:
        failures += 1


class Upstream(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        payload = json.dumps({"answer": "hi", "usage": {"total_tokens": 1000}}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


async def main() -> None:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/v1/chat"

    print("1. SSRF check")
    try:
        await vibe_fetch(url)
        check("loopback is blocked by default", False)
    except VibeShieldSSRFError:
        check("loopback is blocked by default (nothing was sent)", True)
    try:
        await vibe_fetch("http://169.254.169.254/latest/meta-data/")
        check("the cloud metadata address is blocked", False)
    except VibeShieldSSRFError:
        check("the cloud metadata address is blocked", True)

    print("\n2. Request budget (3 calls per day)")
    request_budget = {"enabled": True, "max_daily_requests": 3}
    options = {"budget": {**request_budget, "tracker": create_budget_tracker(request_budget)}, "ssrf": {"allow_hosts": ["127.0.0.1"]}}
    succeeded = blocked = 0
    for _ in range(5):
        try:
            await vibe_fetch(url, options=options)
            succeeded += 1
        except VibeShieldBudgetError:
            blocked += 1
    check("three calls went through", succeeded == 3)
    check("the other two were stopped by the budget", blocked == 2)

    print("\n3. Dollar budget (estimated from the token usage in the JSON response)")
    # 1000 tokens x $0.002 = $2 per call, limit $5: calls stop once the limit is reached.
    dollar_budget = {"enabled": True, "daily_dollar_limit": 5, "estimated_cost_per_token": 0.002}
    options = {"budget": {**dollar_budget, "tracker": create_budget_tracker(dollar_budget)}, "ssrf": {"allow_hosts": ["127.0.0.1"]}}
    paid = 0
    for _ in range(5):
        try:
            await vibe_fetch(url, options=options)
            paid += 1
        except VibeShieldBudgetError:
            pass
    check("calls stop once the estimated cost reached the limit", 2 <= paid < 5)

    server.shutdown()


asyncio.run(main())
if failures:
    print(f"\n{failures} check(s) failed", file=sys.stderr)
    sys.exit(1)
