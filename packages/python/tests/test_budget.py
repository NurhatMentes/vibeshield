"""
VibeBudgeter tests. Upstream calls go to a loopback server started by the test, so the counters are
checked against the number of requests that really arrived.
"""

import asyncio
import http.server
import json
import logging
import threading
from datetime import datetime, timedelta, timezone

import pytest

from vibeshield.core.ai import budget as budget_module
from vibeshield.core.ai.budget import (
    BudgetTracker,
    VibeShieldBudgetError,
    create_budget_tracker,
    extract_token_usage,
    global_budget_tracker,
    tracker_for_options,
    validate_budget_options,
)
from vibeshield.core.network.fetch import MAX_USAGE_BODY_BYTES, vibe_fetch
from vibeshield.core.network.ssrf_security import VibeShieldSSRFError


class Upstream:
    """Loopback stand-in for a paid API. ``respond`` returns ``(content_type, body_bytes)`` per request."""

    def __init__(self):
        self.calls = 0
        self.delay = 0.0
        self.respond = lambda: ("application/json", b'{"ok": true}')
        self._lock = threading.Lock()
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                with owner._lock:
                    owner.calls += 1
                if owner.delay:
                    threading.Event().wait(owner.delay)
                content_type, body = owner.respond()
                self.send_response(200)
                if content_type:
                    self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.block_on_close = False
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1/chat"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()

    def json(self, payload):
        body = json.dumps(payload).encode("utf-8")
        self.respond = lambda: ("application/json", body)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def upstream():
    server = Upstream()
    yield server
    server.close()


@pytest.fixture(autouse=True)
def reset_budget_state():
    global_budget_tracker.reset()
    yield
    global_budget_tracker.reset()


def with_budget(budget):
    return {"budget": budget, "ssrf": {"allow_hosts": ["127.0.0.1"]}}


# ── Tracker ────────────────────────────────────────────────────────────────

def test_budget_tracker_max_daily_requests():
    tracker = BudgetTracker()
    options = {"enabled": True, "maxDailyRequests": 2}
    tracker.track_request(options)
    tracker.track_request(options)
    assert tracker.get_requests() == 2
    with pytest.raises(VibeShieldBudgetError, match="VIBESHIELD BUDGET EXCEEDED"):
        tracker.track_request(options)


def test_budget_tracker_daily_dollar_limit():
    tracker = BudgetTracker()
    options = {"enabled": True, "dailyDollarLimit": 1.00, "estimatedCostPerToken": 0.01}
    tracker.track_cost(options, 50)
    assert tracker.get_cost() == 0.50
    tracker.record_usage(60, options)
    assert tracker.get_cost() == 1.10
    with pytest.raises(Exception, match="VIBESHIELD BUDGET EXCEEDED"):
        tracker.track_request(options)


def test_budget_tracker_disabled():
    tracker = BudgetTracker()
    options = {"enabled": False, "maxDailyRequests": 1}
    tracker.track_request(options)
    tracker.track_request(options)  # Should not throw
    assert tracker.get_requests() == 0


def test_global_budget_tracker_stays_available_for_explicit_use():
    options = {"enabled": True, "max_daily_requests": 1}
    global_budget_tracker.track_request(options)
    with pytest.raises(VibeShieldBudgetError):
        global_budget_tracker.track_request(options)


def test_p43_snake_case_and_camel_case_options_are_equivalent():
    for options in (
        {"enabled": True, "max_daily_requests": 0},
        {"enabled": True, "maxDailyRequests": 0},
    ):
        with pytest.raises(VibeShieldBudgetError):
            BudgetTracker().track_request(options)
    snake = validate_budget_options({"enabled": True, "daily_dollar_limit": 2, "estimated_cost_per_token": 0.5, "max_daily_requests": 3})
    camel = validate_budget_options({"enabled": True, "dailyDollarLimit": 2, "estimatedCostPerToken": 0.5, "maxDailyRequests": 3})
    assert snake == camel


@pytest.mark.parametrize("options", [
    {"enabled": True, "daily_dollar_limit": 1},
    {"enabled": True, "dailyDollarLimit": 1},
    {"enabled": True, "max_daily_requests": -1},
    {"enabled": True, "max_daily_requests": float("nan")},
    {"enabled": True, "max_daily_requests": 1.5},
    {"enabled": True, "max_daily_requests": "5"},
    {"enabled": True, "max_daily_requests": True},
    {"enabled": True, "daily_dollar_limit": -1, "estimated_cost_per_token": 1},
    {"enabled": True, "daily_dollar_limit": float("inf"), "estimated_cost_per_token": 1},
    {"enabled": True, "daily_dollar_limit": 1, "estimated_cost_per_token": -0.1},
    {"enabled": True, "estimated_cost_per_token": float("nan")},
    {"max_daily_requests": 5},
    {"enabled": "yes", "max_daily_requests": 5},
    {"enabled": 1, "max_daily_requests": 5},
    {"enabled": True, "max_daily_request": 5},
    {"enabled": True, "MaxDailyRequests": 5},
    {"enabled": True, "max_daily_requests": 5, "maxDailyRequests": 5},
    {"enabled": True, "tracker": object()},
    {"enabled": True, 5: 5},
    "budget",
    None,
])
def test_invalid_options_raise(options):
    with pytest.raises(ValueError):
        validate_budget_options(options)
    if options is not None:
        with pytest.raises(ValueError):
            BudgetTracker().track_request(options)


@pytest.mark.asyncio
async def test_invalid_options_raise_from_vibe_fetch_before_any_request(upstream):
    for budget in ({"enabled": True, "daily_dollar_limit": 1}, {"enabled": True, "max_daily_request": 1}, {"max_daily_requests": 1}):
        with pytest.raises(ValueError):
            await vibe_fetch(upstream.url, with_budget(budget))
    assert upstream.calls == 0


def test_day_rolls_over_on_the_full_utc_date():
    clock = {"now": datetime(2026, 1, 31, 23, 59, 0, tzinfo=timezone.utc)}
    tracker = create_budget_tracker(
        {"enabled": True, "max_daily_requests": 1, "daily_dollar_limit": 1, "estimated_cost_per_token": 1}, now=lambda: clock["now"]
    )
    tracker.track_request()
    tracker.record_usage(5)
    with pytest.raises(VibeShieldBudgetError):
        tracker.track_request()

    # Aynı UTC günü: sayaçlar durur.
    clock["now"] = datetime(2026, 1, 31, 23, 59, 59, tzinfo=timezone.utc)
    assert tracker.get_requests() == 1

    # İki ay sonra, ayın aynı günü: eski kod yalnızca ayın gününe baktığı için sıfırlamıyordu.
    clock["now"] = datetime(2026, 3, 31, 0, 0, 1, tzinfo=timezone.utc)
    assert tracker.get_requests() == 0
    assert tracker.get_cost() == 0
    tracker.track_request()

    clock["now"] = datetime(2026, 4, 1, 0, 0, 0, tzinfo=timezone.utc)
    assert tracker.get_requests() == 0
    tracker.track_request()
    # Bir yıl sonra aynı gün ve ay.
    clock["now"] = datetime(2027, 4, 1, 12, 0, 0, tzinfo=timezone.utc)
    assert tracker.get_requests() == 0


def test_day_is_the_utc_day_whatever_the_clock_timezone():
    plus_three = timezone(timedelta(hours=3))
    clock = {"now": datetime(2026, 5, 5, 23, 30, tzinfo=timezone.utc)}
    tracker = create_budget_tracker({"enabled": True, "max_daily_requests": 1}, now=lambda: clock["now"])
    tracker.track_request()
    # 6 Mayıs 02:45 (+03:00) hâlâ 5 Mayıs UTC'dir.
    clock["now"] = datetime(2026, 5, 6, 2, 45, tzinfo=plus_three)
    assert tracker.get_requests() == 1
    clock["now"] = datetime(2026, 5, 6, 3, 15, tzinfo=plus_three)
    assert tracker.get_requests() == 0
    with pytest.raises(ValueError):
        BudgetTracker(now=lambda: "today")


def test_p43_warning_is_logged_once_per_day_and_nothing_is_printed(caplog, capsys):
    tracker = BudgetTracker()
    with caplog.at_level(logging.WARNING, logger="VibeShield"):
        for _ in range(5):
            with pytest.raises(VibeShieldBudgetError):
                tracker.track_request({"enabled": True, "max_daily_requests": 0})
    assert len([record for record in caplog.records if "BUDGET EXCEEDED" in record.getMessage()]) == 1
    assert capsys.readouterr().out == ""


def test_record_usage_rejects_unusable_values():
    tracker = create_budget_tracker({"enabled": True, "daily_dollar_limit": 10, "estimated_cost_per_token": 1})
    for tokens in (-1, float("nan"), float("inf"), "5", None, True):
        with pytest.raises(ValueError):
            tracker.record_usage(tokens)
    assert tracker.get_cost() == 0
    tracker.record_usage(1.5)
    assert tracker.get_cost() == 1.5
    with pytest.raises(ValueError):
        BudgetTracker().track_request()


# ── Usage extraction ───────────────────────────────────────────────────────

@pytest.mark.parametrize("body,expected", [
    ({"usage": {"total_tokens": 100}}, 100),
    ({"usage": {"total_tokens": 1000.5}}, 1000.5),
    ({"usage": {"input_tokens": 500000, "output_tokens": 500000}}, 1000000),
    ({"usage": {"prompt_tokens": 7, "completion_tokens": 5}}, 12),
    ({"usage": {"output_tokens": 9}}, 9),
    ({"usage": {"total_tokens": 10, "input_tokens": 500, "output_tokens": 500}}, 10),
    ({"usageMetadata": {"totalTokenCount": 42}}, 42),
    ({"usage": {"total_tokens": 0}}, 0),
    ({"usage": {"total_tokens": -5, "input_tokens": 3, "output_tokens": 4}}, 7),
    ({"usage": {"total_tokens": -1e9}}, None),
    ({"usage": {"total_tokens": "100"}}, None),
    ({"usage": {"total_tokens": True}}, None),
    ({"usage": {"total_tokens": float("inf")}}, None),
    ({"usage": {"total_tokens": float("nan")}}, None),
    ({"usage": None}, None),
    ({"usage": [100]}, None),
    ({"ok": True}, None),
    ({"usage": {"input_tokens": -1, "output_tokens": -1}}, None),
    ([1, 2], None),
    ("usage", None),
    (None, None),
])
def test_extract_token_usage(body, expected):
    assert extract_token_usage(body) == expected


def test_extract_token_usage_ignores_overflowing_json_numbers():
    assert extract_token_usage(json.loads('{"usage":{"total_tokens":1e999}}')) is None


# ── vibe_fetch ─────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_vibe_fetch_pass_through(upstream):
    budget = {"enabled": True, "max_daily_requests": 5}
    tracker = create_budget_tracker(budget)
    status, headers, body = await vibe_fetch(upstream.url, with_budget({**budget, "tracker": tracker}))
    assert status == 200
    assert body == b'{"ok": true}'
    assert tracker.get_requests() == 1
    assert upstream.calls == 1


@pytest.mark.asyncio
async def test_vibe_fetch_short_circuit_exceeded(upstream):
    options = with_budget({"enabled": True, "maxDailyRequests": 1})
    await vibe_fetch(upstream.url, options)
    with pytest.raises(VibeShieldBudgetError, match="VIBESHIELD BUDGET EXCEEDED"):
        await vibe_fetch(upstream.url, options)
    assert upstream.calls == 1


@pytest.mark.asyncio
async def test_vibe_fetch_dynamic_token_parsing(upstream):
    upstream.json({"usage": {"total_tokens": 100}})
    budget = {"enabled": True, "dailyDollarLimit": 10.00, "estimatedCostPerToken": 0.01}
    tracker = create_budget_tracker(budget)
    await vibe_fetch(upstream.url, with_budget({**budget, "tracker": tracker}))
    assert tracker.get_cost() == 1.00  # 100 * 0.01


@pytest.mark.asyncio
async def test_next_sequential_call_is_blocked_once_the_dollar_limit_is_spent(upstream):
    upstream.json({"usage": {"total_tokens": 1}})
    options = with_budget({"enabled": True, "daily_dollar_limit": 1, "estimated_cost_per_token": 1})
    await vibe_fetch(upstream.url, options)
    for _ in range(4):
        with pytest.raises(VibeShieldBudgetError):
            await vibe_fetch(upstream.url, options)
    assert upstream.calls == 1


@pytest.mark.asyncio
async def test_different_option_dicts_never_consume_each_others_quota(upstream):
    wide = with_budget({"enabled": True, "max_daily_requests": 1000})
    narrow = with_budget({"enabled": True, "max_daily_requests": 3})
    for _ in range(5):
        await vibe_fetch(upstream.url, wide)
    for _ in range(3):
        await vibe_fetch(upstream.url, narrow)
    with pytest.raises(VibeShieldBudgetError):
        await vibe_fetch(upstream.url, narrow)
    await vibe_fetch(upstream.url, wide)
    assert upstream.calls == 9
    # Süreç geneli izleyici, açıkça verilmedikçe kullanılmaz.
    assert global_budget_tracker.get_requests() == 0


def test_implicit_tracker_is_bound_to_the_dict_identity_and_the_registry_is_bounded(monkeypatch):
    first = {"enabled": True, "max_daily_requests": 1}
    equal_but_distinct = {"enabled": True, "max_daily_requests": 1}
    assert tracker_for_options(first) is tracker_for_options(first)
    assert tracker_for_options(first) is not tracker_for_options(equal_but_distinct)
    explicit = create_budget_tracker(first)
    assert tracker_for_options({**first, "tracker": explicit}) is explicit

    monkeypatch.setattr(budget_module, "MAX_IMPLICIT_TRACKERS", 8)
    kept = tracker_for_options(first)
    for _ in range(50):
        tracker_for_options({"enabled": True})
        assert tracker_for_options(first) is kept  # kullanılan sözlük listeden düşmez
    assert len(budget_module._implicit_trackers) <= 8


@pytest.mark.asyncio
async def test_parallel_calls_against_a_one_request_limit_make_exactly_one_upstream_call(upstream):
    upstream.delay = 0.02
    options = with_budget({"enabled": True, "max_daily_requests": 1})
    results = await asyncio.gather(*(vibe_fetch(upstream.url, options) for _ in range(30)), return_exceptions=True)
    assert len([result for result in results if not isinstance(result, Exception)]) == 1
    assert all(isinstance(result, VibeShieldBudgetError) for result in results if isinstance(result, Exception))
    assert upstream.calls == 1


@pytest.mark.asyncio
async def test_parallel_calls_against_a_one_dollar_limit_make_exactly_one_upstream_call(upstream):
    upstream.delay = 0.02
    upstream.json({"usage": {"total_tokens": 10}})
    budget = {"enabled": True, "daily_dollar_limit": 1, "estimated_cost_per_token": 1}
    tracker = create_budget_tracker(budget)
    options = with_budget({**budget, "tracker": tracker})
    results = await asyncio.gather(*(vibe_fetch(upstream.url, options) for _ in range(30)), return_exceptions=True)
    assert len([result for result in results if not isinstance(result, Exception)]) == 1
    assert upstream.calls == 1
    assert tracker.get_cost() == 10
    assert tracker.get_requests() == 1


@pytest.mark.asyncio
async def test_parallel_calls_at_one_dollar_each_against_five_dollars_make_exactly_five_calls(upstream):
    upstream.delay = 0.01
    upstream.json({"usage": {"input_tokens": 600, "output_tokens": 400}})
    budget = {"enabled": True, "daily_dollar_limit": 5, "estimated_cost_per_token": 0.001}
    tracker = create_budget_tracker(budget)
    options = with_budget({**budget, "tracker": tracker})
    results = await asyncio.gather(*(vibe_fetch(upstream.url, options) for _ in range(30)), return_exceptions=True)
    assert len([result for result in results if not isinstance(result, Exception)]) == 5
    assert upstream.calls == 5
    assert tracker.get_cost() == pytest.approx(5)


def test_reservations_hold_across_threads_and_event_loops(upstream):
    upstream.delay = 0.02
    upstream.json({"usage": {"total_tokens": 1}})
    budget = {"enabled": True, "daily_dollar_limit": 3, "estimated_cost_per_token": 1}
    tracker = create_budget_tracker(budget)
    options = with_budget({**budget, "tracker": tracker})
    outcomes = []

    def worker():
        async def calls():
            return await asyncio.gather(*(vibe_fetch(upstream.url, options) for _ in range(5)), return_exceptions=True)
        outcomes.extend(asyncio.run(calls()))

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert len(outcomes) == 20
    assert len([outcome for outcome in outcomes if not isinstance(outcome, Exception)]) == 3
    assert upstream.calls == 3
    assert tracker.get_cost() == 3


@pytest.mark.asyncio
async def test_usage_shapes_of_the_major_providers_are_counted(upstream):
    budget = {"enabled": True, "daily_dollar_limit": 1000, "estimated_cost_per_token": 1}
    tracker = create_budget_tracker(budget)
    for body in (
        {"usage": {"input_tokens": 2, "output_tokens": 3}},
        {"usage": {"prompt_tokens": 4, "completion_tokens": 6}},
        {"usageMetadata": {"totalTokenCount": 7}},
        {"usage": {"total_tokens": 8.5}},  # G-35 / P-43: float token counts
    ):
        upstream.json(body)
        await vibe_fetch(upstream.url, with_budget({**budget, "tracker": tracker}))
    assert tracker.get_cost() == 5 + 10 + 7 + 8.5


@pytest.mark.asyncio
async def test_negative_or_non_numeric_upstream_usage_never_reduces_the_spend(upstream):
    budget = {"enabled": True, "daily_dollar_limit": 1000, "estimated_cost_per_token": 1}
    tracker = create_budget_tracker(budget)
    tracker.record_usage(5)
    for body in ({"usage": {"total_tokens": -1e9}}, {"usage": {"total_tokens": "7"}}, {"usage": None}, {}, [1]):
        upstream.json(body)
        await vibe_fetch(upstream.url, with_budget({**budget, "tracker": tracker}))
    assert tracker.get_cost() == 5
    assert tracker.get_requests() == 5


@pytest.mark.asyncio
async def test_non_json_streaming_and_oversized_responses_are_not_parsed(upstream):
    budget = {"enabled": True, "daily_dollar_limit": 1000, "estimated_cost_per_token": 1}
    tracker = create_budget_tracker(budget)
    usage = json.dumps({"usage": {"total_tokens": 50}}).encode()
    huge = json.dumps({"usage": {"total_tokens": 50}, "padding": "x" * MAX_USAGE_BODY_BYTES}).encode()
    responses = [
        ("text/plain", usage),
        (None, usage),
        ("application/json", b"not json"),
        ("text/event-stream", b"data: " + usage + b"\n\n"),
        ("application/json", huge),
        ("application/json", b""),
        ("application/json", b"[" * 200000),
    ]
    for content_type, body in responses:
        upstream.respond = lambda c=content_type, b=body: (c, b)
        _status, _headers, received = await vibe_fetch(upstream.url, with_budget({**budget, "tracker": tracker}))
        assert received == body
    assert tracker.get_cost() == 0
    assert tracker.get_requests() == len(responses)


@pytest.mark.asyncio
async def test_record_usage_covers_streaming_responses(upstream):
    budget = {"enabled": True, "daily_dollar_limit": 1, "estimated_cost_per_token": 0.5}
    tracker = create_budget_tracker(budget)
    options = with_budget({**budget, "tracker": tracker})
    upstream.respond = lambda: ("text/event-stream", b"data: {}\n\n")
    await vibe_fetch(upstream.url, options)
    tracker.record_usage(2)  # akış bittiğinde çağıranın bildirdiği kullanım
    with pytest.raises(VibeShieldBudgetError):
        await vibe_fetch(upstream.url, options)
    assert upstream.calls == 1


@pytest.mark.asyncio
async def test_a_call_that_never_reached_the_upstream_does_not_use_the_request_budget(upstream):
    budget = {"enabled": True, "max_daily_requests": 1}
    tracker = create_budget_tracker(budget)
    with pytest.raises(VibeShieldSSRFError):
        await vibe_fetch(upstream.url, {"budget": {**budget, "tracker": tracker}})

    def failing_lookup(hostname):
        raise OSError("no such host")

    with pytest.raises(VibeShieldSSRFError):
        await vibe_fetch("http://api.example/", {"budget": {**budget, "tracker": tracker}, "ssrf": {"lookup": failing_lookup}})
    assert tracker.get_requests() == 0
    await vibe_fetch(upstream.url, with_budget({**budget, "tracker": tracker}))
    assert tracker.get_requests() == 1


@pytest.mark.asyncio
async def test_disabled_budget_neither_counts_nor_blocks(upstream):
    budget = {"enabled": False, "max_daily_requests": 0}
    tracker = create_budget_tracker(budget)
    await vibe_fetch(upstream.url, with_budget({**budget, "tracker": tracker}))
    assert tracker.get_requests() == 0
    assert upstream.calls == 1


@pytest.mark.asyncio
async def test_e2_showcase_budget_section_is_deterministic_and_labels_only_budget_blocks(capsys):
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parents[1] / "scripts" / "showcase.py"
    spec = importlib.util.spec_from_file_location("vibeshield_showcase", path)
    showcase = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(showcase)
    for _ in range(2):  # a second run gives the same result: no process-wide state
        await showcase.run_budget_showcase()
        output = capsys.readouterr().out
        assert "Summary: 5 calls succeeded, 5 calls blocked by the budget, 0 failed." in output
        assert output.count("Success (HTTP 200, under budget)") == 5
        assert output.count("Blocked: [VIBESHIELD BUDGET EXCEEDED]") == 5
        assert "Connection refused" not in output and "Failed (not a budget block)" not in output
        assert "SSRF check (default policy): [VibeShield] SSRF Protection: URL blocked." in output
