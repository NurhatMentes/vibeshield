"""
VibeBudgeter: daily request and cost limits for outbound API calls.

Counters live in memory, in this process: they are not shared between workers or instances and they
start from zero after a restart.
"""

import asyncio
import logging
import math
import sys
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

logger = logging.getLogger("VibeShield")

BUDGET_EXCEEDED_MESSAGE = "[VIBESHIELD BUDGET EXCEEDED] External API calls blocked to prevent unexpected cloud bills."

# snake_case is the Python spelling; the camelCase names are accepted for compatibility.
_OPTION_ALIASES: Dict[str, str] = {
    "enabled": "enabled",
    "name": "name",
    "tracker": "tracker",
    "max_daily_requests": "max_daily_requests",
    "maxDailyRequests": "max_daily_requests",
    "daily_dollar_limit": "daily_dollar_limit",
    "dailyDollarLimit": "daily_dollar_limit",
    "estimated_cost_per_token": "estimated_cost_per_token",
    "estimatedCostPerToken": "estimated_cost_per_token",
}

# Most distinct budgets (by ``name`` or by limit values) the implicit registry holds.
MAX_IMPLICIT_BUDGETS = 1024
MAX_BUDGET_NAME_LENGTH = 200


class VibeShieldBudgetError(Exception):
    """Raised when a daily request or dollar limit is reached."""

    def __init__(self) -> None:
        super().__init__(BUDGET_EXCEEDED_MESSAGE)


@dataclass(frozen=True)
class BudgetSettings:
    """Validated budget options."""

    enabled: bool
    name: Optional[str] = None
    max_daily_requests: Optional[int] = None
    daily_dollar_limit: Optional[float] = None
    estimated_cost_per_token: Optional[float] = None
    tracker: Optional["BudgetTracker"] = None


def _is_usable_number(value: Any) -> bool:
    # bool, int'in alt sınıfıdır; True'nun 1 jeton sayılmasını istemiyoruz.
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    if isinstance(value, int):
        # Çok büyük tamsayılar float'a çevrilirken OverflowError verir; JSON'daki 400 haneli bir sayı
        # yanıtı düşürmemeli. Karşılaştırma taşma yapmaz.
        return 0 <= value <= sys.float_info.max
    return math.isfinite(value) and value >= 0


def _cost_of(tokens: Any, rate: Optional[float]) -> Optional[float]:
    """Cost of ``tokens``, or None when the value is unusable or no price is configured."""
    if rate is None or not _is_usable_number(tokens):
        return None
    cost = float(tokens) * float(rate)
    return cost if math.isfinite(cost) else None


def validate_budget_options(options: Any) -> BudgetSettings:
    """
    Validates budget options. Called on every use, so a wrong value is reported instead of silently
    turning the limit off.

    Raises:
        ValueError: For a non-dict, an unknown key, a key given in both spellings, a non-bool ``enabled``,
            an empty or over-long ``name``, a negative / NaN / infinite or out-of-range number, a non-integer ``max_daily_requests``, or
            ``daily_dollar_limit`` without ``estimated_cost_per_token``.
    """
    if not isinstance(options, Mapping):
        raise ValueError("[VibeShield] budget options must be a dict")
    values: Dict[str, Any] = {}
    for key, value in options.items():
        name = _OPTION_ALIASES.get(key) if isinstance(key, str) else None
        if name is None:
            raise ValueError(f"[VibeShield] Unknown budget option: {key}")
        if name in values:
            raise ValueError(f"[VibeShield] budget option {name} is given twice (snake_case and camelCase)")
        values[name] = value
    if not isinstance(values.get("enabled"), bool):
        raise ValueError("[VibeShield] budget.enabled must be a bool")
    name = values.get("name")
    if name is not None and (not isinstance(name, str) or name == "" or len(name) > MAX_BUDGET_NAME_LENGTH):
        raise ValueError(f"[VibeShield] budget.name must be a non-empty string of at most {MAX_BUDGET_NAME_LENGTH} characters")
    max_daily_requests = values.get("max_daily_requests")
    if max_daily_requests is not None and not (
        _is_usable_number(max_daily_requests) and float(max_daily_requests).is_integer()
    ):
        raise ValueError("[VibeShield] budget.max_daily_requests must be a non-negative integer")
    daily_dollar_limit = values.get("daily_dollar_limit")
    if daily_dollar_limit is not None and not _is_usable_number(daily_dollar_limit):
        raise ValueError("[VibeShield] budget.daily_dollar_limit must be a finite, non-negative number")
    estimated_cost_per_token = values.get("estimated_cost_per_token")
    if estimated_cost_per_token is not None and not _is_usable_number(estimated_cost_per_token):
        raise ValueError("[VibeShield] budget.estimated_cost_per_token must be a finite, non-negative number")
    if daily_dollar_limit is not None and estimated_cost_per_token is None:
        raise ValueError("[VibeShield] budget.daily_dollar_limit requires budget.estimated_cost_per_token")
    tracker = values.get("tracker")
    if tracker is not None and not isinstance(tracker, BudgetTracker):
        raise ValueError("[VibeShield] budget.tracker must be a BudgetTracker")
    return BudgetSettings(
        enabled=values["enabled"],
        name=name,
        max_daily_requests=None if max_daily_requests is None else int(max_daily_requests),
        daily_dollar_limit=None if daily_dollar_limit is None else float(daily_dollar_limit),
        estimated_cost_per_token=None if estimated_cost_per_token is None else float(estimated_cost_per_token),
        tracker=tracker,
    )


def _sum_usable(*values: Any) -> Optional[float]:
    usable = [value for value in values if _is_usable_number(value)]
    total = sum(usable) if usable else None
    # İki büyük değerin toplamı aralık dışına taşabilir.
    return total if _is_usable_number(total) else None


def extract_token_usage(data: Any) -> Optional[float]:
    """
    Reads the token count from a parsed LLM response body. Supported shapes:
    ``usage.total_tokens``, ``usage.input_tokens + usage.output_tokens``,
    ``usage.prompt_tokens + usage.completion_tokens``, ``usageMetadata.totalTokenCount``.
    A negative, non-finite or non-numeric value is ignored.

    Returns:
        The token count, or None when the body reports no usable usage.
    """
    if not isinstance(data, dict):
        return None
    usage = data.get("usage")
    if isinstance(usage, dict):
        if _is_usable_number(usage.get("total_tokens")):
            return usage["total_tokens"]
        tokens = _sum_usable(usage.get("input_tokens"), usage.get("output_tokens"))
        if tokens is None:
            tokens = _sum_usable(usage.get("prompt_tokens"), usage.get("completion_tokens"))
        if tokens is not None:
            return tokens
    metadata = data.get("usageMetadata")
    if isinstance(metadata, dict) and _is_usable_number(metadata.get("totalTokenCount")):
        return metadata["totalTokenCount"]
    return None


class BudgetReservation:
    """A slot held by one in-flight call. Call exactly one of ``settle`` / ``release``; later calls are ignored."""

    def __init__(self, tracker: Optional["BudgetTracker"], key: Optional[object], settings: Optional[BudgetSettings], day: str):
        self._tracker = tracker
        self._key = key
        self._settings = settings
        self._day = day

    def settle(self, tokens: Optional[float] = None) -> None:
        """Records the tokens the call used (omit when unknown) and frees the slot."""
        if self._tracker is not None:
            self._tracker._finish(self, tokens, released=False)

    def release(self) -> None:
        """Frees the slot and gives the request back: the call never reached the upstream service."""
        if self._tracker is not None:
            self._tracker._finish(self, None, released=True)


_NOOP_RESERVATION = BudgetReservation(None, None, None, "")


class BudgetTracker:
    """Daily request and cost counters for one budget. Safe to use from several threads and event loops."""

    def __init__(self, options: Optional[Mapping[str, Any]] = None, *, now: Optional[Callable[[], datetime]] = None):
        if options is not None:
            validate_budget_options(options)
        if now is not None and not callable(now):
            raise ValueError("[VibeShield] budget clock must be callable")
        self._bound_options = options
        self._now = now or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self._requests = 0
        self._current_cost = 0.0
        self._current_day = self._today()
        self._warned_day: Optional[str] = None
        # Calls that are still in flight. Each one is reserved at ``_cost_estimate``.
        self._pending: set = set()
        # Highest cost one call has really produced today (never above the limit); None until a call with
        # known, non-zero usage has settled. A call with unknown usage never sets or lowers it.
        self._cost_estimate: Optional[float] = None
        self._waiters: List[Tuple[asyncio.AbstractEventLoop, "asyncio.Future[None]"]] = []

    def _today(self) -> str:
        """Full UTC date, so the counters also reset when only the month or year changes."""
        moment = self._now()
        if not isinstance(moment, datetime):
            raise ValueError("[VibeShield] budget clock must return a datetime")
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc).strftime("%Y-%m-%d")

    def _reset_if_needed(self) -> None:
        today = self._today()
        if self._current_day != today:
            self._requests = 0
            self._current_cost = 0.0
            self._current_day = today
            # Dünün en pahalı çağrısı bugünü sonsuza dek tek sıraya sokmasın.
            self._cost_estimate = None

    def _add_cost(self, cost: float, limit: Optional[float]) -> None:
        """Adds a known cost to today's spend and raises the per-call estimate."""
        self._current_cost += cost
        if cost > 0:
            self._cost_estimate = max(self._cost_estimate or 0.0, cost if limit is None else min(cost, limit))

    def _resolve(self, options: Optional[Mapping[str, Any]]) -> BudgetSettings:
        resolved = options if options is not None else self._bound_options
        if resolved is None:
            raise ValueError("[VibeShield] budget options are required: this tracker is not bound to any")
        return validate_budget_options(resolved)

    def _exceeded(self) -> VibeShieldBudgetError:
        # Günde bir kez uyar: engellenen her çağrıda log basmak log taşmasına yol açar.
        if self._warned_day != self._current_day:
            self._warned_day = self._current_day
            logger.warning(BUDGET_EXCEEDED_MESSAGE)
        return VibeShieldBudgetError()

    def _wake_waiters(self) -> None:
        waiters, self._waiters = self._waiters, []
        for loop, future in waiters:
            def wake(target: "asyncio.Future[None]" = future) -> None:
                if not target.done():
                    target.set_result(None)
            try:
                loop.call_soon_threadsafe(wake)
            except RuntimeError:
                pass  # olay döngüsü kapanmış; bekleyen de artık yok

    def _check_limits(self, settings: BudgetSettings) -> None:
        if settings.max_daily_requests is not None and self._requests >= settings.max_daily_requests:
            raise self._exceeded()
        if settings.daily_dollar_limit is not None and self._current_cost >= settings.daily_dollar_limit:
            raise self._exceeded()

    def track_request(self, options: Optional[Mapping[str, Any]] = None) -> None:
        """
        Checks both limits and counts the request without reserving anything.
        Prefer ``acquire`` when calls run concurrently and a dollar limit is set.

        Raises:
            VibeShieldBudgetError: When a limit is reached.
        """
        settings = self._resolve(options)
        if not settings.enabled:
            return
        with self._lock:
            self._reset_if_needed()
            self._check_limits(settings)
            self._requests += 1

    async def acquire(self, options: Optional[Mapping[str, Any]] = None) -> BudgetReservation:
        """
        Reserves a slot for one upstream call and returns once the call may start.

        With a dollar limit, every call in flight is reserved at the highest per-call cost seen today.
        Until a call with known usage has settled, calls run one at a time: a call whose usage is unknown
        (an error response, a stream, a body without usage) does not open the gate. A call therefore waits
        (instead of being let through) while the calls in flight could still use up the budget, so at most
        ``ceil(remaining / highest cost seen)`` calls are in flight.
        Always finish with ``reservation.settle(tokens)`` or ``reservation.release()``.

        Raises:
            VibeShieldBudgetError: When a limit is reached.
        """
        while True:
            settings = self._resolve(options)
            if not settings.enabled:
                return _NOOP_RESERVATION
            with self._lock:
                self._reset_if_needed()
                self._check_limits(settings)
                limit = settings.daily_dollar_limit
                # Fiyat 0 ise limit hiçbir zaman dolmaz; bekletmenin anlamı yok.
                priced = (settings.estimated_cost_per_token or 0) > 0
                must_wait = limit is not None and priced and bool(self._pending) and (
                    self._cost_estimate is None or self._current_cost + len(self._pending) * self._cost_estimate >= limit
                )
                if not must_wait:
                    key = object()
                    self._requests += 1
                    self._pending.add(key)
                    return BudgetReservation(self, key, settings, self._current_day)
                loop = asyncio.get_running_loop()
                future: "asyncio.Future[None]" = loop.create_future()
                self._waiters.append((loop, future))
            await future

    def _finish(self, reservation: BudgetReservation, tokens: Optional[float], released: bool) -> None:
        with self._lock:
            if reservation._key not in self._pending:
                return
            self._pending.discard(reservation._key)
            self._reset_if_needed()
            settings = reservation._settings
            if released:
                if self._current_day == reservation._day and self._requests > 0:
                    self._requests -= 1
            elif settings is not None:
                # Kullanımı bilinmeyen çağrı harcamaya da tahmine de dokunmaz.
                cost = _cost_of(tokens, settings.estimated_cost_per_token)
                if cost is not None:
                    self._add_cost(cost, settings.daily_dollar_limit)
            self._wake_waiters()

    def record_usage(self, tokens: float, options: Optional[Mapping[str, Any]] = None) -> None:
        """
        Adds the cost of ``tokens`` to today's spend. Call it yourself for responses ``vibe_fetch`` cannot
        read: streaming (``text/event-stream``), non-JSON or larger than 1 MiB.

        Raises:
            ValueError: When ``tokens`` is not a finite, non-negative number.
        """
        settings = self._resolve(options)
        if not _is_usable_number(tokens):
            raise ValueError("[VibeShield] tokens must be a finite, non-negative number")
        if not settings.enabled or settings.estimated_cost_per_token is None:
            return
        cost = _cost_of(tokens, settings.estimated_cost_per_token)
        if cost is None:
            raise ValueError("[VibeShield] tokens must be a finite, non-negative number")
        with self._lock:
            self._reset_if_needed()
            self._add_cost(cost, settings.daily_dollar_limit)
            self._wake_waiters()

    def track_cost(self, options: Mapping[str, Any], tokens: float) -> None:
        """Same as ``record_usage(tokens, options)``; kept for existing callers."""
        self.record_usage(tokens, options)

    def get_cost(self) -> float:
        with self._lock:
            self._reset_if_needed()
            return self._current_cost

    def get_requests(self) -> int:
        with self._lock:
            self._reset_if_needed()
            return self._requests

    def reset(self) -> None:
        """Clears the counters. Calls that are still in flight keep their reservation."""
        with self._lock:
            self._requests = 0
            self._current_cost = 0.0
            self._cost_estimate = None
            self._warned_day = None
            self._wake_waiters()

    def reset_for_test(self) -> None:
        """Deprecated alias of ``reset()``."""
        self.reset()


# Eski sınıf adı; mevcut içe aktarmalar bozulmasın.
GlobalBudgetTracker = BudgetTracker


def create_budget_tracker(options: Mapping[str, Any], *, now: Optional[Callable[[], datetime]] = None) -> BudgetTracker:
    """
    Creates a tracker bound to ``options``. Pass it as ``budget["tracker"]`` to every call that must draw
    from this budget, and use ``tracker.record_usage(tokens)`` for streaming responses.
    """
    if options is None:
        raise ValueError("[VibeShield] budget options must be a dict")
    return BudgetTracker(options, now=now)


_implicit_trackers: Dict[str, BudgetTracker] = {}
_implicit_lock = threading.Lock()


def _budget_key(settings: BudgetSettings) -> str:
    """Registry key of a budget: its ``name``, otherwise its limit values."""
    if settings.name is not None:
        return f"name:{settings.name}"
    parts = (settings.max_daily_requests, settings.daily_dollar_limit, settings.estimated_cost_per_token)
    return "limits:" + "|".join("-" if part is None else repr(part) for part in parts)


def tracker_for_options(options: Mapping[str, Any]) -> BudgetTracker:
    """
    The tracker a budget draws from: ``options["tracker"]`` when given, otherwise the tracker registered
    for the budget's key. The key is ``options["name"]``, or the limit values when no name is given, so the
    same budget written inline in every call keeps one set of counters, budgets with different limits or
    names never consume each other's quota, and ``name`` separates budgets that have identical limits.

    Trackers are never evicted (an evicted tracker would silently reset a live budget).

    Raises:
        ValueError: When more than ``MAX_IMPLICIT_BUDGETS`` distinct budgets have been created this way.
    """
    settings = validate_budget_options(options)
    if settings.tracker is not None:
        return settings.tracker
    key = _budget_key(settings)
    with _implicit_lock:
        tracker = _implicit_trackers.get(key)
        if tracker is None:
            if len(_implicit_trackers) >= MAX_IMPLICIT_BUDGETS:
                raise ValueError(
                    f"[VibeShield] More than {MAX_IMPLICIT_BUDGETS} distinct budgets (by name or limit values). "
                    "Create trackers with create_budget_tracker() and pass them as budget['tracker'] instead."
                )
            tracker = BudgetTracker()
            _implicit_trackers[key] = tracker
        return tracker


def reset_budget_registry() -> None:
    """Forgets every implicitly created tracker. Meant for test isolation."""
    with _implicit_lock:
        _implicit_trackers.clear()


# A process-wide tracker for explicit use (budget={"tracker": global_budget_tracker, ...}).
# vibe_fetch does not use it unless it is passed in.
global_budget_tracker = BudgetTracker()
