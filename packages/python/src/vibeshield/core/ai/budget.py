"""
VibeBudgeter: daily request and cost limits for outbound API calls.

Counters live in memory, in this process: they are not shared between workers or instances and they
start from zero after a restart.
"""

import asyncio
import logging
import math
import threading
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

logger = logging.getLogger("VibeShield")

BUDGET_EXCEEDED_MESSAGE = "[VIBESHIELD BUDGET EXCEEDED] External API calls blocked to prevent unexpected cloud bills."

# snake_case is the Python spelling; the camelCase names are accepted for compatibility.
_OPTION_ALIASES: Dict[str, str] = {
    "enabled": "enabled",
    "tracker": "tracker",
    "max_daily_requests": "max_daily_requests",
    "maxDailyRequests": "max_daily_requests",
    "daily_dollar_limit": "daily_dollar_limit",
    "dailyDollarLimit": "daily_dollar_limit",
    "estimated_cost_per_token": "estimated_cost_per_token",
    "estimatedCostPerToken": "estimated_cost_per_token",
}

# Kimliğe göre tutulan izleyici sayısının üst sınırı (dict zayıf referans alamadığı için güçlü referans tutulur).
MAX_IMPLICIT_TRACKERS = 1024


class VibeShieldBudgetError(Exception):
    """Raised when a daily request or dollar limit is reached."""

    def __init__(self) -> None:
        super().__init__(BUDGET_EXCEEDED_MESSAGE)


@dataclass(frozen=True)
class BudgetSettings:
    """Validated budget options."""

    enabled: bool
    max_daily_requests: Optional[int] = None
    daily_dollar_limit: Optional[float] = None
    estimated_cost_per_token: Optional[float] = None
    tracker: Optional["BudgetTracker"] = None


def _is_usable_number(value: Any) -> bool:
    # bool, int'in alt sınıfıdır; True'nun 1 jeton sayılmasını istemiyoruz.
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0


def validate_budget_options(options: Any) -> BudgetSettings:
    """
    Validates budget options. Called on every use, so a wrong value is reported instead of silently
    turning the limit off.

    Raises:
        ValueError: For a non-dict, an unknown key, a key given in both spellings, a non-bool ``enabled``,
            a negative / NaN / infinite number, a non-integer ``max_daily_requests``, or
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
        max_daily_requests=None if max_daily_requests is None else int(max_daily_requests),
        daily_dollar_limit=daily_dollar_limit,
        estimated_cost_per_token=estimated_cost_per_token,
        tracker=tracker,
    )


def _sum_usable(*values: Any) -> Optional[float]:
    usable = [value for value in values if _is_usable_number(value)]
    return sum(usable) if usable else None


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
        # Reserved cost of every call that is still in flight.
        self._pending: Dict[object, float] = {}
        # Highest cost one call has produced so far; None until the first call has settled.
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

        With a dollar limit, the cost of calls that are still in flight is reserved at the highest
        per-call cost seen so far; until one call has settled, calls run one at a time. A call therefore
        waits (instead of being let through) while the calls in flight could still use up the budget.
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
                must_wait = limit is not None and bool(self._pending) and (
                    self._cost_estimate is None or self._current_cost + sum(self._pending.values()) >= limit
                )
                if not must_wait:
                    key = object()
                    self._requests += 1
                    self._pending[key] = self._cost_estimate or 0.0
                    return BudgetReservation(self, key, settings, self._current_day)
                loop = asyncio.get_running_loop()
                future: "asyncio.Future[None]" = loop.create_future()
                self._waiters.append((loop, future))
            await future

    def _finish(self, reservation: BudgetReservation, tokens: Optional[float], released: bool) -> None:
        with self._lock:
            if self._pending.pop(reservation._key, None) is None:
                return
            self._reset_if_needed()
            settings = reservation._settings
            if released:
                if self._current_day == reservation._day and self._requests > 0:
                    self._requests -= 1
            else:
                rate = settings.estimated_cost_per_token if settings is not None else None
                cost = tokens * rate if _is_usable_number(tokens) and rate is not None else 0.0
                self._current_cost += cost
                self._cost_estimate = max(self._cost_estimate or 0.0, cost)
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
        with self._lock:
            self._reset_if_needed()
            cost = tokens * settings.estimated_cost_per_token
            self._current_cost += cost
            self._cost_estimate = max(self._cost_estimate or 0.0, cost)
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


_implicit_trackers: "OrderedDict[int, Tuple[Mapping[str, Any], BudgetTracker]]" = OrderedDict()
_implicit_lock = threading.Lock()


def tracker_for_options(options: Mapping[str, Any]) -> BudgetTracker:
    """
    The tracker a budget options dict draws from: ``options["tracker"]`` when given, otherwise one tracker
    per dict object (by identity), so two different dicts never consume each other's quota.

    A dict cannot be weakly referenced, so the registry keeps the most recently used dicts alive
    (bounded); pass an explicit ``tracker`` when budgets are created dynamically.
    """
    settings = validate_budget_options(options)
    if settings.tracker is not None:
        return settings.tracker
    with _implicit_lock:
        entry = _implicit_trackers.get(id(options))
        if entry is not None and entry[0] is options:
            _implicit_trackers.move_to_end(id(options))
            return entry[1]
        tracker = BudgetTracker()
        _implicit_trackers[id(options)] = (options, tracker)
        while len(_implicit_trackers) > MAX_IMPLICIT_TRACKERS:
            _implicit_trackers.popitem(last=False)
        return tracker


# A process-wide tracker for explicit use (budget={"tracker": global_budget_tracker, ...}).
# vibe_fetch does not use it unless it is passed in.
global_budget_tracker = BudgetTracker()
