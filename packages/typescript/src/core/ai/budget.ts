import type { BudgetOptions, BudgetReservation, BudgetTrackerLike } from '../../types/index.js';

const BUDGET_EXCEEDED_MESSAGE = '[VIBESHIELD BUDGET EXCEEDED] External API calls blocked to prevent unexpected cloud bills.';
const BUDGET_OPTION_KEYS: ReadonlySet<string> = new Set(['enabled', 'maxDailyRequests', 'estimatedCostPerToken', 'dailyDollarLimit', 'tracker']);

/** Thrown when a daily request or dollar limit is reached. */
export class VibeShieldBudgetError extends Error {
  constructor() {
    super(BUDGET_EXCEEDED_MESSAGE);
    this.name = 'VibeShieldBudgetError';
    Object.setPrototypeOf(this, VibeShieldBudgetError.prototype);
  }
}

export interface BudgetTrackerConfig {
  /** Options the tracker is bound to; calls without an `options` argument use them. */
  options?: BudgetOptions;
  /** Clock, in milliseconds since the epoch or as a `Date`. Defaults to `Date.now`. Meant for tests. */
  now?: () => number | Date;
}

function isUsableNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

/**
 * Validates budget options. Called on every use, so a wrong value is reported instead of silently
 * turning the limit off.
 *
 * @throws {TypeError} For a non-object, an unknown key, a non-boolean `enabled`, a negative / NaN / infinite
 * number, a non-integer `maxDailyRequests`, or `dailyDollarLimit` without `estimatedCostPerToken`.
 */
export function validateBudgetOptions(options: BudgetOptions): BudgetOptions {
  if (typeof options !== 'object' || options === null || Array.isArray(options)) {
    throw new TypeError('[VibeShield] budget options must be an object');
  }
  for (const key of Object.keys(options)) {
    if (!BUDGET_OPTION_KEYS.has(key)) throw new TypeError(`[VibeShield] Unknown budget option: ${key}`);
  }
  if (typeof options.enabled !== 'boolean') throw new TypeError('[VibeShield] budget.enabled must be a boolean');
  if (options.maxDailyRequests !== undefined && !(isUsableNumber(options.maxDailyRequests) && Number.isInteger(options.maxDailyRequests))) {
    throw new TypeError('[VibeShield] budget.maxDailyRequests must be a non-negative integer');
  }
  if (options.dailyDollarLimit !== undefined && !isUsableNumber(options.dailyDollarLimit)) {
    throw new TypeError('[VibeShield] budget.dailyDollarLimit must be a finite, non-negative number');
  }
  if (options.estimatedCostPerToken !== undefined && !isUsableNumber(options.estimatedCostPerToken)) {
    throw new TypeError('[VibeShield] budget.estimatedCostPerToken must be a finite, non-negative number');
  }
  if (options.dailyDollarLimit !== undefined && options.estimatedCostPerToken === undefined) {
    throw new TypeError('[VibeShield] budget.dailyDollarLimit requires budget.estimatedCostPerToken');
  }
  if (options.tracker !== undefined && (typeof options.tracker !== 'object' || options.tracker === null
    || typeof options.tracker.acquire !== 'function' || typeof options.tracker.recordUsage !== 'function')) {
    throw new TypeError('[VibeShield] budget.tracker must be a BudgetTracker');
  }
  return options;
}

function sumUsable(...values: unknown[]): number | null {
  const usable = values.filter(isUsableNumber);
  return usable.length === 0 ? null : usable.reduce((total, value) => total + value, 0);
}

/**
 * Reads the token count from a parsed LLM response body. Supported shapes:
 * `usage.total_tokens`, `usage.input_tokens + usage.output_tokens`,
 * `usage.prompt_tokens + usage.completion_tokens`, `usageMetadata.totalTokenCount`.
 * A negative, non-finite or non-numeric value is ignored.
 *
 * @returns The token count, or null when the body reports no usable usage.
 */
export function extractTokenUsage(data: unknown): number | null {
  if (typeof data !== 'object' || data === null) return null;
  const body = data as Record<string, unknown>;
  const usage = body.usage;
  if (typeof usage === 'object' && usage !== null) {
    const fields = usage as Record<string, unknown>;
    if (isUsableNumber(fields.total_tokens)) return fields.total_tokens;
    const tokens = sumUsable(fields.input_tokens, fields.output_tokens) ?? sumUsable(fields.prompt_tokens, fields.completion_tokens);
    if (tokens !== null) return tokens;
  }
  const metadata = body.usageMetadata;
  if (typeof metadata === 'object' && metadata !== null) {
    const total = (metadata as Record<string, unknown>).totalTokenCount;
    if (isUsableNumber(total)) return total;
  }
  return null;
}

const NOOP_RESERVATION: BudgetReservation = Object.freeze({ settle: () => undefined, release: () => undefined });

/**
 * Daily request and cost counters for one budget.
 *
 * Counters live in memory, in this process: they are not shared between workers or instances and
 * they start from zero after a restart.
 */
export class BudgetTracker implements BudgetTrackerLike {
  private readonly boundOptions?: BudgetOptions;
  private readonly now: () => number | Date;
  private requests = 0;
  private currentCost = 0;
  private currentDay: string;
  private warnedDay: string | null = null;
  /** Reserved cost of every call that is still in flight. */
  private readonly pending = new Map<symbol, number>();
  /** Highest cost one call has produced so far; undefined until the first call has settled. */
  private costEstimate: number | undefined;
  private readonly waiters = new Set<() => void>();

  constructor(config: BudgetTrackerConfig = {}) {
    if (config.options !== undefined) validateBudgetOptions(config.options);
    if (config.now !== undefined && typeof config.now !== 'function') throw new TypeError('[VibeShield] budget clock must be a function');
    this.boundOptions = config.options;
    this.now = config.now ?? Date.now;
    this.currentDay = this.today();
  }

  /** Full UTC date (`YYYY-MM-DD`), so the counters also reset when only the month or year changes. */
  private today(): string {
    const time = new Date(this.now());
    if (Number.isNaN(time.getTime())) throw new TypeError('[VibeShield] budget clock returned an invalid time');
    return time.toISOString().slice(0, 10);
  }

  private resetIfNeeded(): void {
    const today = this.today();
    if (this.currentDay !== today) {
      this.requests = 0;
      this.currentCost = 0;
      this.currentDay = today;
    }
  }

  private resolveOptions(options?: BudgetOptions): BudgetOptions {
    const resolved = options ?? this.boundOptions;
    if (resolved === undefined) throw new TypeError('[VibeShield] budget options are required: this tracker is not bound to any');
    return validateBudgetOptions(resolved);
  }

  private exceeded(): VibeShieldBudgetError {
    // Günde bir kez uyar: engellenen her çağrıda log basmak log taşmasına yol açar.
    if (this.warnedDay !== this.currentDay) {
      this.warnedDay = this.currentDay;
      console.warn(`\n⚠️ ${BUDGET_EXCEEDED_MESSAGE}\n`);
    }
    return new VibeShieldBudgetError();
  }

  private reservedCost(): number {
    let total = 0;
    for (const amount of this.pending.values()) total += amount;
    return total;
  }

  private wakeWaiters(): void {
    const waiters = [...this.waiters];
    this.waiters.clear();
    for (const wake of waiters) wake();
  }

  private waitForSettlement(signal?: AbortSignal): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      const onAbort = (): void => {
        this.waiters.delete(wake);
        reject(signal?.reason ?? new Error('[VibeShield] budget wait aborted'));
      };
      const wake = (): void => {
        signal?.removeEventListener('abort', onAbort);
        resolve();
      };
      if (signal?.aborted) {
        onAbort();
        return;
      }
      this.waiters.add(wake);
      signal?.addEventListener('abort', onAbort, { once: true });
    });
  }

  /**
   * Checks both limits and counts the request without reserving anything.
   * Prefer `acquire` when calls run concurrently and a dollar limit is set.
   *
   * @throws {VibeShieldBudgetError} When a limit is reached.
   */
  public trackRequest(options?: BudgetOptions): void {
    const resolved = this.resolveOptions(options);
    if (!resolved.enabled) return;
    this.resetIfNeeded();
    if (resolved.maxDailyRequests !== undefined && this.requests >= resolved.maxDailyRequests) throw this.exceeded();
    if (resolved.dailyDollarLimit !== undefined && this.currentCost >= resolved.dailyDollarLimit) throw this.exceeded();
    this.requests++;
  }

  /**
   * Reserves a slot for one upstream call and resolves once the call may start.
   *
   * With a dollar limit, the cost of calls that are still in flight is reserved at the highest
   * per-call cost seen so far; until one call has settled, calls run one at a time. A call therefore
   * waits (instead of being let through) while the calls in flight could still use up the budget.
   * Always finish with `reservation.settle(tokens)` or `reservation.release()`.
   *
   * @throws {VibeShieldBudgetError} When a limit is reached.
   */
  public async acquire(options?: BudgetOptions, signal?: AbortSignal): Promise<BudgetReservation> {
    for (;;) {
      const resolved = this.resolveOptions(options);
      if (!resolved.enabled) return NOOP_RESERVATION;
      this.resetIfNeeded();
      if (resolved.maxDailyRequests !== undefined && this.requests >= resolved.maxDailyRequests) throw this.exceeded();
      const limit = resolved.dailyDollarLimit;
      if (limit !== undefined) {
        if (this.currentCost >= limit) throw this.exceeded();
        const mustWait = this.pending.size > 0 && (this.costEstimate === undefined || this.currentCost + this.reservedCost() >= limit);
        if (mustWait) {
          await this.waitForSettlement(signal);
          continue;
        }
      }
      return this.reserve(resolved);
    }
  }

  private reserve(options: BudgetOptions): BudgetReservation {
    const id = Symbol('reservation');
    const day = this.currentDay;
    this.requests++;
    this.pending.set(id, this.costEstimate ?? 0);
    const finish = (): boolean => {
      const open = this.pending.delete(id);
      return open;
    };
    return {
      settle: (tokens?: number): void => {
        if (!finish()) return;
        const cost = isUsableNumber(tokens) && options.estimatedCostPerToken !== undefined ? tokens * options.estimatedCostPerToken : 0;
        this.resetIfNeeded();
        this.currentCost += cost;
        this.costEstimate = Math.max(this.costEstimate ?? 0, cost);
        this.wakeWaiters();
      },
      release: (): void => {
        if (!finish()) return;
        this.resetIfNeeded();
        if (this.currentDay === day && this.requests > 0) this.requests--;
        this.wakeWaiters();
      },
    };
  }

  /**
   * Adds the cost of `tokens` to today's spend. Call it yourself for responses `vibeFetch` cannot
   * read: streaming (`text/event-stream`), non-JSON or larger than 1 MiB.
   *
   * @throws {TypeError} When `tokens` is not a finite, non-negative number.
   */
  public recordUsage(tokens: number, options?: BudgetOptions): void {
    const resolved = this.resolveOptions(options);
    if (!isUsableNumber(tokens)) throw new TypeError('[VibeShield] tokens must be a finite, non-negative number');
    if (!resolved.enabled || resolved.estimatedCostPerToken === undefined) return;
    this.resetIfNeeded();
    const cost = tokens * resolved.estimatedCostPerToken;
    this.currentCost += cost;
    this.costEstimate = Math.max(this.costEstimate ?? 0, cost);
    this.wakeWaiters();
  }

  /** Same as `recordUsage(tokens, options)`; kept for existing callers. */
  public trackCost(options: BudgetOptions, tokens: number): void {
    this.recordUsage(tokens, options);
  }

  public getCost(): number {
    this.resetIfNeeded();
    return this.currentCost;
  }

  public getRequests(): number {
    this.resetIfNeeded();
    return this.requests;
  }

  /** Clears the counters. Calls that are still in flight keep their reservation. */
  public reset(): void {
    this.requests = 0;
    this.currentCost = 0;
    this.costEstimate = undefined;
    this.warnedDay = null;
    this.wakeWaiters();
  }

  /** @deprecated Use `reset()`. */
  public resetForTest(): void {
    this.reset();
  }
}

/**
 * Creates a tracker bound to `options`. Pass it as `budget.tracker` to every call that must draw
 * from this budget, and use `tracker.recordUsage(tokens)` for streaming responses.
 */
export function createBudgetTracker(options: BudgetOptions, config: Pick<BudgetTrackerConfig, 'now'> = {}): BudgetTracker {
  return new BudgetTracker({ options, now: config.now });
}

const trackersByOptions = new WeakMap<BudgetOptions, BudgetTracker>();

/**
 * The tracker a budget options object draws from: `options.tracker` when given, otherwise one tracker
 * per options object (by identity), so two different objects never consume each other's quota.
 */
export function trackerForOptions(options: BudgetOptions): BudgetTrackerLike {
  validateBudgetOptions(options);
  if (options.tracker !== undefined) return options.tracker;
  let tracker = trackersByOptions.get(options);
  if (tracker === undefined) {
    tracker = new BudgetTracker();
    trackersByOptions.set(options, tracker);
  }
  return tracker;
}

/**
 * A process-wide tracker for explicit use (`budget: { ..., tracker: globalBudgetTracker }`).
 * `vibeFetch` does not use it unless it is passed in.
 */
export const globalBudgetTracker = new BudgetTracker();
