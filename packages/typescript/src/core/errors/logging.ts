import { formatLogInteger, formatLogText, formatMilliseconds } from './log-format.js';

/** Starts a monotonic timer (`process.hrtime.bigint()`, nanoseconds). */
export function startAuditTimer(): bigint {
  return process.hrtime.bigint();
}

/** Elapsed time since `startTime` in milliseconds. */
export function endAuditTimer(startTime: bigint): number {
  const durationNanos = process.hrtime.bigint() - startTime;
  return Number(durationNanos) / 1_000_000;
}

function requestLabel(method: unknown, path: unknown): string {
  // Yöntem ve yol istemciden gelir; satır sonu içerirlerse sahte log satırı üretemesinler.
  return `${formatLogText(method)} ${formatLogText(path)}`;
}

/**
 * `[VIBESHIELD AUDIT] GET /api/users - Status: 200 - Duration: 12.345ms`
 *
 * Never throws: a value of the wrong type is printed as `?` (see `log-format`).
 */
export function logAudit(method: string, path: string, status: number, durationMs: number): void {
  console.log(`[VIBESHIELD AUDIT] ${requestLabel(method, path)} - Status: ${formatLogInteger(status)} - Duration: ${formatMilliseconds(durationMs)}ms`);
}

/** `[VIBESHIELD PERFORMANCE WARNING] POST /api/checkout - Duration: 600.000ms - Threshold: 500.000ms` */
export function logPerformanceWarning(method: string, path: string, durationMs: number, threshold: number): void {
  console.warn(
    `[VIBESHIELD PERFORMANCE WARNING] ${requestLabel(method, path)} - Duration: ${formatMilliseconds(durationMs)}ms - Threshold: ${formatMilliseconds(threshold)}ms`,
  );
}
