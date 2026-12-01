import { scanCalls } from './call-scanner.js';
import { runScan } from './scan-context.js';
import type { DetectionResult, StaticScanOptions } from './types.js';

export type { DetectionResult, Finding, StaticScanOptions } from './types.js';

/**
 * Looks for code-execution sinks in source text: `eval`, the `Function` constructor, `child_process`
 * and `vm` calls, dynamic `require` (JavaScript / TypeScript); `eval`, `exec`, `compile`, shell
 * commands and `subprocess` with `shell=True` (Python, with `{ language: 'python' }`).
 *
 * This is an experimental heuristic over tokens, not a replacement for a SAST tool or code review:
 * it does not follow data flow, so it cannot tell attacker-controlled input from a constant held in a
 * variable, and a determined author can hide a sink from it. Comments and string contents are ignored.
 * The rules are listed in `STATIC_DETECTOR_RULES`.
 *
 * @param code - Source text. Input longer than `maxLength` is reported as `scan-limit` and not scanned.
 * @throws TypeError when `code` is not a string or an option is invalid.
 */
export function detectRcePatterns(code: string, options?: StaticScanOptions): DetectionResult {
  return runScan(code, options, (context) => {
    scanCalls(context, 'rce');
    context.scanTemplateText((text) => scanCalls(text, 'rce'));
  });
}
