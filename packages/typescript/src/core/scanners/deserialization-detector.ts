import { scanCalls } from './call-scanner.js';
import { runScan } from './scan-context.js';
import type { DetectionResult, StaticScanOptions } from './types.js';

/**
 * Looks for unsafe deserialization in source text: `node-serialize` / `serialize-to-js` / `funcster`,
 * `eval` and `new Function` on non-literal input, `v8.deserialize` (JavaScript / TypeScript);
 * `pickle`, `marshal`, `dill`, `jsonpickle`, `shelve`, unsafe `yaml.load` and pickle-based loaders
 * (Python, with `{ language: 'python' }`).
 *
 * Experimental heuristic, not a replacement for a SAST tool or code review; see `detectRcePatterns`
 * for what that means. The rules are listed in `STATIC_DETECTOR_RULES`.
 *
 * @throws TypeError when `code` is not a string or an option is invalid.
 */
export function detectUnsafeDeserialization(code: string, options?: StaticScanOptions): DetectionResult {
  return runScan(code, options, (context) => {
    scanCalls(context, 'deserialization');
    context.scanTemplateText((text) => scanCalls(text, 'deserialization'));
  });
}
