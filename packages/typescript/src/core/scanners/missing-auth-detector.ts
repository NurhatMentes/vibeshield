import { scanRoutes } from './route-scanner.js';
import { runScan } from './scan-context.js';
import type { DetectionResult, StaticScanOptions } from './types.js';

/**
 * Looks for route handlers that show no authentication check: admin routes, POST/PUT/PATCH/DELETE
 * handlers and routes that read a user-scoped object by id. Understands Express-style routers, NestJS
 * controllers, Hapi / Fastify route objects, Next.js handler exports and `module.exports` request handlers
 * (JavaScript / TypeScript), and Flask / FastAPI decorators, Flask `add_url_rule` and Django `urlpatterns`
 * (Python, with `{ language: 'python' }`).
 *
 * Experimental heuristic, not a replacement for a SAST tool or code review. "No check" means no
 * identifier that looks like a guard (`requireAuth`, `login_required`, `current_user`, `req.user`, ...)
 * in the route's own code or in a router-level guard of the same file. A guard in another file is
 * invisible to it, and a visible guard is not verified: a route that authenticates the caller but never
 * compares it with the owner of the object (IDOR) is not reported.
 *
 * @throws TypeError when `code` is not a string or an option is invalid.
 */
export function detectMissingAuthMiddleware(code: string, options?: StaticScanOptions): DetectionResult {
  return runScan(code, options, scanRoutes);
}
