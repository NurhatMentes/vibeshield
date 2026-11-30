export type AuthorizationStatus = 401 | 403;

export class VibeShieldAuthorizationError extends Error {
  /** HTTP durum kodu: 401 = kimlik yok, 403 = yetki yok. Express `err.status` alanını okur. */
  public readonly status: AuthorizationStatus;
  public readonly statusCode: AuthorizationStatus;

  constructor(message: string, status: AuthorizationStatus = 403) {
    super(`[VibeShield] Authorization Protection: ${message}`);
    this.name = 'VibeShieldAuthorizationError';
    this.status = status;
    this.statusCode = status;
    Object.setPrototypeOf(this, VibeShieldAuthorizationError.prototype);
  }
}

export interface UserContext {
  id: string | number;
  role: string;
  permissions?: string[];
}

/** Prototip zincirine yazılmasına yol açan anahtarlar; matris birleştirirken atlanır. */
const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/** Kimlik olarak yalnızca boş olmayan metin ve sonlu sayı kabul edilir. */
export function isValidIdentifier(value: unknown): value is string | number | bigint {
  if (typeof value === 'string') return value.length > 0;
  if (typeof value === 'number') return Number.isFinite(value);
  return typeof value === 'bigint';
}

/**
 * `resource:action` biçimindeki izni ayrıştırır. Biçim tam olarak iki dolu parça değilse
 * hata fırlatır; aksi halde `files:read:all` gibi bir gereksinim sessizce `files:read`e düşerdi.
 */
export function parsePermission(permission: string): { resource: string; action: string } {
  const parts = typeof permission === 'string' ? permission.split(':') : [];
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new VibeShieldAuthorizationError(
      `Invalid permission format "${String(permission)}". Expected "resource:action".`
    );
  }
  return { resource: parts[0], action: parts[1] };
}

export interface Finding {
  line: number;
  pattern: string;
  severity: 'critical' | 'high' | 'warning';
  suggestion: string;
  originalCode: string;
}

export interface DetectionResult {
  safe: boolean;
  findings: Finding[];
}

export interface PermissionMatrix {
  [role: string]: {
    [resource: string]: string[];
  };
}

export const DEFAULT_PERMISSION_MATRIX: PermissionMatrix = {
  admin: {
    users: ['read', 'write', 'delete', 'admin'],
    posts: ['read', 'write', 'delete', 'admin'],
    settings: ['read', 'write', 'admin'],
  },
  user: {
    users: ['read'],
    posts: ['read', 'write'],
    settings: ['read'],
  },
  guest: {
    posts: ['read'],
  },
};

export const PERMISSION_MATRIX = DEFAULT_PERMISSION_MATRIX;

export function createPermissionMatrix(customMatrix: PermissionMatrix): PermissionMatrix {
  const merged: PermissionMatrix = {};

  // Diziler kopyalanır: dönen matrisi değiştirmek varsayılan matrisi etkilememeli.
  const mergeInto = (source: PermissionMatrix) => {
    for (const [role, resources] of Object.entries(source || {})) {
      if (UNSAFE_KEYS.has(role) || !resources || typeof resources !== 'object') continue;
      const target = Object.hasOwn(merged, role) ? merged[role] : (merged[role] = {});
      for (const [resource, actions] of Object.entries(resources)) {
        if (UNSAFE_KEYS.has(resource) || !Array.isArray(actions)) continue;
        target[resource] = [...actions];
      }
    }
  };

  mergeInto(DEFAULT_PERMISSION_MATRIX);
  mergeInto(customMatrix);

  return merged;
}

export function checkPermission(
  userOrRole: UserContext | string,
  resource: string,
  action: string,
  matrix: PermissionMatrix = DEFAULT_PERMISSION_MATRIX
): boolean {
  let userRole: unknown;
  let permissions: string[] = [];

  if (typeof userOrRole === 'object' && userOrRole !== null) {
    userRole = userOrRole.role;
    // Dizi olmayan izinler (ör. OAuth `scope` metni) yok sayılır; metinde `.includes`
    // alt dizi eşleştirir ve `reposts:delete-own` değeri `posts:delete` iznini verirdi.
    permissions = Array.isArray(userOrRole.permissions) ? userOrRole.permissions : [];
  } else {
    userRole = userOrRole;
  }

  if (typeof userRole !== 'string' || !userRole) return false;
  if (userRole === 'admin') return true;

  if (permissions.length > 0) {
    const directPerm = `${resource}:${action}`;
    const directWildcard = `${resource}:*`;
    if (
      permissions.includes(directPerm) ||
      permissions.includes(directWildcard) ||
      permissions.includes('*:*')
    ) {
      return true;
    }
  }

  // Yalnızca nesnenin kendi anahtarları: `constructor`, `toString` gibi kalıtılan adlar eşleşmemeli.
  if (!matrix || !Object.hasOwn(matrix, userRole)) return false;
  const rolePermissions = matrix[userRole];
  if (!rolePermissions || !Object.hasOwn(rolePermissions, resource)) return false;

  const resourcePermissions = rolePermissions[resource];
  if (!Array.isArray(resourcePermissions)) return false;

  return resourcePermissions.includes(action) || resourcePermissions.includes('admin');
}

/**
 * Kullanıcının kaynağın sahibi olup olmadığını döndürür. `resourceOwnerId` her zaman
 * sunucu tarafından (veritabanı, oturum) belirlenmelidir; istemciden gelen bir değer verilmemelidir.
 * Kimliklerden biri eksik ya da geçersizse sonuç `false` olur (fail-closed).
 */
export function validateResourceOwnership(
  userId: unknown,
  _resourceId: unknown,
  resourceOwnerId: unknown,
  userRole?: string
): boolean {
  if (userRole === 'admin') return true;
  if (!isValidIdentifier(userId) || !isValidIdentifier(resourceOwnerId)) return false;
  return String(userId) === String(resourceOwnerId);
}

export function detectMissingAuthMiddleware(code: string): DetectionResult {
  const findings: Finding[] = [];
  if (!code) return { safe: true, findings };

  const lines = code.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const line = lines[i];

    // Rule 1: Admin route missing auth middleware
    const isAdminRoute = /\.(get|post|put|delete|use|route)\s*\(\s*['"`]\/admin/i.test(line) || /@app\.(route|get|post|put|delete)\s*\(\s*['"`]\/admin/i.test(line);
    if (isAdminRoute) {
      const hasAuth = /requireAuth|requireRole|require_auth|require_role|Depends/i.test(line) ||
                      (i > 0 && /requireAuth|requireRole|require_auth|require_role/i.test(lines[i - 1]));
      if (!hasAuth) {
        findings.push({
          line: lineNum,
          pattern: 'Missing Auth in Admin Route',
          severity: 'critical',
          suggestion: 'Ensure an authorization middleware or role guard (e.g. requireRole(["admin"])) is applied to admin endpoints.',
          originalCode: line.trim()
        });
      }
    }

    // Rule 2: User/IDOR sensitive endpoints missing ownership check
    const isSensitiveUserRoute = /\/api\/users\/(:\w+|<\w+>)/i.test(line) || /\/posts\/(:\w+|<\w+>)/i.test(line);
    if (isSensitiveUserRoute) {
      const hasOwnership = /requireOwnership|require_ownership/i.test(line) ||
                           (i > 0 && /requireOwnership|require_ownership/i.test(lines[i - 1]));
      if (!hasOwnership) {
        findings.push({
          line: lineNum,
          pattern: 'Missing Ownership Check',
          severity: 'warning',
          suggestion: 'Ensure resource ownership validation (e.g. requireOwnership) is applied to prevent IDOR vulnerabilities.',
          originalCode: line.trim()
        });
      }
    }

    // Rule 3: Next.js HTTP method exports missing auth checks
    const isNextJsExport = /export\s+(const|async\s+function)\s+(DELETE|POST|PUT)\b/i.test(line);
    if (isNextJsExport) {
      // Check surrounding/inner lines or references (we check if auth keywords exist in the code file)
      const fileHasAuth = /requireAuth|requireRole|requirePermission|requireOwnership|checkPermission|validateResourceOwnership/i.test(code);
      if (!fileHasAuth) {
        findings.push({
          line: lineNum,
          pattern: 'Next.js HTTP Handler Missing Auth',
          severity: 'high',
          suggestion: 'Next.js HTTP handlers should enforce authentication/authorization checks inside the function block.',
          originalCode: line.trim()
        });
      }
    }
  }

  findings.sort((a, b) => a.line - b.line);
  return {
    safe: findings.length === 0,
    findings
  };
}
