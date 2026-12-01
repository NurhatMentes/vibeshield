"""VibeShield permission matrix: usage example.

`create_permission_matrix` merges your roles over the defaults (admin, user, guest) and `check_permission` answers
"may this role do this action on this resource?". Unknown roles, resources and actions are denied.
The script exits non-zero when a claim does not hold.

Run with: python examples/permission_matrix_usage.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from vibeshield import check_permission, create_permission_matrix

failures = 0


def check(label: str, ok: bool) -> None:
    global failures
    print(f"  {'✅' if ok else '❌'} {label}")
    if not ok:
        failures += 1


matrix = create_permission_matrix({
    "moderator": {"posts": ["read", "write", "delete"], "comments": ["read", "write", "delete"]},
    "editor": {"posts": ["read", "write"]},
})

print("1. Your roles")
check("a moderator may delete a post", check_permission("moderator", "posts", "delete", matrix))
check("an editor may write a post", check_permission("editor", "posts", "write", matrix))
check("an editor may not delete a post", not check_permission("editor", "posts", "delete", matrix))
check("an editor has no access to comments at all", not check_permission("editor", "comments", "read", matrix))

print("\n2. The default roles are still there")
check("a user may read posts", check_permission("user", "posts", "read", matrix))
check("a guest may not write posts", not check_permission("guest", "posts", "write", matrix))

print("\n3. Fail closed")
check("an unknown role is denied", not check_permission("intern", "posts", "read", matrix))
check("an unknown resource is denied", not check_permission("moderator", "billing", "read", matrix))
check("an object property name is not a role", not check_permission("constructor", "posts", "read", matrix))
check("a user dict works like a role string", check_permission({"id": 1, "role": "editor"}, "posts", "write", matrix))

print("\n4. The default matrix is not changed by yours")
check("without your matrix a moderator has no access", not check_permission("moderator", "posts", "read"))

if failures:
    print(f"\n{failures} check(s) failed", file=sys.stderr)
    sys.exit(1)
