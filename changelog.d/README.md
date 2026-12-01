# Changelog fragments

A branch that changes behaviour adds its entries here instead of editing `CHANGELOG.md`, so parallel
branches do not conflict. One file per branch: `changelog.d/<branch-name-without-prefix>.md`
(for example `fix-jwt-password.md`).

Use the same style as the `[Unreleased]` section of `CHANGELOG.md`, one `###` block per kind, with the module
after an em dash:

```markdown
### Security — JWT secrets and passwords (TypeScript + Python)
- **What was wrong, what happens now.** One bullet per user-visible change.

### Changed (breaking) — JWT secrets and passwords
- ...

### Added — JWT secrets and passwords
- ...
```

Kinds: `Security`, `Changed (breaking)`, `Added`, `Changed`, `Fixed`.

When the work is merged, the maintainer moves the bullets into `CHANGELOG.md` under `[Unreleased]`
(grouped by kind, then by module as a `####` heading, without dropping a bullet) and deletes the fragment
with `git rm`. A fragment that is still here has not been consolidated yet.
