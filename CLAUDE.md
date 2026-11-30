# VibeShield — contributor guide

VibeShield is a runtime security library with two mirrored implementations. This file is for people
(and AI assistants) **working on this repository**. The templates for users of the library live in `ai-rules/`.

## Layout

```
packages/typescript/   npm package `vibeshield-core` (src/core, src/adapters, src/types, tests, examples, scripts)
packages/python/       PyPI package `vibeshield-core`, import name `vibeshield` (src/vibeshield/{core,adapters}, tests, examples, scripts)
test-vectors/          JSON files both implementations must satisfy
ai-rules/              rule templates for users of the library (not instructions for this repo)
docs/                  architecture notes
```

Both packages use the same domain tree: `core/{sanitization,validation,auth,network,crypto,ai,exec,errors,cache,scanners}`
holds pure logic, `adapters/` holds framework-facing code. See `docs/architecture.md`.

## Dependency rule

`adapters` may import `core`; `core` never imports `adapters`. Core must not import web frameworks
(Python) or any `node_modules` package (TypeScript); no import cycles in TypeScript.

- TypeScript: `cd packages/typescript && npm run lint:arch` (also run by `tests/architecture.test.ts`)
- Python: `cd packages/python && lint-imports` (also run by `tests/test_architecture.py`)

If a rule is violated, move the helper to the right layer. Do not weaken the rule.

## Commands

```bash
# TypeScript (Node >= 20)
cd packages/typescript
npm ci
npm run typecheck     # src, plus tests/examples/scripts via tsconfig.check.json
npm run lint:arch
npm run build         # emits dist/ (git-ignored)
npm test

# Python (>= 3.10)
cd packages/python
pip install -e ".[dev]"
lint-imports
pytest
```

## Parity

TypeScript and Python must behave identically. Behaviour that has to match is pinned by shared files in
`test-vectors/` (`sanitizer.json`, `schema-validator.json`); both suites load them. `schema-validator.json` is
generated from the TypeScript implementation: `cd packages/typescript && npx vite-node scripts/generate-schema-vectors.ts`,
then run both suites. A change in one language needs the matching change in the other, in the same pull request.

## Rules

- Test first: every fix starts with a failing test that reproduces it; never delete or weaken a test.
- Security posture: fail closed; never echo submitted values in errors, logs or responses; regular expressions must be
  linear-time (no nested quantifiers on attacker-controlled input); no new runtime dependencies in TypeScript;
  the Python core depends only on `cryptography` (FastAPI/Flask stay optional extras used by adapters).
- Language: identifiers and new documentation in English; code comments may be Turkish, match the file you edit.
- Do not put test counts in documentation.
- Every user-visible change gets a `CHANGELOG.md` entry under `[Unreleased]`.
- Keep moves and refactors separate from behaviour changes; use `git mv` so history follows.
- Commits use conventional messages (`fix(python): ...`, `feat(ts): ...`, `docs: ...`); work on a branch, open a pull request, wait for CI.
