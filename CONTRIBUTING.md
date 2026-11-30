# Contributing to VibeShield

Thanks for helping. VibeShield is one library with two mirrored implementations, so most changes touch both.

## Setup

```bash
git clone https://github.com/NurhatMentes/vibeshield.git
cd vibeshield

# TypeScript (Node >= 20)
cd packages/typescript
npm ci

# Python (>= 3.10)
cd packages/python
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Layout

```
packages/typescript/   src/{core,adapters,types}, tests, examples, scripts
packages/python/       src/vibeshield/{core,adapters}, tests, examples, scripts
test-vectors/          shared JSON vectors used by both test suites
ai-rules/              templates for users of the library
docs/                  architecture notes (start with docs/architecture.md)
```

## Rules

- **Dependency rule:** `adapters` may import `core`, never the reverse. TypeScript core and adapters import no
  `node_modules` package and have no import cycles; Python core imports no web framework.
  Check with `npm run lint:arch` (in `packages/typescript`) and `lint-imports` (in `packages/python`).
- **Parity is mandatory.** The two implementations must make the same decisions. Behaviour that has to match is pinned by
  `test-vectors/*.json`, loaded by both suites. `schema-validator.json` is generated:
  `cd packages/typescript && npx vite-node scripts/generate-schema-vectors.ts`.
- **Test first.** Write a failing test that reproduces the bug or specifies the feature, then make it pass. Never delete or weaken a test.
- **Security posture:** fail closed; never echo submitted values in errors, logs or responses; use linear-time regular
  expressions only; no new runtime dependencies in TypeScript; the Python core depends only on `cryptography`.
- **Language:** identifiers and documentation in English; code comments may be Turkish (match the file).
- **Docs:** no test counts in documentation; add a `CHANGELOG.md` entry under `[Unreleased]` for every user-visible change.
- Keep refactors and moves (`git mv`) in separate commits from behaviour changes.

## Before you push

```bash
cd packages/typescript && npm run typecheck && npm run lint:arch && npm test && npm run build
cd packages/python && lint-imports && pytest
```

Remove build output (`dist/`, `__pycache__`, `*.egg-info`) from the working tree; all of it is git-ignored.

## Commits and pull requests

- Branch from `main` (`feat/...`, `fix/...`, `docs/...`, `claude/...`), commit with conventional messages
  (`feat(ts): ...`, `fix(python): ...`, `refactor: ...`, `docs: ...`, `build: ...`, `test: ...`), and keep commits small and logical.
- Open a pull request against `main` using the template (Summary, Changes, Verification, Breaking changes).
- CI (`.github/workflows/ci.yml`) runs typecheck, architecture lint, build and tests for Node 20/22 and Python 3.10-3.13;
  it must be green before merge.
- Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).
