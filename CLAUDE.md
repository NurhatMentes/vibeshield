# VibeShield — contributor guide

VibeShield is a runtime security library with two mirrored implementations. This file is for people
(and AI assistants) **working on this repository**. The templates for users of the library live in `ai-rules/`.

## Layout

```
packages/typescript/   npm package `vibeshield-core` (src/core, src/adapters, src/types, tests, examples, scripts)
packages/python/       PyPI package `vibeshield-core`, import name `vibeshield` (src/vibeshield/{core,adapters}, tests, examples, scripts)
test-vectors/          JSON files both implementations must satisfy
ai-rules/              rule templates for users of the library (generated from ai-rules/master, not instructions for this repo)
docs/                  architecture notes, generated API reference (api-typescript.md, api-python.md)
changelog.d/           changelog fragments of open branches (see changelog.d/README.md)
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
make setup      # npm ci + pip install -e ".[dev]"
make test       # both suites
make lint       # dependency rule in both languages, ruff, generated-file freshness
make typecheck  # tsc for src, tests, examples, scripts
make examples   # every example and showcase must exit 0
make docs       # regenerate docs/api-*.md and ai-rules/
make coverage   # both suites with coverage (do not put percentages in documentation)
```

Or per package:

```bash
# TypeScript (Node >= 22.12)
cd packages/typescript
npm ci
npm run typecheck     # src, plus tests/examples/scripts via tsconfig.check.json
npm run lint:arch
npm run build         # emits dist/ (git-ignored)
npm test
npm run examples      # every example and the showcase
npm run check:readme  # every TypeScript block of the README files compiles against the public entry

# Python (>= 3.10)
cd packages/python
pip install -e ".[dev]"
lint-imports
ruff check .
pytest                # includes the examples, the README samples and the generated-file checks
python scripts/check_readme_examples.py
```

## Parity

TypeScript and Python must behave identically. Behaviour that has to match is pinned by shared files in
`test-vectors/`; both suites load them. A change in one language needs the matching change in the other, in the same
pull request. Most vector files are generated from the TypeScript implementation (run from `packages/typescript`
with `npx vite-node scripts/<script>`, then run both suites); the others are written by hand and are the specification.

| Vector file | How it is produced |
|-------------|--------------------|
| `schema-validator.json` | generated: `scripts/generate-schema-vectors.ts` |
| `ssrf.json` | generated: `scripts/generate-ssrf-vectors.ts` |
| `cache-key.json` | generated: `scripts/generate-cache-vectors.ts` |
| `cors.json`, `stack-sanitizer.json` | generated: `scripts/generate-cors-error-vectors.ts` |
| `crypto.json` | generated: `scripts/generate-crypto-vectors.ts`; its `interop.python` section is rewritten by `PYTHONPATH=src python scripts/generate_crypto_vectors.py` in `packages/python` |
| `prompt-shield.json`, `prompt-shield-rules.json` | generated: `scripts/generate-prompt-shield-vectors.ts` (after editing the rule table in `core/ai/prompt-rules.ts`, run `python scripts/sync_prompt_rules.py` in `packages/python` first) |
| `prompt-shield-unicode.json` | generated: `python scripts/generate_prompt_unicode_tables.py` in `packages/python` |
| `prompt-shield-tr-dev.json` | hand-written Turkish development corpus (attacks and hard negatives, including Turkish back-office and IT requests). The Turkish rules are tuned on it, and the suites pin its counts. Freeze rules before measuring `prompt-shield-heldout.json` |
| `prompt-shield-heldout.json` | hand-written by an independent author; never used to tune rules, the suites only assert that the figures do not get worse |
| `jwt-secret.json`, `password.json` | generated: `scripts/generate-auth-vectors.ts` (it refuses to write a file when the implementation disagrees with a case's stated verdict; `password.json` also pins the embedded password list by SHA-256) |
| `weak-corpus.json` | hand-written by an independent reviewer: weak JWT secrets and passwords both suites must reject (the few still accepted are listed in `weakCorpusAccepted` of the two files above) |
| `sanitizer.json`, `sanitize-url.json`, `safe-json.json`, `command-policy.json` | hand-written specifications |
| `static-detector-rules.json` | hand-written: the rule table of the static detectors and the source of truth for both implementations (after editing it, run `python scripts/sync_static_detector_rules.py` in `packages/python`) |
| `static-detectors.json` | cases and their `expect` lists are hand-written; the `result` fields are refreshed by `scripts/generate-static-detector-vectors.ts` (it refuses to write the file when the implementation disagrees with an `expect` list) |
| `static-detectors-heldout.json` | hand-written after the rules were frozen; never used to tune rules. The suites only assert that the `measured` counts do not get worse |
| `static-detectors-dev-corpus.json` | hand-written; the rules were developed with its results in view. Its `measured` counts are regression floors and ceilings: change them together with the rule change that moves them |
| `static-detectors-baseline.json` | snapshot of earlier results for every static-detector case and both corpora. The monotonicity tests fail when a finding disappears or its severity drops. Re-snapshot it only for a deliberate, reviewed removal, and say which findings go and why in the commit message |

The data behind the JWT and password rules (word lists, published phrases, frozen Unicode tables, digests of published
secrets) is generated for both languages by `python scripts/generate_auth_data.py` in `packages/python`; edit its hand-maintained
sources (listed at the top of the script), run it, then run `generate-auth-vectors.ts` and both suites.

Other generated files, each checked by a test that fails when the file is stale:

- `docs/api-typescript.md` and `docs/api-python.md` (the export lists): `npm run docs:api` in `packages/typescript`,
  `PYTHONPATH=src python scripts/generate_api_docs.py` in `packages/python`. Descriptions live in `docs/api-descriptions.json`:
  add one when you export something new.
- `core/scanners/rules.ts`, `core/scanners/rules.py` and the rule table in the README section on static detectors: `python scripts/sync_static_detector_rules.py` in `packages/python` copies them from `test-vectors/static-detector-rules.json`.
- `ai-rules/*` (templates for users of the library): edit `ai-rules/master/rules.md`, then `python ai-rules/generate.py`.

## Rules

- Test first: every fix starts with a failing test that reproduces it; never delete or weaken a test.
- Security posture: fail closed; never echo submitted values in errors, logs or responses; regular expressions must be
  linear-time (no nested quantifiers on attacker-controlled input); no new runtime dependencies in TypeScript;
  the Python core depends only on `cryptography` (FastAPI/Flask stay optional extras used by adapters).
- Language: identifiers and new documentation in English; code comments may be Turkish, match the file you edit.
- Do not put test counts in documentation.
- Every user-visible change gets a `CHANGELOG.md` entry under `[Unreleased]` (a branch that runs in parallel with others may add a fragment in `changelog.d/` instead).
- Keep moves and refactors separate from behaviour changes; use `git mv` so history follows.
- Commits use conventional messages (`fix(python): ...`, `feat(ts): ...`, `docs: ...`); work on a branch, open a pull request, wait for CI.
