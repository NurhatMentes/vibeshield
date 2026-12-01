# AI assistant rule templates

These files are templates for **users of VibeShield**. Copy the one for your AI coding assistant into
your own project, at the path shown in the last column, and the assistant will generate
VibeShield-protected code by default. They cover both packages (TypeScript `vibeshield-core` and Python `vibeshield`).

They are not instructions for working on this repository. Contributor guidance lives in
[`CLAUDE.md`](../CLAUDE.md), [`AGENTS.md`](../AGENTS.md) and [`CONTRIBUTING.md`](../CONTRIBUTING.md) at the repository root.

| Assistant | File in this folder | Copy it to (in your project) |
|-----------|---------------------|------------------------------|
| Cursor | `.cursorrules` | `.cursorrules` (project root) |
| Cursor (rules directory) | `.cursor/rules/vibeshield.mdc` | `.cursor/rules/vibeshield.mdc` |
| Cursor, Next.js projects | `typescript/.cursorrules` | `.cursorrules` (project root, instead of the generic one) |
| Claude Code | `CLAUDE.md` | `CLAUDE.md` (project root) |
| GitHub Copilot | `.github/copilot-instructions.md` | `.github/copilot-instructions.md` |
| Windsurf | `.windsurfrules` | `.windsurfrules` (project root) |
| Cline | `.clinerules` | `.clinerules` (project root) |
| Aider | `.aider/rules/vibeshield.md` | `.aider/rules/vibeshield.md`, then load it with `--read` or `read:` in `.aider.conf.yml` |
| OpenAI Codex, Augment Code | `AGENTS.md` | `AGENTS.md` (project root) |
| Amazon Q | `.amazonq/rules/vibeshield.md` | `.amazonq/rules/vibeshield.md` |
| Kiro | `.kiro/steering/vibeshield.md` | `.kiro/steering/vibeshield.md` |
| Trae | `.trae/rules/vibeshield.md` | `.trae/rules/vibeshield.md` |
| Any assistant (longer reference with the `vibeShield` options) | `typescript/ai-instructions.md` | anywhere the assistant reads, for example `docs/ai-instructions.md` |

The relative paths inside this folder mirror where each file belongs, so you can copy a whole
directory (for example `ai-rules/.cursor`) into your project root unchanged. Where each tool looks for its file
is the tool's decision and changes over time: check its documentation if a file is not picked up.

## One source

All files above have the same rules. They are generated from [`master/rules.md`](master/rules.md); the list of
files, their titles and front matter is [`master/targets.json`](master/targets.json). Do not edit a generated file:

```bash
python ai-rules/generate.py           # rewrite the files
python ai-rules/generate.py --check   # fail when a file is stale (the test suites and CI run this)
```

The test suites also check that every identifier the rules name is a real export of the TypeScript or the Python package,
and that the option reference in `typescript/ai-instructions.md` names every option of `vibeShield()`.
