# AI assistant rule templates

These files are templates for **users of VibeShield**. Copy the one for your AI coding assistant into
your own project, at the path shown in the last column, and the assistant will generate
VibeShield-protected code by default.

They are not instructions for working on this repository. Contributor guidance lives in
[`CLAUDE.md`](../CLAUDE.md), [`AGENTS.md`](../AGENTS.md) and [`CONTRIBUTING.md`](../CONTRIBUTING.md).

| Assistant | File in this folder | Copy it to (in your project) |
|-----------|---------------------|------------------------------|
| Cursor | `.cursorrules` | `.cursorrules` (project root) |
| Cursor (rules directory) | `.cursor/rules/vibeshield.mdc` | `.cursor/rules/vibeshield.mdc` |
| Cursor, Next.js specific | `typescript/.cursorrules` | `.cursorrules` (project root, instead of the generic one) |
| Claude Code | `CLAUDE.md` | `CLAUDE.md` (project root) |
| GitHub Copilot | `.github/copilot-instructions.md` | `.github/copilot-instructions.md` |
| Windsurf | `.windsurfrules` | `.windsurfrules` (project root) |
| Cline | `.clinerules` | `.clinerules` (project root) |
| Aider | `.aider/rules/vibeshield.md` | `.aider/rules/vibeshield.md` |
| OpenAI Codex | `AGENTS.md` (and `CODEX.md`, `.codex/rules.md`) | `AGENTS.md` (project root); `CODEX.md` project root; `.codex/rules.md` |
| Augment Code | `AGENTS.md` | `AGENTS.md` (project root) |
| Amazon Q | `.amazonq/rules/vibeshield.md` | `.amazonq/rules/vibeshield.md` |
| Kiro | `.kiro/steering/vibeshield.md` | `.kiro/steering/vibeshield.md` |
| Trae | `.trae/rules/vibeshield.md` | `.trae/rules/vibeshield.md` |
| Any assistant (TypeScript context sheet) | `typescript/ai-instructions.md` | anywhere the assistant reads, for example `docs/ai-instructions.md` |

The relative paths inside this folder mirror where each file belongs, so you can copy a whole
directory (for example `ai-rules/.cursor`) into your project root unchanged.
