# Versioning Policy

`secopt` follows a strict **`X.Y.Z`** semantic versioning policy designed to avoid premature stability claims.

## Rules

- **`X` (Major — Owner-Only):** Only the repository owner (`@lustresense`) may authorize incrementing `X` (for example, moving from `0.x.y` into a stable major release). **Contributors and AI coding agents MUST NOT increment `X`.**
- **`Y` (Minor):** Incremented by **`+1` at a time** (for example, `0.0.1` -> `0.1.0`) for new features, new rule packs, new CLI subcommands, or intentional behavior additions.
- **`Z` (Patch):** Incremented by **`+1` at a time** (for example, `0.0.1` -> `0.0.2`) for bug fixes, false-positive reductions, documentation updates, or internal refactors without new user-facing features.
- **No Skipping:** Never jump multiple increments in a single step or invent unreleased major version numbers.

## Single Source of Truth

Whenever the version changes, keep all of the following files synchronized in the same commit:

- `VERSION`
- `internal/model/types.go` (`ToolVersion`)
- `plugin.json`
- `.claude-plugin/plugin.json`
- `gemini-extension.json`
- `skills/security-optimize/references/rule-catalog.md`
- `README.md` (version badge and status notes)
- `CHANGELOG.md`
