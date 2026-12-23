# Multi-CLI & CI/CD Integration

Build the binary once from source (`./scripts/build.sh` or `pwsh ./scripts/build.ps1`), then install for any supported host:

```bash
./scripts/install.sh --target all --dry-run
./scripts/install.sh --target agy
./scripts/install.sh --target claude
./scripts/install.sh --target gemini
./scripts/install.sh --target codex
./scripts/install.sh --target opencode
./scripts/install.sh --target cursor --repo /path/to/repo
./scripts/install.sh --target git-hook --repo /path/to/repo
```

## Host Matrix

| Host | Mechanism | Notes |
|---|---|---|
| **Antigravity (`agy`)** | `plugin.json` + root `hooks.json` + `AGENTS.md` + `SKILL.md` | Strict protojson stdout (`PreToolUse`: `allow`/`ask`/`deny`, `PostToolUse`: `{}`, `Stop`: `allow`/`continue`) |
| **Claude Code (`claude`)** | `.claude-plugin/plugin.json` + `hooks/hooks.json` + `SKILL.md` | Returns `block` or `systemMessage` with 24h session dedup cache (`0600`) |
| **Gemini CLI (`gemini`)** | `gemini-extension.json` (`contextFileName: "AGENTS.md"`) + `SKILL.md` | Reads root `AGENTS.md` automatically |
| **Codex / OpenCode / Roo / Cline** | `AGENTS.md` + `SKILL.md` | Skill directory copied by installer |
| **Cursor** | `.cursor/rules/security-optimize.mdc` | Copied from `rules/AGENTS.md` |
| **Git Hooks** | `.git/hooks/pre-commit` | Executes `secopt gate --staged --fail-on high` |
| **GitHub Actions / GitLab CI** | Direct `secopt` binary | Emit `SARIF 2.1.0` via `secopt all . --format sarif --out secopt.sarif` |

## Hook Controls

- `SECURITY_OPTIMIZE_DISABLE=1` — Kill switch (immediately outputs `{}` and exits `0`).
- `SECOPT_HOST=agy|claude|gemini|codex|portable|git` — Overrides stdin host auto-detection.
- `SECOPT_HOOK_BLOCK=1` — Switches Antigravity `PreToolUse` from `"ask"` to `"deny"` on blocking findings.
