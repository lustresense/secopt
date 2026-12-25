# Multi-CLI & CI/CD Integration

Build the binary once from source (`./scripts/build.sh` or `pwsh ./scripts/build.ps1`), then install for any of the **9 supported targets**:

```bash
./scripts/install.sh --target all --dry-run
./scripts/install.sh --target agy
./scripts/install.sh --target claude
./scripts/install.sh --target gemini
./scripts/install.sh --target codex
./scripts/install.sh --target opencode
./scripts/install.sh --target cursor --repo /path/to/repo
./scripts/install.sh --target git-hook --repo /path/to/repo
./scripts/install.sh --target path
```

To remove installed files cleanly, pass `--uninstall`:

```bash
./scripts/install.sh --target all --uninstall
./scripts/install.sh --target cursor --repo /path/to/repo --uninstall
```

*(Note: `--target all` installs/uninstalls `agy`, `claude`, `gemini`, `codex`, `opencode`, and `path`. Repo-scoped targets `cursor` and `git-hook` require `--repo <path>`.)*

## Host Matrix

| Host / Target | Mechanism | Notes |
|---|---|---|
| **Antigravity (`agy`)** | `plugin.json` + root `hooks.json` + `AGENTS.md` + `SKILL.md` | Strict protojson stdout (`PreToolUse`: default `"deny"` on `critical`+`high`-confidence, `"ask"` with `SECOPT_HOOK_MODE=ask`, `"allow"` otherwise; `PostToolUse`: `{}`; `Stop`: `"allow"`/`"continue"`) |
| **Claude Code (`claude`)** | `.claude-plugin/plugin.json` + `hooks/hooks.json` + `SKILL.md` | Returns `block` or `systemMessage` with 24h session dedup cache |
| **Gemini CLI (`gemini`)** | `gemini-extension.json` (`contextFileName: "AGENTS.md"`) + `SKILL.md` | Reads root `AGENTS.md` automatically |
| **Codex (`codex`)** | `~/.codex/skills/security-optimize` (`SKILL.md` + `references/`) | Skill directory copied by installer |
| **OpenCode (`opencode`)** | `~/.opencode/skills/security-optimize` (`SKILL.md` + `references/`) | Skill directory copied by installer |
| **Cursor (`cursor`)** | `<repo>/.cursor/rules/security-optimize.mdc` | Copied from `rules/AGENTS.md` (requires `--repo`) |
| **Git Hooks (`git-hook`)** | `<repo>/.git/hooks/pre-commit` | Executes `secopt gate --staged --fail-on high` (requires `--repo`; backs up any existing hook) |
| **PATH (`path`)** | `~/.local/bin/secopt` | Standalone CLI binary on user `PATH` |
| **GitHub Actions (`action.yml`)** | Composite action (`lustresense/secopt`) | Downloads release archive, verifies SHA-256 against `checksums.txt`, runs `secopt` with optional `sarif-file` (`SARIF 2.1.0`) output |

## Hook Controls & State Storage

- `SECOPT_DISABLE=1` — Primary kill switch (immediately outputs `{}` and exits `0`; prints warning to `stderr`). Legacy alias `SECURITY_OPTIMIZE_DISABLE=1` is also supported.
- `SECOPT_HOOK_MODE=ask` — Switches Antigravity `PreToolUse` from default `"deny"` (on `critical` + `high`-confidence findings) to `"ask"`.
- `SECOPT_HOOK_BLOCK=1` — Forces Antigravity `PreToolUse` to `"deny"` for any blocking finding.
- `SECOPT_HOST=agy|claude|gemini|codex|portable|git` — Overrides stdin host auto-detection.
- **Dedup state path:** `os.UserCacheDir()/secopt/hook-state.json` (fallback: `os.TempDir()/secopt-<uid>/hook-state.json`), with 24-hour entry pruning, exclusive lockfile (`hook-state.json.lock`, `0600` perms, 10s stale TTL, 15s timeout), and `os.Lstat` symlink refusal.
