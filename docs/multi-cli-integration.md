# Multi-CLI & CI/CD Integration

Build `secopt` once from source (`./scripts/build.sh` or `pwsh ./scripts/build.ps1`), then install for any of the **8 supported installer targets**:

```bash
./scripts/install.sh --target all --dry-run
./scripts/install.sh --target all
./scripts/install.sh --target agy
./scripts/install.sh --target claude
./scripts/install.sh --target gemini
./scripts/install.sh --target codex
./scripts/install.sh --target opencode
./scripts/install.sh --target cursor --repo /path/to/repo
./scripts/install.sh --target git-hook --repo /path/to/repo
./scripts/install.sh --target path
```

To remove installed files cleanly (both canonical `secopt` and legacy `security-optimize` paths), pass `--uninstall`:

```bash
./scripts/install.sh --target all --uninstall
./scripts/install.sh --target cursor --repo /path/to/repo --uninstall
```

*(Note: `--target all` installs/uninstalls `agy`, `claude`, `gemini`, `codex`, `opencode`, and `path`. Repo-scoped targets `cursor` and `git-hook` require `--repo <path>`. Doc-only targets `cursor`, `codex`, `opencode`, and `--dry-run` work before building `./bin/secopt`.)*

## Host Matrix

| Host / Target | Mechanism | Notes |
|---|---|---|
| **Antigravity (`agy`)** | `~/.gemini/config/plugins/secopt` (`plugin.json` + root `hooks.json` + `AGENTS.md` + `SKILL.md`) | Strict protojson stdout (`PreToolUse`: default `"deny"` on `critical`+`high`-confidence, `"ask"` with `SECOPT_HOOK_MODE=ask`, `"allow"` otherwise; `PostToolUse`: `{}`; `Stop`: `"allow"`/`"continue"`) |
| **Claude Code (`claude`)** | `~/.claude/plugins/secopt` (`.claude-plugin/plugin.json` + `hooks/hooks.json` + `SKILL.md`) | Returns `block` or `systemMessage` with 24h session dedup cache |
| **Gemini CLI (`gemini`)** | `~/.gemini/extensions/secopt` + `~/.gemini/skills/secopt` (`gemini-extension.json`, `contextFileName: "AGENTS.md"`) | Reads root `AGENTS.md` automatically |
| **Codex (`codex`)** | `~/.codex/skills/secopt` (`SKILL.md` + `references/`) | Skill directory copied by installer (no binary required) |
| **OpenCode (`opencode`)** | `~/.opencode/skills/secopt` (`SKILL.md` + `references/`) | Skill directory copied by installer (no binary required) |
| **Cursor (`cursor`)** | `<repo>/.cursor/rules/secopt.mdc` | Copied from `rules/AGENTS.md` (requires `--repo`, no binary required) |
| **Git Hooks (`git-hook`)** | `<repo>/.git/hooks/pre-commit` | Executes `secopt gate --staged --fail-on high` (requires `--repo`; backs up any existing hook; safely quotes fallback binary path) |
| **PATH (`path`)** | `~/.local/bin/secopt` | Standalone CLI binary built from source on user `PATH` |

For CI/CD (GitHub Actions), build or install directly from source using `go install github.com/lustresense/secopt/cmd/secopt@v0.1.0` — see the SHA-pinned workflow example in [`../README.md`](../README.md).

## Hook Controls & State Storage

- `SECOPT_DISABLE=1` — Primary kill switch (immediately outputs `{}` and exits `0`; prints warning to `stderr`). Legacy alias `SECURITY_OPTIMIZE_DISABLE=1` is also supported.
- `SECOPT_HOOK_MODE=ask` — Switches Antigravity `PreToolUse` from default `"deny"` (on `critical` + `high`-confidence findings) to `"ask"`.
- `SECOPT_HOOK_BLOCK=1` — Forces Antigravity `PreToolUse` to `"deny"` for any blocking finding.
- `SECOPT_HOST=agy|claude|gemini|codex|portable|git` — Overrides stdin host auto-detection.
- **Dedup state path:** `os.UserCacheDir()/secopt/hook-state.json` (fallback: `os.TempDir()/secopt-<uid>/hook-state.json`), with 24-hour entry pruning, exclusive lockfile (`hook-state.json.lock`, `0600` perms, 10s stale TTL, 15s timeout), and `os.Lstat` symlink refusal.
