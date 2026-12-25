<p align="center">
  <img src="assets/secopt-banner.png" alt="Secopt - Security Optimizer banner" width="100%" />
</p>

<h1 align="center">Secopt - Security Optimizer</h1>

<p align="center">
  Offline, blocking deterministic security plugin and inner-loop gate for AI coding CLIs (Antigravity, Claude Code, Gemini CLI, Codex, OpenCode, Cursor) and Git hooks.<br />
  Pure Go 1.24 stdlib built from source, 0 external dependencies, 0 Python, 0 LLM tokens, 0 prebuilt <code>.exe</code> releases.
</p>

<p align="center">
  <a href="#stability-versioning--verification-status"><img src="https://img.shields.io/badge/version-0.1.0-45C4E0?style=flat-square&labelColor=0B1220&color=45C4E0" alt="Version 0.1.0" /></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/go.mod-0%20external%20deps-22324D?style=flat-square&labelColor=0B1220&color=22324D" alt="Zero external dependencies" /></a>
  <a href="#when-to-use-secopt-vs-other-tools"><img src="https://img.shields.io/badge/runtime-offline%20%7C%200%20LLM-22324D?style=flat-square&labelColor=0B1220&color=22324D" alt="Zero LLM runtime" /></a>
  <a href="skills/security-optimize/references/rule-catalog.md"><img src="https://img.shields.io/badge/rules-179%20deterministic-22324D?style=flat-square&labelColor=0B1220&color=22324D" alt="179 deterministic rules" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-22324D?style=flat-square&labelColor=0B1220&color=22324D" alt="Apache-2.0 License" /></a>
</p>

## Philosophy: Shovel, Key, and Shield

Fast agentic AI coding leaves predictable gaps behind: hardcoded secrets, loose database rules, permissive reverse-proxy headers, and skipped pre-commit checks. Waiting for a full CI run or sending diffs to another LLM adds latency, cost, and network exposure.

### Why *Secopt* (*sekop*)

The name pairs **Security Optimizer** with ***sekop*** (Indonesian for shovel). A shovel is a plain, practical tool for groundwork: it digs out loose debris before you pour the foundation and packs the ground solid afterward. `secopt` plays that same role in a repository by clearing baseline security gaps during active coding and enforcing safe defaults with deterministic checks.

### Why the inverted Key-Shield mark

The logo deliberately flips a shovel's anatomy upside down:

- **Scoop as key handle and shield:** The hollow shovel scoop becomes a protective shield and bow, standing for defense and containment.
- **Stem and rings as anchor:** The straight shaft and collar rings connect the two ends as a fixed, deterministic tool.
- **Handle end as stepped key teeth:** The top grip turns into digital key teeth, standing for controlled access inside digital systems.

### Design principles

- **Offline first:** Every scan, calibration, autofix, and scaffold runs locally with zero telemetry and zero source-code uploads.
- **Zero external dependencies:** Built with Go 1.24 stdlib only (`CGO_ENABLED=0`), no Python runtime, and no runtime LLM calls.
- **Pure AI-agent plugin (source-built):** `secopt` is built locally from source for AI coding harnesses and Git hooks — no prebuilt `.exe` or archive release downloads.
- **Deterministic exit codes:** Same input produces the same findings and exit code (`0` pass, `1` findings at or above `--fail-on`, `2` operational or SSRF error, `3` anti-tamper failure).
- **Honest scope:** `secopt` is an inner-loop gate for AI coding hooks and Git pre-commit checks. Pair it with dedicated CI taint analysis, git-history secret scanners, and dependency CVE tools rather than expecting one tool to cover every layer.

## When to use `secopt` vs other tools

`secopt` targets the fast inner loop (AI coding hooks and Git pre-commit gates). It complements deep taint analysis and full CVE/SCA scanners.

| Tool | Primary strength | Network / Runtime | Where `secopt` wins | When to pair it |
| --- | --- | --- | --- | --- |
| **secopt** | Blocking pre-edit/pre-commit gate across 6 AI CLIs + Git hooks + 10 infra blueprint pitfalls | Offline, Go stdlib built from source, 0 LLM tokens | Deterministic blocking across AI harnesses, zero external deps, anti-tamper Git gate | Use as the inner-loop gate before heavier CI scanners |
| **Opengrep / Semgrep** | Cross-function AST patterns and taint-style SAST | Local CLI (rules may fetch remotely) | Lower overhead in AI hooks, zero Python/external deps | Pair in CI for deep framework taint analysis |
| **Betterleaks / Gitleaks** | High-recall secret detection across full git history | Local Go binary | Unified gate covering SAST, crypto, infra, and anti-tamper beyond secrets | Pair in CI for full git-history secret sweeps |
| **Trivy** | Dependency CVEs (SCA), container images, SBOMs | Local CLI (downloads vuln DB) | Instant offline execution with zero DB downloads | Pair in CI for lockfile CVEs and container scanning |
| **Anthropic `security-guidance`** | Claude Code plugin with edit warnings + LLM diff review | Claude Code + LLM tokens | Works across 6 AI CLIs + Git hooks, blocking, 0 LLM cost, offline | Pair in Claude Code for semantic LLM diff review |

## Quick start

### Option 1 (Recommended): AI Agent Plugin from Source (Zero-CGO, no `gcc` required)

Requires Go 1.24+. `./scripts/build.sh` runs `go vet`, `go test -race`, builds host-native `./bin/secopt` (`CGO_ENABLED=0`), writes LF `bin/checksums.txt`, and verifies SHA-256 in constant time via `secopt verify-hash`.

```bash
git clone https://github.com/lustresense/secopt.git
cd secopt
./scripts/build.sh
./scripts/install.sh --target all --dry-run
./scripts/install.sh --target all
```

### Option 2: `go install` (Go 1.24+)

```bash
go install github.com/lustresense/secopt/cmd/secopt@v0.1.0
```

### Common commands

All flags are accepted before or after positional target paths.

```bash
# Create a canonical starter .secopt.json in the current repo
secopt init .

# Full pipeline (calibrate -> scan -> infra -> gate)
secopt all .
secopt all . --group-by-rule
secopt all . --format sarif --out secopt.sarif

# Incremental adoption on legacy repos (suppresses historic findings; never suppresses tamper)
secopt all . --write-baseline .secopt-baseline.json
secopt all . --baseline .secopt-baseline.json

# Anti-tamper Git gate (exit 3 on suppression pragmas or policy weakening)
secopt gate . --staged --fail-on high --provenance-out provenance.json

# Generate 9 hardened infra templates (0 findings against internal/infra)
secopt scaffold --type all --domain example.com --port 8090 --user appuser --out ./deploy

# Live HTTP/TLS/DNS probe (SSRF-guarded by default)
secopt live https://example.com --confirm-target
# Local staging target (explicitly opt into loopback/private/link-local/CGNAT IPs):
secopt live http://127.0.0.1:8080 --allow-private --skip-dns
```

## CLI Subcommands (13)

| Subcommand | Purpose | Key Flags |
| --- | --- | --- |
| `secopt all [path]` | Full pipeline: `calibrate -> scan -> infra -> gate` (if Git repo) + optional `--live <url>` | `--format`, `--out`, `--fail-on`, `--group-by-rule`, `--baseline`, `--write-baseline` |
| `secopt scan [path]` | Calibrated polyglot SAST, crypto, secrets, BaaS/DB, and cross-file correlation | `--changed-only`, `--lang <csv>`, `--only <rule-ids>` |
| `secopt hook` | Universal AI CLI and Git lifecycle hook handler reading stdin JSON | `--event <pre\|post\|stop>`, `--host <auto\|agy\|claude\|gemini\|codex\|portable\|git>`, `--block-on <critical\|high>` |
| `secopt gate [path]` | Non-circular Git diff risk classifier, anti-tamper blocker, and changed-file scan | `--base <ref>`, `--staged`, `--provenance-out <file>` |
| `secopt infra [path]` | Audits Caddyfile, Nginx, Docker/Compose, systemd, Cloudflared, backup scripts, and 10 blueprint pitfalls | `--format`, `--out`, `--fail-on` |
| `secopt rules` | Lists and filters all 179 built-in deterministic rules | `--lang`, `--category`, `--search`, `--format text\|json\|md` |
| `secopt version` | Prints version, brand, Go toolchain, and OS/arch (`-v` / `--version` aliases) | None |
| `secopt init [path]` | Writes a canonical starter `.secopt.json` atomically (refuses overwrite unless `--force`) | `--force` |
| `secopt calibrate [path]` | Detects languages, frameworks, infra stacks, monorepo modules, scale, and active rule packs | `--write-config` |
| `secopt fix [path]` | Runs 5 deterministic safe fixers with unified diff previews | `--dry-run`, `--apply`, `--allow-delete`, `--only <csv>` |
| `secopt scaffold` | Renders 9 embedded hardened templates passing `internal/infra` with 0 findings | `--type <caddy\|nginx\|systemd\|cloudflared\|pb-env\|pb-migration\|robots\|backup\|docker\|all>`, `--domain`, `--port`, `--user`, `--out`, `--force` |
| `secopt live <url>` | Probes HTTP security headers, OG `CORP`, hotlink, admin route, TLS >= 1.2, and DNS SPF/DMARC/CAA | `--allow-private`, `--confirm-target`, `--skip-dns`, `--skip-health`, `--strict-waf`, `--dns-server` |
| `secopt verify-hash <file>` | Constant-time SHA-256 verification against a digest or `checksums.txt` | `--sha256 <hex>`, `--checksums <path>` |

See [`docs/cli-reference.md`](docs/cli-reference.md) for the complete flag matrix, global flags, and exit codes (`0` pass, `1` findings >= `--fail-on`, `2` operational/SSRF error, `3` anti-tamper failure).

## Architecture Overview

`secopt` runs as a single static Go 1.24 binary built from source (`cmd/secopt`, `CGO_ENABLED=0`) backed by 13 zero-dependency internal packages and 179 built-in rules (128 code/SAST/crypto/secrets/language/cross-file rules, 32 infra/blueprint rules, and 19 livecheck/gate rules).

<p align="center">
  <img src="docs/diagrams/architecture-v0.1.svg" alt="Secopt v0.1.0 architecture overview" width="100%" />
</p>

Read the full package map and self-security invariants in [`docs/architecture.md`](docs/architecture.md).

## How the Pipeline Works

<p align="center">
  <img src="docs/diagrams/pipeline-flow.svg" alt="secopt all pipeline flow" width="100%" />
</p>

## AI CLI Hooks & Git Pre-Commit

`secopt hook` normalizes stdin JSON across AI coding harnesses and Git hooks, enforces a 24-hour deduplication cache (`UserCacheDir()/secopt/hook-state.json` with exclusive lockfile and symlink refusal), and blocks unsafe edits before they land.

<p align="center">
  <img src="docs/diagrams/hook-lifecycle.svg" alt="secopt hook lifecycle across AI CLIs" width="100%" />
</p>

Key hook environment controls:

- `SECOPT_DISABLE=1` disables `secopt hook` immediately (outputs `{}`, logs a warning to `stderr`, exits `0`). Legacy `SECURITY_OPTIMIZE_DISABLE=1` is also accepted.
- `SECOPT_HOOK_MODE=ask` switches Antigravity `PreToolUse` from default `"deny"` (on `critical` + `high`-confidence findings) to `"ask"`.
- `SECOPT_HOOK_BLOCK=1` forces Antigravity `PreToolUse` to `"deny"` on any blocking finding.
- `SECOPT_HOST=agy|claude|gemini|codex|portable|git` overrides stdin host auto-detection.

## Anti-Tamper Git Gate

`secopt gate` runs a shell-free `git diff` risk classifier alongside anti-tamper checks (`GATE-TMP-001..005`), including semantic JSON config policy comparison (`GATE-TMP-005`) and agent instruction file scans (`AGENTS.md`, `SKILL.md`, `CLAUDE.md`, `.cursorrules`, `GEMINI.md`). Valid starter `.secopt.json` files from `secopt init` pass cleanly; policy weakening exits with code `3` and is **never** suppressed by `--baseline`.

<p align="center">
  <img src="docs/diagrams/gate-exit-flow.svg" alt="secopt gate exit code flow" width="100%" />
</p>

## Deterministic Autofix (`secopt fix`)

`secopt fix` provides 5 deterministic safe fixers (dry-run by default):

1. `FIX-ROBOTS`: `robots.txt` admin/internal and AI crawler hardening
2. `FIX-GITIGNORE`: `.gitignore` secret and binary coverage
3. `FIX-ESBUILD-DROP`: `esbuild.drop` injection for simple Astro/Vite configs (skips complex configs safely and writes `.bak`)
4. `FIX-SOURCEMAP-CLEAN`: `.map` source-map backup-move into `.secopt-backup/<timestamp>/` (pass `--allow-delete` for permanent removal)
5. `FIX-ADMIN-HINT`: Admin UI default password hint removal

<p align="center">
  <img src="docs/diagrams/fix-scaffold-flow.svg" alt="secopt fix and scaffold flow" width="100%" />
</p>

## Configuration (`.secopt.json`)

Canonical config files are merged in order: `~/.config/secopt/config.json` (`%APPDATA%\secopt\config.json` on Windows), `<repo>/.secopt.json`, and `<repo>/.secopt.local.json`. Legacy `.security-optimize*.json` paths remain supported with a deprecation notice on `stderr`.

- Unknown keys are rejected strictly (`DisallowUnknownFields`).
- Symlinked config files are skipped automatically (and rejected if passed via `--config`).
- Weakening policy in a Git diff (`disable_rules`, widened `ignore_paths`, lowered `severity_overrides`, or weakened `fail_on`) triggers `GATE-TMP-005` (exit `3`).

See [`docs/configuration.md`](docs/configuration.md) for the full schema and RE2 custom rule syntax.

## Multi-CLI Install & Uninstall (8 Targets)

Supported installer targets are: `agy`, `claude`, `gemini`, `codex`, `opencode`, `cursor`, `git-hook`, and `path` (plus meta-target `all`). Canonical install directories use `secopt`, and `--uninstall` cleans up both `secopt` and legacy `security-optimize` paths.

```bash
# Preview and install across AI CLIs / Git hooks / PATH
./scripts/install.sh --target all --dry-run
./scripts/install.sh --target all
./scripts/install.sh --target cursor --repo /path/to/repo
./scripts/install.sh --target git-hook --repo /path/to/repo

# Uninstall cleanly (canonical + legacy paths)
./scripts/install.sh --target all --uninstall
./scripts/install.sh --target cursor --repo /path/to/repo --uninstall
# Windows: scripts\install.ps1 -Target all -Uninstall
```

`--target all` installs or uninstalls `agy`, `claude`, `gemini`, `codex`, `opencode`, and `path`. Repo-scoped targets `cursor` and `git-hook` require `--repo <path>`. Doc-only targets (`cursor`, `codex`, `opencode`) and `--dry-run` work even before building `./bin/secopt`. See [`docs/multi-cli-integration.md`](docs/multi-cli-integration.md) for host-specific details.

## GitHub Actions CI (Source-Built + SARIF)

Run `secopt` directly from source inside GitHub Actions without downloading external binary archives:

```yaml
name: secopt
on: [push, pull_request]
permissions:
  contents: read
  security-events: write

jobs:
  security-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - uses: actions/setup-go@d35c59abb061a4a6fb18e82ac0862c26744d6ab5 # v5.5.0
        with:
          go-version: "1.24"
          cache: false
      - name: Run secopt from source
        run: |
          go install github.com/lustresense/secopt/cmd/secopt@v0.1.0
          secopt all . --fail-on high --format sarif --out secopt.sarif
      - if: always()
        uses: github/codeql-action/upload-sarif@107d1bed955603d0450c957e04541fd3660ec063 # v3
        with:
          sarif_file: secopt.sarif
```

## Stability, Versioning & Verification Status

- **Pre-1.0 release (`v0.1.0`, `Y=1`):** Pure Go 1.24 stdlib (`0` external `go.mod` dependencies, `0` `.py`, `0` `.exe` committed).
- **Measured verification baseline (`linux/amd64`):**
  - `go vet ./...`: PASS (exit `0`)
  - `go test -race -count=1 ./...`: **14/14** packages PASS
  - Statement coverage (`go test -coverprofile`): **`85.0%`** aggregate, every package **`>= 77.0%`** (`77.0%`–`92.6%`)
  - Built-in catalog: **179** deterministic rules across **13** CLI subcommands
  - Self-calibration (`secopt calibrate .`): `scale=cli-tool`, `languages=[go, shell_ci]`, `infra_stacks=[github-actions]`
  - Self-scan (`secopt all . --no-color`): PASS (exit `0`)
- **Empirical OSS benchmarks:** Previously measured on `linux/amd64` against `pallets/flask`, `pocketbase/pocketbase`, and `honojs/hono` (see [`BENCHMARK.md`](BENCHMARK.md); self-reported external repo scans).
- **Scope disclosures:** Native Windows and macOS runtime checks are verified via GitHub Actions CI (`cross-platform-smoke`). Validation against live external web deployments is still pending.
- **Versioning policy:** Per [`VERSIONING.md`](VERSIONING.md), `secopt` uses strict `X.Y.Z` semantic versioning. Major version **`1.0.0` (`X`) is reserved exclusively for `@lustresense`**; contributors and AI coding agents must not increment `X`.

## Origin, Status & Safety Notice

`secopt` is an offline, deterministic Go implementation (Go 1.24 stdlib only, zero external `go.mod` dependencies, zero Python, zero LLM calls). It sends no telemetry or source code over the network and contains no prompt-injection or jailbreak payloads. Active HTTP probing of sensitive paths (`/_/`, `/.env`, `/.git/HEAD`) in `secopt live` requires explicit `--confirm-target` opt-in (and ignores SPA HTML 200 catch-all responses), while non-public IP targets (including loopback, private, link-local/metadata, multicast, unspecified, and RFC 6598 CGNAT `100.64.0.0/10`) are blocked by SSRF dial controls unless `--allow-private` is passed.

## Visual Identity & Brand Guidelines

The `secopt` visual identity (`visual-style/` and `assets/`) is **official and locked**. See [`visual-style/README.md`](visual-style/README.md) and [`visual-style/visual-style.md`](visual-style/visual-style.md) for the approved navy/cyan palette tokens (`#0B1220`, `#45C4E0`), typography (`Funnel Sans`, `Hanken Grotesk`, `IBM Plex Mono`), and diagram grammar. Contributors and AI coding agents may not alter brand assets, logo geometry, or files inside `visual-style/` without explicit `@lustresense` approval.

## License & Attribution (Apache-2.0 + NOTICE)

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 Lustresense (`https://lustresense.me`).

Per [`NOTICE`](NOTICE) and Section 4(d) of Apache-2.0, any redistribution or derivative work must retain the `NOTICE` file. `secopt` adapts rule identifiers (`LegacyAlias`) and definitions for `SAST-001..SAST-025` and `CRY-001..CRY-012` from Anthropic's `claude-plugins-official` (`security-guidance` plugin, Apache-2.0). All Go RE2 matchers, two-stage window checks, and engine logic were reimplemented from scratch in Go stdlib with no Python source code copied verbatim. See [`docs/license-audit.md`](docs/license-audit.md) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for full details.

## Documentation & Governance

- **Agent & Skill Guides:** [`AGENTS.md`](AGENTS.md) | [`skills/security-optimize/SKILL.md`](skills/security-optimize/SKILL.md) | [`skills/security-optimize/references/rule-catalog.md`](skills/security-optimize/references/rule-catalog.md) | [`skills/security-optimize/references/blueprint-pitfalls.md`](skills/security-optimize/references/blueprint-pitfalls.md) | [`skills/security-optimize/references/anti-overengineering.md`](skills/security-optimize/references/anti-overengineering.md)
- **Technical Reference:** [`docs/architecture.md`](docs/architecture.md) | [`docs/cli-reference.md`](docs/cli-reference.md) | [`docs/configuration.md`](docs/configuration.md) | [`docs/multi-cli-integration.md`](docs/multi-cli-integration.md) | [`docs/indonesia-pdp-guide.md`](docs/indonesia-pdp-guide.md) | [`BENCHMARK.md`](BENCHMARK.md)
- **Project Governance:** [`CONTRIBUTING.md`](CONTRIBUTING.md) | [`SECURITY.md`](SECURITY.md) | [`SUPPORT.md`](SUPPORT.md) | [`CHANGELOG.md`](CHANGELOG.md) | [`VERSIONING.md`](VERSIONING.md)
- **Licensing & Attribution:** [`LICENSE`](LICENSE) | [`NOTICE`](NOTICE) | [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) | [`docs/license-audit.md`](docs/license-audit.md)