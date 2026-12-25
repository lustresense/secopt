# Architecture Overview

`secopt` (`github.com/lustresense/secopt`) is a single static CLI binary (`cmd/secopt`, Go 1.24 stdlib-only, 0 external `go.mod` dependencies, 0 Python, 0 runtime LLM calls) backed by **13 zero-dependency internal Go packages** (14 Go packages total including `cmd/secopt`) and **179 total built-in rules**:

- 128 code, SAST, cryptography, secrets, language-pack, and cross-file correlation rules (`internal/rules`)
- 32 infrastructure and production blueprint rules (`internal/infra`)
- 19 livecheck and anti-tamper gate rules (`internal/livecheck`, `internal/gate`)

![Secopt v0.1.0 Layered Architecture](diagrams/architecture-v0.1.svg)

## Diagrams

All 5 diagrams follow the **official & locked** visual style defined in [`../visual-style/README.md`](../visual-style/README.md) and [`../visual-style/visual-style.md`](../visual-style/visual-style.md) (navy/cyan tokens, flat surfaces, shield security checkpoints, no neon glow filters).

- [Secopt v0.1.0 Layered Architecture](diagrams/architecture-v0.1.svg)
- [Full Pipeline (`secopt all`)](diagrams/pipeline-flow.svg)
- [Anti-Tamper Git Gate (`secopt gate`)](diagrams/gate-exit-flow.svg)
- [Multi-CLI Hook Lifecycle (`secopt hook`)](diagrams/hook-lifecycle.svg)
- [Safe Auto-Fix & Hardened Scaffolding](diagrams/fix-scaffold-flow.svg)

## 4 Architectural Layers

### Layer 1: CLI & Entrypoint (`cmd/secopt`)

- Parses flags, global options, and 13 subcommands: `init`, `calibrate`, `scan`, `infra`, `gate`, `live`, `fix`, `scaffold`, `verify-hash`, `hook`, `rules`, `all`, `version`.
- Coordinates exit codes (`0` clean, `1` finding threshold met, `2` operational/config error, `3` anti-tamper gate block).
- Provides `cmd/secopt/main_test.go` covering CLI dispatch, `init`, formatting, and exit-code behavior.
- Handles `NO_COLOR` / `--no-color`, `--group-by-rule`, `--write-baseline`, `--baseline`, and atomic `--out` report persistence.

### Layer 2: Configuration, Walking & Calibration

- `internal/config`: Layered config loader merging built-in defaults -> user config (`~/.config/secopt/config.json`) -> `.secopt.json` -> `.secopt.local.json` (with deprecated `.security-optimize*.json` fallbacks and stderr notices). Enforces `os.Lstat` symlink guards, strict `DisallowUnknownFields`, and linear-time RE2 custom rule compilation.
- `internal/walker`: Root containment via `SafeJoin`, build/vendor directory skip list, binary and size guards (2 MB default), test/fixture/benchmark classification (including `benchmarks/`), language detection, and build-output metadata collection.
- `internal/calibrate`: Auto-detector for 12+ languages and frameworks, depth-3 monorepo module discovery, scale profiler (`api-backend`, `monorepo`, etc.), and dynamic anti-overengineering matrix.
- `internal/model`: Core types (`Finding`, `Severity`, `Language`, `ScaleProfile`, `ProjectProfile`, `Report`), `ToolVersion` (`0.1.0`), SHA-256 fingerprinting, deterministic deduplication and sorting, exit codes (`0/1/2/3`), and baseline engine (`baseline.go`, schema `lustresense.secopt.baseline.v1`, `os.Lstat` symlink guards, atomic writes; `GATE-TMP-*` findings are never suppressed).

### Layer 3: Parallel Analysis & Security Engines

- `internal/rules`: Rule registry with pre-indexed `langBuckets` for O(1) language dispatch, bounded parallel worker pool (`ScanWithContext`), stateful multiline comment stripper (`comment_strip.go` handling `/* ... */`, standalone Python docstrings `"""..."""` / `'''...'''`, and HTML/Vue/Svelte `<!-- ... -->`), 30 SAST rules, 14 crypto rules, 10 secret/supply-chain rules, 10 language packs (including native `go/parser` + `go/ast`), and 6 cross-file correlation rules (`128` total).
- `internal/infra`: Static auditors for Caddyfile, Nginx, Docker/Compose, systemd, Cloudflared, backup scripts, and 10 blueprint pitfalls (`32` total).
- `internal/gate`: Shell-free `git diff` runner, risk tier classifier (`LOW`/`HIGH`/`UNKNOWN`), anti-tamper blocker (`GATE-TMP-001..005`), semantic JSON config policy comparison (`CompareConfigPolicy` for `GATE-TMP-005`), agent instruction file scanning (`AGENTS.md`, `SKILL.md`, `CLAUDE.md`, `.cursorrules`, `GEMINI.md`), and atomic provenance JSON writer.
- `internal/livecheck`: SSRF-hardened `net/http` client using `net.Dialer.Control` (`safeDialControl`) to block loopback, RFC1918/ULA private, link-local/metadata, multicast, and unspecified IPs unless `--allow-private` is set; enforces `TLS >= 1.2` and disables redirects; requires `--confirm-target` for sensitive paths (`/_/`, `/.env`, `/.git/HEAD`); implements pure-Go UDP wire DNS CAA queries reading `/etc/resolv.conf` (fallback `1.1.1.1:53`).

### Layer 4: Runtime Protection, Remediation & Reporting

- `internal/hook`: Multi-host lifecycle hook engine supporting `agy` (strict protojson defaulting to `"deny"` on `critical` + `high`-confidence findings unless `SECOPT_HOOK_MODE=ask`), `claude`, `gemini`, `codex`, `portable`, and `git`. Stores 24h dedup state at `os.UserCacheDir()/secopt/hook-state.json` (fallback `os.TempDir()/secopt-<uid>/hook-state.json`), guarded by an exclusive lockfile and `os.Lstat` symlink checks.
- `internal/autofix`: Dry-run-by-default safe patcher with unified diff previews, backup-first sourcemap handling (`.secopt-backup/<timestamp>/` unless `--allow-delete`), `isComplexViteConfig` guard, `.bak` backups on config edits, and atomic file replacement.
- `internal/scaffold`: `//go:embed` renderer for 9 hardened templates with strict input validation, verified to pass `internal/infra` with 0 findings.
- `internal/checksum`: Streaming SHA-256 digester and `checksums.txt` verifier using `crypto/subtle.ConstantTimeCompare`.
- `internal/report`: Renderers for `text` (honoring `NO_COLOR` / `--no-color`, automatic non-TTY ANSI stripping, and `--group-by-rule` via `RenderTextGrouped`), pretty `json`, `SARIF 2.1.0`, and Markdown reports.

## End-to-End Execution Flow (`secopt all`)

1. **Bootstrap & Config:** `cmd/secopt` parses CLI flags, checks `SECOPT_DISABLE=1`, and loads layered config via `internal/config` (rejecting symlinks and unknown fields).
2. **Walk & Calibrate:** `internal/walker` enumerates repository files under `SafeJoin` containment and classifies test/fixture/benchmark paths; `internal/calibrate` builds `ProjectProfile` (languages, frameworks, scale, modules).
3. **Rule & Infra Scan:** `internal/rules.Registry.ScanWithContext` dispatches file-scoped rules through `langBuckets` across a bounded worker pool, strips multiline comments/docstrings/HTML comments while preserving 1-based line numbers, runs custom RE2 rules, and executes cross-file correlation rules. `internal/infra` audits deployment configs in the same pass.
4. **Gate & Optional Livecheck:** `internal/gate` runs shell-free `git diff` checks, semantic config policy comparison, and agent instruction scanning. When a target URL is supplied, `internal/livecheck` performs SSRF-guarded HTTP/TLS/DNS checks.
5. **Baseline Filtering:** If `--baseline` is provided, matched non-tamper findings are suppressed; `GATE-TMP-*` findings always pass through. If `--write-baseline` is set, the current finding fingerprints are persisted atomically.
6. **Reporting & Exit Code:** `internal/report` renders the chosen format (`text`, `json`, `sarif`, `md`) to stdout or atomically to `--out`, and the CLI exits with `0`, `1`, `2`, or `3`.

## Concurrency Model

- **Bounded scan worker pool (`internal/rules/registry.go`):** `ScanWithContext(ctx, sc, entries)` computes `workers = clamp(runtime.GOMAXPROCS(0), 2, 8)`, capped to `len(entries)` (minimum `1`), feeds file entries through a buffered channel (`workers*2`), and respects `ctx` cancellation.
- **Deterministic output:** Each worker appends findings to a local slice; slices are merged after wait and passed through deterministic deduplication and sorting so output ordering does not depend on goroutine scheduling.
- **Exclusive hook state lockfile (`internal/hook/agy_claude_hook.go`):** `withStateLock` creates `hook-state.json.lock` via `os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)` containing the owner PID. Both state and lock paths are checked with `os.Lstat` against symlinks. Stale locks older than `10s` (`stateLockStaleTTL`) are reclaimed, with a `15s` acquisition timeout (`stateLockTimeout`).

## Self-Security Invariants

1. **Zero external dependencies:** `go.mod` uses Go 1.24 stdlib only (host-native static binary built from source with `CGO_ENABLED=0`, zero `.exe` release artifacts).
2. **No shell interpolation:** `git` is invoked only via `exec.CommandContext(ctx, "git", args...)`.
3. **Root containment & symlink guards:** `walker.SafeJoin` rejects path escapes; `os.Lstat` guards config loading, baseline files, and hook state/lock paths against symlinks.
4. **SSRF & active-probe protection:** `safeDialControl` blocks non-public IPs (including RFC 6598 CGNAT `100.64.0.0/10` and reserved/documentation prefixes) by default (`--allow-private` required for local staging); sensitive path probes require `--confirm-target` and ignore SPA HTML 200 catch-alls.
5. **Verified TLS 1.2+:** `InsecureSkipVerify: false` and `MinVersion: tls.VersionTLS12` throughout `internal/livecheck`.
6. **Constant-time verification:** `crypto/subtle.ConstantTimeCompare` in `internal/checksum`.
7. **Atomic persistence:** `temp file -> fsync -> close -> rename` across `autofix`, `scaffold`, `gate`, `hook`, `baseline`, `init`, and report `--out`.
8. **Linear-time regexes:** Go RE2 only (no backtracking ReDoS).

## Module Evolution Map (`v0.0.1 -> v0.1.0`)

| Module | Status | Key Changes in `v0.1.0` |
| --- | --- | --- |
| `cmd/secopt` | `HARDENED` | Added `init` subcommand (13 total), `--baseline`/`--write-baseline`, `--group-by-rule`, `--allow-private`, `--confirm-target`, `--allow-delete`, TTY-aware coloring, strict `--block-on` exit `2` validation, and `cmd/secopt/main_test.go`. |
| `internal/model` | `HARDENED` | Added `baseline.go` and `baseline_test.go` (schema `lustresense.secopt.baseline.v1`, symlink guards, atomic writes, `GATE-TMP-*` never suppressed); bumped `ToolVersion` to `0.1.0`. |
| `internal/config` | `HARDENED` | Standardized canonical `.secopt.json`, `.secopt.local.json`, and `~/.config/secopt/config.json` paths with deprecated `.security-optimize*.json` fallbacks; added `config_test.go`. |
| `internal/walker` | `HARDENED` | Added `benchmarks/` classification as test/fixture files, `.tmpl` scaffold-template exclusion from active language detection, and `walker_test.go`. |
| `internal/calibrate` | `HARDENED` | Refined scale classification (excluding reference HTML under `visual-style/`/`docs/` and `.tmpl` templates so `secopt` calibrates itself as `cli-tool`). |
| `internal/rules` | `HARDENED` | Added `langBuckets` O(1) dispatch, `ScanWithContext` bounded `2..8` worker pool with deterministic sorting, `comment_strip.go` (`/* ... */`, Python docstrings, HTML/Vue/Svelte `<!-- ... -->`), false-positive fixes in `lang_python.go`, `universal_crypto.go`, and `universal_secrets.go`, plus `comment_strip_test.go` and `rules_test.go`. |
| `internal/infra` | `STABLE` | Retains 32 Caddyfile, Nginx, Docker/Compose, systemd, Cloudflared, backup, and blueprint pitfall rules with zero-finding scaffold verification. |
| `internal/gate` | `HARDENED` | Added semantic JSON config policy comparison (`CompareConfigPolicy` for `GATE-TMP-005` without false-positive regex hits on valid starter `.secopt.json`), agent instruction file scanning, split `GATE-TMP-003` severity, and `diffgate_test.go`. |
| `internal/livecheck` | `HARDENED` | Added `safeDialControl` SSRF guard (incl. CGNAT `100.64.0.0/10` and reserved prefixes), `--confirm-target` guard with SPA-safe `LIVE-HTTP-005` matching, OS `/etc/resolv.conf` parsing for UDP DNS CAA lookups (fallback `1.1.1.1:53`), and `livecheck_test.go`. |
| `internal/autofix` | `HARDENED` | Backup-first sourcemap handling (`.secopt-backup/<timestamp>/` unless `--allow-delete`), `.bak` backups on config edits, and `fixer_test.go`. |
| `internal/scaffold` | `STABLE` | Retains 9 `//go:embed` hardened templates validated to zero findings against `internal/infra`. |
| `internal/checksum` | `STABLE` | Retains streaming SHA-256 digester and constant-time `checksums.txt` verifier. |
| `internal/hook` | `HARDENED` | Defaulted `agy` `PreToolUse` decision to `"deny"` on `critical` + `high`-confidence findings (`SECOPT_HOOK_MODE=ask` to prompt), moved cache to `UserCacheDir()/secopt/hook-state.json`, added `O_CREATE|O_EXCL` `.lock` file (`0600`, 10s stale TTL, 15s timeout) and `os.Lstat` symlink checks, expanded `agy_claude_hook_test.go`. |
| `internal/report` | `HARDENED` | Added `RenderTextGrouped` (`--group-by-rule`), automatic non-TTY ANSI stripping, `NO_COLOR`/`--no-color` handling, and `report_test.go`. |
| `BENCHMARK.md` | `NEW` | Empirical before/after scan results across `pallets/flask`, `pocketbase/pocketbase`, and `honojs/hono` (self-reported). |
| `docs/indonesia-pdp-guide.md` | `NEW` | UU 27/2022 & PP 33/2026 hygiene checklist mapped to `secopt` checks. |

## Pre-1.0 Stability & Versioning Policy

Per [`VERSIONING.md`](../VERSIONING.md), `secopt` follows a strict `X.Y.Z` semantic versioning policy:

- **`v0.1.0` (`Y=1`):** Stabilizes the offline Go architecture, rule engine, concurrency model, and CLI surface (`13` subcommands, `179` rules). Minor versions (`Y`) increment by `+1` for new features, rule packs, or subcommands; patch versions (`Z`) increment by `+1` for bug fixes, false-positive reductions, docs, or internal refactors.
- **Major version `X` (`1.0.0`) is strictly owner-only (`@lustresense`).** Contributors and AI coding agents must not increment `X`. A `1.0.0` release requires explicit owner authorization after real-world production validation.
- **Single source of truth:** Version bumps must synchronize `VERSION`, `internal/model/types.go` (`ToolVersion`), `plugin.json`, `.claude-plugin/plugin.json`, `gemini-extension.json`, `skills/security-optimize/references/rule-catalog.md`, `README.md`, and `CHANGELOG.md` in the same commit.

## Verification Baseline

- Aggregate statement coverage: **`85.0%`** across **14/14** Go packages (every package **`>= 77.0%`**), passing `go test -race`.
- Real-world OSS benchmark: measured locally on `linux/amd64` against `pallets/flask`, `pocketbase/pocketbase`, and `honojs/hono` (see [`BENCHMARK.md`](../BENCHMARK.md)).
