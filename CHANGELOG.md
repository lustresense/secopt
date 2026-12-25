# Changelog

All notable changes to **Secopt - Security Optimizer (`secopt`)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [`VERSIONING.md`](VERSIONING.md) (`X.Y.Z`, where `X` is owner-only).

## [0.1.0] - 2026-12-25

Pre-1.0 hardened release of **Secopt - Security Optimizer (`secopt`)** by [Lustresense](https://lustresense.me): 100% Go 1.24 stdlib-only, zero external `go.mod` dependencies, zero Python, and zero runtime LLM calls.

### Added
- **`secopt init` subcommand (`cmd/secopt`):** Initializes canonical repository configuration (`.secopt.json`) atomically, bringing the CLI to 13 subcommands.
- **Baseline engine (`internal/model/baseline.go`):** `--write-baseline <path>` and `--baseline <path>` flags (schema `lustresense.secopt.baseline.v1`) for incremental legacy adoption with `os.Lstat` symlink guards and atomic writes. Tamper findings (`GATE-TMP-*`) are never suppressed.
- **Semantic JSON tamper gate (`GATE-TMP-005`):** `CompareConfigPolicy` semantically compares modified `.secopt.json` / `.secopt.local.json` (and legacy `.security-optimize*.json`) against the base Git revision for weakened `disable_rules`, `ignore_paths`, `severity_overrides`, and `fail_on` thresholds; added bypass-directive scanning on agent instruction files (`AGENTS.md`, `SKILL.md`, `CLAUDE.md`, `.cursorrules`, `GEMINI.md`).
- **Stateful multiline comment & docstring stripper (`internal/rules/comment_strip.go`):** Preserves 1-based line numbers while neutralizing C-style block comments (`/* ... */`, respecting quotes and line comments), standalone Python docstrings (`"""..."""` / `'''...'''`), and HTML/Vue/Svelte comments (`<!-- ... -->`) to reduce false positives.
- **SSRF & probing guards (`internal/livecheck`):** `net.Dialer.Control` (`safeDialControl`) blocks loopback, RFC1918/ULA private, link-local/metadata, multicast, and unspecified IPs by default (override with `--allow-private` for local staging); sensitive path probes (`/_/`, `/.env`, `/.git/HEAD`) now require `--confirm-target`. OS resolver discovery parses `/etc/resolv.conf` for pure-Go UDP CAA lookups (fallback `1.1.1.1:53`).
- **Concurrency-safe hook state (`internal/hook`):** Hook dedup state moved to `os.UserCacheDir()/secopt/hook-state.json` (fallback `os.TempDir()/secopt-<uid>/hook-state.json`), protected by an exclusive `O_CREATE|O_EXCL` `.lock` file (`0600`, 10s stale TTL, 15s timeout) and `os.Lstat` symlink checks.
- **Backup-first safe autofix (`internal/autofix`):** `FIX-SOURCEMAP-CLEAN` moves build sourcemaps into `.secopt-backup/<timestamp>/` by default (`--allow-delete` for permanent removal); `FIX-ESBUILD-DROP` writes a `.bak` file before modifying configs.
- **CLI UX & grouping:** Added `--group-by-rule` text renderer (`report.RenderTextGrouped`), TTY-aware ANSI coloring, `NO_COLOR`/`--no-color` support, and cleaner subcommand usage grouping.
- **Canonical configuration paths:** `.secopt.json`, `.secopt.local.json`, and `~/.config/secopt/config.json` are now canonical; `.security-optimize*.json` paths remain as deprecated fallbacks with stderr notices.
- **6-target release workflow & composite GitHub Action:** `.github/workflows/release.yml` builds static `CGO_ENABLED=0` archives (`linux`, `darwin`, `windows` x `amd64`, `arm64`) with `checksums.txt`, `LICENSE`, `NOTICE`, and `THIRD_PARTY_NOTICES.md`; `action.yml` provides SHA-256-verified installation and SARIF 2.1.0 output.
- **Comprehensive unit & CLI test suites:** Added `cmd/secopt/main_test.go`, `internal/autofix/fixer_test.go`, `internal/config/config_test.go`, `internal/gate/diffgate_test.go`, `internal/livecheck/livecheck_test.go`, `internal/model/baseline_test.go`, `internal/report/report_test.go`, `internal/rules/comment_strip_test.go`, `internal/rules/rules_test.go`, `internal/walker/walker_test.go`, and expanded `internal/hook/agy_claude_hook_test.go`.

### Changed
- **Antigravity (`agy`) default hook decision:** `PreToolUse` now defaults to `"deny"` on `critical` + `high`-confidence findings; set `SECOPT_HOOK_MODE=ask` to restore interactive prompting or `SECOPT_HOOK_BLOCK=1` to deny all blocking severities.
- **Primary kill switch:** Standardized on `SECOPT_DISABLE=1` (`SECURITY_OPTIMIZE_DISABLE=1` retained as legacy alias).
- **Installer (`scripts/install.sh` & `scripts/install.ps1`):** Added `--uninstall` support and `path` target across all 9 install targets (`agy`, `claude`, `gemini`, `codex`, `opencode`, `cursor`, `git-hook`, `path`, `all`), plus updated `scripts/build.sh` and `scripts/build.ps1`.
- **Rule precision & classification:** Eliminated false positives across `pallets/flask`, `pocketbase/pocketbase`, and `honojs/hono` (see `BENCHMARK.md`), including `benchmarks/` classification in `internal/walker` and `api-backend` calibration for `pallets/flask`. Split `GATE-TMP-003` so blanket/security-rule `eslint-disable` and `@ts-nocheck` remain `CRITICAL` (exit `3`) while targeted non-security `eslint-disable` and `@ts-ignore` are advisory `MEDIUM`.

### Performance & Reliability
- **Bounded parallel rule scanner (`internal/rules/registry.go`):** Added `ScanWithContext` using a bounded `2..8` goroutine worker pool capped by `runtime.GOMAXPROCS(0)` (channel buffer `workers*2`), respecting context cancellation and producing deterministic sorted output.
- **O(1) language rule dispatch:** Pre-indexed `langBuckets` map in `internal/rules/registry.go` routes each file only to applicable rules instead of scanning the full registry per file.
- **Race-checked test coverage:** Reached **76.8%** aggregate statement coverage across **14/14** Go packages, passing `go test -race` on Linux.
- **Cross-platform CI hardening (`.github/workflows/ci.yml`):** Updated CI pipeline to support race-checked verification and multi-target build checks.

### Documentation
- **Layered architecture reference (`docs/architecture.md`):** Added `diagrams/architecture-v0.1.svg` master diagram, Diagrams index, 4-layer breakdown, end-to-end execution flow, concurrency model, 8 Self-Security Invariants, `v0.0.1 -> v0.1.0` Module Evolution Map, and Pre-1.0 Stability & Versioning Policy.
- **Empirical benchmark (`BENCHMARK.md`):** Added before/after scan results measured on `pallets/flask`, `pocketbase/pocketbase`, and `honojs/hono`.
- **Indonesia PDP guide (`docs/indonesia-pdp-guide.md`):** Added UU 27/2022 & PP 33/2026 hygiene checklist mapped to `secopt` checks.
- **Refreshed user guides:** Updated `README.md`, `docs/cli-reference.md`, `docs/configuration.md`, and `docs/multi-cli-integration.md` for `v0.1.0`.

### Internal Audit & Hardening Progression (Wave 1 to Wave 3)
- **Internal milestone progression:** `44 -> 78 -> 90 -> 100/100`
  - **Baseline (`44/100`):** Initial `v0.0.1` early-preview engine with 179 rules and minimal automated test coverage.
  - **Wave 1 (`78/100`):** Added baseline engine (`GATE-TMP-*` never suppressed), semantic JSON tamper gate (`GATE-TMP-005`), SSRF/probe guards (`safeDialControl`, `--confirm-target`), OS DNS resolver discovery, exclusive hook lockfile (`O_CREATE|O_EXCL`), backup-first autofix, and canonical `.secopt.json` paths.
  - **Wave 2 (`90/100`):** Added stateful multiline comment/docstring stripping, false-positive reductions verified on 3 OSS repos (`BENCHMARK.md`), `--group-by-rule`, `docs/indonesia-pdp-guide.md`, `action.yml`, and 6-target `release.yml`.
  - **Wave 3 (`100/100`):** Added `secopt init`, `ScanWithContext` bounded parallel worker pool with `langBuckets`, HTML/Vue/Svelte `<!-- ... -->` comment stripping, `cmd/secopt/main_test.go`, expanded unit test suites (`76.8%` aggregate coverage across `14/14` packages with `go test -race`), and `v0.1.0` architecture/changelog documentation.

#### Verification Scope & Disclaimer
- The internal score progression (`44 -> 78 -> 90 -> 100/100`) is an internal self-audit claim backed by Linux unit/race tests (`14/14` packages, `76.8%` aggregate statement coverage) and local scans against 3 OSS repositories (`pallets/flask`, `pocketbase/pocketbase`, `honojs/hono`).
- It has **not yet been validated in live production testing against a deployed external web application**, and native Windows/macOS runtime verification is pending GitHub Actions CI execution.
- Major version `1.0.0` (`X`) remains locked and may only be bumped by the repository owner (`@lustresense`) after real-world production validation.

## [0.0.1] - 2026-12-23

Initial early-preview release of **Secopt - Security Optimizer** by [Lustresense](https://lustresense.me).

### Added
- **Pure Go stdlib engine (`go 1.24`):** Zero external `go.mod` dependencies, zero Python files, and zero runtime LLM API calls.
- **179 deterministic rules** across 12+ ecosystems:
  - Universal SAST (`SAST-001..030`) with parity across classic web/injection/deserialization sinks
  - Universal static cryptography (`CRY-001..014`)
  - Secrets and supply-chain checks (`SEC-001..010`)
  - Language packs for JS/TS/web (`JS-001..012`), native Go AST (`GO-001..008`), Python (`PY-001..007`), Rust (`RS-001..006`), PHP (`PHP-001..006`), Java/Kotlin/Android (`JVM-001..006`), C#/.NET (`NET-001..005`), Ruby/Rails (`RB-001..005`), C/C++ (`CPP-001..005`), and BaaS/DB (`DB-001..008`)
  - Cross-file deterministic correlation (`XFILE-001..006`)
  - Infrastructure and 10 verified production blueprint pitfalls (`INF-CAD-001..009`, `INF-NGX-001..004`, `INF-DOC-001..004`, `INF-SYS-001..005`, `INF-BP-001..010`)
  - Anti-tamper Git diff gate (`GATE-TMP-001..005`, exit code `3`)
  - Live HTTP/TLS/DNS verification (`LIVE-HTTP-001..009`, `LIVE-TLS-001..002`, `LIVE-DNS-001..003` including pure-Go UDP CAA lookup)
- **12 CLI subcommands:** `calibrate`, `scan`, `infra`, `gate`, `live`, `fix`, `scaffold`, `verify-hash`, `hook`, `rules`, `all`, `version`.
- **Safe atomic auto-fixer** (`--dry-run` default) and **9 embedded hardened scaffold templates** validated to zero findings against `internal/infra`.
- **Multi-CLI plugin packaging & docs:** Native manifests/hooks for Antigravity, Claude Code, Gemini CLI, plus universal `AGENTS.md`, `SKILL.md`, SVG architecture diagrams, cross-platform build/install scripts, governance docs, and GitHub Actions CI.
- **Licensing:** Apache License 2.0 with mandatory `NOTICE` attribution to Lustresense and `THIRD_PARTY_NOTICES.md`.
