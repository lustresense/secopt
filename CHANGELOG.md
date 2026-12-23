# Changelog

All notable changes to **Secopt - Security Optimizer (`secopt`)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [`VERSIONING.md`](VERSIONING.md) (`X.Y.Z`, where `X` is owner-only).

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
