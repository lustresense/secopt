# Architecture Overview

`secopt` (`github.com/lustresense/secopt`) is organized as a single CLI binary (`cmd/secopt`) backed by **13 zero-dependency internal Go packages**.

## Package Map

| Package | Responsibility |
|---|---|
| `internal/model` | Core types (`Finding`, `Severity`, `Language`, `ScaleProfile`, `ProjectProfile`, `Report`), SHA-256 fingerprinting, deterministic deduplication/sorting, exit codes (`0/1/2/3`) |
| `internal/config` | Layered `.security-optimize.json` loader (defaults → user → repo → local), `os.Lstat` symlink guard, linear-time RE2 custom rule compiler |
| `internal/walker` | `SafeJoin` root containment, build/vendor skip list, binary/size guards (2 MB default), test/fixture classifier, language detection, build-output metadata collector |
| `internal/calibrate` | 12+ language and framework auto-detector, depth-3 monorepo module discovery, scale profiler, dynamic anti-overengineering matrix |
| `internal/rules` | Rule registry, bounded concurrent worker pool, 30 SAST rules, 14 crypto rules, 10 secret/supply-chain rules, 10 language packs (55 rules incl. native `go/parser`+`go/ast`), and 6 cross-file correlation rules (`128` rules total) |
| `internal/infra` | Caddyfile, Nginx, Docker/Compose, systemd, Cloudflared, backup scripts, and 10 blueprint pitfall auditors (`32` rules) |
| `internal/gate` | Shell-free `git diff` runner, risk tier classifier (`LOW`/`HIGH`/`UNKNOWN`), anti-tamper suppression blocker (`5` rules), atomic provenance JSON writer |
| `internal/livecheck` | Hardened `net/http` client (`TLS >= 1.2`, no redirects), HTTP/TLS probes, pure-Go UDP wire DNS CAA query (`14` rules) |
| `internal/autofix` | Dry-run-by-default safe patcher with unified diff previews and atomic `temp -> fsync -> close -> rename` writes |
| `internal/scaffold` | `//go:embed` renderer for 9 hardened templates with strict input validation, verified to pass `internal/infra` with 0 findings |
| `internal/checksum` | Streaming SHA-256 digester and `checksums.txt` verifier using `crypto/subtle.ConstantTimeCompare` |
| `internal/hook` | Multi-host lifecycle hook engine (`agy` strict protojson, `claude`, `gemini`, `codex`, `portable`, `git`) with 24-hour dedup cache (`0600` perms) |
| `internal/report` | Renderers for `text` (honoring `NO_COLOR`), pretty `json`, valid `SARIF 2.1.0`, and Markdown audit reports |

## Diagrams

- [Full Pipeline (`secopt all`)](diagrams/pipeline-flow.svg)
- [Multi-CLI Hook Lifecycle (`secopt hook`)](diagrams/hook-lifecycle.svg)
- [Anti-Tamper Git Gate (`secopt gate`)](diagrams/gate-exit-flow.svg)
- [Safe Auto-Fix & Hardened Scaffolding](diagrams/fix-scaffold-flow.svg)

## Self-Security Invariants

1. **No shell interpolation:** `git` is invoked only via `exec.CommandContext(ctx, "git", args...)`.
2. **Root containment:** `walker.SafeJoin` validates absolute cleaned paths and rejects symlink escapes.
3. **Verified TLS 1.2+:** `InsecureSkipVerify: false` and `MinVersion: tls.VersionTLS12` throughout `internal/livecheck`.
4. **Constant-time verification:** `crypto/subtle.ConstantTimeCompare` in `internal/checksum`.
5. **Atomic persistence:** `temp file -> fsync -> close -> rename` across `autofix`, `scaffold`, `gate`, `hook`, and report `--out`.
6. **Linear-time regexes:** Go RE2 only (no backtracking ReDoS).
