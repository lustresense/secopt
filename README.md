<p align="center">
  <img src="assets/secopt-banner.png" alt="secopt banner" width="100%" />
</p>

<h1 align="center">Secopt - Security Optimizer</h1>

<p align="center">
  Anyone can build for the web now and ship gaps they never saw.<br />
  Offline pure-Go security optimizer with 179 deterministic rules to unearth flaws and pack the ground solid.
</p>

<p align="center">
  <a href="#origin-status-and-safety-notice"><img src="https://img.shields.io/badge/version-0.0.1--alpha-0B172B?style=flat-square&labelColor=07101F&color=0891B2" alt="Version 0.0.1-alpha" /></a>
  <a href="#design-invariants"><img src="https://img.shields.io/badge/go.mod-0%20external%20deps-0B172B?style=flat-square&labelColor=07101F&color=0E7490" alt="Zero external dependencies" /></a>
  <a href="#design-invariants"><img src="https://img.shields.io/badge/runtime-offline%20%7C%200%20LLM-0B172B?style=flat-square&labelColor=07101F&color=0284C7" alt="Zero LLM runtime" /></a>
  <a href="#design-invariants"><img src="https://img.shields.io/badge/python-0%20files-0B172B?style=flat-square&labelColor=07101F&color=155E75" alt="Zero Python files" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-0B172B?style=flat-square&labelColor=07101F&color=0D9488" alt="Apache-2.0 License" /></a>
</p>

`secopt` is a static Go binary and multi-agent plugin by [Lustresense](https://lustresense.me). The name pairs **Security Optimizer** with ***sekop*** (Indonesian for **shovel**): a straightforward, sharp hand tool built to scoop out baseline security gaps left behind by fast agentic AI coding, and pack the ground solid before you ship — locally, in milliseconds, without sending source code to a remote API.

## Origin, status, and safety notice

In the agentic era, anyone can ship code fast — and just as easily bury basic security flaws beneath working features. Like a *sekop* (shovel), `secopt` exists to dig those baseline gaps back up cleanly before deployment: injection sinks, weak crypto, leaked secrets, proxy misconfigurations, and blueprint pitfalls.

This repository began as the owner's documented learning notes on security engineering in the agentic era, translated directly into Go code. It is published as working documentation (`v0.0.1`) rather than a battle-tested commercial scanner, and it has not yet been field-tested across broad external production setups. Review its findings against your own environment and open an issue if you hit a false positive or edge case.

Every part of this repository is plain, auditable code. There are no jailbreak prompts, no prompt-injection payloads, no hidden telemetry, and no obfuscated commands in the Go source, `AGENTS.md`, `SKILL.md`, hook configs, or install scripts. The binary compiles from the Go standard library alone (`go.mod` has zero external dependencies), and `scripts/install.sh` / `scripts/install.ps1` support `--dry-run` so you can inspect every target path before copying a single file.

## Why secopt

Security tooling for small and mid-sized web projects usually lands at two extremes. Enterprise suites drown a single-VPS repo in irrelevant alerts, while AI review hooks ship your git diffs to a remote LLM and stall every edit behind a network call.

`secopt` compiles into one static binary with zero third-party packages and zero Python wrappers. Before scanning, it reads your manifests and directory tree to classify languages, frameworks, monorepo modules, and deployment scale (`static-site`, `single-vps-app`, `api-backend`, `ml-ai`, and others), keeping unrelated rule packs quiet. During Git gating, it checks added diff lines for suppression pragmas (`nosemgrep`, `eslint-disable`, `trivy:ignore`, `#nosec`, `@ts-nocheck`, `secopt:ignore`) and exits with code `3` if a diff tries to silence a rule instead of fixing it.

## How it works

### Full pipeline (`secopt all [path]`)

`secopt all` walks the repo under `walker.SafeJoin`, calibrates the stack profile, runs active code, cross-file, infrastructure, and Git checks in parallel, optionally probes a live URL, deduplicates findings by SHA-256 fingerprint, and writes text, JSON, SARIF 2.1.0, or Markdown output.

![secopt full pipeline diagram](docs/diagrams/pipeline-flow.svg)

### Multi-CLI lifecycle hooks (`secopt hook`)

`secopt hook` reads hook payloads from `stdin`, auto-detects the host (`agy`, `claude`, `gemini`, `codex`, or `portable`), and prints host-compliant JSON on `stdout`. Setting `SECURITY_OPTIMIZE_DISABLE=1` bypasses all checks immediately with `{}` and exit code `0`.

![secopt multi-CLI hook lifecycle diagram](docs/diagrams/hook-lifecycle.svg)

### Anti-tamper Git gate (`secopt gate`)

The gate calls `git diff` directly with argument slices (never through a shell), assigns a diff risk tier (`LOW`, `HIGH`, or `UNKNOWN`), scans changed files, and rejects newly added suppression pragmas with exit code `3`. Pass `--provenance-out` to save a JSON verdict.

![secopt anti-tamper git gate diagram](docs/diagrams/gate-exit-flow.svg)

### Safe auto-fix and hardened templates

`secopt fix` runs in `--dry-run` mode by default and prints unified diffs before touching disk; `--apply` writes atomically (`temp -> fsync -> rename`). `secopt scaffold` renders nine embedded production templates (`//go:embed`) pre-validated against `internal/infra` with zero high or critical findings.

![secopt autofix and scaffold diagram](docs/diagrams/fix-scaffold-flow.svg)

## Rule coverage

`secopt` includes 179 deterministic rules across language packs, cross-file correlation, infrastructure configs, Git tamper checks, and live probes.

| Group | Count | Rule IDs | Scope |
|---|---:|---|---|
| Universal SAST | 30 | `SAST-001..030` | 25 rule definitions adapted from Anthropic `security-guidance` (`patterns.py`, Apache-2.0) plus SQLi, SSRF, path traversal, open redirect, and CORS |
| Universal Crypto | 14 | `CRY-001..014` | 12 of 18 rule definitions mapped from `crypto_patterns.py` (Apache-2.0) plus weak KDF cost and missing server token pepper |
| Secrets and supply chain | 10 | `SEC-001..010` | PEM keys, provider tokens, DB URIs, Shannon entropy, default admin hints, tracked binaries, `curl\|sh`, unpinned downloads, mutable Actions, unfrozen installs |
| JS / TS / web frameworks | 12 | `JS-001..012` | Vue/Svelte/Angular raw HTML, prototype pollution, `localStorage` tokens, Express/NoSQL, ReDoS, Canvas OOM, WebAudio leaks, `fetch` timeouts, `esbuild.drop`, `.map` leaks, `robots.txt`/`404`/`admin`/GIF |
| Go (native `go/ast`) | 8 | `GO-001..008` | Shell exec, SQL concat/Sprintf, `html/template` and `text/template`, `http.Server` timeouts, `tls.Config`, `math/rand`, timing compare, `unsafe.Pointer` and path join |
| Python | 7 | `PY-001..007` | SSTI and `mark_safe`, Django debug/CSRF, FastAPI CORS, Zip Slip `extractall`, `mktemp`, raw SQLAlchemy |
| Rust | 6 | `RS-001..006` | `unsafe` and transmute, shell `format!`, Reqwest TLS, SQLx injection, web handler `unwrap`, weak RNG |
| PHP | 6 | `PHP-001..006` | `unserialize`, shell exec, LFI/RFI include, Blade/echo XSS, Laravel mass assignment and raw SQL, loose compare |
| Java / Kotlin / Android | 6 | `JVM-001..006` | Unsafe deserialization, Runtime/JDBC, XXE, Spring CSRF/SpEL, TrustAll TLS, Android manifest and WebView |
| C# / .NET | 5 | `NET-001..005` | `BinaryFormatter`, `SqlCommand`/`FromSqlRaw`, `Process.Start`, Razor `@Html.Raw`/CSRF, TLS callback |
| Ruby / Rails | 5 | `RB-001..005` | `Marshal`/`YAML.load`/eval, command interpolation, `.html_safe`/`raw`, ActiveRecord SQLi, `permit!`/CSRF |
| C / C++ | 5 | `CPP-001..005` | Unbounded buffer APIs, format strings, `system`/`popen`, `mktemp`/`tmpnam`, `malloc` overflow |
| BaaS / DB | 8 | `DB-001..008` | PocketBase `realIP`/`trustedProxy`, SVG upload MIME, public `createRule`, atomic rate limit, sort indexes, array bounds, Supabase RLS, Prisma unsafe raw SQL |
| Cross-file correlation | 6 | `XFILE-001..006` | Proxy IP trust mismatch, backend and UI default admin leak, admin cache and `/_/` exposure, CSP vs Turnstile/Access, SSG `[slug]` 404 trap, undocumented env secrets |
| Infra and blueprint pitfalls | 32 | `INF-CAD-001..009`, `INF-NGX-001..004`, `INF-DOC-001..004`, `INF-SYS-001..005`, `INF-BP-001..010` | Caddy, Nginx, Dockerfile/Compose, Systemd, Cloudflared, backup scripts, and 10 production blueprint corrections |
| Anti-tamper Git gate | 5 | `GATE-TMP-001..005` | Blocks newly added suppression pragmas and `.security-optimize.json` rule weakening |
| Live verification | 14 | `LIVE-HTTP-001..009`, `LIVE-TLS-001..002`, `LIVE-DNS-001..003` | Security headers, server fingerprint, `/_/`, `/.env`, OG `CORP`, hotlink, `/admin`, HTTrack UA, TLS >= 1.2 and expiry, SPF, DMARC, pure-Go UDP CAA |

*See [`NOTICE`](NOTICE), [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md), and [`docs/license-audit.md`](docs/license-audit.md) for Apache-2.0 attribution and rule-by-rule classification of adapted rule identifiers.*

Reference docs: [`rule-catalog.md`](skills/security-optimize/references/rule-catalog.md) · [`blueprint-pitfalls.md`](skills/security-optimize/references/blueprint-pitfalls.md) · [`anti-overengineering.md`](skills/security-optimize/references/anti-overengineering.md).

## Quick start

### Build from source

```bash
git clone https://github.com/lustresense/secopt.git
cd secopt

./scripts/build.sh            # Linux / macOS (vet, test -race, cross-compile, checksums)
# pwsh ./scripts/build.ps1    # Windows
```

The build writes static zero-CGO binaries into `bin/` (`secopt.exe`, `secopt-linux-amd64`, `secopt-darwin-arm64`) and `bin/checksums.txt`. Verify a binary in constant time before running it:

```bash
./bin/secopt-linux-amd64 verify-hash ./bin/secopt-linux-amd64 --checksums ./bin/checksums.txt
```

### Common commands

```bash
# Detect stack, scale, and anti-overengineering advice
secopt calibrate .

# Run the full pipeline (flags work before or after the path)
secopt all .
secopt all . --format sarif --out secopt.sarif
secopt all . --format md --out AUDIT_REPORT.md

# Preview and apply safe atomic fixes
secopt fix . --dry-run
secopt fix . --apply

# Generate hardened production configs
secopt scaffold --type all --domain example.com --port 8090 --user appuser --out ./deploy

# Run the anti-tamper Git gate (pre-commit or CI)
secopt gate . --staged --fail-on high --provenance-out provenance.json

# Probe a live host over HTTP, TLS, and DNS
secopt live https://example.com --expect-cf-access --media-path /media/sample.webp

# Inspect built-in rules
secopt rules --lang go
secopt rules --category blueprint --format md
```

## Subcommands

| Command | Purpose |
|---|---|
| `secopt calibrate [path]` | Detect languages, frameworks, infra stacks, monorepo modules, scale, and anti-overengineering advice (`--write-config`) |
| `secopt scan [path]` | Run calibrated SAST, crypto, secrets, BaaS/DB, and cross-file analysis (`--changed-only`, `--lang`, `--only`) |
| `secopt infra [path]` | Audit Caddyfile, Nginx, Docker/Compose, Systemd, Cloudflared, backup scripts, and 10 blueprint pitfalls |
| `secopt gate [path]` | Run Git diff risk classification and anti-tamper suppression checks (`--base`, `--staged`, `--provenance-out`) |
| `secopt live <url>` | Probe live HTTP headers, dotfiles, `/_/`, OG `CORP`, hotlink rules, `/admin`, TLS >= 1.2, and DNS SPF/DMARC/CAA |
| `secopt fix [path]` | Deterministic safe auto-fixer (`--dry-run` default, `--apply`, `--only`) |
| `secopt scaffold` | Render embedded hardened templates (`caddy`, `nginx`, `systemd`, `cloudflared`, `pb-env`, `pb-migration`, `robots`, `backup`, `docker`, `all`) |
| `secopt verify-hash <file>` | Constant-time SHA-256 verification (`--sha256`, `--checksums`) |
| `secopt hook` | Multi-CLI lifecycle hook handler (`--event pre\|post\|stop`, `--host auto\|agy\|claude\|gemini\|codex\|portable\|git`, `--block-on`) |
| `secopt rules` | List and filter built-in rules (`--lang`, `--category`, `--search`, `--format text\|json\|md`) |
| `secopt all [path]` | Run `calibrate -> scan -> infra -> gate` plus optional `--live <url>` in one report |
| `secopt version` | Print `secopt` version, Go toolchain, and OS/arch |

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | Clean pass (no finding at or above `--fail-on`, default `high`, and no tamper) |
| `1` | Security findings meet or exceed the `--fail-on` threshold |
| `2` | Operational error (invalid CLI flags, config, path, or unreachable live target) |
| `3` | Anti-tamper gate failure (new suppression pragma added in Git diff) |

## Multi-CLI installation

Use `scripts/install.sh` on Linux/macOS or `scripts/install.ps1` on Windows (universal agent instructions live in [`AGENTS.md`](AGENTS.md)):

```bash
./scripts/install.sh --target all --dry-run
./scripts/install.sh --target agy
./scripts/install.sh --target claude
./scripts/install.sh --target git-hook --repo /path/to/repo
```

Supported targets: `agy`, `claude`, `gemini`, `codex`, `opencode`, `cursor`, `git-hook`, `path`, `all`.

## Configuration

`secopt` merges JSON config files in order and skips symlinks via `os.Lstat`:

1. Built-in defaults
2. `~/.config/security-optimize/config.json` (or `%APPDATA%\security-optimize\config.json` on Windows)
3. `<repo>/.security-optimize.json`
4. `<repo>/.security-optimize.local.json`

Supported keys: `fail_on`, `include_tests`, `max_file_bytes`, `ignore_paths`, `disable_rules`, `severity_overrides`, `force_languages`, and linear-time RE2 `custom_rules`.

## Design invariants

- `git` runs only through explicit argument slices (`exec.CommandContext(ctx, "git", args...)`), never through a shell.
- `walker.SafeJoin` enforces root path containment and checks symlinks before reading or writing.
- `livecheck` keeps `InsecureSkipVerify: false` and `MinVersion: tls.VersionTLS12` on every TLS connection.
- SHA-256 checks use `crypto/subtle.ConstantTimeCompare`.
- `autofix`, `scaffold`, `gate`, and `hook` state writes go through `temp file -> fsync -> close -> rename`.
- All built-in and custom regexes compile under Go RE2 for linear-time matching with no ReDoS backtracking.

## Documentation

- Architecture & invariants: [`docs/architecture.md`](docs/architecture.md)
- CLI commands, flags & exit codes: [`docs/cli-reference.md`](docs/cli-reference.md)
- Configuration schema & custom RE2 rules: [`docs/configuration.md`](docs/configuration.md)
- Multi-CLI, Git hooks & CI setup: [`docs/multi-cli-integration.md`](docs/multi-cli-integration.md)
- Universal agent instructions: [`AGENTS.md`](AGENTS.md)
- Governance: [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`VERSIONING.md`](VERSIONING.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`SECURITY.md`](SECURITY.md) · [`SUPPORT.md`](SUPPORT.md) · [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)

## License

Licensed under the **Apache License, Version 2.0** — Copyright 2026 [Lustresense](https://lustresense.me).

See [`LICENSE`](LICENSE), [`NOTICE`](NOTICE) (mandatory attribution on redistribution and derivative works), and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).