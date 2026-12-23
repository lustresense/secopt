# CLI Reference

All flags are accepted **before or after** positional target arguments.

## Global Flags

| Flag | Default | Description |
|---|---|---|
| `--format text\|json\|sarif\|md` | `text` | Output format |
| `--out <filepath>` | stdout | Write report atomically to file |
| `--fail-on critical\|high\|medium\|low\|info\|none` | `high` | Threshold for exit code `1` (also via `SECOPT_FAIL_ON`) |
| `--config <path>` | auto | Explicit `.security-optimize.json` path (symlinks rejected) |
| `--include-tests` | `false` | Do not downgrade non-`SEC-001` findings in test/fixture files |
| `--no-color` | `false` | Disable ANSI colors (also honors `NO_COLOR` / `SECOPT_NO_COLOR=1`) |
| `--verbose` | `false` | Emit extra diagnostics to stderr |

## Subcommands (12)

1. **`secopt calibrate [path]`** — Detects languages, frameworks, infra stacks, monorepo modules, scale, active rule packs, and anti-overengineering advice. Flag: `--write-config`.
2. **`secopt scan [path]`** — Runs calibrated SAST, crypto, secrets, BaaS/DB, and cross-file correlation. Flags: `--changed-only`, `--lang <csv>`, `--only <rule-ids>`.
3. **`secopt infra [path]`** — Audits Caddyfile, Nginx, Docker/Compose, systemd, Cloudflared, backup scripts, and 10 blueprint pitfalls.
4. **`secopt gate [path]`** — Non-circular Git diff risk classifier, anti-tamper blocker, and changed-file scan. Flags: `--base <ref>`, `--staged`, `--provenance-out <file>`.
5. **`secopt live <url>`** — Probes HTTP security headers, dotfiles, `/_/`, OG `CORP`, hotlink, admin route, TLS >= 1.2 & expiry, and DNS SPF/DMARC/CAA. Flags: `--health-path`, `--og-path`, `--media-path`, `--admin-path`, `--expect-cf-access`, `--skip-dns`, `--skip-health`, `--strict-waf`, `--dns-server`.
6. **`secopt fix [path]`** — Deterministic safe auto-fixer (`FIX-ROBOTS`, `FIX-GITIGNORE`, `FIX-ESBUILD-DROP`, `FIX-SOURCEMAP-CLEAN`, `FIX-ADMIN-HINT`). Flags: `--dry-run` (default `true`), `--apply`, `--only <csv>`.
7. **`secopt scaffold`** — Renders 9 embedded hardened templates. Flags: `--type <caddy|nginx|systemd|cloudflared|pb-env|pb-migration|robots|backup|docker|all>`, `--domain`, `--port`, `--user`, `--out`, `--force`.
8. **`secopt verify-hash <file>`** — Constant-time SHA-256 verification. Flags: `--sha256 <hex>`, `--checksums <path>`.
9. **`secopt hook`** — Universal AI CLI / Git lifecycle hook handler reading stdin JSON. Flags: `--event <pre|post|stop>`, `--host <auto|agy|claude|gemini|codex|portable|git>`, `--block-on <critical|high>`.
10. **`secopt rules`** — Lists and filters all 179 built-in rules. Flags: `--lang`, `--category`, `--search`, `--format text|json|md`.
11. **`secopt all [path]`** — Full pipeline: `calibrate -> scan -> infra -> gate` (if Git repo) + optional `--live <url>`.
12. **`secopt version`** — Prints version, brand, Go toolchain, and OS/arch.

## Exit Codes

| Code | Meaning |
|---:|---|
| `0` | Pass (no findings >= `--fail-on`, not tampered) |
| `1` | Security findings meet or exceed `--fail-on` |
| `2` | Operational error (invalid flag/path/config/network failure) |
| `3` | Anti-tamper failure (`GATE-TMP-*` added in Git diff) |
