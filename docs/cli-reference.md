# CLI Reference

All flags are accepted **before or after** positional target arguments.

## Global Flags

| Flag | Default | Description |
|---|---|---|
| `--format text\|json\|sarif\|md` | `text` | Output format |
| `--out <filepath>` | stdout | Write report atomically to file |
| `--fail-on critical\|high\|medium\|low\|info\|none` | `high` | Threshold for exit code `1` (also via `SECOPT_FAIL_ON`) |
| `--config <path>` | auto | Explicit config JSON path (canonical `.secopt.json`; symlinks rejected) |
| `--include-tests` | `false` | Do not downgrade non-`SEC-001` findings in test/fixture files |
| `--no-color` | `false` | Disable ANSI colors (also honors `NO_COLOR` and non-TTY stdout) |
| `--verbose` | `false` | Emit extra diagnostics to stderr |
| `--group-by-rule` | `false` | Group text output findings by `RuleID` |
| `--baseline <path>` | — | Path to `.secopt-baseline.json` to suppress known findings (`GATE-TMP-*` never suppressed) |
| `--write-baseline <path>` | — | Write current finding fingerprints to baseline JSON file |

## Core Commands

1. **`secopt all [path]`** — Full pipeline: `calibrate -> scan -> infra -> gate` (if Git repo) + optional `--live <url>`.
2. **`secopt scan [path]`** — Runs calibrated polyglot SAST, crypto, secrets, BaaS/DB, and cross-file correlation. Flags: `--changed-only`, `--lang <csv>`, `--only <rule-ids>`.
3. **`secopt hook`** — Universal AI CLI / Git lifecycle hook handler reading stdin JSON. Flags: `--event <pre|post|stop>`, `--host <auto|agy|claude|gemini|codex|portable|git>`, `--block-on <critical|high>`.
4. **`secopt gate [path]`** — Non-circular Git diff risk classifier, anti-tamper blocker (incl. semantic `GATE-TMP-005` config comparison and agent instruction file checks), and changed-file scan. Flags: `--base <ref>`, `--staged`, `--provenance-out <file>`.
5. **`secopt infra [path]`** — Audits Caddyfile, Nginx, Docker/Compose, systemd, Cloudflared, backup scripts, and 10 blueprint pitfalls.
6. **`secopt rules`** — Lists and filters all built-in rules. Flags: `--lang`, `--category`, `--search`, `--format text|json|md`.
7. **`secopt version`** — Prints version, brand, Go toolchain, and OS/arch (`-v` / `--version` aliases).

## Utility Commands

8. **`secopt init [path]`** — Writes a canonical starter `.secopt.json` configuration atomically in the target directory (refuses overwrite unless `--force` is passed).
9. **`secopt calibrate [path]`** — Detects languages, frameworks, infra stacks, monorepo modules, scale, active rule packs, and anti-overengineering advice. Flag: `--write-config` (writes canonical `.secopt.json`).
10. **`secopt fix [path]`** — 5 deterministic safe fixers (`FIX-ROBOTS`, `FIX-GITIGNORE`, `FIX-ESBUILD-DROP`, `FIX-SOURCEMAP-CLEAN`, `FIX-ADMIN-HINT`). Flags: `--dry-run` (default `true`), `--apply`, `--allow-delete` (permanently delete sourcemaps instead of moving to `.secopt-backup/<ts>/`), `--only <csv>`.
11. **`secopt scaffold`** — Renders 9 embedded hardened templates. Flags: `--type <caddy|nginx|systemd|cloudflared|pb-env|pb-migration|robots|backup|docker|all>`, `--domain`, `--port`, `--user`, `--out`, `--force`.
12. **`secopt live <url>`** — Probes HTTP security headers, OG `CORP`, hotlink, admin route, TLS >= 1.2 & expiry, and DNS SPF/DMARC/CAA (SSRF-guarded by default). Flags: `--health-path`, `--og-path`, `--media-path`, `--admin-path`, `--expect-cf-access`, `--skip-dns`, `--skip-health`, `--strict-waf`, `--dns-server`, `--allow-private` (allow loopback/private/link-local targets for local staging), `--confirm-target` (enable probing sensitive paths `/_/`, `/.env`, `/.git/HEAD`).
13. **`secopt verify-hash <file>`** — Constant-time SHA-256 verification. Flags: `--sha256 <hex>`, `--checksums <path>`.

## Environment Variables

| Variable | Effect |
|---|---|
| `SECOPT_FAIL_ON` | Overrides default `fail_on` severity threshold |
| `SECOPT_DISABLE=1` | Kill switch for `secopt hook` (immediately outputs `{}` and exits `0`; legacy `SECURITY_OPTIMIZE_DISABLE=1` also accepted) |
| `SECOPT_HOOK_MODE=ask` | Switches Antigravity `PreToolUse` from default `"deny"` (on `critical` + `high`-confidence) to `"ask"` |
| `SECOPT_HOOK_BLOCK=1` | Forces Antigravity `PreToolUse` to `"deny"` on any blocking finding |
| `SECOPT_HOST` | Overrides stdin host auto-detection (`agy\|claude\|gemini\|codex\|portable\|git`) |
| `NO_COLOR` | Disables ANSI colors in text output |

## Exit Codes

| Code | Meaning |
|---:|---|
| `0` | Pass (no findings >= `--fail-on`, not tampered) |
| `1` | Security findings meet or exceed `--fail-on` |
| `2` | Operational error (invalid flag/path/config/network/SSRF-block failure) |
| `3` | Anti-tamper failure (blocking `GATE-TMP-*` added in Git diff) |
