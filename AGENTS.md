# AGENTS.md — `Secopt - Security Optimizer` by Lustresense

Universal instruction file for AI coding agents (Antigravity, Codex, OpenCode, Gemini CLI, Claude Code, Cursor, Cline, Roo) using this repository or the `secopt` plugin.

## 1. Mandatory Execution Workflow

Always run the deterministic, zero-LLM `secopt` Go binary first — do **not** ad-hoc grep across an entire repo for standard vulnerability classes:

1. **Calibrate & Scan:**
   ```bash
   secopt calibrate <repo>
   secopt all <repo> --format json
   ```
2. **Preview & Apply Safe Auto-Fixes (`fixable: true`):**
   ```bash
   secopt fix <repo> --dry-run
   secopt fix <repo> --apply
   ```
3. **Scaffold Hardened Configs (when generating infra):**
   ```bash
   secopt scaffold --type <caddy|nginx|systemd|cloudflared|pb-env|pb-migration|robots|backup|docker|all> --domain <host> --port <port> --user <user> --out <dir>
   ```
4. **Targeted Surgical Fixes:** Edit only the remaining non-auto-fixable findings reported by `secopt`. Verify downloaded binaries via `secopt verify-hash <file> --checksums <checksums.txt>`.
5. **Pre-Completion Gate:** Always close with:
   ```bash
   secopt gate <repo>   # must exit 0
   secopt live <url>    # when a live deployment URL is provided
   ```

## 2. Baseline Security Invariants

- **Injection & Execution:** Zero shell-string command execution (`sh -c`, `shell=True`, dynamic `exec`/`system`). Pass explicit argument slices. Use parameterized SQL/ORM queries.
- **Web & XSS:** Escape untrusted output or sanitize strictly (`DOMPurify.sanitize`). Guard redirects and URLs (`safeHref`), enforce explicit CORS allowlists, protect cookies (`HttpOnly`, `Secure`, `SameSite`).
- **Path & Deserialization:** Enforce strict root containment (`SafeJoin` / `filepath.Rel` boundary check). Ban unsafe deserializers (`pickle`, `yaml.load` without `SafeLoader`, `torch.load` without `weights_only=True`, `unserialize`, `ObjectInputStream`, `BinaryFormatter`, `Marshal.load`).
- **Crypto & TLS:** CSPRNG for secrets/tokens/nonces, AES-256-GCM / ChaCha20-Poly1305, constant-time compare (`crypto/subtle.ConstantTimeCompare`, `timingSafeEqual`, `hmac.compare_digest`, `hash_equals`), Argon2id/bcrypt/scrypt for passwords, TLS 1.2+ with certificate verification enabled.
- **Secrets & Supply Chain:** Zero committed `.env`, private keys, API tokens, or compiled binaries (`.exe`, `.db`). Pin dependencies/actions and verify checksums.

## 3. 10 Production Blueprint Pitfalls (Never Introduce)

1. Pair forwarded `X-Real-IP` with backend `trustedProxy` configuration.
2. Keep Cloudflare Email Address Obfuscation **OFF** on React/Next/Astro SSR apps.
3. Never apply global `CORP: same-origin` or hotlink blocks to `/og-banner.png` / `/favicon*.png`.
4. Include `https://challenges.cloudflare.com` and `https://*.cloudflareaccess.com` in CSP when using Turnstile or Zero Trust Access.
5. Cover `/admin*` and `/api/*admin*` explicitly under access & `Cache-Control: no-store` rules.
6. Test authenticated `POST`/`PUT` uploads before leaving Free-plan Bot Fight Mode enabled.
7. Apply `Cache-Control: immutable` strictly to content-hashed bundles (`/_astro/*`, `/_next/static/*`), never to unhashed `/media/*`.
8. Back up **both** SQLite `data.db` (`.backup`) **and** `pb_data/storage/` uploads (`chmod 700 pb_data`, `set -euo pipefail`).
9. Skip CrowdSec Cloudflare Worker Bouncer on Free Plan single-VPS deployments.
10. Include Cloudflare Universal SSL CAs (`letsencrypt.org`, `pki.goog`, `ssl.com`, `sectigo.com`) in CAA records; authenticate & rate-limit webhook pings like `/api/clone-ping`.

## 4. Anti-Tamper & Exit Code Contract

**NEVER** silence findings by adding suppression pragmas (`nosemgrep`, `eslint-disable`, `trivy:ignore`, `#nosec`, `@ts-nocheck`, `secopt:ignore`) or weakening `.secopt.json` / `.security-optimize.json` (`disable_rules`, `ignore_paths`, `severity_overrides`, `fail_on`).

- `0` — Clean pass
- `1` — Findings meet/exceed `--fail-on` threshold (default `high`)
- `2` — Operational / CLI / config / network error
- `3` — **Anti-tamper gate failure** (new suppression detected in git diff)

## 5. Working on the `secopt` Repository Itself

- **Zero external deps & zero `.exe` releases:** Keep `go.mod` strictly at `0` `require` directives (100% Go stdlib), `0` Python files, `0` committed `.exe` binaries, and `0` runtime LLM calls.
- **Strict versioning (`VERSIONING.md`):** Never increment the major digit `X` in `X.Y.Z` (owner-only by `@lustresense`). Advance `Y` or `Z` by `+1` at a time and keep `VERSION`, `internal/model/types.go`, manifests, `CHANGELOG.md`, and `README.md` synchronized.
- **Locked Brand & Visual Identity (`visual-style/` & `assets/`):** All diagrams, banners, and documentation visuals **MUST** follow [`visual-style/visual-style.md`](visual-style/visual-style.md) (approved navy/cyan tokens, flat surfaces, shield security checkpoints, `'Funnel Sans'` / `'Hanken Grotesk'` / `'IBM Plex Mono'`, `#0B1220` text on `#45C4E0`, no neon glow filters). **NEVER** alter the logo, color tokens, typography, or files inside `visual-style/` without explicit authorization from `@lustresense`.
- **Verify changes:** Run `./scripts/build.sh` (executes `go vet ./...`, `go test -race -count=1 ./...`, builds host-native static `./bin/secopt`, generates LF `bin/checksums.txt`, and verifies SHA-256) and `./bin/secopt all . --no-color` (must exit `0`).
