# Contributing to Secopt (`secopt`)

Thank you for helping improve **Secopt - Security Optimizer** by [Lustresense](https://lustresense.me).

## Core Engineering Constraints (Non-Negotiable)

Before opening a pull request, confirm your change keeps all invariants intact:

1. **100% Go standard library:** `go.mod` MUST contain **zero `require` directives**. Do not add third-party packages.
2. **Zero Python & zero external runtimes:** Do not add `.py` files or invoke `python`/`node`/`npm` from Go or hook manifests.
3. **Zero runtime LLM calls:** Every check, calibration, autofix, scaffold, gate, and live probe must stay 100% offline/deterministic Go code.
4. **Self-security invariants:**
   - Never invoke `sh -c`, `cmd /c`, or `powershell -Command`. Pass explicit argument slices to `exec.CommandContext`.
   - Enforce `walker.SafeJoin` before reading/writing files in `autofix`, `scaffold`, or `hook`.
   - Keep `InsecureSkipVerify: false` and `MinVersion: tls.VersionTLS12` everywhere.
   - Use `crypto/subtle.ConstantTimeCompare` for digest/checksum checks.
   - Write files atomically (`temp -> fsync -> close -> rename`).
5. **Anti-tamper:** Never add suppression pragmas (`nosemgrep`, `eslint-disable`, `trivy:ignore`, `#nosec`, `@ts-nocheck`, `secopt:ignore`) to silence checks.

## Versioning Rule

Read [`VERSIONING.md`](VERSIONING.md). **Contributors and AI agents MUST NOT increment the major digit `X` in `X.Y.Z`** — only `@lustresense` authorizes major bumps. Minor (`Y`) and patch (`Z`) increments advance by `+1` at a time.

## Locked Brand & Visual Identity (`visual-style/` & `assets/`)

The `secopt` visual identity (`visual-style/README.md`, `visual-style/visual-style.md`, `visual-style/tokens.css`, and `assets/`) is **official and locked**:

- Contributors and AI coding agents **MUST** follow [`visual-style/visual-style.md`](visual-style/visual-style.md) when creating or updating diagrams, banners, or documentation visuals (approved navy/cyan tokens, flat surfaces, shield security checkpoints, `'Funnel Sans'` / `'Hanken Grotesk'` / `'IBM Plex Mono'`, `#0B1220` text on `#45C4E0`, no neon glow filters).
- Contributors and AI coding agents **MUST NOT** alter the logo, color tokens, typography, or any file inside `visual-style/` (or overwrite locked brand assets in `assets/`) without explicit authorization from `@lustresense`.

## Adding or Updating a Rule

1. Implement the rule in the matching pack under `internal/rules/` or `internal/infra/` using Go RE2 (`regexp.MustCompile`) or native `go/ast` (for Go rules).
2. For patterns needing negative lookahead, use a 2-stage matcher (RE2 match -> pure Go window/token inspection).
3. Add **both positive and negative** unit tests (safe code, comments, and test-file downgrades) in `*_test.go`.
4. Avoid embedding literal secret/private-key headers in test fixtures; split strings so self-scan stays clean.
5. Regenerate [`skills/security-optimize/references/rule-catalog.md`](skills/security-optimize/references/rule-catalog.md) using:
   ```bash
   ./bin/secopt rules --format md
   ```

## Local Verification Checklist

```bash
./scripts/build.sh
./bin/secopt all . --no-color
```

`./scripts/build.sh` runs `go vet ./...`, `go test -race -count=1 ./...`, builds host-native static `./bin/secopt` (`CGO_ENABLED=0`), writes LF `bin/checksums.txt`, and verifies SHA-256 via `./bin/secopt verify-hash`. Both commands must exit `0`.

## Pull Request Workflow

1. Fork the repository and create a branch (`feat/...`, `fix/...`, `docs/...`).
2. Keep commits focused and describe *why* the change is needed.
3. Fill out `.github/PULL_REQUEST_TEMPLATE.md` completely.
4. By submitting a contribution, you agree that it is licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).
