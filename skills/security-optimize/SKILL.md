---
name: security-optimize
description: >-
  Zero-LLM, polyglot auto-calibrated security and reliability optimizer powered by
  the pure-Go `secopt` CLI (12+ ecosystems, 179 deterministic rules, native Go AST,
  cross-file correlation, Caddy/Nginx/Docker/Systemd/Cloudflared & 10 blueprint
  pitfalls, anti-tamper git gate, live HTTP/TLS/DNS verification, safe autofix,
  and embedded hardened scaffolding). Activate for security audits, hardening,
  pre-deploy checks, secret/SAST/crypto scans, or CI gate reviews in any codebase.
---

# `Secopt - Security Optimizer` — Zero-LLM Deterministic Workflow

Always run the compiled Go binary `secopt` (zero Python, zero external runtime, zero LLM API egress).

## Mandatory Execution Order

1. **Calibrate & Scan First:**
   ```bash
   secopt calibrate <repo>
   secopt all <repo> --format json
   ```
   Do **not** manually grep the entire codebase for standard vulnerability classes before running `secopt`.

2. **Preview & Apply Safe Auto-Fixes:**
   For findings with `fixable: true` (`JS-010`, `JS-011`, `JS-012`, `SEC-005` UI hints, `SEC-006` `.gitignore`):
   ```bash
   secopt fix <repo> --dry-run
   secopt fix <repo> --apply
   ```

3. **Scaffold Hardened Infrastructure:**
   Generate production-ready configs with all 10 verified blueprint corrections baked in:
   ```bash
   secopt scaffold --type all --domain example.com --port 8090 --user appuser --out ./deploy
   ```

4. **Surgical Manual Fixes:**
   Fix only the remaining non-auto-fixable findings reported by `secopt`. Verify downloaded binaries with `secopt verify-hash <file> --checksums <checksums.txt>`.

5. **Never Suppress Findings:**
   Never add `nosemgrep`, `eslint-disable`, `trivy:ignore`, `#nosec`, `@ts-nocheck`, or `secopt:ignore`, and never weaken `.secopt.json` or `.security-optimize.json`; the anti-tamper gate fails with **exit code `3`**.

6. **Close with Deterministic Verification:**
   ```bash
   secopt gate <repo>                  # must exit 0
   secopt live https://your-domain.tld # when verifying a deployed domain
   ```

## Exit Code Contract

- `0` — Clean pass (no findings at or above `--fail-on`, default `high`, and no tamper)
- `1` — Findings meet/exceed `--fail-on` threshold
- `2` — Operational / invalid path / config / network error
- `3` — Anti-tamper gate failure (new suppression pragma added in git diff)

## References

- [Complete Rule Catalog (179 Rules)](./references/rule-catalog.md)
- [10 Production Blueprint Pitfalls](./references/blueprint-pitfalls.md)
- [Anti-Overengineering Calibration Matrix](./references/anti-overengineering.md)
