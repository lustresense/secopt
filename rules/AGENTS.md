# Baseline Security Rule — `Secopt - Security Optimizer` by Lustresense

Always enforce deterministic, zero-LLM security verification via the `secopt` Go binary:

1. **Run `secopt` first:** Before broad manual security reviews, execute `secopt calibrate <repo>` or `secopt all <repo> --format json`. Never ad-hoc grep for standard vulnerability classes.
2. **Baseline code invariants:**
   - Zero command injection (`sh -c`, `shell=True`, dynamic `exec`/`system`). Pass explicit argument slices.
   - Zero SQL/NoSQL injection, XSS (`innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `{@html}`), SSRF, open redirect, or unguarded path traversal (always enforce root containment).
   - Zero unsafe deserialization (`pickle`, `yaml.load` without `SafeLoader`, `torch.load` without `weights_only=True`, `unserialize`, `ObjectInputStream`, `BinaryFormatter`, `Marshal.load`).
   - Safe crypto only: CSPRNG for secrets/nonces, AES-256-GCM / ChaCha20-Poly1305, constant-time compare, Argon2id/bcrypt/scrypt for passwords, TLS 1.2+ with verification enabled, no hardcoded/fallback secrets.
   - Zero committed secrets (`.env`, private keys, cloud tokens) or tracked binaries. Verify downloaded binaries via SHA-256 (`secopt verify-hash`).
3. **Infra & Blueprint Pitfalls:**
   - Always pair forwarded `X-Real-IP` with backend `trustedProxy`.
   - Never apply global `CORP: same-origin` or hotlink blocks to `/og-banner.png` / `/favicon*.png`.
   - Never apply `Cache-Control: immutable` to unhashed `/media/*`.
   - Always back up BOTH `data.db` (`.backup`) AND `pb_data/storage/`.
   - Never restrict CAA solely to `digicert.com` when using Cloudflare Universal SSL.
4. **Anti-Tamper Mandate:** NEVER add suppression pragmas (`nosemgrep`, `eslint-disable`, `trivy:ignore`, `#nosec`, `@ts-nocheck`, `secopt:ignore`) or weaken `.secopt.json` or `.security-optimize.json` to silence findings (blocked with exit code `3`).
5. **Pre-completion gate:** Run `secopt gate <repo>` (must exit `0`), and `secopt live <url>` when verifying a deployed domain.
