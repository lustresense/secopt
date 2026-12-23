# Anti-Overengineering Scale Calibration Matrix

`secopt calibrate` classifies repositories across 8 security layers and 4 investment categories (`Auto by Stack`, `Must Manual`, `Optional`, `Skip Bloat`) to prevent enterprise bloat on lean projects while keeping critical controls rock-solid.

| Layer | `static-site` | `single-vps-app` | `api-backend` / `fullstack-web` | `cli-tool` / `library` | `ml-ai` |
|---|---|---|---|---|---|
| 1. Edge / Transport | CDN TLS (Auto) | CF Tunnel + HSTS + Universal SSL CAA (Must) | TLS 1.2+ + strict proxy/WAF (Must) | Skip WAF/HSTS | Skip web edge |
| 2. Proxy / Headers | CSP + OG CORP + robots (Must) | Caddy `bind 127.0.0.1`, `-Server`, `/_/` 404, no-store admin (Must) | Reverse proxy headers + CORS allowlist (Must) | Skip proxy | Skip unless serving API |
| 3. Auth / Session | Skip (unless admin SPA) | Zero Trust Access `/admin*` + strong env password + pepper (Must) | Constant-time compare, Argon2id/bcrypt, HttpOnly cookies (Must) | Skip session | API auth if exposed |
| 4. Input / App SAST | XSS/DOMPurify/SRI/esbuild drop (Must) | Raster MIME allowlist, anti-spam cap, rate limit (Must) | SQLi/SSRF/Path/Deser/CSRF checks (Must) | `SafeJoin`, no shell exec (Must) | `weights_only=True`, ban `pickle` (Must) |
| 5. Secrets / Supply Chain | No `.env`, frozen lockfiles (Must) | `pb.env` 600 perms, SHA-256 verify (Must) | Secret manager + pinned CI SHAs (Must) | Checksums + minimal deps (Must) | Dataset/model hashes (Must) |
| 6. Data / Backup | Skip DB backup | `sqlite3 .backup` + `pb_data/storage/` tarball (Must) | Managed PITR / encrypted backups (Must) | Skip DB | Artifact versioning (Optional) |
| 7. Observability | Optional basic uptime | Health probe + `secopt live` (Optional) | Structured logs + metrics (Optional) | Deterministic exit codes (Must) | Experiment tracking (Optional) |
| 8. Enterprise Bloat | Skip K8s/SIEM/Redis | Skip CrowdSec Worker Bouncer (Free Plan), K8s, Kafka, ELK | Skip multi-region mesh before scale | Skip WAF/CSRF/HA DB | Skip CMS/PocketBase rules |
