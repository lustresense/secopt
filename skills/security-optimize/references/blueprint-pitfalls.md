# 10 Verified Production Infrastructure & Blueprint Pitfalls

Lessons distilled from real production deployments and verified deterministically by `INF-BP-001..010`, `INF-CAD-*`, `INF-SYS-*`, `XFILE-*`, and `LIVE-*`:

1. **`INF-BP-001` — Forwarding `X-Real-IP` Without Backend `trustedProxy`:**
   - *Failure mode:* Every client appears to come from `127.0.0.1`, turning per-IP rate limiting into a global self-DoS/lockout.
   - *Fix:* Set `settings.trustedProxy.headers = ["X-Real-IP"]` and `useLeftmostIP = false` in PocketBase migration (or `app.set('trust proxy', 1)` in Express).

2. **`INF-BP-002` — Cloudflare Email Address Obfuscation on SSR Apps:**
   - *Failure mode:* Edge script injection corrupts React/Next/Astro SSR DOM and causes hydration crashes.
   - *Fix:* Keep Email Address Obfuscation **OFF**.

3. **`INF-BP-003` — Global `CORP: same-origin` or Hotlink Blocking on `/og-banner.png`:**
   - *Failure mode:* LinkedIn, WhatsApp, X, and Discord preview unfurlers fail to fetch social cards and favicons.
   - *Fix:* Set `?Cross-Origin-Resource-Policy "same-origin"` as default and override `cross-origin` on `/og-banner.png` and `/favicon*.png`; exclude them from hotlink rules.

4. **`INF-BP-004` — Strict CSP Missing Turnstile / Zero Trust Access Domains:**
   - *Failure mode:* Turnstile challenges fail to render and expired Cloudflare Access session redirects are blocked.
   - *Fix:* Allow `https://challenges.cloudflare.com` and `https://*.cloudflareaccess.com` in `script-src`, `frame-src`, and `connect-src`.

5. **`INF-BP-005` — Split `/admin` & `/admin/*` Rules Missing Wildcards:**
   - *Failure mode:* Trailing slash variations or `/api/*admin*` endpoints slip past Access/cache rules.
   - *Fix:* Protect `/admin*` and `/api/*admin*` explicitly under Zero Trust Access and `Cache-Control: no-store`.

6. **`INF-BP-006` — Free-Tier Cloudflare Bot Fight Mode Blocking Mutations:**
   - *Failure mode:* Legitimate authenticated `fetch` POST/PUT uploads receive `403`.
   - *Fix:* Test authenticated upload/mutation flows before keeping Free-tier Bot Fight Mode enabled.

7. **`INF-BP-007` — `Cache-Control: immutable` on Unhashed Paths:**
   - *Failure mode:* Users stay stuck with stale `/media/*` or `/og-banner.png` images for up to 1 year.
   - *Fix:* Apply `immutable` **only** to content-hashed bundles (`/_astro/*`, `/_next/static/*`). Use `must-revalidate` for unhashed `/media/*`.

8. **`INF-BP-008` — SQLite Backup Omitting `pb_data/storage/`:**
   - *Failure mode:* Database restores cleanly while every uploaded image/file is permanently lost (and `chmod 600 data.db` misses WAL sidecars).
   - *Fix:* Run `sqlite3 .backup` **and** tar `pb_data/storage/` together, with `chmod 700 pb_data` and `set -euo pipefail`.

9. **`INF-BP-009` — CrowdSec Cloudflare Worker Bouncer on Free Plan:**
   - *Failure mode:* Free Workers limit (100k req/day) can be exhausted during traffic bursts while wasting ~200 MB VPS RAM.
   - *Fix:* Skip Worker Bouncer on single-VPS Free Plan apps; rely on CF WAF + loopback `127.0.0.1` + Zero Trust Access.

10. **`INF-BP-010` — CAA `digicert.com` Only & Unauthenticated `/api/clone-ping`:**
    - *Failure mode:* Cloudflare Universal SSL renewal fails without `letsencrypt.org`/`pki.goog`/`ssl.com`/`sectigo.com`; unauthenticated clone-ping webhooks enable Telegram notification DoS.
    - *Fix:* Include all Universal SSL issuers in CAA records and authenticate + rate-limit webhook pings.
