# Complete Rule Catalog: `Secopt - Security Optimizer` v0.1.0

Generated directly from `secopt rules --format md` (zero external deps, 100% deterministic Go).

| Rule ID | Legacy Alias | Category | Severity | Languages | Title |
|---|---|---|---|---|---|
| `CPP-001` | `` | sast | critical | cpp | Unbounded C/C++ buffer function |
| `CPP-002` | `` | sast | high | cpp | Potential format string vulnerability |
| `CPP-003` | `` | sast | high | cpp | C/C++ shell command execution |
| `CPP-004` | `` | sast | medium | cpp | Insecure C/C++ temp file API (mktemp/tmpnam) |
| `CPP-005` | `` | sast | medium | cpp | Potential integer overflow in malloc(a * b) or signed memcpy length |
| `CRY-001` | `timing_unsafe_compare` | crypto | high | universal | Non-constant-time secret/MAC comparison |
| `CRY-002` | `weak_random_secret` | crypto | high | universal | Weak PRNG used in security context |
| `CRY-003` | `broken_cipher` | crypto | high | universal | Broken/legacy cipher algorithm |
| `CRY-004` | `fixed_nonce` | crypto | critical | universal | Fixed or zero-filled IV/nonce |
| `CRY-005` | `hash_as_mac` | crypto | high | universal | Home-grown hash(secret + msg) instead of HMAC |
| `CRY-006` | `jwt_not_verified` | crypto | critical | universal | JWT signature verification bypassed |
| `CRY-007` | `fallback_verification_key` | crypto | critical | universal | Hardcoded fallback signing/encryption secret |
| `CRY-008` | `server_not_verified` | crypto | high | universal | Custom TLS/X509 verifier bypasses certificate check |
| `CRY-009` | `weak_password_hash` | crypto | high | universal | Fast single-pass hash used for password |
| `CRY-010` | `key_in_code` | crypto | critical | universal | Hardcoded cryptographic key literal |
| `CRY-011` | `weak_key_size` | crypto | medium | universal | Weak asymmetric key size (< 2048 bits) |
| `CRY-012` | `old_tls_version` | crypto | medium | universal | Deprecated TLS/SSL version permitted |
| `CRY-013` | `` | crypto | medium | universal | Weak KDF iteration/cost factor |
| `CRY-014` | `` | crypto | high | universal | Token signing key derived only from DB column without server pepper |
| `DB-001` | `` | baas | critical | baas_db | PocketBase realIP() used without trustedProxy configuration |
| `DB-002` | `` | baas | high | baas_db | PocketBase file field allows SVG or omits raster MIME allowlist |
| `DB-003` | `` | baas | high | baas_db | Public writable PocketBase collection lacks anti-spam/cap guards |
| `DB-004` | `` | baas | high | baas_db | PocketBase $app.store() rate limiter lacks atomic setFunc or cronAdd prune |
| `DB-005` | `` | baas | medium | baas_db | SQLite/PocketBase schema missing index on sort column |
| `DB-006` | `` | baas | medium | baas_db | Collection array field missing max upper bound |
| `DB-007` | `` | baas | critical | baas_db, js_ts | Supabase RLS disabled or service_role key exposed in client |
| `DB-008` | `` | baas | high | baas_db, js_ts | Prisma unsafe raw SQL query |
| `GATE-TMP-001` | `` | tamper | critical | universal | Anti-tamper: Semgrep suppression added |
| `GATE-TMP-002` | `` | tamper | critical | universal | Anti-tamper: SCA/IaC ignore directive added |
| `GATE-TMP-003` | `` | tamper | critical | universal | Anti-tamper: JS/TS lint/type suppression added |
| `GATE-TMP-004` | `` | tamper | critical | universal | Anti-tamper: SAST/unsafe suppression added |
| `GATE-TMP-005` | `` | tamper | critical | universal | Anti-tamper: security rules weakened in .secopt.json / .security-optimize.json |
| `GO-001` | `` | sast | high | go | Go AST: shell command execution with dynamic arg |
| `GO-002` | `` | sast | high | go | Go AST: SQL query string concatenation/Sprintf |
| `GO-003` | `` | sast | high | go | Go AST: unsafe html/template type cast or text/template HTML |
| `GO-004` | `` | web | medium | go | Go AST: HTTP server missing timeouts (Slowloris DoS) |
| `GO-005` | `` | crypto | high | go | Go AST: insecure tls.Config |
| `GO-006` | `` | crypto | high | go | Go AST: math/rand used in security-sensitive function |
| `GO-007` | `` | crypto | high | go | Go AST: non-constant-time secret comparison |
| `GO-008` | `` | sast | medium | go | Go AST: unsafe.Pointer or unguarded filepath.Join with HTTP input |
| `INF-BP-001` | `` | blueprint | critical | infra | Blueprint #1: X-Real-IP forwarded without trustedProxy |
| `INF-BP-002` | `` | blueprint | high | infra | Blueprint #2: Cloudflare Email Obfuscation breaks SSR hydration |
| `INF-BP-003` | `` | blueprint | high | infra | Blueprint #3: Global CORP same-origin or hotlink blocks OG banner |
| `INF-BP-004` | `` | blueprint | high | infra | Blueprint #4: CSP omits Turnstile / Cloudflare Access domains |
| `INF-BP-005` | `` | blueprint | high | infra | Blueprint #5: Split /admin access rule misses wildcard endpoints |
| `INF-BP-006` | `` | blueprint | medium | infra | Blueprint #6: Free-plan Bot Fight Mode risks blocking fetch uploads |
| `INF-BP-007` | `` | blueprint | high | infra | Blueprint #7: 1-year immutable cache on unhashed paths |
| `INF-BP-008` | `` | blueprint | critical | infra | Blueprint #8: SQLite backup omits pb_data/storage/ |
| `INF-BP-009` | `` | blueprint | high | infra | Blueprint #9: CrowdSec Cloudflare Worker Bouncer on Free Plan |
| `INF-BP-010` | `` | blueprint | high | infra | Blueprint #10: CAA digicert.com trap or unauthenticated clone-ping |
| `INF-CAD-001` | `` | infra | high | infra | Caddyfile missing -Server strip or core security headers |
| `INF-CAD-002` | `` | infra | critical | infra | Caddyfile does not block /_/* or scanner probes |
| `INF-CAD-003` | `` | infra | high | infra | Caddyfile behind tunnel missing loopback bind 127.0.0.1 |
| `INF-CAD-004` | `` | infra | high | infra | Caddyfile global CORP same-origin blocks OG/favicon previews |
| `INF-CAD-005` | `` | infra | high | infra | Caddyfile hotlink block targets /og-banner.png |
| `INF-CAD-006` | `` | infra | high | infra | Caddyfile immutable cache applied to unhashed path |
| `INF-CAD-007` | `` | infra | medium | infra | Caddyfile missing Cache-Control no-store on /admin* |
| `INF-CAD-008` | `` | infra | high | infra | Caddyfile reverse_proxy missing X-Real-IP forwarding |
| `INF-CAD-009` | `` | infra | medium | infra | Caddyfile weak CSP directive |
| `INF-DOC-001` | `` | infra | high | shell_ci | Dockerfile runs as root user |
| `INF-DOC-002` | `` | infra | medium | shell_ci | Dockerfile uses unpinned :latest image or ADD http:// |
| `INF-DOC-003` | `` | infra | critical | shell_ci | Dockerfile embeds secret in ENV or ARG |
| `INF-DOC-004` | `` | infra | critical | shell_ci | docker-compose privileged, docker.sock mount, or public DB port |
| `INF-NGX-001` | `` | infra | medium | infra | Nginx missing server_tokens off |
| `INF-NGX-002` | `` | infra | critical | infra | Nginx off-by-slash alias path traversal |
| `INF-NGX-003` | `` | infra | medium | infra | Nginx nested add_header inheritance trap |
| `INF-NGX-004` | `` | infra | high | infra | Nginx missing security headers or exposing admin path |
| `INF-SYS-001` | `` | infra | high | infra | systemd unit runs as root or binds 0.0.0.0 |
| `INF-SYS-002` | `` | infra | medium | infra | systemd unit missing sandbox hardening directives |
| `INF-SYS-003` | `` | infra | high | infra | cloudflared config uses https://127.0.0.1 or lacks 404 catch-all |
| `INF-SYS-004` | `` | infra | critical | infra | SQLite backup script omits pb_data/storage uploads |
| `INF-SYS-005` | `` | infra | medium | infra | Backup script uses chmod 600 data.db or lacks set -euo pipefail |
| `JS-001` | `` | web | high | js_ts | Framework raw HTML bypass (Vue/Svelte/Angular) |
| `JS-002` | `` | web | high | js_ts | Potential prototype pollution |
| `JS-003` | `` | web | high | js_ts | Unsafe javascript: URI or unvalidated location.href redirect |
| `JS-004` | `` | web | medium | js_ts | Auth token persisted in localStorage |
| `JS-005` | `` | web | high | js_ts | NoSQL injection or insecure Express middleware/cookie |
| `JS-006` | `` | web | medium | js_ts | Potential ReDoS nested quantifier regex |
| `JS-007` | `` | web | high | js_ts | Canvas getImageData/willReadFrequently mobile OOM risk |
| `JS-008` | `` | web | medium | js_ts | WebAudio node or setInterval leak risk |
| `JS-009` | `` | web | low | js_ts | fetch() missing timeout or WebGL fingerprint API |
| `JS-010` | `` | web | medium | js_ts | Build config missing esbuild.drop or enabling sourcemap |
| `JS-011` | `` | web | high | js_ts, universal | Leaked source map in public/build output |
| `JS-012` | `` | web | medium | js_ts, infra, universal | Web build/SEO hygiene issue (robots/404/admin/oversized GIF) |
| `JVM-001` | `` | sast | critical | jvm | Unsafe JVM deserialization |
| `JVM-002` | `` | sast | high | jvm | JVM command execution or JDBC SQL concatenation |
| `JVM-003` | `` | sast | high | jvm | JVM XML parser missing XXE protection |
| `JVM-004` | `` | web | high | jvm | Spring CSRF disabled or SpEL injection |
| `JVM-005` | `` | crypto | high | jvm | Trust-all X509TrustManager or HostnameVerifier |
| `JVM-006` | `` | web | high | jvm, universal | Insecure Android WebView/Manifest setting |
| `LIVE-DNS-001` | `` | live | medium | infra | DNS SPF TXT record missing |
| `LIVE-DNS-002` | `` | live | medium | infra | DNS DMARC TXT record missing or weak |
| `LIVE-DNS-003` | `` | live | high | infra | DNS CAA lists digicert.com without Universal SSL CAs |
| `LIVE-HTTP-001` | `` | live | high | infra | Live health endpoint failed |
| `LIVE-HTTP-002` | `` | live | high | infra | Live response missing core security headers |
| `LIVE-HTTP-003` | `` | live | medium | infra | Live response exposes server fingerprinting header |
| `LIVE-HTTP-004` | `` | live | critical | infra | PocketBase superuser UI /_/ exposed publicly |
| `LIVE-HTTP-005` | `` | live | critical | infra | Sensitive dotfile (/.env or /.git/HEAD) exposed |
| `LIVE-HTTP-006` | `` | live | high | infra | OG social preview blocked or CORP same-origin |
| `LIVE-HTTP-007` | `` | live | medium | infra | Media path hotlink protection missing |
| `LIVE-HTTP-008` | `` | live | high | infra | Admin path lacks Zero Trust redirect or no-store cache |
| `LIVE-HTTP-009` | `` | live | low | infra | Site cloner User-Agent not blocked |
| `LIVE-TLS-001` | `` | live | high | infra | TLS version below 1.2 |
| `LIVE-TLS-002` | `` | live | medium | infra | TLS certificate expired or expiring soon (< 14 days) |
| `NET-001` | `` | sast | critical | dotnet | Unsafe .NET deserialization |
| `NET-002` | `` | sast | high | dotnet | .NET SQL command string concatenation/interpolation |
| `NET-003` | `` | sast | high | dotnet | .NET Process.Start with shell or interpolated args |
| `NET-004` | `` | web | high | dotnet | Razor @Html.Raw XSS or POST missing ValidateAntiForgeryToken |
| `NET-005` | `` | crypto | high | dotnet | .NET TLS certificate validation bypassed |
| `PHP-001` | `` | sast | critical | php | Unsafe PHP unserialize() on request input |
| `PHP-002` | `` | sast | critical | php | PHP command execution or /e regex modifier |
| `PHP-003` | `` | sast | critical | php | PHP dynamic include/require (LFI/RFI) |
| `PHP-004` | `` | web | high | php | Unescaped Blade {!! !!} or raw echo XSS |
| `PHP-005` | `` | web | high | php | Laravel debug, mass assignment, or raw SQL injection |
| `PHP-006` | `` | crypto | high | php | PHP loose comparison (==/!=) on secret/hash |
| `PY-001` | `` | web | high | python | Python SSTI / raw HTML mark_safe |
| `PY-002` | `` | web | high | python | Django DEBUG=True or wildcard ALLOWED_HOSTS |
| `PY-003` | `` | web | high | python | Django CSRF/cookie security weakened |
| `PY-004` | `` | web | high | python | FastAPI/Starlette CORS wildcard with credentials |
| `PY-005` | `` | sast | high | python | Archive Zip Slip via extractall() |
| `PY-006` | `` | sast | medium | python | Insecure tempfile.mktemp() race condition |
| `PY-007` | `` | sast | medium | python | SQLAlchemy/Django raw f-string SQL query |
| `RB-001` | `` | sast | critical | ruby | Unsafe Ruby deserialization/eval/dynamic send |
| `RB-002` | `` | sast | high | ruby | Ruby shell command interpolation |
| `RB-003` | `` | web | high | ruby | Rails raw HTML (.html_safe / raw()) XSS |
| `RB-004` | `` | sast | high | ruby | ActiveRecord SQL injection |
| `RB-005` | `` | web | high | ruby | Rails mass assignment or CSRF disabled |
| `RS-001` | `` | sast | medium | rust | Rust unsafe block or transmute |
| `RS-002` | `` | sast | high | rust | Rust shell command execution with format! |
| `RS-003` | `` | crypto | high | rust | Reqwest TLS certificate/hostname verification disabled |
| `RS-004` | `` | sast | high | rust | SQLx/Diesel query built with format! |
| `RS-005` | `` | web | medium | rust | unwrap()/expect() inside web handler (panic DoS) |
| `RS-006` | `` | crypto | high | rust | Non-CSPRNG or constant-seeded RNG in Rust |
| `SAST-001` | `github_actions_workflow` | sast | high | shell_ci | GitHub Actions expression injection |
| `SAST-002` | `child_process_exec` | sast | high | js_ts | Dynamic child_process shell execution |
| `SAST-003` | `new_function_injection` | sast | high | js_ts | Dynamic Function constructor |
| `SAST-004` | `eval_injection` | sast | high | js_ts, python, php, ruby | Dynamic eval/exec code execution |
| `SAST-005` | `react_dangerously_set_html` | sast | high | js_ts | React dangerouslySetInnerHTML usage |
| `SAST-006` | `document_write_xss` | sast | high | js_ts | document.write XSS sink |
| `SAST-007` | `innerHTML_xss` | sast | high | js_ts | innerHTML assignment XSS sink |
| `SAST-008` | `outerHTML_xss` | sast | high | js_ts | outerHTML assignment XSS sink |
| `SAST-009` | `insertAdjacentHTML_xss` | sast | high | js_ts | insertAdjacentHTML XSS sink |
| `SAST-010` | `script_src_without_sri` | sast | medium | js_ts, universal | External script loaded without SRI integrity |
| `SAST-011` | `pickle_deserialization` | sast | critical | python | Unsafe pickle deserialization |
| `SAST-012` | `pickle_variants_load` | sast | critical | python | Unsafe pickle variant deserialization |
| `SAST-013` | `pickle_wrapper_load` | sast | high | python | Pickle-backed ML/data loader |
| `SAST-014` | `marshal_loads` | sast | high | python | Unsafe marshal deserialization |
| `SAST-015` | `shelve_open` | sast | medium | python | shelve.open uses pickle internally |
| `SAST-016` | `os_system_injection` | sast | high | python | os.system/popen command injection |
| `SAST-017` | `python_subprocess_shell` | sast | high | python | subprocess invoked with shell=True |
| `SAST-018` | `go_exec_shell_injection` | sast | high | go | Go exec.Command invokes shell interpreter |
| `SAST-019` | `unsafe_yaml_load` | sast | critical | python | Unsafe yaml.load without SafeLoader |
| `SAST-020` | `yaml_unsafe_load_variants` | sast | critical | python | Unsafe YAML load variant |
| `SAST-021` | `xml_unsafe_parse` | sast | high | python | Unsafe Python XML parser (XXE risk) |
| `SAST-022` | `torch_unsafe_load` | sast | critical | python | Unsafe torch.load without weights_only=True |
| `SAST-023` | `node_createcipher_no_iv` | sast | high | js_ts | Deprecated Node createCipher/createDecipher |
| `SAST-024` | `aes_ecb_mode` | sast | high | universal | Insecure AES ECB cipher mode |
| `SAST-025` | `tls_verification_disabled` | sast | high | universal | TLS certificate verification disabled |
| `SAST-026` | `` | sast | high | universal | Raw SQL string interpolation |
| `SAST-027` | `` | sast | high | universal | Potential SSRF from untrusted URL |
| `SAST-028` | `` | sast | high | universal | Potential path traversal file sink |
| `SAST-029` | `` | sast | medium | universal | Potential open redirect |
| `SAST-030` | `` | sast | medium | universal | Permissive CORS wildcard with credentials |
| `SEC-001` | `` | secret | critical | universal | Private key PEM block detected |
| `SEC-002` | `` | secret | critical | universal | High-confidence cloud/API token detected |
| `SEC-003` | `` | secret | high | universal | Database URI with embedded password |
| `SEC-004` | `` | secret | high | universal | High-entropy hardcoded secret assignment |
| `SEC-005` | `` | secret | critical | universal | Hardcoded default admin password or UI hint |
| `SEC-006` | `` | secret | high | universal | Sensitive file or compiled binary tracked in Git |
| `SEC-007` | `` | secret | high | shell_ci | Unverified remote download-and-execute |
| `SEC-008` | `` | secret | high | js_ts, shell_ci, go, python | Unpinned /releases/latest download without SHA-256 verification |
| `SEC-009` | `` | secret | medium | shell_ci | GitHub Action pinned to mutable branch |
| `SEC-010` | `` | secret | medium | shell_ci | Unfrozen dependency install in CI/Dockerfile |
| `XFILE-001` | `` | crossfile | critical | universal | Cross-file proxy IP trust mismatch |
| `XFILE-002` | `` | crossfile | critical | universal | Cross-file default admin password & UI hint leak |
| `XFILE-003` | `` | crossfile | high | universal | Cross-file admin route vs proxy cache/internal exposure |
| `XFILE-004` | `` | crossfile | high | universal | Cross-file CSP conflicts with Turnstile/Cloudflare Access |
| `XFILE-005` | `` | crossfile | high | js_ts | Cross-file SSG dynamic [slug] route 404 trap |
| `XFILE-006` | `` | crossfile | medium | universal | Cross-file security env var missing from .env.example |
