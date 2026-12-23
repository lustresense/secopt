# License & Attribution Audit

This document records the factual comparison between `secopt` (`github.com/lustresense/secopt`) and Anthropic's `security-guidance` plugin (`anthropics/claude-plugins-official`), conducted on **2026-12-23**.

## Upstream License Status

- **Repository:** https://github.com/anthropics/claude-plugins-official
- **Root License:** Apache License, Version 2.0 (`LICENSE`; no separate `NOTICE` file exists upstream)
- **File Headers Checked:**
  - `plugins/security-guidance/hooks/patterns.py` — `# Copyright 2026 Anthropic, PBC` / `# SPDX-License-Identifier: Apache-2.0` (25 `SECURITY_PATTERNS` entries)
  - `plugins/security-guidance/hooks/crypto_patterns.py` — `# Copyright 2026 Anthropic, PBC` / `# SPDX-License-Identifier: Apache-2.0` (18 `CRYPTO_PATTERNS` entries)

## Classification Key

- **A — Verbatim port:** Python source code or regex expressions copied verbatim or near-verbatim.
- **B — Adapted rule definition / identifier:** Retains the exact upstream `ruleName` string in `LegacyAlias` and adapts the rule concept/scope; implemented in Go RE2 with fresh matchers (no Python code copied).
- **C — Conceptual parity only:** Same vulnerability class without reusing upstream `ruleName` identifiers or code.
- **D — Original:** No equivalent rule in `patterns.py` or `crypto_patterns.py`.

## Audit Summary

| Category | Count | Details |
|---|---:|---|
| **A (Verbatim port)** | **0** | No Python code, helper functions (`_call_args`, `_child_process_exec`, scope tracers), or verbatim Python regexes were copied. |
| **B (Adapted rule definition / identifier)** | **37** | `SAST-001..SAST-025` (25 rules) and `CRY-001..CRY-012` (12 rules) reuse exact upstream `ruleName` strings verbatim via `LegacyAlias`. |
| **C (Conceptual parity only)** | **0** | Rules with matching upstream names are conservatively classified as **B** so upstream copyright attribution is clearly preserved. |
| **D (Original `secopt` rules)** | **142** | All remaining rules across SAST/crypto extensions, secrets, 10 language packs, cross-file correlation, infra/blueprints, anti-tamper gate, and live checks. |

## Rule-by-Rule Table: `SAST-001..SAST-025` vs `patterns.py`

| Secopt Rule ID | Upstream `ruleName` (`LegacyAlias`) | Class | Notes |
|---|---|---|---|
| `SAST-001` | `github_actions_workflow` | B | Exact `LegacyAlias`; Go line-state `run:` matcher (`reGHAExpr`) |
| `SAST-002` | `child_process_exec` | B | Exact `LegacyAlias`; Go RE2 + `child_process` import guard |
| `SAST-003` | `new_function_injection` | B | Exact `LegacyAlias`; Go RE2 + TS type-declaration filter |
| `SAST-004` | `eval_injection` | B | Exact `LegacyAlias`; Go RE2 + PyTorch `.eval()` / `literal_eval` guard |
| `SAST-005` | `react_dangerously_set_html` | B | Exact `LegacyAlias`; Go RE2 + `DOMPurify` severity downgrade |
| `SAST-006` | `document_write_xss` | B | Exact `LegacyAlias`; Go RE2 single-line matcher |
| `SAST-007` | `innerHTML_xss` | B | Exact `LegacyAlias`; Go RE2 + empty-string clear / sanitizer guard |
| `SAST-008` | `outerHTML_xss` | B | Exact `LegacyAlias`; Go RE2 + sanitizer guard |
| `SAST-009` | `insertAdjacentHTML_xss` | B | Exact `LegacyAlias`; Go RE2 + sanitizer guard |
| `SAST-010` | `script_src_without_sri` | B | Exact `LegacyAlias`; Go RE2 + `CallWindow` `integrity=` check |
| `SAST-011` | `pickle_deserialization` | B | Exact `LegacyAlias`; Go RE2 matcher |
| `SAST-012` | `pickle_variants_load` | B | Exact `LegacyAlias`; Go RE2 matcher |
| `SAST-013` | `pickle_wrapper_load` | B | Exact `LegacyAlias`; Go RE2 + `allow_pickle=True` window check |
| `SAST-014` | `marshal_loads` | B | Exact `LegacyAlias`; Go RE2 matcher |
| `SAST-015` | `shelve_open` | B | Exact `LegacyAlias`; Go RE2 matcher |
| `SAST-016` | `os_system_injection` | B | Exact `LegacyAlias`; Go RE2 + static literal guard |
| `SAST-017` | `python_subprocess_shell` | B | Exact `LegacyAlias`; Go RE2 + `CallWindow` `shell=True` check |
| `SAST-018` | `go_exec_shell_injection` | B | Exact `LegacyAlias`; Go RE2 snippet fallback (AST check in `GO-001`) |
| `SAST-019` | `unsafe_yaml_load` | B | Exact `LegacyAlias`; Go RE2 + `CallWindow` `SafeLoader` check |
| `SAST-020` | `yaml_unsafe_load_variants` | B | Exact `LegacyAlias`; Go RE2 + `SafeLoader` check |
| `SAST-021` | `xml_unsafe_parse` | B | Exact `LegacyAlias`; Go RE2 + `defusedxml` file guard |
| `SAST-022` | `torch_unsafe_load` | B | Exact `LegacyAlias`; Go RE2 + `CallWindow` `weights_only=True` check |
| `SAST-023` | `node_createcipher_no_iv` | B | Exact `LegacyAlias`; Go RE2 matcher |
| `SAST-024` | `aes_ecb_mode` | B | Exact `LegacyAlias`; Go RE2 + rule-meta skip |
| `SAST-025` | `tls_verification_disabled` | B | Exact `LegacyAlias`; Go RE2 + rule-meta skip |

## Rule-by-Rule Table: `CRY-001..CRY-012` vs `crypto_patterns.py`

| Secopt Rule ID | Upstream `ruleName` (`LegacyAlias`) | Class | Notes |
|---|---|---|---|
| `CRY-001` | `timing_unsafe_compare` | B | Exact `LegacyAlias`; Go RE2 line matcher + `go/token` guard (upstream uses Python scope helpers) |
| `CRY-002` | `weak_random_secret` | B | Exact `LegacyAlias`; Go RE2 + `SurroundingWindow` identifier check |
| `CRY-003` | `broken_cipher` | B | Exact `LegacyAlias`; Go RE2 + crypto call context filter |
| `CRY-004` | `fixed_nonce` | B | Exact `LegacyAlias`; Go RE2 + Go `rand.Read` follow-up check |
| `CRY-005` | `hash_as_mac` | B | Exact `LegacyAlias`; Go RE2 concatenation matcher |
| `CRY-006` | `jwt_not_verified` | B | Exact `LegacyAlias`; Go RE2 + JS `jwt.verify` file guard |
| `CRY-007` | `fallback_verification_key` | B | Exact `LegacyAlias`; Go RE2 + Go `os.Getenv` fallback check |
| `CRY-008` | `server_not_verified` | B | Exact `LegacyAlias`; Go RE2 verifier-stub matcher |
| `CRY-009` | `weak_password_hash` | B | Exact `LegacyAlias`; Go RE2 call matcher |
| `CRY-010` | `key_in_code` | B | Exact `LegacyAlias`; Go RE2 literal-key matcher with redaction |
| `CRY-011` | `weak_key_size` | B | Exact `LegacyAlias`; Go RE2 + integer bit-length check (`< 2048`) |
| `CRY-012` | `old_tls_version` | B | Exact `LegacyAlias`; Go RE2 + rule-meta/AST check |

### Upstream Crypto Rules Not Mapped in `secopt v0.0.1`

`crypto_patterns.py` contains 6 additional rules not currently implemented in `secopt`: `short_key`, `tls_1_2_allowed`, `short_cipher_key`, `short_signing_hash`, `quantum_weak_key`, and `small_post_quantum_key`.

## Original Rules (`D`, 142 Rules)

The following rules have no `LegacyAlias` and are original `secopt` implementations:
- `SAST-026..SAST-030` (5), `CRY-013..CRY-014` (2)
- `SEC-001..SEC-010` (10)
- `JS-001..JS-012` (12), `GO-001..GO-008` (8), `PY-001..PY-007` (7), `RS-001..RS-006` (6), `PHP-001..PHP-006` (6), `JVM-001..JVM-006` (6), `NET-001..NET-005` (5), `RB-001..RB-005` (5), `CPP-001..CPP-005` (5), `DB-001..DB-008` (8)
- `XFILE-001..XFILE-006` (6)
- `INF-CAD-001..009`, `INF-NGX-001..004`, `INF-DOC-001..004`, `INF-SYS-001..005`, `INF-BP-001..010` (32)
- `GATE-TMP-001..005` (5)
- `LIVE-HTTP-001..009`, `LIVE-TLS-001..002`, `LIVE-DNS-001..003` (14)

## Compliance Actions Taken

1. Preserved `Copyright 2026 Anthropic, PBC` and Apache-2.0 headers in `internal/rules/universal_sast.go` and `internal/rules/universal_crypto.go`.
2. Added upstream attribution to `NOTICE` alongside Lustresense copyright notice.
3. Updated `THIRD_PARTY_NOTICES.md` and `README.md` to clearly distinguish the 37 adapted rule definitions/identifiers from the 142 original Go rules, and corrected the `crypto_patterns.py` mapping count (`12` of `18` upstream rules).
