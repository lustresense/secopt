# Third-Party Notices

`secopt` (`github.com/lustresense/secopt`) compiles with **zero external Go module dependencies** (`go.mod` contains only the Go standard library).

## Adapted Rule Definitions & Identifiers (Apache License 2.0)

Thirty-seven rule definitions (`SAST-001..SAST-025` in `internal/rules/universal_sast.go` and `CRY-001..CRY-012` in `internal/rules/universal_crypto.go`) retain the upstream `ruleName` identifiers in their `LegacyAlias` field and adapt the rule categories/definitions from:

- **Project:** `security-guidance` plugin in `anthropics/claude-plugins-official`
- **Copyright:** `Copyright 2026 Anthropic, PBC`
- **License:** Apache License, Version 2.0 (`SPDX-License-Identifier: Apache-2.0`)
- **URL:** https://github.com/anthropics/claude-plugins-official/tree/main/plugins/security-guidance
- **Source files referenced:** `plugins/security-guidance/hooks/patterns.py` and `plugins/security-guidance/hooks/crypto_patterns.py`
- **Nature of adaptation:** The 37 `LegacyAlias` identifiers and rule scope are adapted from upstream; all Go RE2 expressions, two-stage window matchers, AST checks, and runtime code are reimplemented in Go (no Python source code copied verbatim). Full rule-by-rule audit: [`docs/license-audit.md`](docs/license-audit.md).

## Original Implementations

The remaining 142 rules (`SAST-026..030`, `CRY-013..014`, `SEC-*`, `JS-*`, `GO-*`, `PY-*`, `RS-*`, `PHP-*`, `JVM-*`, `NET-*`, `RB-*`, `CPP-*`, `DB-*`, `XFILE-*`, `INF-*`, `GATE-TMP-*`, `LIVE-*`), along with `walker`, `calibrate`, `config`, `gate`, `livecheck`, `autofix`, `scaffold`, `checksum`, `hook`, `report`, and `cmd/secopt`, are original Go implementations by Lustresense.

## Runtime & Standard Library

- **Go Standard Library** (`go 1.24`): BSD-3-Clause, Copyright The Go Authors.
