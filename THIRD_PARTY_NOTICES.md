# Third-Party Notices

`secopt` (`github.com/lustresense/secopt`) compiles with **zero external Go module dependencies** (`go.mod` contains only the Go standard library).

## Conceptual Rule-Parity Benchmark

The rule catalog taxonomy for universal SAST (`SAST-001` through `SAST-025`) and static cryptography checks (`CRY-001` through `CRY-012`) was inspired by the publicly documented rule categories of:

- **Project:** `security-guidance` plugin in `anthropics/claude-plugins-official`
- **URL:** https://github.com/anthropics/claude-plugins-official/tree/main/plugins/security-guidance
- **Usage:** Conceptual parity benchmark only. All Go source code, RE2 matchers, AST analyzers, cross-file correlation, infrastructure auditors, hooks, and documentation in `secopt` are original implementations written in pure Go standard library.

## Runtime & Standard Library

- **Go Standard Library** (`go 1.24`): BSD-3-Clause, Copyright The Go Authors.
