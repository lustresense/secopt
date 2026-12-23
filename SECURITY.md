# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.0.x` (current preview) | Yes |

## Reporting a Vulnerability

**Please do not report security vulnerabilities in public GitHub issues.**

If you discover a vulnerability in `secopt` itself (for example: path traversal bypass in `walker.SafeJoin`, command injection, hook protojson bypass, tamper-gate evasion, or unsafe autofix writes):

1. Open a private report via **GitHub Security Advisories**:
   `https://github.com/lustresense/secopt/security/advisories/new`
2. Include:
   - Affected version (`secopt version`) and OS/architecture
   - Minimal reproduction steps or fixture
   - Expected vs. actual behavior and potential impact
3. Do not include live secrets or third-party private data in the report.

## Response Expectations

- **Initial acknowledgment:** best effort within 7 days (solo-maintained early preview).
- **Fix & disclosure:** coordinated privately, patched in the next `0.0.Z` or `0.Y.0` release, and credited in `CHANGELOG.md` if desired.

## Out of Scope

- False positives or missed heuristic patterns on user codebases — please submit those through the **False Positive Report** or **Feature Request** public issue template.
- Vulnerabilities in third-party repositories scanned by `secopt`.
