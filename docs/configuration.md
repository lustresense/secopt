# Configuration (`.secopt.json`)

Configuration layers are merged in order (later layers override earlier ones). Symlinked config files are skipped automatically (and rejected if passed explicitly via `--config`).

1. Built-in defaults
2. `~/.config/security-optimize/config.json` *(deprecated fallback)*
3. `~/.config/secopt/config.json` *(canonical user config; `%APPDATA%\secopt\config.json` on Windows)*
4. `<repo>/.security-optimize.json` *(deprecated fallback)*
5. `<repo>/.secopt.json` *(canonical shared team config)*
6. `<repo>/.security-optimize.local.json` *(deprecated fallback)*
7. `<repo>/.secopt.local.json` *(canonical gitignored local overrides)*

Loading any deprecated `.security-optimize*.json` or `security-optimize/config.json` path prints a deprecation notice to `stderr` recommending rename to the canonical `.secopt*.json` / `secopt/config.json` name.

## Example Schema

```json
{
  "fail_on": "high",
  "include_tests": false,
  "max_file_bytes": 2097152,
  "ignore_paths": ["vendor/**", "dist/**", "node_modules/**"],
  "disable_rules": ["JS-012"],
  "severity_overrides": {
    "JS-007": "medium"
  },
  "force_languages": [],
  "custom_rules": [
    {
      "id": "ORG-001",
      "title": "Direct primary DB read forbidden",
      "languages": ["python", "go"],
      "path_globs": ["services/**"],
      "pattern": "db\\.primary\\.query\\(",
      "exclude_pattern": "write_tx",
      "severity": "high",
      "message": "Use db.replica for read queries.",
      "remediation": "Switch to db.replica.query()."
    }
  ]
}
```

## Notes

- All custom regexes compile under Go `regexp.Compile` (RE2 linear-time engine). Lookahead/lookbehind syntax is rejected cleanly with exit code `2`.
- `SECOPT_FAIL_ON` environment variable overrides `fail_on` from config files (overridden by explicit `--fail-on` flag).
- Weakening policy in a Git diff to `.secopt.json`, `.secopt.local.json`, or legacy `.security-optimize*.json` (new `disable_rules`, new/widened `ignore_paths`, lowered/new `severity_overrides`, or weakened `fail_on` threshold) triggers **`GATE-TMP-005`** (exit code `3`) via semantic comparison in `secopt gate`.
- Unknown JSON keys are rejected strictly (`DisallowUnknownFields`).
