# `secopt` Real-World OSS Benchmark

Measured on `linux/amd64` with `secopt` (`CGO_ENABLED=0`, 100% Go 1.24 stdlib, 0 external deps, 0 LLM calls) against 3 public open-source repositories (`git clone --depth 1`).

## Summary (Before vs After Wave 1 + Wave 2 Hardening)

| Repository | Files (Tests) | Scale | Duration | Before (Crit / High) | After (Crit / High) | Key Empirical Improvements |
| --- | ---: | --- | ---: | --- | --- | --- |
| **`pallets/flask`** | 236 (103) | `api-backend` *(was `monorepo`)* | 1.44 s | `0 / 5` | **`0 / 2`** | Eliminated `PY-001` (`def render_template_string`), `PY-002` (Python docstring `DEBUG = True` via stateful stripper), and downgraded `SEC-006` (`tests/test_apps/.env`) to `info`. Remaining 2 highs are real `eval`/`exec` calls in `cli.py` and `config.py`. |
| **`pocketbase/pocketbase`** | 886 (257) | `monorepo` | 6.18 s | `5 / 19` | **`2 / 17`** | Eliminated all `CRY-004` `<meta http-equiv="Content-Type">` false positives and `SEC-005` `FieldTypePassword` constant false positive. |
| **`honojs/hono`** | 544 (240) | `monorepo` | 3.45 s | `0 / 14` | **`0 / 8`** | Classified `benchmarks/` as test/fixture files (test files detected: `168 -> 240`), reducing `SAST-005` high noise from 11 to 5. |

## Incremental Legacy Adoption (`--write-baseline` & `--baseline`)

Verified on `pallets/flask`:

```bash
secopt all ./flask --write-baseline .secopt-baseline.json --group-by-rule
secopt all ./flask --baseline .secopt-baseline.json
# Output: Summary: total=0 critical=0 high=0 medium=0 low=0 info=0 | exit=0
```

Tamper findings (`GATE-TMP-*`) are never suppressed by baseline files.
