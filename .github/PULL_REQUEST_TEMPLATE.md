## Summary

<!-- Briefly describe what changed and why. -->

## Type of Change

- [ ] Bug fix (`0.0.Z`)
- [ ] Rule precision / false-positive fix (`0.0.Z`)
- [ ] Documentation update (`0.0.Z`)
- [ ] New rule pack, subcommand, or feature (`0.Y.0`)

## Mandatory Checklist

- [ ] `go.mod` still has **0** `require` directives (100% Go stdlib)
- [ ] **0** `.py` files and **0** runtime LLM API calls added
- [ ] Major version `X` was **not** modified (owner-only per `VERSIONING.md`)
- [ ] No suppression pragmas added (`nosemgrep`, `eslint-disable`, `#nosec`, `@ts-nocheck`, `secopt:ignore`)
- [ ] Added positive **and** negative unit tests (for rule changes)
- [ ] `go vet ./...`, `go test -race -count=1 ./...`, and `secopt all . --no-color` exit `0`
