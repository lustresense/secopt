#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

DO_TEST=1

while [ $# -gt 0 ]; do
  case "$1" in
    --skip-tests) DO_TEST=0; shift ;;
    -h|--help)
      echo "Usage: ./scripts/build.sh [--skip-tests]"
      echo "  Default: runs go vet, go test -race, builds host-native static ./bin/secopt (CGO_ENABLED=0),"
      echo "           writes LF bin/checksums.txt, and verifies SHA-256 via secopt verify-hash."
      exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ "${DO_TEST}" -eq 1 ]; then
  echo "[1/4] Running go vet ./..."
  go vet ./...
  echo "[2/4] Running go test -race -count=1 ./..."
  go test -race -count=1 ./...
fi

mkdir -p bin

OUT_BIN="bin/secopt"
echo "[3/4] Building host-native static binary (${OUT_BIN}, CGO_ENABLED=0)..."
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${OUT_BIN}" ./cmd/secopt

echo "[4/4] Generating and verifying bin/checksums.txt..."
(
  cd bin
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum secopt | tr -d '\r' > checksums.txt
  else
    shasum -a 256 secopt | tr -d '\r' > checksums.txt
  fi
)
cat bin/checksums.txt
"./${OUT_BIN}" verify-hash "./${OUT_BIN}" --checksums ./bin/checksums.txt
echo "[done] ${OUT_BIN}"
