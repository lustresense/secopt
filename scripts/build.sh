#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SKIP_TESTS=0
for arg in "$@"; do
  case "$arg" in
    --skip-tests|-SkipTests) SKIP_TESTS=1 ;;
    *) echo "Unknown flag: $arg" >&2; exit 2 ;;
  esac
done

if [ "$SKIP_TESTS" -eq 0 ]; then
  echo "[1/4] Running go vet ./..."
  go vet ./...
  echo "[2/4] Running go test -race -count=1 ./..."
  go test -race -count=1 ./...
fi

echo "[3/4] Cross-compiling static Go binaries into bin/..."
mkdir -p bin
LDFLAGS="-s -w"

CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="$LDFLAGS" -o bin/secopt.exe ./cmd/secopt
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="$LDFLAGS" -o bin/secopt-linux-amd64 ./cmd/secopt
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="$LDFLAGS" -o bin/secopt-darwin-arm64 ./cmd/secopt

chmod +x bin/secopt-linux-amd64 bin/secopt-darwin-arm64

echo "[4/4] Generating bin/checksums.txt..."
(
  cd bin
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum secopt.exe secopt-linux-amd64 secopt-darwin-arm64 > checksums.txt
  else
    shasum -a 256 secopt.exe secopt-linux-amd64 secopt-darwin-arm64 > checksums.txt
  fi
)

ls -lh bin/
cat bin/checksums.txt
