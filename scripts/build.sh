#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

DO_ALL=0
DO_TEST=0

while [ $# -gt 0 ]; do
  case "$1" in
    --all) DO_ALL=1; shift ;;
    --test) DO_TEST=1; shift ;;
    --skip-tests) DO_TEST=0; shift ;;
    -h|--help)
      echo "Usage: ./scripts/build.sh [--all] [--test]"
      echo "  Default: builds static host binary (CGO_ENABLED=0, no gcc needed) into ./bin/secopt"
      echo "  --all:   cross-compiles 6 targets into ./bin/ + checksums.txt"
      echo "  --test:  runs go vet and go test -race before building"
      exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ "${DO_TEST}" -eq 1 ]; then
  echo "[1/3] Running go vet ./..."
  go vet ./...
  echo "[2/3] Running go test -race -count=1 ./..."
  go test -race -count=1 ./...
fi

mkdir -p bin

if [ "${DO_ALL}" -eq 1 ]; then
  echo "[build] Cross-compiling 6 static targets (CGO_ENABLED=0)..."
  TARGETS=(
    "windows/amd64/secopt.exe"
    "windows/arm64/secopt-windows-arm64.exe"
    "linux/amd64/secopt-linux-amd64"
    "linux/arm64/secopt-linux-arm64"
    "darwin/amd64/secopt-darwin-amd64"
    "darwin/arm64/secopt-darwin-arm64"
  )
  BINS=()
  for t in "${TARGETS[@]}"; do
    IFS='/' read -r GOOS GOARCH OUT <<< "${t}"
    echo "  -> ${OUT} (${GOOS}/${GOARCH})"
    CGO_ENABLED=0 GOOS="${GOOS}" GOARCH="${GOARCH}" \
      go build -trimpath -ldflags="-s -w" -o "bin/${OUT}" ./cmd/secopt
    BINS+=("${OUT}")
  done
  (
    cd bin
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum "${BINS[@]}" > checksums.txt
    else
      shasum -a 256 "${BINS[@]}" > checksums.txt
    fi
  )
  cat bin/checksums.txt
  echo "[done] Cross-compile complete."
  exit 0
fi

OUT_BIN="bin/secopt"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) OUT_BIN="bin/secopt.exe" ;;
esac
echo "[build] Static host binary (${OUT_BIN}, CGO_ENABLED=0)..."
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${OUT_BIN}" ./cmd/secopt
echo "[done] ${OUT_BIN}"
