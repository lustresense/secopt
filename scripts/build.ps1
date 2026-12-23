param(
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root

try {
    if (-not $SkipTests) {
        Write-Host "[1/4] Running go vet ./..."
        go vet ./...
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

        Write-Host "[2/4] Running go test -race -count=1 ./..."
        go test -race -count=1 ./...
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }

    Write-Host "[3/4] Cross-compiling static Go binaries into bin/..."
    $BinDir = Join-Path $Root "bin"
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

    $targets = @(
        @{ GOOS = "windows"; GOARCH = "amd64"; Out = "secopt.exe" },
        @{ GOOS = "linux";   GOARCH = "amd64"; Out = "secopt-linux-amd64" },
        @{ GOOS = "darwin";  GOARCH = "arm64"; Out = "secopt-darwin-arm64" }
    )

    foreach ($t in $targets) {
        $env:CGO_ENABLED = "0"
        $env:GOOS = $t.GOOS
        $env:GOARCH = $t.GOARCH
        $outPath = Join-Path $BinDir $t.Out
        Write-Host "  -> Building $($t.Out) ($($t.GOOS)/$($t.GOARCH))"
        go build -trimpath -ldflags="-s -w" -o $outPath ./cmd/secopt
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }

    Remove-Item Env:\GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:\GOARCH -ErrorAction SilentlyContinue
    Remove-Item Env:\CGO_ENABLED -ErrorAction SilentlyContinue

    Write-Host "[4/4] Generating bin/checksums.txt..."
    $lines = foreach ($t in $targets) {
        $p = Join-Path $BinDir $t.Out
        $hash = (Get-FileHash -Algorithm SHA256 -Path $p).Hash.ToLowerInvariant()
        "$hash  $($t.Out)"
    }
    $csPath = Join-Path $BinDir "checksums.txt"
    [System.IO.File]::WriteAllText($csPath, (($lines -join "`n") + "`n"), [System.Text.UTF8Encoding]::new($false))

    Write-Host "Done:"
    Get-ChildItem $BinDir | Select-Object Name, Length
    Get-Content $csPath
} finally {
    Pop-Location
}
