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

        $hasCgo = $false
        if (Get-Command gcc -ErrorAction SilentlyContinue) {
            $cgoVal = (go env CGO_ENABLED 2>$null).Trim()
            if ($cgoVal -eq "1") { $hasCgo = $true }
        }
        if ($hasCgo) {
            Write-Host "[2/4] Running go test -race -count=1 ./..."
            go test -race -count=1 ./...
        } else {
            Write-Host "[2/4] Running go test -count=1 ./... (skipping -race: gcc/CGO unavailable)"
            go test -count=1 ./...
        }
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }

    $BinDir = Join-Path $Root "bin"
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

    $env:CGO_ENABLED = "0"
    $outHost = Join-Path $BinDir "secopt.exe"
    Write-Host "[3/4] Building host-native static binary ($outHost, CGO_ENABLED=0)..."
    go build -trimpath -ldflags="-s -w" -o $outHost ./cmd/secopt
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[4/4] Generating and verifying bin\checksums.txt (LF)..."
    $hash = (Get-FileHash -Algorithm SHA256 $outHost).Hash.ToLowerInvariant()
    $checksumPath = Join-Path $BinDir "checksums.txt"
    [System.IO.File]::WriteAllText($checksumPath, "$hash  secopt.exe`n", [System.Text.UTF8Encoding]::new($false))
    Write-Host "$hash  secopt.exe"

    & $outHost verify-hash $outHost --checksums $checksumPath
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[done] $outHost"
} finally {
    Remove-Item Env:\GOOS, Env:\GOARCH, Env:\CGO_ENABLED -ErrorAction SilentlyContinue
    Pop-Location
}
