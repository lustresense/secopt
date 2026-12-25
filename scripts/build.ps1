param(
    [switch]$All,
    [switch]$Test,
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root

try {
    if ($Test -and -not $SkipTests) {
        Write-Host "[1/3] Running go vet ./..."
        go vet ./...
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Write-Host "[2/3] Running go test -race -count=1 ./..."
        go test -race -count=1 ./...
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }

    $BinDir = Join-Path $Root "bin"
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

    if ($All) {
        Write-Host "[build] Cross-compiling 6 static targets (CGO_ENABLED=0)..."
        $targets = @(
            @{ GOOS = "windows"; GOARCH = "amd64"; Out = "secopt.exe" },
            @{ GOOS = "windows"; GOARCH = "arm64"; Out = "secopt-windows-arm64.exe" },
            @{ GOOS = "linux";   GOARCH = "amd64"; Out = "secopt-linux-amd64" },
            @{ GOOS = "linux";   GOARCH = "arm64"; Out = "secopt-linux-arm64" },
            @{ GOOS = "darwin";  GOARCH = "amd64"; Out = "secopt-darwin-amd64" },
            @{ GOOS = "darwin";  GOARCH = "arm64"; Out = "secopt-darwin-arm64" }
        )
        foreach ($t in $targets) {
            $env:CGO_ENABLED = "0"
            $env:GOOS = $t.GOOS
            $env:GOARCH = $t.GOARCH
            $outPath = Join-Path $BinDir $t.Out
            Write-Host "  -> $($t.Out) ($($t.GOOS)/$($t.GOARCH))"
            go build -trimpath -ldflags="-s -w" -o $outPath ./cmd/secopt
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        $lines = foreach ($t in $targets) {
            $h = (Get-FileHash -Algorithm SHA256 (Join-Path $BinDir $t.Out)).Hash.ToLowerInvariant()
            "$h  $($t.Out)"
        }
        $lines | Set-Content -Encoding ascii (Join-Path $BinDir "checksums.txt")
        Get-Content (Join-Path $BinDir "checksums.txt")
        Write-Host "[done] Cross-compile complete."
        exit 0
    }

    $env:CGO_ENABLED = "0"
    $outHost = Join-Path $BinDir "secopt.exe"
    Write-Host "[build] Static host binary ($outHost, CGO_ENABLED=0)..."
    go build -trimpath -ldflags="-s -w" -o $outHost ./cmd/secopt
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Host "[done] $outHost"
} finally {
    Remove-Item Env:\GOOS, Env:\GOARCH, Env:\CGO_ENABLED -ErrorAction SilentlyContinue
    Pop-Location
}
