param(
    [ValidateSet("agy","claude","gemini","codex","opencode","cursor","git-hook","path","all")]
    [string]$Target = "all",
    [string]$Repo = "",
    [switch]$DryRun,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$SrcBin = Join-Path $Root "bin\secopt.exe"

function Invoke-Step {
    param([string]$Label, [scriptblock]$Action)
    if ($DryRun) { Write-Host "[DRY-RUN] $Label" } else { & $Action }
}

function Assert-Repo {
    if ([string]::IsNullOrWhiteSpace($Repo) -or -not (Test-Path $Repo -PathType Container)) {
        Write-Error "ERROR: valid -Repo <path> is required for target '$Target'."
        exit 1
    }
    if ($Target -eq "git-hook" -and -not (Test-Path (Join-Path $Repo ".git") -PathType Container)) {
        Write-Error "ERROR: '$Repo' is not a Git repository."
        exit 1
    }
}

if ($Uninstall) {
    $targets = if ($Target -eq "all") { @("agy","claude","gemini","codex","opencode","path") } else { @($Target) }
    foreach ($t in $targets) {
        switch ($t) {
            "agy"      { Invoke-Step "Remove AGY plugin" { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $HOME ".gemini\config\plugins\security-optimize") } }
            "claude"   { Invoke-Step "Remove Claude plugin" { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $HOME ".claude\plugins\security-optimize") } }
            "gemini"   { Invoke-Step "Remove Gemini skill/ext" { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $HOME ".gemini\extensions\security-optimize"),(Join-Path $HOME ".gemini\skills\security-optimize") } }
            "codex"    { Invoke-Step "Remove Codex skill" { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $HOME ".codex\skills\security-optimize") } }
            "opencode" { Invoke-Step "Remove OpenCode skill" { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $HOME ".opencode\skills\security-optimize") } }
            "cursor"   { Assert-Repo; Invoke-Step "Remove Cursor rule" { Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $Repo ".cursor\rules\security-optimize.mdc") } }
            "git-hook" { Assert-Repo; $hf = Join-Path $Repo ".git\hooks\pre-commit"; if ((Test-Path $hf) -and (Select-String -Path $hf -Pattern "secopt" -Quiet)) { Invoke-Step "Remove git pre-commit" { Remove-Item -Force $hf } } }
            "path"     { Invoke-Step "Remove secopt.exe from local bin" { Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $HOME ".local\bin\secopt.exe") } }
        }
    }
    Write-Host "Uninstall complete (target=$Target, dry-run=$DryRun)."
    exit 0
}

# Fail-fast preflight BEFORE creating directories (K-04)
if (-not (Test-Path $SrcBin -PathType Leaf)) {
    Write-Error "ERROR: compiled binary not found at '$SrcBin'. Run '.\scripts\build.ps1' first."
    exit 1
}
if ($Target -eq "cursor" -or $Target -eq "git-hook") { Assert-Repo }

function Install-PluginDir {
    param([string]$Dest, [switch]$PatchClaudeHooks)
    Invoke-Step "Install plugin tree + secopt.exe -> $Dest" {
        New-Item -ItemType Directory -Force -Path "$Dest\bin","$Dest\rules","$Dest\skills\security-optimize\references","$Dest\.claude-plugin","$Dest\hooks" | Out-Null
        Copy-Item -Force "$Root\plugin.json","$Root\hooks.json","$Root\gemini-extension.json","$Root\AGENTS.md" $Dest
        Copy-Item -Force "$Root\.claude-plugin\plugin.json" "$Dest\.claude-plugin\plugin.json"
        Copy-Item -Force "$Root\hooks\hooks.json" "$Dest\hooks\hooks.json"
        Copy-Item -Force "$Root\rules\AGENTS.md" "$Dest\rules\AGENTS.md"
        Copy-Item -Force "$Root\skills\security-optimize\SKILL.md" "$Dest\skills\security-optimize\SKILL.md"
        Copy-Item -Force "$Root\skills\security-optimize\references\*.md" "$Dest\skills\security-optimize\references\"
        Copy-Item -Force $SrcBin "$Dest\bin\secopt.exe"
        if ($PatchClaudeHooks) {
            $hp = "$Dest\hooks\hooks.json"
            $content = (Get-Content -Raw $hp) -replace '/bin/secopt"', '/bin/secopt.exe"'
            [System.IO.File]::WriteAllText($hp, $content, [System.Text.UTF8Encoding]::new($false))
        }
    }
}

function Install-SkillOnly {
    param([string]$Dest)
    Invoke-Step "Install skill -> $Dest" {
        New-Item -ItemType Directory -Force -Path "$Dest\references" | Out-Null
        Copy-Item -Force "$Root\skills\security-optimize\SKILL.md" "$Dest\SKILL.md"
        Copy-Item -Force "$Root\skills\security-optimize\references\*.md" "$Dest\references\"
    }
}

$targets = if ($Target -eq "all") { @("agy","claude","gemini","codex","opencode","path") } else { @($Target) }
foreach ($t in $targets) {
    switch ($t) {
        "agy"      { Install-PluginDir (Join-Path $HOME ".gemini\config\plugins\security-optimize") }
        "claude"   { Install-PluginDir (Join-Path $HOME ".claude\plugins\security-optimize") -PatchClaudeHooks }
        "gemini"   { Install-PluginDir (Join-Path $HOME ".gemini\extensions\security-optimize"); Install-SkillOnly (Join-Path $HOME ".gemini\skills\security-optimize") }
        "codex"    { Install-SkillOnly (Join-Path $HOME ".codex\skills\security-optimize") }
        "opencode" { Install-SkillOnly (Join-Path $HOME ".opencode\skills\security-optimize") }
        "cursor"   { Invoke-Step "Install Cursor rule" { New-Item -ItemType Directory -Force -Path (Join-Path $Repo ".cursor\rules") | Out-Null; Copy-Item -Force "$Root\rules\AGENTS.md" (Join-Path $Repo ".cursor\rules\security-optimize.mdc") } }
        "git-hook" {
            $hf = Join-Path $Repo ".git\hooks\pre-commit"
            Invoke-Step "Install git pre-commit (with backup)" {
                New-Item -ItemType Directory -Force -Path (Join-Path $Repo ".git\hooks") | Out-Null
                if (Test-Path $hf) {
                    $bak = "$hf.bak.$((Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))"
                    Copy-Item -Force $hf $bak
                    Write-Host "Backed up existing pre-commit hook -> $bak"
                }
                $unixBin = $SrcBin.Replace('\','/')
                $body = "#!/usr/bin/env sh`nset -eu`nBIN=`"`$(command -v secopt 2>/dev/null || echo `"$unixBin`")`"`nexec `"`$BIN`" gate --staged --fail-on high `"`$(git rev-parse --show-toplevel)`"`n"
                [System.IO.File]::WriteAllText($hf, $body, [System.Text.UTF8Encoding]::new($false))
            }
        }
        "path"     { Invoke-Step "Install secopt.exe -> ~/.local/bin" { New-Item -ItemType Directory -Force -Path (Join-Path $HOME ".local\bin") | Out-Null; Copy-Item -Force $SrcBin (Join-Path $HOME ".local\bin\secopt.exe") } }
    }
}
Write-Host "Install complete (target=$Target, dry-run=$DryRun)."
