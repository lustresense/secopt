param(
    [ValidateSet("agy","claude","gemini","codex","opencode","cursor","git-hook","path","all")]
    [string]$Target = "all",
    [string]$Repo = "",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$SrcBin = Join-Path $Root "bin\secopt.exe"

function Invoke-Step {
    param([string]$Label, [scriptblock]$Action)
    if ($DryRun) {
        Write-Host "[DRY-RUN] $Label"
    } else {
        & $Action
    }
}

function Install-PluginDir {
    param([string]$Dest, [switch]$PatchClaudeHooks)
    Write-Host "Installing Secopt - Security Optimizer -> $Dest"
    Invoke-Step "Copy plugin tree and bin/secopt.exe to $Dest" {
        New-Item -ItemType Directory -Force -Path "$Dest\bin","$Dest\rules","$Dest\skills\security-optimize\references","$Dest\.claude-plugin","$Dest\hooks" | Out-Null
        Copy-Item -Force "$Root\plugin.json","$Root\hooks.json","$Root\gemini-extension.json","$Root\AGENTS.md" $Dest
        Copy-Item -Force "$Root\.claude-plugin\plugin.json" "$Dest\.claude-plugin\plugin.json"
        Copy-Item -Force "$Root\hooks\hooks.json" "$Dest\hooks\hooks.json"
        Copy-Item -Force "$Root\rules\AGENTS.md" "$Dest\rules\AGENTS.md"
        Copy-Item -Force "$Root\skills\security-optimize\SKILL.md" "$Dest\skills\security-optimize\SKILL.md"
        Copy-Item -Force "$Root\skills\security-optimize\references\*.md" "$Dest\skills\security-optimize\references\"
        if (Test-Path $SrcBin) {
            Copy-Item -Force $SrcBin "$Dest\bin\secopt.exe"
            Copy-Item -Force $SrcBin "$Dest\bin\secopt"
        }
        if ($PatchClaudeHooks) {
            $hp = "$Dest\hooks\hooks.json"
            $content = Get-Content -Raw $hp
            $content = $content -replace '/bin/secopt"', '/bin/secopt.exe"'
            [System.IO.File]::WriteAllText($hp, $content, [System.Text.UTF8Encoding]::new($false))
        }
    }
}

function Install-SkillOnly {
    param([string]$Dest)
    Write-Host "Installing skill -> $Dest"
    Invoke-Step "Copy SKILL.md and references to $Dest" {
        New-Item -ItemType Directory -Force -Path "$Dest\references" | Out-Null
        Copy-Item -Force "$Root\skills\security-optimize\SKILL.md" "$Dest\SKILL.md"
        Copy-Item -Force "$Root\skills\security-optimize\references\*.md" "$Dest\references\"
    }
}

function Install-Target {
    param([string]$T)
    switch ($T) {
        "agy"      { Install-PluginDir (Join-Path $HOME ".gemini\config\plugins\security-optimize") }
        "claude"   { Install-PluginDir (Join-Path $HOME ".claude\plugins\security-optimize") -PatchClaudeHooks }
        "gemini"   {
            Install-PluginDir (Join-Path $HOME ".gemini\extensions\security-optimize")
            Install-SkillOnly (Join-Path $HOME ".gemini\skills\security-optimize")
        }
        "codex"    { Install-SkillOnly (Join-Path $HOME ".codex\skills\security-optimize") }
        "opencode" { Install-SkillOnly (Join-Path $HOME ".opencode\skills\security-optimize") }
        "cursor"   {
            $base = if ($Repo) { $Repo } else { "." }
            $dest = Join-Path $base ".cursor\rules\security-optimize.mdc"
            Invoke-Step "Copy rules/AGENTS.md -> $dest" {
                New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
                Copy-Item -Force "$Root\rules\AGENTS.md" $dest
            }
        }
        "git-hook" {
            $base = if ($Repo) { $Repo } else { "." }
            $hookFile = Join-Path $base ".git\hooks\pre-commit"
            Invoke-Step "Write pre-commit hook -> $hookFile" {
                New-Item -ItemType Directory -Force -Path (Split-Path -Parent $hookFile) | Out-Null
                $binPosix = $SrcBin -replace '\\','/'
                $body = "#!/usr/bin/env sh`nset -eu`nexec `"$binPosix`" gate --staged --fail-on high `"`$(git rev-parse --show-toplevel)`"`n"
                [System.IO.File]::WriteAllText($hookFile, $body, [System.Text.UTF8Encoding]::new($false))
            }
        }
        "path" {
            $dest = Join-Path $HOME ".local\bin\secopt.exe"
            Invoke-Step "Copy $SrcBin -> $dest" {
                New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
                Copy-Item -Force $SrcBin $dest
            }
        }
    }
}

if ($Target -eq "all") {
    foreach ($t in @("agy","claude","gemini","codex","opencode","path")) {
        Install-Target $t
    }
    if ($Repo) {
        Install-Target "cursor"
        Install-Target "git-hook"
    }
} else {
    Install-Target $Target
}
