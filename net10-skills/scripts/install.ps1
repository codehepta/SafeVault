<#
.SYNOPSIS
  Install the net10 skill tree into coding agents on this Windows machine (PowerShell 5.1+ or 7+).

.EXAMPLE
  pwsh scripts/install.ps1                              # Claude Code, all domains, junctions (git pull = update)
  pwsh scripts/install.ps1 -Agent all                   # Claude Code + ~/.agents + Copilot + Cursor
  pwsh scripts/install.ps1 -Domain core,web,data -Only local
  pwsh scripts/install.ps1 -Project C:\src\MyApi        # copy into a repo so it travels with git
  pwsh scripts/install.ps1 -Uninstall
  pwsh scripts/install.ps1 -List
#>
[CmdletBinding()]
param(
  [string[]] $Agent = @('claude'),          # claude, agents, copilot, codex, cursor, all
  [string[]] $Domain = @(),                 # core, web, data, testing, build, diag, upgrade, ai (+ opt-in: blazor, net11)
  [ValidateSet('', 'local', 'upstream')] [string] $Only = '',
  [ValidateSet('', 'link', 'copy')] [string] $Mode = '',
  [string] $Project = '',
  [string[]] $Dest = @(),
  [switch] $Force,
  [switch] $DryRun,
  [switch] $Uninstall,
  [switch] $List
)
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$Index = Join-Path $Root 'skills.index'
$Marker = '.net10-skills'
if (-not (Test-Path $Index)) { throw "skills.index not found; run: python scripts/sync.py --manifests" }

$Agent = $Agent | ForEach-Object { $_ -split ',' } | Where-Object { $_ }
$Domain = $Domain | ForEach-Object { $_ -split ',' } | Where-Object { $_ }
if ($Agent -contains 'all') { $Agent = @('claude', 'agents', 'copilot', 'cursor') }
if ($Project) { $Project = (Resolve-Path $Project).Path }
if (-not $Mode) { $Mode = if ($Project) { 'copy' } else { 'link' } }
$HomeDir = [Environment]::GetFolderPath('UserProfile')

function Get-TargetDir([string] $name) {
  $base = if ($Project) { $Project } else { $HomeDir }
  switch ($name) {
    'claude'  { if ($Project) { Join-Path $Project '.claude\skills' }
                elseif ($env:CLAUDE_CONFIG_DIR) { Join-Path $env:CLAUDE_CONFIG_DIR 'skills' }
                else { Join-Path $HomeDir '.claude\skills' } }
    'agents'  { Join-Path $base '.agents\skills' }
    'copilot' { if ($Project) { Join-Path $Project '.github\skills' } else { Join-Path $HomeDir '.copilot\skills' } }
    'codex'   { if ($Project) { Join-Path $Project '.agents\skills' }
                elseif ($env:CODEX_HOME) { Join-Path $env:CODEX_HOME 'skills' }
                else { Join-Path $HomeDir '.codex\skills' } }
    'cursor'  { Join-Path $base '.cursor\skills' }
    default   { throw "unknown agent '$name'" }
  }
}

$rows = Get-Content $Index | Where-Object { $_ -and -not $_.StartsWith('#') } | ForEach-Object {
  $d, $p, $s, $o, $i = $_ -split "`t"
  [pscustomobject]@{ Domain = $d; Plugin = $p; Skill = $s; Origin = $o; Install = $i }
} | Where-Object {
  (($Domain -and $Domain -contains $_.Domain) -or (-not $Domain -and ($_.Install -ne 'optional' -or $Uninstall))) -and
  (-not $Only -or ($Only -eq 'local' -and $_.Origin -eq 'local') -or ($Only -eq 'upstream' -and $_.Origin -ne 'local'))
}

if ($List) {
  $current = ''
  foreach ($r in $rows) {
    if ($r.Domain -ne $current) { Write-Host "$($r.Domain) ($($r.Plugin))"; $current = $r.Domain }
    Write-Host ("  {0,-40} {1}" -f $r.Skill, $r.Origin)
  }
  return
}
if (-not $Dest) { $Dest = $Agent | ForEach-Object { Get-TargetDir $_ } }
$PluginsRoot = Join-Path $Root 'plugins'

function Test-Ours([string] $path) {
  $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
  if (-not $item) { return $false }
  if ($item.LinkType) { return ([string]$item.Target).StartsWith($PluginsRoot, [StringComparison]::OrdinalIgnoreCase) }
  return Test-Path (Join-Path $path $Marker)
}

function Invoke-Step([scriptblock] $action, [string] $text) {
  if ($DryRun) { Write-Host "  (dry-run) $text" } else { & $action }
}

foreach ($dir in $Dest) {
  Write-Host "==> $dir"
  if ($Uninstall) {
    if (-not (Test-Path $dir)) { continue }
    Get-ChildItem -LiteralPath $dir -Force | Where-Object { Test-Ours $_.FullName } | ForEach-Object {
      $p = $_.FullName
      Invoke-Step { if ($_.LinkType) { $_.Delete() } else { Remove-Item -LiteralPath $p -Recurse -Force } } "remove $p"
      Write-Host "  removed $($_.Name)"
    }
    continue
  }
  Invoke-Step { New-Item -ItemType Directory -Force -Path $dir | Out-Null } "mkdir $dir"
  $installed = 0; $skipped = 0
  foreach ($r in $rows) {
    $src = Join-Path $PluginsRoot "$($r.Plugin)\skills\$($r.Skill)"
    if (-not (Test-Path (Join-Path $src 'SKILL.md'))) { Write-Host "  missing $src (run python scripts/sync.py)"; continue }
    $target = Join-Path $dir $r.Skill
    if (Test-Path -LiteralPath $target) {
      if ((Test-Ours $target) -or $Force) {
        $existing = Get-Item -LiteralPath $target -Force
        Invoke-Step { if ($existing.LinkType) { $existing.Delete() } else { Remove-Item -LiteralPath $target -Recurse -Force } } "replace $target"
      } else {
        Write-Host "  skip $($r.Skill): $target exists and was not installed by net10-skills (use -Force)"
        $skipped++; continue
      }
    }
    if ($Mode -eq 'link') {
      # Windows: junctions need no admin rights or Developer Mode. pwsh on macOS/Linux: symlinks.
      $linkType = if ($IsWindows -or $PSVersionTable.PSEdition -eq 'Desktop') { 'Junction' } else { 'SymbolicLink' }
      Invoke-Step { New-Item -ItemType $linkType -Path $target -Target $src | Out-Null } "$linkType $target -> $src"
    } else {
      Invoke-Step {
        Copy-Item -LiteralPath $src -Destination $target -Recurse
        $version = (Get-Content (Join-Path $Root 'tree.json') -Raw | ConvertFrom-Json).version
        Set-Content -LiteralPath (Join-Path $target $Marker) -Value "installed-from=$src`nversion=$version"
      } "copy $src -> $target"
    }
    $installed++
  }
  Write-Host "  $installed skill(s) installed ($Mode), $skipped skipped"
}

if (-not $Uninstall) {
  Write-Host ""
  Write-Host "Done. Restart the agent (Claude Code: run /skills to check)."
  if ($Mode -eq 'link') { Write-Host "Update later with: git -C `"$Root`" pull   (junctions pick it up)" }
  else { Write-Host "Update later with: git -C `"$Root`" pull; then run install.ps1 again with the same options" }
}
