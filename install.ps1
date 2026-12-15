<#
.SYNOPSIS
  proxyset installer & uninstaller for Windows PowerShell 5.1+ & 7+.
#>

$ErrorActionPreference = 'Stop'

$isWinVar = Get-Variable -Name IsWindows -ErrorAction SilentlyContinue
$isWin = ($env:OS -eq 'Windows_NT') -or ($PSVersionTable.PSEdition -eq 'Desktop') -or ($null -ne $isWinVar -and [bool]$isWinVar.Value)

$defaultDir = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'proxyset' } else { Join-Path (Join-Path $HOME '.local') 'proxyset' }
$rawUrl = if ($env:PROXYSET_RAW_URL) { $env:PROXYSET_RAW_URL } else { 'https://raw.githubusercontent.com/sourjest/proxyset/main/proxyset.ps1' }
$installDir = $defaultDir
$doUninstall = $false
$noShellInit = $false

$i = 0
while ($i -lt $args.Count) {
  $a = $args[$i]
  switch ($a) {
    { $_ -in @('--uninstall', '-Uninstall') }     { $doUninstall = $true; $i++; continue }
    { $_ -in @('--no-shell-init', '-NoShellInit') } { $noShellInit = $true; $i++; continue }
    { $_ -in @('--dir', '-InstallDir') }          { $installDir = $args[$i + 1]; $i += 2; continue }
    { $_ -in @('--url', '-Url') }                 { $rawUrl = $args[$i + 1]; $i += 2; continue }
    { $_ -in @('-h', '--help', '-Help') } {
      Write-Host "Usage: install.ps1 [--dir <path>] [--url <raw-url>] [--no-shell-init] [--uninstall]"
      return
    }
    default { throw "Unknown option: $a" }
  }
}

$targetScript = Join-Path $installDir 'proxyset.ps1'
$targetCmd = Join-Path $installDir 'proxyset.cmd'

function Invoke-TargetScript {
  param([string[]]$PassArgs)
  $pwshCmd = Get-Command pwsh -ErrorAction SilentlyContinue
  if ($pwshCmd) {
    & $pwshCmd.Source -NoProfile -ExecutionPolicy Bypass -File $targetScript @PassArgs
  } else {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $targetScript @PassArgs
  }
}

if ($doUninstall) {
  if (Test-Path -LiteralPath $targetScript) {
    try { Invoke-TargetScript @('uninstall-shell') } catch { }
  }
  if (Test-Path -LiteralPath $installDir) {
    Remove-Item -LiteralPath $installDir -Recurse -Force
    Write-Host "[OK] Removed $installDir" -ForegroundColor Green
  }
  if ($isWin) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if ($userPath) {
      $filtered = ($userPath.Split(';') | Where-Object { $_ -and ($_ -ne $installDir) }) -join ';'
      [Environment]::SetEnvironmentVariable('Path', $filtered, 'User')
    }
  }
  return
}

if (-not (Test-Path -LiteralPath $installDir)) {
  New-Item -ItemType Directory -Path $installDir -Force | Out-Null
}

$localScript = ''
if ($PSScriptRoot) {
  $cand = Join-Path $PSScriptRoot 'proxyset.ps1'
  if (Test-Path -LiteralPath $cand) { $localScript = $cand }
}

if ($localScript) {
  Copy-Item -LiteralPath $localScript -Destination $targetScript -Force
  Write-Host "[OK] Installed proxyset.ps1 from local source -> $targetScript" -ForegroundColor Green
} else {
  $resp = Invoke-WebRequest -Uri $rawUrl -UseBasicParsing
  $enc = New-Object System.Text.UTF8Encoding($false)
  [System.IO.File]::WriteAllText($targetScript, $resp.Content, $enc)
  Write-Host "[OK] Downloaded proxyset.ps1 -> $targetScript" -ForegroundColor Green
}

$cmdShim = @"
@echo off
where pwsh >nul 2>nul
if %errorlevel%==0 (
  pwsh -NoProfile -ExecutionPolicy Bypass -File "%~dp0proxyset.ps1" %*
) else (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0proxyset.ps1" %*
)
"@
$encNoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($targetCmd, $cmdShim, $encNoBom)

if ($isWin) {
  $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  $parts = if ($userPath) { $userPath.Split(';') } else { @() }
  if (-not ($parts -contains $installDir)) {
    $newPath = if ($userPath) { "$userPath;$installDir" } else { $installDir }
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
    Write-Host "[OK] Added $installDir to User PATH" -ForegroundColor Green
  }
}

if (-not $noShellInit) {
  Invoke-TargetScript @('init-shell')
}

Write-Host "[OK] Installation complete. Open a new terminal or reload `$PROFILE." -ForegroundColor Green
