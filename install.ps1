# FWArmy installer for Windows x64 (no code-signing certificate required)
#
#   irm https://github.com/Pondsi/FWArmy/releases/download/v0.8.26/install.ps1 | iex
#
# Downloads the single-file zip, verifies SHA256SUMS, extracts to %LOCALAPPDATA%\FWArmy,
# and creates a Start Menu shortcut. No admin rights, no auto-start, and never deletes data\.
#
# Environment variables:
#   FWARMY_VERSION        override version (default 0.8.26)
#   FWARMY_BASE           override download base (a URL or a local directory; for tests)
#   FWARMY_SKIP_SHORTCUT  set to 1 to skip the Start Menu shortcut (for tests)
$ErrorActionPreference = 'Stop'

$Version = if ($env:FWARMY_VERSION) { $env:FWARMY_VERSION } else { '0.8.26' }
$Repo = if ($env:FWARMY_REPO) { $env:FWARMY_REPO } else { 'Pondsi/FWArmy' }
$Base = if ($env:FWARMY_BASE) { $env:FWARMY_BASE } else { "https://github.com/$Repo/releases/download/v$Version" }
$Asset = "FWArmy-$Version-win-x64.zip"

try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

function Fail([string]$Message) {
  Write-Host "FWArmy install failed: $Message" -ForegroundColor Red
  exit 1
}

function Fetch([string]$Name, [string]$Dest) {
  if ($Base -match '^https?://') {
    Invoke-WebRequest -UseBasicParsing -Uri "$Base/$Name" -OutFile $Dest
  } elseif ($Base -match '^file://') {
    $dir = ([Uri]$Base).LocalPath
    Copy-Item -Force (Join-Path $dir $Name) $Dest
  } else {
    Copy-Item -Force (Join-Path $Base $Name) $Dest
  }
}

$Tmp = Join-Path ([IO.Path]::GetTempPath()) ('fwarmy-install-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $Tmp -Force | Out-Null
try {
  Write-Host "Downloading $Asset ..."
  Fetch 'SHA256SUMS' (Join-Path $Tmp 'SHA256SUMS')
  Fetch $Asset (Join-Path $Tmp $Asset)

  $zip = Join-Path $Tmp $Asset
  $sumLine = $null
  foreach ($l in Get-Content (Join-Path $Tmp 'SHA256SUMS')) {
    $parts = @($l -split '\s+' | Where-Object { $_ })
    if ($parts.Count -ge 2 -and $parts[1] -eq $Asset) { $sumLine = $parts; break }
  }
  if (-not $sumLine) { Fail "SHA256SUMS has no entry for $Asset" }
  $want = $sumLine[0].ToLowerInvariant()
  $got = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash.ToLowerInvariant()
  if ($got -ne $want) { Fail "SHA256 mismatch (expected $want, got $got)" }

  Expand-Archive -Path $zip -DestinationPath $Tmp -Force
  $src = Get-ChildItem $Tmp -Directory -Filter 'FWArmy-*' | Select-Object -First 1
  if (-not $src) { Fail 'archive has no FWArmy-* directory' }

  $root = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { [Environment]::GetFolderPath('LocalApplicationData') }
  $InstallDir = Join-Path $root 'FWArmy'
  New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

  foreach ($item in Get-ChildItem $src.FullName -Force) {
    if ($item.Name -eq 'data') { continue }
    $dest = Join-Path $InstallDir $item.Name
    if ($item.PSIsContainer) {
      if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
      Copy-Item -Recurse -Force $item.FullName $dest
    } else {
      Copy-Item -Force $item.FullName $dest
    }
  }

  if ($env:FWARMY_SKIP_SHORTCUT -ne '1') {
    try {
      $startMenu = [Environment]::GetFolderPath('Programs')
      $lnk = Join-Path $startMenu 'FWArmy.lnk'
      $ws = New-Object -ComObject WScript.Shell
      $sc = $ws.CreateShortcut($lnk)
      $sc.TargetPath = Join-Path $InstallDir 'FWArmy.exe'
      $sc.WorkingDirectory = $InstallDir
      $sc.IconLocation = (Join-Path $InstallDir 'FWArmy.exe') + ',0'
      $sc.Description = 'FWArmy relay server'
      $sc.Save()
    } catch {
      Write-Host "Note: could not create the Start Menu shortcut ($($_.Exception.Message)); run $InstallDir\FWArmy.exe directly." -ForegroundColor Yellow
    }
  }

  # GUI subsystem exe (since R143): use Start-Process -Wait to get the exit code.
  # R187: MUST retry. Running the freshly copied exe for the first time can hit
  # Defender/SmartScreen real-time scanning or a process-init race, giving a non-zero
  # or null exit code even though the install actually succeeded (observed: installer
  # smoke failed, yet the same command run afterwards returned 0 both via direct spawn
  # and via Start-Process). Without retry a successful install is reported as failed.
  # NOTE: keep this file ASCII-only. PowerShell 5.1 reads BOM-less UTF-8 as ANSI/GBK,
  # so non-ASCII comments turn into mojibake and can corrupt parsing.
  $smokeExe = Join-Path $InstallDir 'FWArmy.exe'
  $smokeOk = $false
  $smokeCode = $null
  for ($attempt = 1; $attempt -le 4; $attempt++) {
    try {
      $pSmoke = Start-Process -FilePath $smokeExe -ArgumentList '--version' -Wait -PassThru
      $smokeCode = $pSmoke.ExitCode
      if ($smokeCode -eq 0) { $smokeOk = $true; break }
    } catch {
      $smokeCode = 'exception: ' + $_.Exception.Message
    }
    if ($attempt -lt 4) {
      Write-Host "Note: first-run check returned $smokeCode (attempt $attempt/4); retrying after a short wait..." -ForegroundColor Yellow
      Start-Sleep -Seconds 3
    }
  }
  if (-not $smokeOk) { Fail "installed binary cannot run after 4 attempts (last exit: $smokeCode). Smart App Control may have blocked it." }

  Write-Host ''
  Write-Host "FWArmy $Version installed to: $InstallDir" -ForegroundColor Green
  Write-Host "Start: search FWArmy in the Start Menu, or double-click $InstallDir\FWArmy.exe"
  Write-Host "Data: $InstallDir\data (upgrades keep credentials, stats and logs)"
  Write-Host 'If SmartScreen appears: More info -> Run anyway.'
  Write-Host 'If Windows 11 Smart App Control blocks it: Windows Security -> App & browser control -> Smart App Control; turn it off and retry.'
  Write-Host 'Uninstall: delete the install folder and the Start Menu shortcut. No system service is left behind.'
} finally {
  Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue
}
