[CmdletBinding()]
param(
    [string]$SteamDir = "",
    [string]$StageDir = ""
)

$ErrorActionPreference = "Stop"
if ([string]::IsNullOrWhiteSpace($StageDir)) {
    $StageDir = $PSScriptRoot
}

function Find-TomoyoSteamDir {
    $gameFolder = "Tomoyo After ~It's a Wonderful Life~ English Edition"
    $candidates = New-Object 'System.Collections.Generic.List[string]'

    foreach ($regPath in @("HKCU:\Software\Valve\Steam", "HKLM:\SOFTWARE\WOW6432Node\Valve\Steam", "HKLM:\SOFTWARE\Valve\Steam")) {
        if (Test-Path -LiteralPath $regPath) {
            $props = Get-ItemProperty -LiteralPath $regPath -ErrorAction SilentlyContinue
            foreach ($propName in @("SteamPath", "InstallPath")) {
                $steamRoot = $props.$propName
                if (-not [string]::IsNullOrWhiteSpace($steamRoot)) {
                    $steamRoot = $steamRoot -replace '/', '\'
                    $candidates.Add((Join-Path $steamRoot "steamapps\common\$gameFolder"))
                    $vdfPath = Join-Path $steamRoot "steamapps\libraryfolders.vdf"
                    if (Test-Path -LiteralPath $vdfPath -PathType Leaf) {
                        $vdfText = Get-Content -LiteralPath $vdfPath -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
                        if ($vdfText) {
                            $matches = [regex]::Matches($vdfText, '"path"\s+"([^"]+)"')
                            foreach ($m in $matches) {
                                $libPath = ($m.Groups[1].Value -replace '\\\\', '\') -replace '/', '\'
                                $candidates.Add((Join-Path $libPath "steamapps\common\$gameFolder"))
                            }
                        }
                    }
                }
            }
        }
    }

    foreach ($drv in @("C:", "D:", "E:", "F:")) {
        $candidates.Add("$drv\Program Files (x86)\Steam\steamapps\common\$gameFolder")
        $candidates.Add("$drv\SteamLibrary\steamapps\common\$gameFolder")
    }

    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($c in $candidates) {
        if ([string]::IsNullOrWhiteSpace($c) -or -not $seen.Add($c)) { continue }
        if ((Test-Path -LiteralPath $c -PathType Container) -and (Test-Path -LiteralPath (Join-Path $c "RealLiveEn.exe") -PathType Leaf)) {
            return $c
        }
    }
    return $null
}

# Refuse to run while RealLiveEn.exe is running
$running = Get-Process -Name "RealLiveEn" -ErrorAction SilentlyContinue
if ($running) {
    $pids = ($running | ForEach-Object { $_.Id }) -join ", "
    Write-Error "RealLiveEn.exe is currently running (PID: $pids). Close the game before applying the patch."
    exit 1
}

if ([string]::IsNullOrWhiteSpace($SteamDir)) {
    $SteamDir = Find-TomoyoSteamDir
    if (-not $SteamDir) {
        Write-Host "Could not auto-detect your Steam installation of Tomoyo After."
        $entered = Read-Host "Enter the full path to the 'Tomoyo After ~It's a Wonderful Life~ English Edition' folder"
        if (-not [string]::IsNullOrWhiteSpace($entered)) {
            $SteamDir = $entered.Trim().Trim('"').Trim("'")
        }
    }
    else {
        Write-Host "Detected Steam game folder: $SteamDir"
    }
}

if ([string]::IsNullOrWhiteSpace($SteamDir) -or -not (Test-Path -LiteralPath $SteamDir -PathType Container)) {
    Write-Error "Steam directory not found: $SteamDir"
    exit 1
}

if (-not (Test-Path -LiteralPath (Join-Path $SteamDir "RealLiveEn.exe") -PathType Leaf)) {
    Write-Error "RealLiveEn.exe was not found in '$SteamDir'. Please verify you selected the Steam English Edition folder."
    exit 1
}

if (-not (Test-Path -LiteralPath $StageDir -PathType Container)) {
    Write-Error "Stage directory not found: $StageDir"
    exit 1
}

$BackupDir = Join-Path $SteamDir "_vanilla_backup"
$ManifestPath = Join-Path $BackupDir "manifest.json"

# Load existing manifest if re-running apply_patch.ps1 idempotently
$addedSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$overwrittenSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

if (Test-Path -LiteralPath $ManifestPath -PathType Leaf) {
    $existing = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($existing.added_files) {
        foreach ($f in $existing.added_files) { [void]$addedSet.Add([string]$f) }
    }
    if ($existing.overwritten_files) {
        foreach ($f in $existing.overwritten_files) { [void]$overwrittenSet.Add([string]$f) }
    }
}

# Collect staged files to deploy: Seen.txt, g00/*, koe/*, and dat/*
$filesToDeploy = New-Object 'System.Collections.Generic.List[object]'

$stagedSeen = Join-Path $StageDir "Seen.txt"
if (Test-Path -LiteralPath $stagedSeen -PathType Leaf) {
    $filesToDeploy.Add([pscustomobject]@{ RelPath = "Seen.txt"; SrcPath = $stagedSeen })
}

foreach ($sub in @("g00", "koe", "dat")) {
    $subDir = Join-Path $StageDir $sub
    if (Test-Path -LiteralPath $subDir -PathType Container) {
        Get-ChildItem -LiteralPath $subDir -File -Recurse | ForEach-Object {
            $relInsideSub = $_.FullName.Substring($subDir.Length).TrimStart('\', '/')
            $relPath = Join-Path $sub $relInsideSub
            $filesToDeploy.Add([pscustomobject]@{ RelPath = $relPath; SrcPath = $_.FullName })
        }
    }
}

if ($filesToDeploy.Count -eq 0) {
    Write-Error "No mod files found in $StageDir"
    exit 1
}

if (-not (Test-Path -LiteralPath $BackupDir -PathType Container)) {
    New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
}

$backedUpCount = 0
$addedCount = 0
$copiedCount = 0

foreach ($item in $filesToDeploy) {
    $rel = $item.RelPath
    $src = $item.SrcPath
    $dst = Join-Path $SteamDir $rel
    $bak = Join-Path $BackupDir $rel

    $dstParent = Split-Path -Path $dst -Parent
    if (-not (Test-Path -LiteralPath $dstParent -PathType Container)) {
        New-Item -ItemType Directory -Path $dstParent -Force | Out-Null
    }

    if (Test-Path -LiteralPath $dst -PathType Leaf) {
        # Back up original Steam file only if not previously added by mod and not already backed up
        if (-not $addedSet.Contains($rel)) {
            if (-not (Test-Path -LiteralPath $bak -PathType Leaf)) {
                $bakParent = Split-Path -Path $bak -Parent
                if (-not (Test-Path -LiteralPath $bakParent -PathType Container)) {
                    New-Item -ItemType Directory -Path $bakParent -Force | Out-Null
                }
                Copy-Item -LiteralPath $dst -Destination $bak -Force
                $backedUpCount++
            }
            [void]$overwrittenSet.Add($rel)
        }
    }
    else {
        if ($addedSet.Add($rel)) {
            $addedCount++
        }
    }

    Copy-Item -LiteralPath $src -Destination $dst -Force
    $copiedCount++
}

$manifestObj = [ordered]@{
    version           = 1
    steam_dir         = $SteamDir
    updated_utc       = (Get-Date).ToUniversalTime().ToString("o")
    overwritten_files = @($overwrittenSet | Sort-Object)
    added_files       = @($addedSet | Sort-Object)
}

$manifestJson = $manifestObj | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($ManifestPath, $manifestJson, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "Patch applied successfully."
Write-Host "  Game folder         : $SteamDir"
Write-Host "  Mod files copied    : $copiedCount"
Write-Host "  New backups created : $backedUpCount"
Write-Host "  New mod files added : $addedCount"
Write-Host "  Backup & manifest   : $BackupDir"
exit 0
