[CmdletBinding()]
param(
    [string]$SteamDir = ""
)

$ErrorActionPreference = "Stop"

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
    Write-Error "RealLiveEn.exe is currently running (PID: $pids). Close the game before restoring vanilla files."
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

$BackupDir = Join-Path $SteamDir "_vanilla_backup"
$ManifestPath = Join-Path $BackupDir "manifest.json"

if (-not (Test-Path -LiteralPath $BackupDir -PathType Container)) {
    Write-Host "No _vanilla_backup directory found at $BackupDir; Steam is already clean or unpatched."
    exit 0
}

$restoredCount = 0
$deletedCount = 0
$restoredSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

if (Test-Path -LiteralPath $ManifestPath -PathType Leaf) {
    $manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json

    if ($manifest.added_files) {
        foreach ($rel in $manifest.added_files) {
            $target = Join-Path $SteamDir ([string]$rel)
            if (Test-Path -LiteralPath $target -PathType Leaf) {
                Remove-Item -LiteralPath $target -Force
                $deletedCount++
            }
        }
    }

    if ($manifest.overwritten_files) {
        foreach ($rel in $manifest.overwritten_files) {
            $relStr = [string]$rel
            $bak = Join-Path $BackupDir $relStr
            $dst = Join-Path $SteamDir $relStr
            if (Test-Path -LiteralPath $bak -PathType Leaf) {
                $dstParent = Split-Path -Path $dst -Parent
                if (-not (Test-Path -LiteralPath $dstParent -PathType Container)) {
                    New-Item -ItemType Directory -Path $dstParent -Force | Out-Null
                }
                Copy-Item -LiteralPath $bak -Destination $dst -Force
                [void]$restoredSet.Add($relStr)
                $restoredCount++
            }
        }
    }
}

# Fallback: restore any files in _vanilla_backup not yet restored via manifest
Get-ChildItem -LiteralPath $BackupDir -File -Recurse | ForEach-Object {
    if ($_.FullName -ieq $ManifestPath) { return }
    $relStr = $_.FullName.Substring($BackupDir.Length).TrimStart('\', '/')
    if (-not $restoredSet.Contains($relStr)) {
        $dst = Join-Path $SteamDir $relStr
        $dstParent = Split-Path -Path $dst -Parent
        if (-not (Test-Path -LiteralPath $dstParent -PathType Container)) {
            New-Item -ItemType Directory -Path $dstParent -Force | Out-Null
        }
        Copy-Item -LiteralPath $_.FullName -Destination $dst -Force
        [void]$restoredSet.Add($relStr)
        $restoredCount++
    }
}

Remove-Item -LiteralPath $BackupDir -Recurse -Force

Write-Host "Vanilla restore completed successfully."
Write-Host "  Game folder                : $SteamDir"
Write-Host "  Overwritten files restored : $restoredCount"
Write-Host "  Mod-added files removed    : $deletedCount"
exit 0
