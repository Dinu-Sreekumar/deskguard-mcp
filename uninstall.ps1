$ErrorActionPreference = "Stop"

$defaultLocal = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME "AppData\Local" }
$defaultRoaming = if ($env:APPDATA) { $env:APPDATA } else { Join-Path $HOME "AppData\Roaming" }
$markerBase = if ($env:XDG_CONFIG_HOME) { $env:XDG_CONFIG_HOME } else { $defaultRoaming }
$markerFile = Join-Path (Join-Path $markerBase "deskguard") "install_dir"
$installDir = if ($env:DESKGUARD_INSTALL_DIR) { $env:DESKGUARD_INSTALL_DIR } else { Join-Path $defaultLocal "deskguard-mcp" }
$localUvDir = Join-Path $env:USERPROFILE ".local\bin"
$localUv = Join-Path $localUvDir "uv.exe"
$localUvx = Join-Path $localUvDir "uvx.exe"

$removed = [System.Collections.Generic.List[string]]::new()
$kept = [System.Collections.Generic.List[string]]::new()
$repoRemoved = $false

function Find-Uv {
    $cmd = Get-Command uv -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    if (Test-Path $localUv) { return $localUv }
    return $null
}

function Prompt-YesNo([string]$PromptText) {
    if (-not [Environment]::UserInteractive) {
        return $null
    }
    try {
        $reply = Read-Host $PromptText
    } catch {
        return $null
    }
    if ($reply -match '^(y|yes)$') { return $true }
    return $false
}

function Prompt-ConfirmExact([string]$Expected) {
    if (-not [Environment]::UserInteractive) {
        return $null
    }
    try {
        $reply = Read-Host "Type $Expected to confirm (anything else cancels)"
    } catch {
        return $null
    }
    return ($reply -ceq $Expected)
}

function Pick-FolderGui {
    $dialog = $null
    try {
        Add-Type -AssemblyName System.Windows.Forms
        $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
        $dialog.Description = "Select DeskGuard-MCP installation folder"
        $dialog.ShowNewFolderButton = $false
        $result = $dialog.ShowDialog()
        if ($result -eq [System.Windows.Forms.DialogResult]::OK -and -not [string]::IsNullOrWhiteSpace($dialog.SelectedPath)) {
            return $dialog.SelectedPath
        }
        return $null
    } catch {
        return $null
    } finally {
        if ($null -ne $dialog) {
            $dialog.Dispose()
        }
    }
}

function Expand-UserPath([string]$Raw) {
    $expanded = [Environment]::ExpandEnvironmentVariables($Raw.Trim())
    if ($expanded -eq "~") { return $HOME }
    if ($expanded -match '^~[/\\](.*)$') {
        return (Join-Path $HOME $Matches[1])
    }
    return $expanded
}

function Resolve-ViaDevPy([string]$Dir) {
    $devPy = Join-Path $Dir "scripts\dev.py"
    if (Test-Path $devPy) {
        $venvPy = Join-Path $Dir ".venv\Scripts\python.exe"
        $pyCmd = $null
        $pyArgs = @()
        if (Test-Path $venvPy) {
            $pyCmd = $venvPy
        } elseif (Get-Command py -ErrorAction SilentlyContinue) {
            $pyCmd = "py"
            $pyArgs = @("-3")
        } elseif (Get-Command python -ErrorAction SilentlyContinue) {
            $pyCmd = "python"
        }
        if ($pyCmd) {
            $prevPref = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            $out = & $pyCmd @pyArgs $devPy install-dir 2>$null
            $code = $LASTEXITCODE
            $ErrorActionPreference = $prevPref
            if ($code -eq 0 -and $out) {
                $val = ($out | Select-Object -Last 1).ToString().Trim()
                if ($val) { return $val }
            }
        }
    }
    return $Dir
}

function Test-SafePathGuard([string]$Dir) {
    if ([string]::IsNullOrWhiteSpace($Dir)) { return $false }
    $resolved = [System.IO.Path]::GetFullPath($Dir).TrimEnd('\')
    $root = [System.IO.Path]::GetPathRoot($resolved).TrimEnd('\')
    $homeNorm = [System.IO.Path]::GetFullPath($HOME).TrimEnd('\')
    $profNorm = if ($env:USERPROFILE) { [System.IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\') } else { "" }
    if ($resolved -eq $root -or $resolved -eq $homeNorm -or ($profNorm -and $resolved -eq $profNorm)) {
        return $false
    }
    return $true
}

function Test-DeskGuardCheckout([string]$Dir) {
    if (-not (Test-SafePathGuard $Dir)) { return $false }
    if (-not (Test-Path (Join-Path $Dir "scripts\dev.py"))) { return $false }
    $hasServer = Test-Path (Join-Path $Dir "server\src\deskguard_server")
    $hasVenv = Test-Path (Join-Path $Dir ".venv")
    return ($hasServer -or $hasVenv)
}

function Test-DeskGuardRemnant([string]$Dir) {
    foreach ($name in @("scripts", "server", "agent", "shared", "dashboard", ".venv", ".demo")) {
        if (Test-Path (Join-Path $Dir $name)) { return $true }
    }
    return $false
}

function Test-PartialDeskGuardInstall([string]$Dir, [bool]$MarkerMatch = $false) {
    if (-not (Test-SafePathGuard $Dir)) { return $false }
    if (-not (Test-Path $Dir -PathType Container)) { return $false }
    if ($MarkerMatch) { return $true }
    return (Test-DeskGuardRemnant $Dir)
}

function Read-MarkerDir {
    if (Test-Path $markerFile) {
        $raw = Get-Content -Path $markerFile -TotalCount 1 -ErrorAction SilentlyContinue
        if ($raw) {
            $trimmed = $raw.ToString().Trim()
            if ($trimmed) { return $trimmed }
        }
    }
    return $null
}

function Test-UvManagedPy312([string]$UvBin) {
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = & $UvBin python list --only-installed --managed-python 2>$null
    $code = $LASTEXITCODE
    if ($code -eq 0 -and $out) {
        $ErrorActionPreference = $prevPref
        return [bool]($out | Where-Object { $_ -match 'cpython-3\.12(\.|[^0-9])' })
    }
    $out = & $UvBin python list --only-installed 2>$null
    $ErrorActionPreference = $prevPref
    if ($out) {
        return [bool]($out | Where-Object { $_ -match 'cpython-3\.12.*uv[/\\]python' })
    }
    return $false
}

function Get-DeskGuardDataTargets {
    $candidates = @()
    if ($env:XDG_DATA_HOME) { $candidates += (Join-Path $env:XDG_DATA_HOME "deskguard") } else { $candidates += (Join-Path $defaultLocal "deskguard") }
    if ($env:XDG_CONFIG_HOME) { $candidates += (Join-Path $env:XDG_CONFIG_HOME "deskguard") } else { $candidates += (Join-Path $defaultRoaming "deskguard") }
    if ($env:XDG_STATE_HOME) { $candidates += (Join-Path $env:XDG_STATE_HOME "deskguard") }
    $unique = [System.Collections.Generic.List[string]]::new()
    foreach ($c in $candidates) {
        if ((Test-Path $c) -and -not ($unique -contains $c)) {
            $unique.Add($c)
        }
    }
    return $unique
}

$dataCandidates = Get-DeskGuardDataTargets

if (-not [Environment]::UserInteractive) {
    Write-Host "No interactive terminal detected. Aborted without removing anything."
    Write-Host ""
    Write-Host "Manual removal commands:"
    Write-Host "  Repo & .venv:   Remove-Item -Recurse -Force `"$installDir`""
    Write-Host "  Data & logs:    Remove-Item -Recurse -Force `"$defaultLocal\deskguard`", `"$defaultRoaming\deskguard`""
    Write-Host "  uv Python 3.12: uv python uninstall 3.12"
    Write-Host "  uv binaries:    Remove-Item -Force `"$localUv`", `"$localUvx`""
    Write-Host "  uv cache/data:  Remove-Item -Recurse -Force `"$defaultRoaming\uv`", `"$defaultLocal\uv`""
    exit 0
}

Write-Host "DeskGuard-MCP Uninstaller (no Administrator rights required)"
Write-Host "Each component will be asked individually (default: No)."
Write-Host ""

Write-Host "[1/4] DeskGuard-MCP installation"
$targetDir = $null
$targetIsPartial = $false
$targetHasDevPy = $false
$recordedDir = Read-MarkerDir
$defaultMatchesMarker = [bool]($recordedDir -and ($recordedDir -ieq $installDir))

if ((Test-Path $installDir) -and (Test-DeskGuardCheckout $installDir)) {
    $targetDir = $installDir
} elseif ((Test-Path $installDir -PathType Container) -and (Test-PartialDeskGuardInstall $installDir $defaultMatchesMarker)) {
    Write-Host "  WARNING: $installDir looks like an incomplete or damaged DeskGuard-MCP installation."
    $targetDir = $installDir
    $targetIsPartial = $true
    $targetHasDevPy = [bool](Test-Path (Join-Path $installDir "scripts\dev.py"))
} else {
    Write-Host "  No DeskGuard-MCP installation found at $installDir."
    if ($recordedDir -and (Test-Path $recordedDir -PathType Container)) {
        $resolvedDir = $recordedDir
        if (Test-Path (Join-Path $recordedDir "scripts\dev.py")) {
            $resolvedDir = Resolve-ViaDevPy $recordedDir
        }
        if (Test-DeskGuardCheckout $resolvedDir) {
            $useRecorded = Prompt-YesNo "  Found a recorded installation at $resolvedDir (via install-dir). Use this path? [y/N]"
            if ($useRecorded -eq $true) {
                $targetDir = $resolvedDir
            }
        } elseif (Test-PartialDeskGuardInstall $resolvedDir $true) {
            Write-Host "  WARNING: Recorded path $resolvedDir looks like an incomplete or damaged DeskGuard-MCP installation."
            $useRecorded = Prompt-YesNo "  Found a recorded installation at $resolvedDir (via install-dir). Use this path? [y/N]"
            if ($useRecorded -eq $true) {
                $targetDir = $resolvedDir
                $targetIsPartial = $true
                $targetHasDevPy = [bool](Test-Path (Join-Path $resolvedDir "scripts\dev.py"))
            }
        }
    }

    if (-not $targetDir) {
        $guiHandled = $false
        if ([Environment]::UserInteractive) {
            $openGui = Prompt-YesNo "  Open a folder picker to select your DeskGuard-MCP installation? [y/N]"
            if ($openGui -eq $true) {
                $picked = Pick-FolderGui
                if ($picked) {
                    $guiHandled = $true
                    if (Test-DeskGuardCheckout $picked) {
                        $targetDir = $picked
                    } elseif (Test-PartialDeskGuardInstall $picked $false) {
                        Write-Host "  WARNING: $picked looks like an incomplete or damaged DeskGuard-MCP installation."
                        $targetDir = $picked
                        $targetIsPartial = $true
                        $targetHasDevPy = [bool](Test-Path (Join-Path $picked "scripts\dev.py"))
                    } else {
                        Write-Host "  WARNING: $picked does not look like a DeskGuard-MCP checkout (missing scripts\dev.py or server\.venv). Refusing to delete."
                        $kept.Add("$picked (unrecognized directory, refused to delete)")
                    }
                } else {
                    Write-Host "  Folder picker cancelled or unavailable; falling back to text prompt."
                }
            }
        }

        if (-not $targetDir -and -not $guiHandled) {
            $customInput = $null
            try {
                $customInput = Read-Host "  Enter custom DeskGuard-MCP path (or press Enter to skip)"
            } catch {
                $customInput = $null
            }
            if (-not [string]::IsNullOrWhiteSpace($customInput)) {
                $customExpanded = Expand-UserPath $customInput
                if (Test-DeskGuardCheckout $customExpanded) {
                    $targetDir = $customExpanded
                } elseif (Test-PartialDeskGuardInstall $customExpanded $false) {
                    Write-Host "  WARNING: $customExpanded looks like an incomplete or damaged DeskGuard-MCP installation."
                    $targetDir = $customExpanded
                    $targetIsPartial = $true
                    $targetHasDevPy = [bool](Test-Path (Join-Path $customExpanded "scripts\dev.py"))
                } else {
                    Write-Host "  WARNING: $customExpanded does not look like a DeskGuard-MCP checkout (missing scripts\dev.py or server\.venv). Refusing to delete."
                    $kept.Add("$customExpanded (unrecognized directory, refused to delete)")
                }
            } else {
                Write-Host "  Skipping Step 1."
            }
        }
    }
}

if ($targetDir) {
    if ($targetIsPartial) {
        $confirm = Prompt-YesNo "  Remove this incomplete DeskGuard-MCP directory anyway? [y/N]"
        if ($confirm -eq $true) {
            $doDelete = $true
            if (-not $targetHasDevPy) {
                Write-Host "  WARNING: $targetDir does not contain scripts\dev.py."
                $exact = Prompt-ConfirmExact "DELETE-PARTIAL"
                if ($exact -ne $true) {
                    Write-Host "  Confirmation mismatch; kept $targetDir."
                    $kept.Add($targetDir)
                    $doDelete = $false
                }
            }
            if ($doDelete) {
                Remove-Item -Recurse -Force $targetDir
                Write-Host "  Removed $targetDir"
                $removed.Add($targetDir)
                $repoRemoved = $true
            }
        } else {
            Write-Host "  Kept $targetDir"
            $kept.Add($targetDir)
        }
    } else {
        $confirm = Prompt-YesNo "  Remove DeskGuard-MCP installation at $targetDir? [y/N]"
        if ($confirm -eq $true) {
            Remove-Item -Recurse -Force $targetDir
            Write-Host "  Removed $targetDir"
            $removed.Add($targetDir)
            $repoRemoved = $true
        } else {
            Write-Host "  Kept $targetDir"
            $kept.Add($targetDir)
        }
    }
}

Write-Host ""
Write-Host "[2/4] DeskGuard local data, config, and audit logs"
if ($dataCandidates.Count -eq 0) {
    Write-Host "  No local data/config directories found (skipping)."
} else {
    Write-Host "  Found:"
    foreach ($d in $dataCandidates) {
        Write-Host "    - $d"
    }
    $confirm = Prompt-YesNo "  Also remove DeskGuard local data, config, and audit logs? [y/N]"
    if ($confirm -eq $true) {
        foreach ($d in $dataCandidates) {
            Remove-Item -Recurse -Force $d
            Write-Host "  Removed $d"
            $removed.Add($d)
        }
    } else {
        foreach ($d in $dataCandidates) {
            $kept.Add($d)
        }
        Write-Host "  Kept DeskGuard local data/config directories."
        if ($repoRemoved -and (Test-Path $markerFile)) {
            Remove-Item -Force $markerFile
            Write-Host "  Removed stale install_dir marker at $markerFile"
            $removed.Add($markerFile)
        }
    }
}

Write-Host ""
Write-Host "[3/4] uv-managed Python 3.12 (shared tool check)"
$uvBin = Find-Uv
if ($uvBin) {
    if (Test-UvManagedPy312 $uvBin) {
        Write-Host "  WARNING: Other apps or projects on this machine may rely on uv-managed Python 3.12."
        $confirm = Prompt-YesNo "  Uninstall uv-managed Python 3.12? [y/N]"
        if ($confirm -eq $true) {
            $exact = Prompt-ConfirmExact "DELETE-PYTHON"
            if ($exact -eq $true) {
                & $uvBin python uninstall 3.12
                if ($LASTEXITCODE -ne 0) {
                    Write-Host "  WARNING: uv python uninstall 3.12 exited with code $LASTEXITCODE."
                    $kept.Add("uv-managed Python 3.12 (uninstall failed)")
                } else {
                    Write-Host "  Uninstalled uv-managed Python 3.12."
                    $removed.Add("uv-managed Python 3.12")
                }
            } else {
                Write-Host "  Confirmation mismatch; kept uv-managed Python 3.12."
                $kept.Add("uv-managed Python 3.12")
            }
        } else {
            Write-Host "  Kept uv-managed Python 3.12."
            $kept.Add("uv-managed Python 3.12")
        }
    } else {
        Write-Host "  No uv-managed Python 3.12 found (skipping)."
    }
} else {
    Write-Host "  uv not found; skipping uv-managed Python check."
}
Write-Host "  Note: System/winget Python is left untouched. To remove it manually: winget uninstall --id Python.Python.3.12"

Write-Host ""
Write-Host "[4/4] uv binary (shared tool check)"
if (Test-Path $localUv) {
    Write-Host "  Found user-local uv at $localUv."
    Write-Host "  WARNING: Removing uv affects all uv-based tools on this system."
    $confirm = Prompt-YesNo "  Remove user-local uv binary ($localUv and uvx.exe)? [y/N]"
    if ($confirm -eq $true) {
        $exact = Prompt-ConfirmExact "DELETE-UV"
        if ($exact -eq $true) {
            Remove-Item -Force $localUv
            $removed.Add($localUv)
            if (Test-Path $localUvx) {
                Remove-Item -Force $localUvx
                $removed.Add($localUvx)
            }
            Write-Host "  Removed user-local uv binaries."
            Write-Host "  Optional manual cleanup for uv data/cache:"
            Write-Host "    Remove-Item -Recurse -Force `"$defaultRoaming\uv`", `"$defaultLocal\uv`""
        } else {
            Write-Host "  Confirmation mismatch; kept $localUv."
            $kept.Add($localUv)
        }
    } else {
        Write-Host "  Kept $localUv"
        $kept.Add($localUv)
    }
} elseif ($uvBin) {
    Write-Host "  uv is installed at $uvBin (not user-local $localUv); leaving untouched."
    Write-Host "  To remove it manually, use your package manager (e.g. winget uninstall --id astral-sh.uv)."
    $kept.Add("$uvBin (managed externally)")
} else {
    Write-Host "  No user-local uv binary found (skipping)."
}

Write-Host ""
Write-Host "=== Uninstall Summary ==="
if ($removed.Count -gt 0) {
    Write-Host "Removed:"
    foreach ($item in $removed) { Write-Host "  - $item" }
} else {
    Write-Host "Removed: (none)"
}
if ($kept.Count -gt 0) {
    Write-Host "Kept:"
    foreach ($item in $kept) { Write-Host "  - $item" }
} else {
    Write-Host "Kept: (none)"
}
