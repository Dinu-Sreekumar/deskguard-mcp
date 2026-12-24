$ErrorActionPreference = "Stop"

$defaultLocal = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME "AppData\Local" }
$defaultRoaming = if ($env:APPDATA) { $env:APPDATA } else { Join-Path $HOME "AppData\Roaming" }
$installDir = if ($env:DESKGUARD_INSTALL_DIR) { $env:DESKGUARD_INSTALL_DIR } else { Join-Path $defaultLocal "deskguard-mcp" }
$localUvDir = Join-Path $env:USERPROFILE ".local\bin"
$localUv = Join-Path $localUvDir "uv.exe"
$localUvx = Join-Path $localUvDir "uvx.exe"

$removed = [System.Collections.Generic.List[string]]::new()
$kept = [System.Collections.Generic.List[string]]::new()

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

function Test-DeskGuardCheckout([string]$Dir) {
    if ([string]::IsNullOrWhiteSpace($Dir)) { return $false }
    $resolved = [System.IO.Path]::GetFullPath($Dir).TrimEnd('\')
    $root = [System.IO.Path]::GetPathRoot($resolved).TrimEnd('\')
    $homeNorm = [System.IO.Path]::GetFullPath($HOME).TrimEnd('\')
    if ($resolved -eq $root -or $resolved -eq $homeNorm) { return $false }
    if (-not (Test-Path (Join-Path $Dir "scripts\dev.py"))) { return $false }
    $hasServer = Test-Path (Join-Path $Dir "server\src\deskguard_server")
    $hasVenv = Test-Path (Join-Path $Dir ".venv")
    return ($hasServer -or $hasVenv)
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
if (-not (Test-Path $installDir)) {
    Write-Host "  Not found at $installDir (skipping)."
} elseif (-not (Test-DeskGuardCheckout $installDir)) {
    Write-Host "  WARNING: $installDir does not look like a DeskGuard-MCP checkout (missing scripts\dev.py or server\.venv). Refusing to delete."
    $kept.Add("$installDir (unrecognized directory, refused to delete)")
} else {
    $confirm = Prompt-YesNo "  Remove DeskGuard-MCP installation at $installDir? [y/N]"
    if ($confirm -eq $true) {
        Remove-Item -Recurse -Force $installDir
        Write-Host "  Removed $installDir"
        $removed.Add($installDir)
    } else {
        Write-Host "  Kept $installDir"
        $kept.Add($installDir)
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
