param(
    [switch]$Repair
)

$ErrorActionPreference = "Stop"

$defaultBase = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME "AppData\Local" }
$defaultInstallDir = Join-Path $defaultBase "deskguard-mcp"
$installDirOverride = $env:DESKGUARD_INSTALL_DIR
$installDir = if ($installDirOverride) { $installDirOverride } else { $defaultInstallDir }
$repoUrl = if ($env:DESKGUARD_REPO_URL) { $env:DESKGUARD_REPO_URL } else { "https://github.com/Dinu-Sreekumar/deskguard-mcp.git" }
$markerBase = if ($env:XDG_CONFIG_HOME) { $env:XDG_CONFIG_HOME } elseif ($env:APPDATA) { $env:APPDATA } else { Join-Path $HOME "AppData\Roaming" }
$markerDir = Join-Path $markerBase "deskguard"
$markerFile = Join-Path $markerDir "install_dir"

function Fail([string]$Message) {
    Write-Error $Message
    exit 1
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

function Test-GitRepoIntact([string]$Dir) {
    if (-not (Test-Path (Join-Path $Dir ".git"))) { return $false }
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $null = git -C $Dir rev-parse --is-inside-work-tree 2>$null
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prevPref
    return ($code -eq 0)
}

function Test-VenvHealthy([string]$VenvDir) {
    $vPy = Join-Path $VenvDir "Scripts\python.exe"
    $vPip = Join-Path $VenvDir "Scripts\pip.exe"
    if (-not (Test-Path $vPy) -or -not (Test-Path $vPip)) { return $false }
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $null = & $vPy -c "import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)" 2>$null
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prevPref
    return ($code -eq 0)
}

function Test-EnvHasGeminiKey([string]$EnvPath) {
    if (-not (Test-Path $EnvPath)) { return $false }
    foreach ($line in (Get-Content -Path $EnvPath -ErrorAction SilentlyContinue)) {
        if ($line -match '^\s*(?:export\s+)?GEMINI_API_KEY=(.*)$') {
            $val = $Matches[1].Trim()
            if (($val.StartsWith('"') -and $val.EndsWith('"') -and $val.Length -ge 2) -or
                ($val.StartsWith("'") -and $val.EndsWith("'") -and $val.Length -ge 2)) {
                $val = $val.Substring(1, $val.Length - 2)
            }
            if (-not [string]::IsNullOrWhiteSpace($val)) {
                return $true
            }
        }
    }
    return $false
}

function Write-GeminiKeyToEnv([string]$EnvPath, [string]$Value) {
    $lines = @(Get-Content -Path $EnvPath -ErrorAction SilentlyContinue)
    $updated = [System.Collections.Generic.List[string]]::new()
    $replaced = $false
    foreach ($line in $lines) {
        if ($line -match '^\s*(?:export\s+)?GEMINI_API_KEY=') {
            if (-not $replaced) {
                $updated.Add("GEMINI_API_KEY=$Value")
                $replaced = $true
            }
        } else {
            $updated.Add($line)
        }
    }
    if (-not $replaced) {
        $updated.Add("GEMINI_API_KEY=$Value")
    }
    $tmpPath = Join-Path (Split-Path -Parent $EnvPath) (".env.tmp." + [System.Guid]::NewGuid().ToString("N"))
    Set-Content -Path $tmpPath -Value $updated -Encoding UTF8
    Move-Item -Path $tmpPath -Destination $EnvPath -Force
    try {
        $icacls = Get-Command icacls -ErrorAction SilentlyContinue
        $user = if ($env:USERNAME) { $env:USERNAME } else { [Environment]::UserName }
        if ($icacls -and $user) {
            $principal = if ($env:USERDOMAIN) { "$($env:USERDOMAIN)\$user" } else { $user }
            $prevPref = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            $null = & $icacls.Source $EnvPath /inheritance:r /grant:r "${principal}:F" 2>$null
            $ErrorActionPreference = $prevPref
        }
    } catch {
    }
}

function Find-Uv {
    $cmd = Get-Command uv -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $localUv = Join-Path $env:USERPROFILE ".local\bin\uv.exe"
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

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Fail "git is required but not found. Install it with: winget install --id Git.Git -e"
}

if ($Repair -and [string]::IsNullOrWhiteSpace($installDirOverride)) {
    if (-not (Test-Path $defaultInstallDir)) {
        $recorded = Read-MarkerDir
        if ($recorded) { $installDir = $recorded }
    }
    Write-Host "Repair mode: targeting $installDir"
}

$pyCmd = $null
$pyArgs = @()
$pyVersion = $null
$useUvVenv = $false
$uvBin = $null

$candidates = @(
    @{ Cmd = "py"; Args = @("-3") },
    @{ Cmd = "python"; Args = @() }
)

foreach ($cand in $candidates) {
    if (Get-Command $cand.Cmd -ErrorAction SilentlyContinue) {
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $out = & $cand.Cmd @($cand.Args) -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}'); sys.exit(0 if sys.version_info >= (3, 12) else 1)" 2>$null
        $code = $LASTEXITCODE
        $ErrorActionPreference = $prevPref
        if ($code -eq 0 -and $out) {
            $pyCmd = $cand.Cmd
            $pyArgs = $cand.Args
            $pyVersion = ($out | Select-Object -Last 1).ToString().Trim()
            break
        } elseif ($out -and -not $pyVersion) {
            $pyVersion = ($out | Select-Object -Last 1).ToString().Trim()
        }
    }
}

if (-not $pyCmd) {
    if ($pyVersion) {
        Write-Host "Python >= 3.12 is required (found $pyVersion)."
    } else {
        Write-Host "Python >= 3.12 is required, but a compatible Python installation was not found."
    }

    $uvBin = Find-Uv
    if ($uvBin) {
        Write-Host ""
        Write-Host "Manual command:"
        Write-Host "  uv python install 3.12"
        Write-Host ""
        $confirm = Prompt-YesNo "Install Python 3.12 automatically via uv? [y/N]"
        if ($null -eq $confirm) {
            Write-Host "No interactive terminal detected. Run the command above manually and re-run this installer."
            exit 0
        }
        if (-not $confirm) {
            Write-Host "Aborted without making any changes."
            exit 0
        }
        & $uvBin python install 3.12
        if ($LASTEXITCODE -ne 0) { Fail "uv python install 3.12 failed with exit code $LASTEXITCODE." }
        $useUvVenv = $true
    } else {
        Write-Host "To install Python 3.12 cleanly without Administrator rights, uv is recommended."
        Write-Host ""
        Write-Host "Manual commands:"
        Write-Host "  uv:      irm https://astral.sh/uv/install.ps1 | iex"
        Write-Host "           uv python install 3.12"
        Write-Host "  winget:  winget install -e --id Python.Python.3.12 --scope user"
        Write-Host ""
        $confirm = Prompt-YesNo "Install uv and Python 3.12 automatically? [y/N]"
        if ($null -eq $confirm) {
            Write-Host "No interactive terminal detected. Run one of the manual commands above and re-run this installer."
            exit 0
        }
        if (-not $confirm) {
            Write-Host "Aborted without making any changes."
            exit 0
        }
        Invoke-Expression (Invoke-RestMethod -Uri "https://astral.sh/uv/install.ps1")
        $uvDir = Join-Path $env:USERPROFILE ".local\bin"
        $env:PATH = "$uvDir;$env:PATH"
        $uvBin = Find-Uv
        if (-not $uvBin) {
            Fail "uv was installed, but could not be found in PATH or $uvDir."
        }
        & $uvBin python install 3.12
        if ($LASTEXITCODE -ne 0) { Fail "uv python install 3.12 failed with exit code $LASTEXITCODE." }
        $useUvVenv = $true
    }
}

if (Test-Path $installDir) {
    if (Test-GitRepoIntact $installDir) {
        if ($Repair) {
            Write-Host "Repairing DeskGuard-MCP checkout at $installDir..."
            git -C $installDir checkout -- .
            if ($LASTEXITCODE -ne 0) { Fail "git checkout failed with exit code $LASTEXITCODE." }
            $statusOut = git -C $installDir status --porcelain
            if ([string]::IsNullOrWhiteSpace(($statusOut -join ""))) {
                git -C $installDir pull --ff-only
                if ($LASTEXITCODE -ne 0) { Fail "git pull failed with exit code $LASTEXITCODE." }
            } else {
                Write-Host "WARNING: Uncommitted edits detected in $installDir; skipping git pull --ff-only."
            }
        } else {
            Write-Host "Updating existing DeskGuard-MCP repository at $installDir..."
            git -C $installDir pull --ff-only
            if ($LASTEXITCODE -ne 0) { Fail "git pull failed with exit code $LASTEXITCODE." }
        }
    } elseif ($Repair) {
        $resolved = [System.IO.Path]::GetFullPath($installDir).TrimEnd('\')
        $root = [System.IO.Path]::GetPathRoot($resolved).TrimEnd('\')
        $homeNorm = [System.IO.Path]::GetFullPath($HOME).TrimEnd('\')
        $profNorm = if ($env:USERPROFILE) { [System.IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\') } else { "" }
        if ($resolved -eq $root -or $resolved -eq $homeNorm -or ($profNorm -and $resolved -eq $profNorm)) {
            Fail "Refusing to re-clone into unsafe path: $installDir"
        }
        Write-Host "WARNING: .git metadata in $installDir is missing or corrupted."
        $confirm = Prompt-YesNo "Re-clone DeskGuard-MCP cleanly into $installDir (preserving .env)? [y/N]"
        if ($null -eq $confirm) {
            Write-Host "No interactive terminal detected. Aborted without modifying $installDir."
            exit 0
        }
        if (-not $confirm) {
            Write-Host "Aborted without modifying $installDir."
            exit 0
        }
        $envFilePath = Join-Path $installDir ".env"
        $envBackup = $null
        if (Test-Path $envFilePath) {
            $envBackup = [System.IO.Path]::GetTempFileName()
            Copy-Item -Path $envFilePath -Destination $envBackup -Force
        }
        Remove-Item -Recurse -Force $installDir
        $parentDir = Split-Path -Parent $installDir
        if ($parentDir -and -not (Test-Path $parentDir)) {
            New-Item -ItemType Directory -Force -Path $parentDir | Out-Null
        }
        git clone $repoUrl $installDir
        if ($LASTEXITCODE -ne 0) { Fail "git clone failed with exit code $LASTEXITCODE." }
        if ($envBackup -and (Test-Path $envBackup)) {
            Copy-Item -Path $envBackup -Destination $envFilePath -Force
            Remove-Item -Force $envBackup
            Write-Host "Restored preserved .env file."
        }
    } else {
        Fail "$installDir already exists and is not a git repository. Set `$env:DESKGUARD_INSTALL_DIR to an empty path and re-run."
    }
} else {
    $parentDir = Split-Path -Parent $installDir
    if ($parentDir -and -not (Test-Path $parentDir)) {
        New-Item -ItemType Directory -Force -Path $parentDir | Out-Null
    }
    Write-Host "Cloning DeskGuard-MCP into $installDir..."
    git clone $repoUrl $installDir
    if ($LASTEXITCODE -ne 0) { Fail "git clone failed with exit code $LASTEXITCODE." }
}

$venvDir = Join-Path $installDir ".venv"
if ($Repair -and (Test-Path $venvDir)) {
    if (-not (Test-VenvHealthy $venvDir)) {
        Write-Host "Virtual environment at $venvDir is missing components or broken; rebuilding..."
        Remove-Item -Recurse -Force $venvDir
    }
}

if ($useUvVenv) {
    if (-not (Test-Path $venvDir)) {
        Write-Host "Creating Python 3.12 virtual environment with uv..."
        & $uvBin venv --python 3.12 --seed $venvDir
        if ($LASTEXITCODE -ne 0) { Fail "uv venv failed with exit code $LASTEXITCODE." }
    }
    $pyCmd = Join-Path $venvDir "Scripts\python.exe"
    $pyArgs = @()
    $pyVersion = "3.12 (uv)"
}

$devScript = Join-Path $installDir "scripts\dev.py"
Write-Host "Installing dependencies with $pyCmd $($pyArgs -join ' ') ($pyVersion), no Administrator rights required..."
& $pyCmd @pyArgs $devScript install
if ($LASTEXITCODE -ne 0) { Fail "Installation failed with exit code $LASTEXITCODE." }

if (-not (Test-Path $markerDir)) {
    New-Item -ItemType Directory -Force -Path $markerDir | Out-Null
}
$prevPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$resolvedOut = & $pyCmd @pyArgs $devScript install-dir 2>$null
$resolvedCode = $LASTEXITCODE
$ErrorActionPreference = $prevPref
if ($resolvedCode -eq 0 -and $resolvedOut) {
    $resolvedInstallDir = ($resolvedOut | Select-Object -Last 1).ToString().Trim()
} else {
    $resolvedInstallDir = $installDir
}
Set-Content -Path $markerFile -Value $resolvedInstallDir -Encoding UTF8 -NoNewline

$envFile = Join-Path $installDir ".env"
$envExample = Join-Path $installDir ".env.example"
if (-not (Test-Path $envFile) -and (Test-Path $envExample)) {
    Copy-Item -Path $envExample -Destination $envFile
    Write-Host "Created $envFile from .env.example"
}

if ((Test-Path $envFile) -and -not (Test-EnvHasGeminiKey $envFile)) {
    if ([Environment]::UserInteractive) {
        $secureKey = $null
        $bstr = [IntPtr]::Zero
        $plainKey = $null
        $prompted = $false
        try {
            $secureKey = Read-Host -AsSecureString "Enter GEMINI_API_KEY (optional, press Enter to skip for local/demo mode)"
            $prompted = $true
        } catch {
            Write-Host "To enable Gemini later, add GEMINI_API_KEY=your_key to $envFile"
        }
        if ($prompted) {
            try {
                if ($null -ne $secureKey -and $secureKey.Length -gt 0) {
                    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureKey)
                    $plainKey = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
                    if ($null -ne $plainKey) {
                        $plainKey = $plainKey.Trim()
                    }
                }
                if (-not [string]::IsNullOrWhiteSpace($plainKey)) {
                    Write-GeminiKeyToEnv -EnvPath $envFile -Value $plainKey
                    Write-Host "Saved GEMINI_API_KEY to $envFile — edit anytime."
                } else {
                    Write-Host "Skipped. To enable Gemini later, add GEMINI_API_KEY=your_key to $envFile"
                }
            } finally {
                if ($bstr -ne [IntPtr]::Zero) {
                    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
                }
                $plainKey = $null
                $secureKey = $null
            }
        }
    } else {
        Write-Host "To enable Gemini later, add GEMINI_API_KEY=your_key to $envFile"
    }
}

Write-Host "Running DeskGuard pre-flight checks..."
& $pyCmd @pyArgs $devScript doctor
if ($LASTEXITCODE -ne 0) { Fail "Doctor reported hard failure(s) (exit code $LASTEXITCODE)." }

Write-Host ""
Write-Host "DeskGuard-MCP is installed at: $installDir"
Write-Host "Next step:"
if ($useUvVenv) {
    Write-Host "  cd `"$installDir`"; .venv\Scripts\python.exe scripts\dev.py demo"
} else {
    Write-Host "  cd `"$installDir`"; py scripts\dev.py demo"
}
