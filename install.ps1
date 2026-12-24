$ErrorActionPreference = "Stop"

$defaultBase = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME "AppData\Local" }
$installDir = if ($env:DESKGUARD_INSTALL_DIR) { $env:DESKGUARD_INSTALL_DIR } else { Join-Path $defaultBase "deskguard-mcp" }
$repoUrl = if ($env:DESKGUARD_REPO_URL) { $env:DESKGUARD_REPO_URL } else { "https://github.com/Dinu-Sreekumar/deskguard-mcp.git" }

function Fail([string]$Message) {
    Write-Error $Message
    exit 1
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
    if (Test-Path (Join-Path $installDir ".git")) {
        Write-Host "Updating existing DeskGuard-MCP repository at $installDir..."
        git -C $installDir pull --ff-only
        if ($LASTEXITCODE -ne 0) { Fail "git pull failed with exit code $LASTEXITCODE." }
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

if ($useUvVenv) {
    $venvDir = Join-Path $installDir ".venv"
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

$markerBase = if ($env:XDG_CONFIG_HOME) { $env:XDG_CONFIG_HOME } elseif ($env:APPDATA) { $env:APPDATA } else { Join-Path $HOME "AppData\Roaming" }
$markerDir = Join-Path $markerBase "deskguard"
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
$markerFile = Join-Path $markerDir "install_dir"
Set-Content -Path $markerFile -Value $resolvedInstallDir -Encoding UTF8 -NoNewline

$envFile = Join-Path $installDir ".env"
$envExample = Join-Path $installDir ".env.example"
if (-not (Test-Path $envFile) -and (Test-Path $envExample)) {
    Copy-Item -Path $envExample -Destination $envFile
    Write-Host "Created $envFile from .env.example"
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
