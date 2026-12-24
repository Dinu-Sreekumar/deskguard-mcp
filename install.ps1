$ErrorActionPreference = "Stop"

$defaultBase = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME "AppData\Local" }
$installDir = if ($env:DESKGUARD_INSTALL_DIR) { $env:DESKGUARD_INSTALL_DIR } else { Join-Path $defaultBase "deskguard-mcp" }
$repoUrl = if ($env:DESKGUARD_REPO_URL) { $env:DESKGUARD_REPO_URL } else { "https://github.com/Dinu-Sreekumar/deskguard-mcp.git" }

function Fail([string]$Message) {
    Write-Error $Message
    exit 1
}

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Fail "git is required but not found. Install it with: winget install --id Git.Git -e"
}

$pyCmd = $null
$pyArgs = @()
$pyVersion = $null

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
        Fail "Python >= 3.12 is required (found $pyVersion). Install it with: winget install --id Python.Python.3.12 -e"
    }
    Fail "Python (>= 3.12) is required but not found. Install it with: winget install --id Python.Python.3.12 -e"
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

$devScript = Join-Path $installDir "scripts\dev.py"
Write-Host "Installing dependencies with $pyCmd $($pyArgs -join ' ') ($pyVersion), no Administrator rights required..."
& $pyCmd @pyArgs $devScript install
if ($LASTEXITCODE -ne 0) { Fail "Installation failed with exit code $LASTEXITCODE." }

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
Write-Host "  cd `"$installDir`"; py scripts\dev.py demo"
