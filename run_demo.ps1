# SecureExam launcher for Windows PowerShell (5.1 or 7). Creates .venv and
# installs the packages if needed, then starts both services. Ctrl+C stops them.
$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

$venv = if ($env:SECUREEXAM_VENV) { $env:SECUREEXAM_VENV } else { Join-Path $PSScriptRoot ".venv" }
$py = Join-Path $venv "Scripts\python.exe"

# Runs a program without letting its error output abort this script; returns $true on success.
function Test-Run([string]$exe, [string[]]$arguments) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"
    try { & $exe @arguments *> $null; return ($LASTEXITCODE -eq 0) }
    catch { return $false }
    finally { $ErrorActionPreference = $old }
}

if (-not (Test-Path -LiteralPath $py)) {
    $check = "import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)"
    $exe = $null
    $pre = @()
    if ((Get-Command py -ErrorAction SilentlyContinue) -and (Test-Run "py" @("-3", "-c", $check))) {
        $exe = "py"; $pre = @("-3")
    } elseif ((Get-Command python -ErrorAction SilentlyContinue) -and (Test-Run "python" @("-c", $check))) {
        $exe = "python"
    }
    if (-not $exe) {
        Write-Host "ERROR: Python 3.12 or newer was not found."
        Write-Host "Install it from https://www.python.org/downloads/ and tick 'Add python.exe to PATH'."
        exit 1
    }
    Write-Host "Creating the virtual environment in $venv ..."
    & $exe @pre -m venv $venv
    if ($LASTEXITCODE -ne 0) { Write-Host "ERROR: could not create the virtual environment."; exit 1 }
}

if (-not (Test-Run $py @("-c", "import flask, Crypto, argon2, requests"))) {
    Write-Host "Installing the required packages (first run only, needs internet) ..."
    & $py -m pip install -q -r requirements.txt
    if ($LASTEXITCODE -ne 0) { Write-Host "ERROR: package installation failed. Check the internet connection."; exit 1 }
}

& $py scripts\launch.py
exit $LASTEXITCODE
