# SecureExam - Windows PowerShell launcher.
# Starts the storage service (5002) and the local client (5001), both on loopback.
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

$venv = if ($env:SECUREEXAM_VENV) { $env:SECUREEXAM_VENV } else { ".venv" }
$py = Join-Path $venv "Scripts\python.exe"
if (-not (Test-Path $py)) {
    Write-Host "Creating virtual environment in $venv ..."
    if (Get-Command py -ErrorAction SilentlyContinue) { py -3 -m venv $venv } else { python -m venv $venv }
    & (Join-Path $venv "Scripts\pip.exe") install -q -r requirements.txt
}

if (-not $env:SECUREEXAM_STORAGE_PORT) { $env:SECUREEXAM_STORAGE_PORT = "5002" }
if (-not $env:SECUREEXAM_CLIENT_PORT)  { $env:SECUREEXAM_CLIENT_PORT  = "5001" }
$env:SECUREEXAM_STORAGE_URL = "http://127.0.0.1:$($env:SECUREEXAM_STORAGE_PORT)"

Write-Host "Storage  : http://127.0.0.1:$($env:SECUREEXAM_STORAGE_PORT)"
Write-Host "Client   : http://127.0.0.1:$($env:SECUREEXAM_CLIENT_PORT)"
Write-Host "Data     : storage\data\secureexam.sqlite3   Profiles: client\profiles\"

$storage = Start-Process -FilePath $py -ArgumentList "-m","storage.app" -NoNewWindow -PassThru
Start-Sleep -Seconds 1
$client  = Start-Process -FilePath $py -ArgumentList "-m","client.app" -NoNewWindow -PassThru

Write-Host "Open http://127.0.0.1:$($env:SECUREEXAM_CLIENT_PORT) in your browser. Press Enter to stop."
[void](Read-Host)
Stop-Process -Id $storage.Id,$client.Id -ErrorAction SilentlyContinue
