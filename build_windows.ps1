$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

if (-not (Test-Path -LiteralPath '.\VoidSec-Site-Scaner.ico') -and (Test-Path -LiteralPath '.\VoidSec-Site-Scaner.ico.b64')) {
    $iconBytes = [Convert]::FromBase64String((Get-Content -LiteralPath '.\VoidSec-Site-Scaner.ico.b64' -Raw).Trim())
    [System.IO.File]::WriteAllBytes((Join-Path $PSScriptRoot 'VoidSec-Site-Scaner.ico'), $iconBytes)
}
if (-not (Test-Path -LiteralPath '.\assets\voidsec-logo.png') -and (Test-Path -LiteralPath '.\assets\voidsec-logo.png.b64')) {
    $logoBytes = [Convert]::FromBase64String((Get-Content -LiteralPath '.\assets\voidsec-logo.png.b64' -Raw).Trim())
    [System.IO.File]::WriteAllBytes((Join-Path $PSScriptRoot 'assets\voidsec-logo.png'), $logoBytes)
}
if (-not (Test-Path -LiteralPath '.\VoidSec-Site-Scaner.ico')) {
    throw 'The icon file or its .b64 source copy is missing.'
}

& py -m PyInstaller --version *> $null
if ($LASTEXITCODE -ne 0) {
    throw 'PyInstaller is not installed. Run: py -m pip install -r requirements-app.txt'
}

& py -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --windowed `
    --name 'VoidSec Scaner' `
    --icon '.\VoidSec-Site-Scaner.ico' `
    --add-data '.\VoidSec-Site-Scaner.ico;.' `
    --add-data '.\assets\voidsec-logo.png;assets' `
    '.\app.py'

if ($LASTEXITCODE -ne 0) {
    throw 'PyInstaller could not build the app.'
}

Write-Host 'App created at: dist\VoidSec Scaner.exe'

