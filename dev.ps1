[CmdletBinding()]
param([ValidateSet('test','build','build-rust','run','doctor','publish')][string]$Task='test')
$ErrorActionPreference = 'Stop'
$env:PYTHONUTF8='1'
$env:PYTHONPATH=Join-Path $PSScriptRoot 'src'
function Invoke-CheckedCommand {
    param([string]$Program, [string[]]$Arguments)
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) {throw "$Program exited with code $LASTEXITCODE"}
}
function Test-HarborWing {
    Invoke-CheckedCommand 'python' @('-m','unittest','discover','-s','tests','-v')
    Invoke-CheckedCommand 'python' @('tests/check_ui.py')
    Invoke-CheckedCommand 'node' @('tests/test_lab.js')
    Invoke-CheckedCommand 'node' @('tests/test_mobile.js')
}
Push-Location -LiteralPath $PSScriptRoot
try {
    switch ($Task) {
        'doctor' {
            foreach ($name in 'python','node','git','ssh','cl','cmake','ninja','cargo','rustc') {
                Get-Command $name -ErrorAction SilentlyContinue | Select-Object Name, Source
            }
            Invoke-CheckedCommand 'python' @('-c','import sys, tkinter, yaml, bridge; print(sys.version); print("Tk",tkinter.TkVersion,"PyYAML",yaml.__version__);print(bridge.binary())')
        }
        'test' {Test-HarborWing}
        'run' {
            Invoke-CheckedCommand 'python' @('scripts/build_view.py')
            Invoke-CheckedCommand 'python' @('HarborWing.pyw')}
        'build-rust' {
            Invoke-CheckedCommand 'python' @('scripts/build_windows.py','--rust-only')
            Invoke-CheckedCommand 'python' @('scripts/audit_release.py','--rust-only')
        }
        'build' {
            Invoke-CheckedCommand 'python' @('scripts/build_windows.py','--test-suite')
            Get-FileHash -Algorithm SHA256 -LiteralPath '.\dist\HarborWing-Desktop.exe','.\dist\HarborWing-Web.exe'
        }
        'publish' {
            $url = git remote get-url --push origin
            if ($url -ne 'git@github.com:vsvnakers/HarborWing.git') { throw 'Unexpected Git remote.' }
            if ((git branch --show-current) -ne 'main') {throw 'Switch to main first.'}
            if (git status --porcelain) {throw 'Review and commit the local changes first.'}
            Invoke-CheckedCommand 'git' @('ls-remote','origin','HEAD')
            Invoke-CheckedCommand 'git' @('push','--set-upstream','origin','main')
        }
    }
} finally {
    Pop-Location
}
