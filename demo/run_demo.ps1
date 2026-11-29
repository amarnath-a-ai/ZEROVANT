$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    $demoPython = if ($env:ZEROVANT_PYTHON) { $env:ZEROVANT_PYTHON } else { 'python' }
    & $demoPython -m demo.run_demo
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
