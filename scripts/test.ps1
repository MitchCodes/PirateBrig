# Runs the three test suites with a hard time limit per suite and prints one summary line each.
# The integration suite uses a disposable sshd on a local WSL "Ubuntu" distribution for ten tests;
# without WSL those tests report as skipped. Nothing here contacts a real host.
param([string]$Configuration = 'Debug', [int]$TimeoutSeconds = 600)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$build = dotnet build (Join-Path $root 'PirateBrig.slnx') -c $Configuration -nologo -v q
$build | Select-String -Pattern ' error |Build succeeded' | Select-Object -Unique
# A failed build must not be followed by a run of whatever was compiled last time.
if ($LASTEXITCODE -ne 0) { 'BUILD FAILED: tests were not run'; exit 1 }
$failed = $false
foreach ($suite in 'UnitTests', 'IntegrationTests', 'SecurityTests') {
    $exe = Join-Path $root "tests/PirateBrig.$suite/bin/$Configuration/net10.0-windows/PirateBrig.$suite.exe"
    $out = [IO.Path]::GetTempFileName()
    $p = Start-Process -FilePath $exe -RedirectStandardOutput $out -PassThru -WindowStyle Hidden
    if (-not $p.WaitForExit($TimeoutSeconds * 1000)) { $p.Kill(); "$suite TIMED OUT after $TimeoutSeconds s"; $failed = $true; continue }
    $lines = Get-Content $out
    $lines | Select-String -Pattern '\[FAIL\]|\[SKIP\]' | ForEach-Object { $_.Line.Trim() }
    $lines | Select-String -Pattern 'Total:' | ForEach-Object { $_.Line.Trim() }
    # Judged from the runner's own summary. A suite with no summary line, or any failure or error, fails the run.
    $summary = $lines | Select-String -Pattern 'Total: (\d+), Errors: (\d+), Failed: (\d+)' | Select-Object -Last 1
    if (-not $summary -or [int]$summary.Matches[0].Groups[1].Value -eq 0 -or [int]$summary.Matches[0].Groups[2].Value -gt 0 -or [int]$summary.Matches[0].Groups[3].Value -gt 0) { $failed = $true }
    Remove-Item $out -ErrorAction SilentlyContinue
}
# Front-end tests for the setup site, when its packages are installed.
$ui = Join-Path $root 'src/PirateBrig.Portal/ui'
if (Test-Path (Join-Path $ui 'node_modules')) {
    Push-Location $ui
    try { $out = cmd /c "npm test 2>nul"; $out | Select-String -Pattern 'Tests |FAIL' | ForEach-Object { 'setup-ui ' + $_.Line.Trim() }; if ($LASTEXITCODE -ne 0) { $failed = $true } } finally { Pop-Location }
} else { 'setup-ui tests skipped: run "npm ci" in src/PirateBrig.Portal/ui first' }
if ($failed) { exit 1 }
