# Publishes the broker, adapter, admin CLI, portal and HTTPS gateway into one folder and builds the web front end.
# It does not start anything, register any client, create accounts or install a service.
#
#   scripts/publish.ps1 -Root C:\PirateBrig                       for this PC (needs the .NET runtime that built it)
#   scripts/publish.ps1 -Root C:\out\linux -Runtime linux-x64      self-contained, to copy to a Linux server
#   scripts/publish.ps1 -Root C:\out\win   -Runtime win-x64        self-contained, to copy to a Windows server
param([string]$Root = 'C:\PirateBrig', [string]$Configuration = 'Release', [ValidateSet('', 'win-x64', 'linux-x64')][string]$Runtime = '')
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$Root = [IO.Path]::GetFullPath($Root)
if ($Root.StartsWith($repo, [StringComparison]::OrdinalIgnoreCase)) { throw "Choose an install folder outside the repository. An installation inside a writable checkout is not protected from the agent." }

Push-Location (Join-Path $repo 'src/PirateBrig.Portal/ui')
try {
    cmd /c "npm ci --no-audit --no-fund 2>nul"
    if ($LASTEXITCODE -ne 0) { throw 'npm ci failed' }
    cmd /c "npm run build 2>nul"
    if ($LASTEXITCODE -ne 0) { throw 'front-end build failed' }
} finally { Pop-Location }

foreach ($p in @(@('PirateBrig.Broker', 'broker'), @('PirateBrig.Mcp', 'mcp'), @('PirateBrig.Cli', 'cli'), @('PirateBrig.Portal', 'portal'), @('PirateBrig.Gateway', 'gateway'))) {
    $arguments = @('publish', (Join-Path $repo "src/$($p[0])"), '-c', $Configuration, '-o', (Join-Path $Root $p[1]), '-nologo', '-v', 'q')
    # Self-contained for a server, so it needs no .NET installation there. A folder, not a single file: SQLite ships a native library.
    if ($Runtime) { $arguments += @('-r', $Runtime, '--self-contained') }
    dotnet @arguments
    if ($LASTEXITCODE -ne 0) { throw "publish of $($p[0]) failed" }
}
if ($Runtime) {
    Copy-Item (Join-Path $repo 'deploy') (Join-Path $Root 'deploy') -Recurse -Force
    "Published for $Runtime to $Root"
    "Copy that folder to the server, then follow docs/DEPLOYMENT.md. The install script there is yours to review and run."
} else {
    "Published to $Root"
    "Start the portal with: $Root\portal\piratebrig-portal.exe"
}
